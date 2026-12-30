package agentvault

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// WebsiteLoginRequest is the complete agent request surface for browser login
// injection. It has no password, username, argv, env or arbitrary JS field.
//
// Submit defaults to true for a full username+password website_login (Rochak,
// 30 Dec 2026: complete the login, not fill-only) and false for single
// page-field fill (3c); callers may set it explicitly either way.
type WebsiteLoginRequest struct {
	Agent       string `json:"agent,omitempty"`
	UUID        string `json:"uuid"`
	Origin      string `json:"origin"`
	Reason      string `json:"reason"`
	Field       string `json:"field,omitempty"`
	TargetField string `json:"target_field,omitempty"`
	Submit      *bool  `json:"submit,omitempty"`
}

// WebsiteLoginInjection is handed only to the local injector bridge. The
// username/password byte slices are zeroed by RequestWebsiteLogin immediately
// after the bridge call. No value is written to audit or returned to the agent.
type WebsiteLoginInjection struct {
	Version        int    `json:"version"`
	Type           string `json:"type"`
	RequestID      string `json:"request_id"`
	ItemUUID       string `json:"item_uuid"`
	Origin         string `json:"origin"`
	UsernameField  string `json:"username_field"`
	PasswordField  string `json:"password_field"`
	FillUsername   bool   `json:"fill_username"`
	FillField      string `json:"fill_field,omitempty"`
	TargetField    string `json:"target_field,omitempty"`
	Submit         bool   `json:"submit"`
	Username       []byte `json:"username"`
	Password       []byte `json:"password"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// WebsiteLoginReceipt is the only response an agent receives. It contains
// metadata/status only and never a username, password or browser content.
type WebsiteLoginReceipt struct {
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	RequestID   string `json:"request_id"`
	ItemUUID    string `json:"item_uuid"`
	Origin      string `json:"origin"`
	FillMode    string `json:"fill_mode"`
	Field       string `json:"field,omitempty"`
	Filled      bool   `json:"filled"`
	Submitted   bool   `json:"submitted"`
	ResultURL   string `json:"result_url,omitempty"`
	ResultTitle string `json:"result_title,omitempty"`
}

// WebsiteLoginInjector transports the already-approved fill request to the
// signed local browser bridge. It returns metadata-only receipt fields.
type WebsiteLoginInjector interface {
	Inject(ctx context.Context, req WebsiteLoginInjection) (WebsiteLoginReceipt, error)
}

// WebsiteLoginActionFor describes the exact browser action shown in the Mac
// approval window and phone approval page. Submit is stated plainly.
func WebsiteLoginActionFor(submit bool, field, target string) string {
	field = strings.TrimSpace(field)
	target = strings.TrimSpace(target)
	if field != "" {
		targetPart := ""
		if target != "" {
			targetPart = " (page field " + target + ")"
		}
		if submit {
			return fmt.Sprintf("Fill %s%s into the active browser tab and submit the login", field, targetPart)
		}
		return fmt.Sprintf("Fill %s%s into the active browser tab (fill only; no submit)", field, targetPart)
	}
	if submit {
		return "Fill username + password and submit the login on the active browser tab"
	}
	return "Fill username + password into the active browser tab (fill only; no submit)"
}

// WebsiteLoginAction is the default full-login submit action (kept for
// documentation/tests that reference the default website_login flow).
const WebsiteLoginAction = "Fill username + password and submit the login on the active browser tab"

var (
	ErrWebsiteLoginFieldNotAllowed = errors.New("website-login field not allowed for this item")
	websiteTargetFieldPattern      = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,64}$`)
)

var websiteLoginStatuses = map[string]bool{
	"filled":                 true,
	"submitted":              true,
	"challenge_detected":     true,
	"submit_unavailable":     true,
	"denied":                 true,
	"origin_mismatch":        true,
	"login_fields_not_found": true,
	"not_top_level":          true,
	"unavailable":            true,
	"error":                  true,
}

func safeWebsiteLoginStatus(status string) string {
	status = strings.TrimSpace(status)
	if websiteLoginStatuses[status] {
		return status
	}
	return "error"
}

// SanitizeResultURL returns only scheme://host[:port] plus path (no query,
// fragment or userinfo), capped for metadata-only audit/receipts.
func SanitizeResultURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u == nil || u.Host == "" || u.User != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	if len(path) > 256 {
		path = path[:256]
	}
	result := scheme + "://" + strings.ToLower(u.Host) + path
	if len(result) > 384 {
		result = result[:384]
	}
	return result
}

// SanitizeResultTitle trims control characters and caps a page title for
// metadata-only reporting.
func SanitizeResultTitle(raw string) string {
	var b strings.Builder
	lastSpace := false
	for _, r := range strings.TrimSpace(raw) {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		if r == ' ' {
			if lastSpace {
				continue
			}
			lastSpace = true
		} else {
			lastSpace = false
		}
		b.WriteRune(r)
		if b.Len() >= 120 {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

// RequestWebsiteLogin implements the Mac-only browser injection path: validate
// per-item/site policy, rate limit, show the wide approval window + Touch ID,
// read username/password from the vault in memory, pass them to the signed
// local injector bridge, zero buffers and audit metadata only.
func (v *AgentVault) RequestWebsiteLogin(ctx context.Context, req WebsiteLoginRequest, injector WebsiteLoginInjector) (WebsiteLoginReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var receipt WebsiteLoginReceipt
	if err := v.RefreshPolicy(); err != nil {
		return receipt, err
	}
	item, ok := v.currentPolicy().lookup(req.UUID)
	if !ok {
		return receipt, fmt.Errorf("%w: %s", ErrNotOptedIn, req.UUID)
	}
	if item.kind != PolicyKindWebsiteLogin {
		return receipt, fmt.Errorf("%w: item %s is kind %s, not website_login", ErrWrongPolicyKind, req.UUID, item.kind)
	}
	agent, agentErr := NormalizeAgent(req.Agent)
	if agentErr != nil {
		return receipt, agentErr
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" {
		return receipt, ErrReasonRequired
	}
	origin, err := NormalizeOrigin(req.Origin)
	if err != nil || !item.allowedOrigins[origin] {
		_ = v.auditor.Append(map[string]any{
			"event":  "website_login_request",
			"result": "origin_not_allowed",
			"agent":  agent,
			"uuid":   req.UUID,
			"origin": strings.TrimSpace(req.Origin),
			"reason": reason,
		})
		return receipt, fmt.Errorf("%w: %s", ErrOriginNotAllowed, strings.TrimSpace(req.Origin))
	}
	fillField := strings.TrimSpace(req.Field)
	if fillField != "" && fillField != item.usernameField && fillField != item.passwordField {
		_ = v.auditor.Append(map[string]any{
			"event":  "website_login_request",
			"result": "field_not_allowed",
			"agent":  agent,
			"uuid":   item.item.UUID,
			"origin": origin,
			"field":  fillField,
		})
		return receipt, fmt.Errorf("%w: %s", ErrWebsiteLoginFieldNotAllowed, fillField)
	}
	targetField := strings.TrimSpace(req.TargetField)
	if targetField != "" {
		if fillField == "" || !websiteTargetFieldPattern.MatchString(targetField) {
			_ = v.auditor.Append(map[string]any{
				"event":  "website_login_request",
				"result": "invalid_target_field",
				"agent":  agent,
				"uuid":   item.item.UUID,
				"origin": origin,
			})
			return receipt, fmt.Errorf("%w: invalid target_field", ErrInvalidPolicy)
		}
	}
	submit := fillField == ""
	if req.Submit != nil {
		submit = *req.Submit
	}
	action := WebsiteLoginActionFor(submit, fillField, targetField)
	requestID, err := newWebsiteLoginRequestID()
	if err != nil {
		return receipt, err
	}
	if v.platform != "darwin" {
		_ = v.auditor.Append(map[string]any{
			"event":        "website_login_request",
			"result":       "mac_only_denied",
			"agent":        agent,
			"uuid":         item.item.UUID,
			"title":        item.item.Title,
			"origin":       origin,
			"reason":       reason,
			"request_id":   requestID,
			"submit":       submit,
			"fill_field":   fillField,
			"target_field": targetField,
		})
		return receipt, ErrMacOnly
	}
	if injector == nil {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_request",
			"result":     "injector_unavailable",
			"agent":      agent,
			"uuid":       item.item.UUID,
			"title":      item.item.Title,
			"origin":     origin,
			"reason":     reason,
			"request_id": requestID,
		})
		return receipt, ErrInjectorUnavailable
	}
	if !v.allowWebsiteLoginRequest(item, requestID, agent, origin, reason) {
		return receipt, ErrWebsiteLoginRateLimited
	}

	_ = v.auditor.Append(map[string]any{
		"event":          "website_login_request",
		"result":         "pending_approval",
		"agent":          agent,
		"uuid":           item.item.UUID,
		"title":          item.item.Title,
		"origin":         origin,
		"reason":         reason,
		"request_id":     requestID,
		"username_field": item.usernameField,
		"password_field": item.passwordField,
		"submit":         submit,
		"fill_field":     fillField,
		"target_field":   targetField,
	})

	approvalReq := ApprovalRequest{
		Agent:         agent,
		UUID:          item.item.UUID,
		Title:         item.item.Title,
		Field:         item.passwordField,
		Reason:        reason,
		Kind:          PolicyKindWebsiteLogin,
		SiteOrigin:    origin,
		Action:        action,
		UsernameField: item.usernameField,
		PasswordField: item.passwordField,
		RequestID:     requestID,
		Submit:        &submit,
		FillField:     fillField,
		TargetField:   targetField,
		// Swift's ApprovalRequest.argv is an array; always send [] rather than
		// Go's nil-slice encoding (null) for website-login requests.
		Argv: []string{},
	}
	if fillField != "" {
		approvalReq.Field = fillField
	}
	if err := approvalReq.Validate(); err != nil {
		return receipt, err
	}
	decision, approvalErr := ApproveWithDecision(ctx, v.approver, approvalReq)
	effectiveApproved := approvalErr == nil && decision.Approved && decision.AuthMethod == "biometrics"
	approvalEvent := map[string]any{
		"event":          "website_login_approval",
		"approved":       effectiveApproved,
		"agent":          agent,
		"uuid":           item.item.UUID,
		"title":          item.item.Title,
		"origin":         origin,
		"reason":         reason,
		"request_id":     requestID,
		"username_field": item.usernameField,
		"password_field": item.passwordField,
		"submit":         submit,
		"fill_field":     fillField,
		"target_field":   targetField,
	}
	if decision.AuthMethod != "" {
		approvalEvent["auth_method"] = decision.AuthMethod
	}
	if decision.ErrorCode != "" {
		approvalEvent["approval_error_code"] = decision.ErrorCode
	}
	if decision.Reason != "" {
		approvalEvent["approval_reason"] = decision.Reason
	}
	if approvalErr != nil {
		approvalEvent["approval_error"] = approvalErr.Error()
	}
	_ = v.auditor.Append(approvalEvent)
	if approvalErr != nil {
		return receipt, approvalErr
	}
	if !decision.Approved {
		return receipt, ErrApprovalDenied
	}
	if decision.AuthMethod != "biometrics" {
		return receipt, ErrBiometricRequired
	}

	needUsername := fillField == "" || fillField == item.usernameField
	needPassword := fillField == "" || fillField == item.passwordField
	var username, password []byte
	if needUsername {
		usernameStr, err := v.vault.Get(item.item.UUID, item.usernameField)
		if err != nil {
			_ = v.auditor.Append(map[string]any{
				"event":      "website_login_inject",
				"result":     "credential_unavailable",
				"uuid":       item.item.UUID,
				"origin":     origin,
				"request_id": requestID,
				"field":      fillField,
			})
			return receipt, err
		}
		username = []byte(usernameStr)
		defer ZeroBytes(username)
	}
	if needPassword {
		passwordStr, err := v.vault.Get(item.item.UUID, item.passwordField)
		if err != nil {
			_ = v.auditor.Append(map[string]any{
				"event":      "website_login_inject",
				"result":     "credential_unavailable",
				"uuid":       item.item.UUID,
				"origin":     origin,
				"request_id": requestID,
				"field":      fillField,
			})
			return receipt, err
		}
		password = []byte(passwordStr)
		defer ZeroBytes(password)
	}

	injection := WebsiteLoginInjection{
		Version:        1,
		Type:           "enpass_fill",
		RequestID:      requestID,
		ItemUUID:       item.item.UUID,
		Origin:         origin,
		UsernameField:  item.usernameField,
		PasswordField:  item.passwordField,
		FillUsername:   needUsername,
		FillField:      fillField,
		TargetField:    targetField,
		Submit:         submit,
		Username:       append([]byte(nil), username...),
		Password:       append([]byte(nil), password...),
		TimeoutSeconds: 30,
	}
	defer ZeroBytes(injection.Username)
	defer ZeroBytes(injection.Password)

	receipt, injectErr := injector.Inject(ctx, injection)
	if injectErr != nil {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "transport_error",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
		})
		return WebsiteLoginReceipt{}, fmt.Errorf("%w: %v", ErrInjectionFailed, injectErr)
	}
	status := safeWebsiteLoginStatus(receipt.Status)
	if receipt.RequestID != requestID || receipt.ItemUUID != item.item.UUID || receipt.Origin != origin {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "receipt_mismatch",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
		})
		return WebsiteLoginReceipt{}, ErrInjectionFailed
	}
	expectedFillMode := "username_password"
	if fillField != "" {
		expectedFillMode = "single_field"
	}
	expectedStatus := "filled"
	if submit {
		expectedStatus = "submitted"
	}
	if receipt.OK && (status != expectedStatus || receipt.FillMode != expectedFillMode ||
		!receipt.Filled || receipt.Submitted != submit) {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "invalid_receipt",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
			"submit":     submit,
		})
		return WebsiteLoginReceipt{}, ErrInjectionFailed
	}
	if !receipt.OK {
		status = safeWebsiteLoginStatus(receipt.Status)
		if status == "filled" || status == "submitted" {
			status = "error"
		}
	}
	resultURL := SanitizeResultURL(receipt.ResultURL)
	resultTitle := SanitizeResultTitle(receipt.ResultTitle)
	final := WebsiteLoginReceipt{
		OK:          receipt.OK && status == expectedStatus,
		Status:      status,
		RequestID:   requestID,
		ItemUUID:    item.item.UUID,
		Origin:      origin,
		FillMode:    expectedFillMode,
		Field:       fillField,
		Filled:      receipt.Filled,
		Submitted:   receipt.Submitted,
		ResultURL:   resultURL,
		ResultTitle: resultTitle,
	}
	result := status
	if final.OK {
		result = "ok"
	}
	_ = v.auditor.Append(map[string]any{
		"event":        "website_login_inject",
		"result":       result,
		"uuid":         item.item.UUID,
		"origin":       origin,
		"request_id":   requestID,
		"fill_mode":    final.FillMode,
		"field":        fillField,
		"target_field": targetField,
		"filled":       final.Filled,
		"submitted":    final.Submitted,
		"result_url":   final.ResultURL,
		"result_title": final.ResultTitle,
	})
	return final, nil
}

func newWebsiteLoginRequestID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func (v *AgentVault) allowWebsiteLoginRequest(item compiledItem, requestID, agent, origin, reason string) bool {
	nowFn := v.websiteNow
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	cutoff := now.Add(-time.Hour)
	v.websiteMu.Lock()
	defer v.websiteMu.Unlock()
	if v.websiteRequests == nil {
		v.websiteRequests = make(map[string][]time.Time)
	}
	existing := v.websiteRequests[item.item.UUID]
	kept := existing[:0]
	for _, t := range existing {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	limit := item.maxRequestsPerHr
	if limit <= 0 {
		limit = DefaultMaxWebsiteLoginRequestsPerHour
	}
	if len(kept) >= limit {
		v.websiteRequests[item.item.UUID] = kept
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_request",
			"result":     "rate_limited",
			"agent":      agent,
			"uuid":       item.item.UUID,
			"origin":     origin,
			"reason":     reason,
			"request_id": requestID,
		})
		return false
	}
	kept = append(kept, now)
	v.websiteRequests[item.item.UUID] = kept
	return true
}

// ZeroBytes overwrites a byte slice in place.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// ErrWebsiteLoginUnavailable is kept as an alias for callers that want to
// check injector absence explicitly.
var ErrWebsiteLoginUnavailable = errors.New("website-login injection unavailable")
