package agentvault

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

// WebsiteLoginRequest is the complete agent request surface for browser login
// injection. It has no password, username, argv, env or arbitrary JS field.
type WebsiteLoginRequest struct {
	Agent  string `json:"agent,omitempty"`
	UUID   string `json:"uuid"`
	Origin string `json:"origin"`
	Reason string `json:"reason"`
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
	Username       []byte `json:"username"`
	Password       []byte `json:"password"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

// WebsiteLoginReceipt is the only response an agent receives. It contains
// metadata/status only and never a username, password or browser content.
type WebsiteLoginReceipt struct {
	OK        bool   `json:"ok"`
	Status    string `json:"status"`
	RequestID string `json:"request_id"`
	ItemUUID  string `json:"item_uuid"`
	Origin    string `json:"origin"`
	FillMode  string `json:"fill_mode"`
}

// WebsiteLoginInjector transports the already-approved fill request to the
// signed local browser bridge. It returns metadata-only receipt fields.
type WebsiteLoginInjector interface {
	Inject(ctx context.Context, req WebsiteLoginInjection) (WebsiteLoginReceipt, error)
}

const WebsiteLoginAction = "Fill username + password into the active browser tab (no auto-submit)"

var websiteLoginStatuses = map[string]bool{
	"filled":                 true,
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

// RequestWebsiteLogin implements the Mac-only browser injection path: validate
// per-item/site policy, rate limit, show the wide approval window + Touch ID,
// read username/password from the vault in memory, pass them to the signed
// local injector bridge, zero buffers and audit metadata only.
func (v *AgentVault) RequestWebsiteLogin(ctx context.Context, req WebsiteLoginRequest, injector WebsiteLoginInjector) (WebsiteLoginReceipt, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	var receipt WebsiteLoginReceipt
	item, ok := v.policy.lookup(req.UUID)
	if !ok {
		return receipt, fmt.Errorf("%w: %s", ErrNotOptedIn, req.UUID)
	}
	if item.kind != PolicyKindWebsiteLogin {
		return receipt, fmt.Errorf("%w: item %s is kind %s, not website_login", ErrWrongPolicyKind, req.UUID, item.kind)
	}
	agent := strings.TrimSpace(req.Agent)
	if agent == "" || strings.EqualFold(agent, "unknown") || strings.EqualFold(agent, "(unknown agent)") || strings.EqualFold(agent, "(unknown)") {
		return receipt, ErrAgentRequired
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
	requestID, err := newWebsiteLoginRequestID()
	if err != nil {
		return receipt, err
	}
	if v.platform != "darwin" {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_request",
			"result":     "mac_only_denied",
			"agent":      agent,
			"uuid":       item.item.UUID,
			"title":      item.item.Title,
			"origin":     origin,
			"reason":     reason,
			"request_id": requestID,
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
	})

	approvalReq := ApprovalRequest{
		Agent:         agent,
		UUID:          item.item.UUID,
		Title:         item.item.Title,
		Field:         item.passwordField,
		Reason:        reason,
		Kind:          PolicyKindWebsiteLogin,
		SiteOrigin:    origin,
		Action:        WebsiteLoginAction,
		UsernameField: item.usernameField,
		PasswordField: item.passwordField,
		RequestID:     requestID,
		// Swift's ApprovalRequest.argv is an array; always send [] rather than
		// Go's nil-slice encoding (null) for website-login requests.
		Argv: []string{},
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

	usernameStr, err := v.vault.Get(item.item.UUID, item.usernameField)
	if err != nil {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "credential_unavailable",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
		})
		return receipt, err
	}
	passwordStr, err := v.vault.Get(item.item.UUID, item.passwordField)
	if err != nil {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "credential_unavailable",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
		})
		return receipt, err
	}
	username := []byte(usernameStr)
	password := []byte(passwordStr)
	defer ZeroBytes(username)
	defer ZeroBytes(password)

	injection := WebsiteLoginInjection{
		Version:        1,
		Type:           "enpass_fill",
		RequestID:      requestID,
		ItemUUID:       item.item.UUID,
		Origin:         origin,
		UsernameField:  item.usernameField,
		PasswordField:  item.passwordField,
		FillUsername:   true,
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
	if receipt.OK && (status != "filled" || receipt.FillMode != "username_password") {
		_ = v.auditor.Append(map[string]any{
			"event":      "website_login_inject",
			"result":     "invalid_receipt",
			"uuid":       item.item.UUID,
			"origin":     origin,
			"request_id": requestID,
		})
		return WebsiteLoginReceipt{}, ErrInjectionFailed
	}
	if !receipt.OK {
		status = safeWebsiteLoginStatus(receipt.Status)
		if status == "filled" {
			status = "error"
		}
	}
	final := WebsiteLoginReceipt{
		OK:        receipt.OK && status == "filled",
		Status:    status,
		RequestID: requestID,
		ItemUUID:  item.item.UUID,
		Origin:    origin,
		FillMode:  "username_password",
	}
	result := status
	if final.OK {
		result = "ok"
	}
	_ = v.auditor.Append(map[string]any{
		"event":      "website_login_inject",
		"result":     result,
		"uuid":       item.item.UUID,
		"origin":     origin,
		"request_id": requestID,
		"fill_mode":  final.FillMode,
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
