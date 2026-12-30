package offline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

// WebsiteLoginActionFor is kept as an alias for the shared action helper.
func WebsiteLoginActionFor(submit bool, field, target string) string {
	return agentvault.WebsiteLoginActionFor(submit, field, target)
}

// WebsiteLoginAction is the default full-login submit action.
const WebsiteLoginAction = "Fill username + password and submit the login on the active browser tab"

var (
	ErrLoginInjectorUnavailable = errors.New("website-login bridge injector unavailable")
	ErrLoginInjectionFailed     = errors.New("website-login bridge injection failed")
)

// ApprovalVerifier is the approval-token verification interface for a signed
// phone decision. Production uses the pinned-key phone.DecisionVerifier; tests
// may supply a dummy-key verifier without weakening signature/hash/replay
// checks. A nil field falls back to the built-in pinned PhonePublicKey verifier.
type ApprovalVerifier interface {
	VerifyAndConsume(decision phone.SignedDecision, expectedRequestHash string) error
}

// WebsiteLoginRunRequest asks the Mac-off runner to fill one synced
// website_login item into the active browser tab at an exact approved origin.
// It has no password, username, argv or env field.
type WebsiteLoginRunRequest struct {
	Agent       string `json:"agent"`
	UUID        string `json:"uuid"`
	Origin      string `json:"origin"`
	Reason      string `json:"reason"`
	Field       string `json:"field,omitempty"`
	TargetField string `json:"target_field,omitempty"`
	Submit      *bool  `json:"submit,omitempty"`
}

// WebsiteLoginRunResult is the metadata-only receipt returned to an agent.
type WebsiteLoginRunResult struct {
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

var offlineLoginStatuses = map[string]bool{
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

func safeLoginStatus(status string) string {
	status = strings.TrimSpace(status)
	if offlineLoginStatuses[status] {
		return status
	}
	return "error"
}

func (r *Runner) verifyApprovalDecision(decision *phone.SignedDecision, requestHash string) error {
	if decision == nil {
		return phone.ErrInvalidDecision
	}
	if r.ApprovalVerification != nil {
		return r.ApprovalVerification.VerifyAndConsume(*decision, requestHash)
	}
	return r.decisionVerifier().VerifyAndConsume(*decision, requestHash)
}

func (r *Runner) bundleHasLoginFields(uuid, usernameField, passwordField string, field string) bool {
	if r.Bundle == nil {
		return false
	}
	needUser := field == "" || field == usernameField
	needPass := field == "" || field == passwordField
	haveUser, havePass := false, false
	for _, item := range r.Bundle.Items {
		if item.UUID != uuid {
			continue
		}
		if item.Field == usernameField {
			haveUser = true
		}
		if item.Field == passwordField {
			havePass = true
		}
	}
	return (!needUser || haveUser) && (!needPass || havePass)
}

// RunWebsiteLogin performs the Mac-off website-login fill+submit:
// validate policy/origin/revocation -> signed phone approval bound to metadata
// -> decrypt only the requested field(s) in memory -> send one fill(+submit)
// command over the local bridge socket -> zero buffers -> return a
// metadata-only receipt. No command execution or secret-return path exists.
func (r *Runner) RunWebsiteLogin(ctx context.Context, req WebsiteLoginRunRequest) (WebsiteLoginRunResult, error) {
	var result WebsiteLoginRunResult
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.validateConfig(); err != nil {
		return result, err
	}
	if r.LoginInjector == nil {
		return result, ErrLoginInjectorUnavailable
	}
	agent, agentErr := agentvault.NormalizeAgent(req.Agent)
	if agentErr != nil {
		return result, agentErr
	}
	req.Agent = agent
	req.Reason = strings.TrimSpace(req.Reason)
	req.UUID = strings.TrimSpace(req.UUID)
	if req.Reason == "" || req.UUID == "" {
		return result, fmt.Errorf("%w: uuid and reason required", ErrRequestInvalid)
	}
	origin, err := agentvault.NormalizeOrigin(req.Origin)
	if err != nil {
		return result, fmt.Errorf("%w: origin: %v", ErrRequestInvalid, err)
	}
	item, ok := r.Policy.WebsiteLoginItem(req.UUID)
	if !ok || item.Kind != agentvault.PolicyKindWebsiteLogin {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "not_opted_in", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, syncbundle.ErrNotEligibleForOffline
	}
	if item.SyncAllowed == nil || !*item.SyncAllowed || !item.MacOffAllowed ||
		(item.MacAllowed != nil && !*item.MacAllowed) ||
		(item.CommandExecutionAllowed != nil && *item.CommandExecutionAllowed) {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "policy_denied", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, syncbundle.ErrNotEligibleForOffline
	}
	originAllowed := false
	for _, allowed := range item.AllowedOrigins {
		if allowed == origin {
			originAllowed = true
			break
		}
	}
	if !originAllowed {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "origin_not_allowed", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, agentvault.ErrOriginNotAllowed
	}
	usernameField := strings.TrimSpace(item.UsernameField)
	passwordField := strings.TrimSpace(item.PasswordField)
	if usernameField == "" || passwordField == "" || usernameField == passwordField {
		return result, syncbundle.ErrInvalidItem
	}
	fillField := strings.TrimSpace(req.Field)
	if fillField != "" && fillField != usernameField && fillField != passwordField {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "field_not_allowed", "agent": req.Agent, "uuid": req.UUID, "origin": origin, "field": fillField})
		return result, agentvault.ErrWebsiteLoginFieldNotAllowed
	}
	targetField := strings.TrimSpace(req.TargetField)
	if targetField != "" && (fillField == "" || len(targetField) > 64) {
		return result, fmt.Errorf("%w: invalid target_field", ErrRequestInvalid)
	}
	submit := fillField == ""
	if req.Submit != nil {
		submit = *req.Submit
	}
	action := agentvault.WebsiteLoginActionFor(submit, fillField, targetField)

	now := r.now()
	if err := syncbundle.VerifyBundle(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, now); err != nil {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "bundle_invalid", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	if err := r.checkLoginRevoked(req.UUID, usernameField, passwordField); err != nil {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "revoked", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	if !r.bundleHasLoginFields(req.UUID, usernameField, passwordField, fillField) {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "item_not_found", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, syncbundle.ErrItemNotFound
	}

	requestID, err := randomRequestID()
	if err != nil {
		return result, err
	}
	ttl := r.RequestTTL
	if ttl <= 0 || ttl > 60*time.Second {
		ttl = 60 * time.Second
	}
	phoneReq := phone.ApprovalRequest{
		Version:       phone.ProtocolVersion,
		ID:            requestID,
		Agent:         req.Agent,
		UUID:          req.UUID,
		Title:         item.Title,
		Field:         passwordField,
		Reason:        req.Reason,
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Add(ttl).Unix(),
		Kind:          agentvault.PolicyKindWebsiteLogin,
		Origin:        origin,
		Action:        action,
		UsernameField: usernameField,
		PasswordField: passwordField,
		Submit:        &submit,
		FillField:     fillField,
		TargetField:   targetField,
	}
	if fillField != "" {
		phoneReq.Field = fillField
	}
	sealedPhoneReq, err := phone.SealRequest(phoneReq)
	if err != nil {
		return result, err
	}
	if err := sealedPhoneReq.Validate(now); err != nil {
		return result, err
	}
	_ = r.audit(map[string]any{
		"event":        "sync_phone_request",
		"kind":         agentvault.PolicyKindWebsiteLogin,
		"request_id":   requestID,
		"request_hash": sealedPhoneReq.RequestHash,
		"agent":        req.Agent,
		"uuid":         req.UUID,
		"origin":       origin,
		"action":       action,
		"submit":       submit,
		"fill_field":   fillField,
		"target_field": targetField,
	})
	if err := r.Relay.SubmitRequest(ctx, sealedPhoneReq); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_request", "result": "submit_error", "kind": agentvault.PolicyKindWebsiteLogin, "request_id": requestID})
		return result, err
	}
	if err := r.notifyApprovalRequested(requestID); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_request", "result": "approval_url_error", "kind": agentvault.PolicyKindWebsiteLogin, "request_id": requestID})
		return result, err
	}
	poll := r.PollInterval
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}
	decision, err := r.Relay.WaitForDecision(ctx, requestID, ttl, poll)
	if err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "kind": agentvault.PolicyKindWebsiteLogin, "result": "wait_error"})
		return result, err
	}
	if decision == nil || decision.RequestID != requestID || decision.Decision != phone.DecisionApprove {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "kind": agentvault.PolicyKindWebsiteLogin, "result": "denied"})
		return result, agentvault.ErrApprovalDenied
	}
	if decision.ExpiresAt > sealedPhoneReq.ExpiresAt {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "kind": agentvault.PolicyKindWebsiteLogin, "result": "decision_expiry_invalid"})
		return result, phone.ErrInvalidDecision
	}
	if err := r.verifyApprovalDecision(decision, sealedPhoneReq.RequestHash); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "kind": agentvault.PolicyKindWebsiteLogin, "result": "verification_failed"})
		return result, err
	}
	_ = r.audit(map[string]any{
		"event":      "sync_phone_approval",
		"approved":   true,
		"kind":       agentvault.PolicyKindWebsiteLogin,
		"request_id": requestID,
		"agent":      req.Agent,
		"uuid":       req.UUID,
		"origin":     origin,
		"submit":     submit,
	})

	// Re-check revocation immediately before decrypting the requested item.
	if err := r.checkLoginRevoked(req.UUID, usernameField, passwordField); err != nil {
		_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "revoked", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	var revocations *syncbundle.RevocationList
	if r.Revocations != nil {
		revocations = r.Revocations.Current()
	}
	needUser := fillField == "" || fillField == usernameField
	needPass := fillField == "" || fillField == passwordField
	var usernamePlain, passwordPlain string
	if needUser {
		opened, err := syncbundle.OpenBundleItem(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, revocations, r.now(), req.UUID, usernameField)
		if err != nil {
			_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "error", "request_id": requestID, "uuid": req.UUID, "origin": origin})
			return result, err
		}
		usernamePlain = opened.Value
	}
	if needPass {
		opened, err := syncbundle.OpenBundleItem(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, revocations, r.now(), req.UUID, passwordField)
		if err != nil {
			_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "error", "request_id": requestID, "uuid": req.UUID, "origin": origin})
			return result, err
		}
		passwordPlain = opened.Value
	}
	injection := agentvault.WebsiteLoginInjection{
		Version:        1,
		Type:           "enpass_fill",
		RequestID:      requestID,
		ItemUUID:       req.UUID,
		Origin:         origin,
		UsernameField:  usernameField,
		PasswordField:  passwordField,
		FillUsername:   needUser,
		FillField:      fillField,
		TargetField:    targetField,
		Submit:         submit,
		Username:       []byte(usernamePlain),
		Password:       []byte(passwordPlain),
		TimeoutSeconds: 30,
	}
	usernamePlain, passwordPlain = "", ""
	defer agentvault.ZeroBytes(injection.Username)
	defer agentvault.ZeroBytes(injection.Password)
	_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "ok", "request_id": requestID, "uuid": req.UUID, "origin": origin, "field": fillField})

	receipt, injectErr := r.LoginInjector.Inject(ctx, injection)
	if injectErr != nil {
		_ = r.audit(map[string]any{"event": "sync_website_login_inject", "result": "transport_error", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, fmt.Errorf("%w: %v", ErrLoginInjectionFailed, injectErr)
	}
	status := safeLoginStatus(receipt.Status)
	if receipt.RequestID != requestID || receipt.ItemUUID != req.UUID || receipt.Origin != origin {
		_ = r.audit(map[string]any{"event": "sync_website_login_inject", "result": "receipt_mismatch", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, ErrLoginInjectionFailed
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
		_ = r.audit(map[string]any{"event": "sync_website_login_inject", "result": "invalid_receipt", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, ErrLoginInjectionFailed
	}
	if !receipt.OK {
		status = safeLoginStatus(receipt.Status)
		if status == "filled" || status == "submitted" {
			status = "error"
		}
	}
	result = WebsiteLoginRunResult{
		OK:          receipt.OK && status == expectedStatus,
		Status:      status,
		RequestID:   requestID,
		ItemUUID:    req.UUID,
		Origin:      origin,
		FillMode:    expectedFillMode,
		Field:       fillField,
		Filled:      receipt.Filled,
		Submitted:   receipt.Submitted,
		ResultURL:   agentvault.SanitizeResultURL(receipt.ResultURL),
		ResultTitle: agentvault.SanitizeResultTitle(receipt.ResultTitle),
	}
	resultStatus := status
	if result.OK {
		resultStatus = "ok"
	}
	_ = r.audit(map[string]any{
		"event":        "sync_website_login_inject",
		"result":       resultStatus,
		"request_id":   requestID,
		"uuid":         req.UUID,
		"origin":       origin,
		"fill_mode":    result.FillMode,
		"field":        fillField,
		"target_field": targetField,
		"filled":       result.Filled,
		"submitted":    result.Submitted,
		"result_url":   result.ResultURL,
		"result_title": result.ResultTitle,
	})
	return result, nil
}

func (r *Runner) checkLoginRevoked(uuid, usernameField, passwordField string) error {
	if r.Revocations == nil {
		return nil
	}
	if r.Revocations.IsRevoked(r.Bundle.ID, uuid, usernameField) ||
		r.Revocations.IsRevoked(r.Bundle.ID, uuid, passwordField) {
		return syncbundle.ErrItemRevoked
	}
	return nil
}
