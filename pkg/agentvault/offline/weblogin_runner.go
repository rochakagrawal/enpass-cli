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

const WebsiteLoginAction = "Fill username + password into the active browser tab (no auto-submit)"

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
	Agent  string `json:"agent"`
	UUID   string `json:"uuid"`
	Origin string `json:"origin"`
	Reason string `json:"reason"`
}

// WebsiteLoginRunResult is the metadata-only receipt returned to an agent.
type WebsiteLoginRunResult struct {
	OK        bool   `json:"ok"`
	Status    string `json:"status"`
	RequestID string `json:"request_id"`
	ItemUUID  string `json:"item_uuid"`
	Origin    string `json:"origin"`
	FillMode  string `json:"fill_mode"`
}

var offlineLoginStatuses = map[string]bool{
	"filled":                 true,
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

func (r *Runner) bundleHasLoginFields(uuid, usernameField, passwordField string) bool {
	if r.Bundle == nil {
		return false
	}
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
	return haveUser && havePass
}

// RunWebsiteLogin performs the Mac-off website-login fill:
// validate policy/origin/revocation -> signed phone approval bound to metadata
// -> decrypt only username/password of the requested item in memory -> send
// one fill command over the local bridge socket -> zero buffers -> return a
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
	req.Agent = strings.TrimSpace(req.Agent)
	req.Reason = strings.TrimSpace(req.Reason)
	req.UUID = strings.TrimSpace(req.UUID)
	if req.Agent == "" || req.Reason == "" || req.UUID == "" {
		return result, fmt.Errorf("%w: agent, uuid and reason required", ErrRequestInvalid)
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

	now := r.now()
	if err := syncbundle.VerifyBundle(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, now); err != nil {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "bundle_invalid", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	if err := r.checkLoginRevoked(req.UUID, usernameField, passwordField); err != nil {
		_ = r.audit(map[string]any{"event": "sync_website_login_request", "result": "revoked", "agent": req.Agent, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	if !r.bundleHasLoginFields(req.UUID, usernameField, passwordField) {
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
		Action:        WebsiteLoginAction,
		UsernameField: usernameField,
		PasswordField: passwordField,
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
		"action":       WebsiteLoginAction,
	})
	if err := r.Relay.SubmitRequest(ctx, sealedPhoneReq); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_request", "result": "submit_error", "kind": agentvault.PolicyKindWebsiteLogin, "request_id": requestID})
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
	usernamePlain, err := syncbundle.OpenBundleItem(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, revocations, r.now(), req.UUID, usernameField)
	if err != nil {
		_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "error", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	passwordPlain, err := syncbundle.OpenBundleItem(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, revocations, r.now(), req.UUID, passwordField)
	if err != nil {
		_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "error", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, err
	}
	injection := agentvault.WebsiteLoginInjection{
		Version:        1,
		Type:           "enpass_fill",
		RequestID:      requestID,
		ItemUUID:       req.UUID,
		Origin:         origin,
		UsernameField:  usernameField,
		PasswordField:  passwordField,
		FillUsername:   true,
		Username:       []byte(usernamePlain.Value),
		Password:       []byte(passwordPlain.Value),
		TimeoutSeconds: 30,
	}
	usernamePlain.Value, passwordPlain.Value = "", ""
	defer agentvault.ZeroBytes(injection.Username)
	defer agentvault.ZeroBytes(injection.Password)
	_ = r.audit(map[string]any{"event": "sync_login_decrypt", "result": "ok", "request_id": requestID, "uuid": req.UUID, "origin": origin})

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
	if receipt.OK && (status != "filled" || receipt.FillMode != "username_password") {
		_ = r.audit(map[string]any{"event": "sync_website_login_inject", "result": "invalid_receipt", "request_id": requestID, "uuid": req.UUID, "origin": origin})
		return result, ErrLoginInjectionFailed
	}
	if !receipt.OK {
		status = safeLoginStatus(receipt.Status)
		if status == "filled" {
			status = "error"
		}
	}
	result = WebsiteLoginRunResult{
		OK:        receipt.OK && status == "filled",
		Status:    status,
		RequestID: requestID,
		ItemUUID:  req.UUID,
		Origin:    origin,
		FillMode:  "username_password",
	}
	resultStatus := status
	if result.OK {
		resultStatus = "ok"
	}
	_ = r.audit(map[string]any{
		"event":      "sync_website_login_inject",
		"result":     resultStatus,
		"request_id": requestID,
		"uuid":       req.UUID,
		"origin":     origin,
		"fill_mode":  result.FillMode,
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
