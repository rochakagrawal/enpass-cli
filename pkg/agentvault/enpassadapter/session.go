package enpassadapter

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

// ErrRealVaultNotApproved is returned if the lazy real vault is read without a
// single-use grant from the combined item approval.
var ErrRealVaultNotApproved = errors.New("real Enpass vault access not approved for this request")

// ErrBiometricApprovalRequired is returned if the vault would need to open
// without a fresh biometric approval from the native helper. It fails closed
// instead of showing a second Touch ID or password prompt.
var ErrBiometricApprovalRequired = errors.New("vault unlock requires single biometric approval (auth_method=biometrics)")

// RealVaultSession combines the real-vault opt-in gate with the normal
// per-item approval into one combined approval. The vault is not opened at
// startup; opening is deferred until the combined item approval succeeds and
// reuses that single biometric approval without prompting again.
type RealVaultSession struct {
	cfg        Config
	auditor    *agentvault.Auditor
	openReader func(context.Context, Config, string) (FieldReader, error)

	mu     sync.Mutex
	grants map[string][]string
	reader FieldReader
	closed bool
}

// NewRealVaultSession validates the explicit opt-in/environment gates without
// prompting or opening the vault.
func NewRealVaultSession(cfg Config, auditor *agentvault.Auditor) (*RealVaultSession, error) {
	if err := validateRealVaultEnablement(cfg); err != nil {
		return nil, err
	}
	return &RealVaultSession{
		cfg:        cfg,
		auditor:    auditor,
		openReader: openLegacyEnpassBiometricAfterApproval,
		grants:     make(map[string][]string),
	}, nil
}

func grantKey(uuid, field string) string {
	return uuid + "\x00" + field
}

func (s *RealVaultSession) grant(uuid, field, authMethod string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := grantKey(uuid, field)
	s.grants[key] = append(s.grants[key], authMethod)
}

func (s *RealVaultSession) consumeGrant(uuid, field string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := grantKey(uuid, field)
	queue := s.grants[key]
	if len(queue) == 0 {
		return "", false
	}
	authMethod := queue[0]
	if len(queue) == 1 {
		delete(s.grants, key)
	} else {
		s.grants[key] = queue[1:]
	}
	return authMethod, true
}

// WrapApprover wraps the normal item approver so the single prompt includes
// the plain line that approving also enables the real vault adapter for this
// one opted-in request. A successful biometric approval creates a single-use
// grant carrying auth_method="biometrics"; anything else fails closed.
func (s *RealVaultSession) WrapApprover(inner agentvault.Approver) agentvault.Approver {
	if inner == nil {
		inner = agentvault.UnavailableApprover{}
	}
	return &combinedApprover{session: s, inner: inner}
}

type combinedApprover struct {
	session *RealVaultSession
	inner   agentvault.Approver
}

func (a *combinedApprover) Approve(ctx context.Context, req agentvault.ApprovalRequest) (bool, error) {
	decision, err := a.ApproveDetailed(ctx, req)
	return decision.Approved, err
}

func (a *combinedApprover) ApproveDetailed(ctx context.Context, req agentvault.ApprovalRequest) (agentvault.ApprovalDecision, error) {
	var decision agentvault.ApprovalDecision
	// Fail closed before setting any real-vault flag or prompting.
	if err := req.Validate(); err != nil {
		return decision, err
	}
	combined := req
	combined.EnablesRealVault = true

	decision, err := agentvault.ApproveWithDecision(ctx, a.inner, combined)
	if err == nil && decision.Approved && decision.AuthMethod != "biometrics" {
		err = fmt.Errorf("%w: real vault requires biometric approval (auth_method=%q)", agentvault.ErrApprovalUnavailable, decision.AuthMethod)
		decision.Approved = false
		if decision.ErrorCode == "" {
			decision.ErrorCode = "biometrics_required"
		}
		if decision.Reason == "" {
			decision.Reason = "Touch ID biometric approval was not attested (password/unverified approval is not accepted for real vault)."
		}
	}
	event := map[string]any{
		"event":              "real_vault_gate",
		"combined":           true,
		"enables_real_vault": true,
		"approved":           decision.Approved && err == nil,
		"agent":              combined.Agent,
		"uuid":               combined.UUID,
		"title":              combined.Title,
		"field":              combined.Field,
		"env":                combined.Env,
		"reason":             combined.Reason,
		"cwd":                combined.Cwd,
		"timeout_seconds":    combined.TimeoutSeconds,
		"argv_hash":          hashArgvForAudit(combined.Argv),
	}
	if decision.AuthMethod != "" {
		event["auth_method"] = decision.AuthMethod
	}
	if decision.ErrorCode != "" {
		event["approval_error_code"] = decision.ErrorCode
	}
	if decision.Reason != "" {
		event["approval_reason"] = decision.Reason
	}
	if err != nil {
		event["approval_error"] = err.Error()
	}
	if a.session.auditor != nil {
		_ = a.session.auditor.Append(event)
	}
	if err != nil {
		return decision, err
	}
	if !decision.Approved {
		return decision, nil
	}
	a.session.grant(combined.UUID, combined.Field, decision.AuthMethod)
	if combined.Kind == agentvault.PolicyKindWebsiteLogin {
		if combined.UsernameField != "" && combined.UsernameField != combined.Field {
			a.session.grant(combined.UUID, combined.UsernameField, decision.AuthMethod)
		}
	}
	return decision, nil
}

func hashArgvForAudit(argv []string) string {
	data, _ := json.Marshal(argv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Vault returns the lazy real-vault source that can only read an item/field
// with a live single-use grant from combined biometric approval.
func (s *RealVaultSession) Vault() agentvault.Vault {
	return sessionVault{session: s}
}

type sessionVault struct {
	session *RealVaultSession
}

func (v sessionVault) Get(uuid, field string) (string, error) {
	authMethod, ok := v.session.consumeGrant(uuid, field)
	if !ok {
		return "", ErrRealVaultNotApproved
	}
	reader, err := v.session.readerForApprovedRequest(authMethod)
	if err != nil {
		return "", err
	}
	return reader.GetField(context.Background(), uuid, field)
}

func (s *RealVaultSession) readerForApprovedRequest(authMethod string) (FieldReader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("real vault session is closed")
	}
	if authMethod != "biometrics" {
		err := fmt.Errorf("%w: auth_method=%q", ErrBiometricApprovalRequired, authMethod)
		s.audit(map[string]any{
			"event":                "real_vault_open",
			"method":               "biometric",
			"auth_method":          authMethod,
			"vault_unlock_auth":    "rejected_no_second_prompt",
			"result":               "error",
			"error":                err.Error(),
			"single_prompt_reused": false,
		})
		return nil, err
	}
	if s.reader != nil {
		return s.reader, nil
	}
	reader, err := s.openReader(context.Background(), s.cfg, authMethod)
	if err != nil {
		s.audit(map[string]any{
			"event":                "real_vault_open",
			"method":               "biometric",
			"auth_method":          authMethod,
			"vault_unlock_auth":    "reused_single_biometric_approval",
			"single_prompt_reused": true,
			"result":               "error",
			"error":                err.Error(),
		})
		return nil, fmt.Errorf("open real Enpass vault after combined approval: %w", err)
	}
	if reader == nil {
		return nil, errors.New("real vault opener returned no reader")
	}
	s.reader = reader
	s.audit(map[string]any{
		"event":                "real_vault_open",
		"method":               "biometric",
		"auth_method":          authMethod,
		"vault_unlock_auth":    "reused_single_biometric_approval",
		"single_prompt_reused": true,
		"result":               "ok",
	})
	return reader, nil
}

// Close closes any opened reader and clears pending grants.
func (s *RealVaultSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.grants = make(map[string][]string)
	if s.reader == nil {
		return nil
	}
	err := s.reader.Close()
	s.reader = nil
	return err
}

func (s *RealVaultSession) audit(event map[string]any) {
	if s.auditor != nil {
		_ = s.auditor.Append(event)
	}
}
