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

// RealVaultSession combines the real-vault opt-in gate with the normal
// per-item approval into one Touch ID prompt. The vault is not opened at
// startup; opening is deferred until the combined item approval succeeds.
type RealVaultSession struct {
	cfg        Config
	auditor    *agentvault.Auditor
	openReader func(context.Context, Config) (FieldReader, error)

	mu     sync.Mutex
	grants map[string]int
	reader FieldReader
	closed bool
}

// NewRealVaultSession validates the explicit opt-in/environment gates without
// prompting or opening the vault. One combined approval per item request is
// required before the session will grant access or open the vault.
func NewRealVaultSession(cfg Config, auditor *agentvault.Auditor) (*RealVaultSession, error) {
	if err := validateRealVaultEnablement(cfg); err != nil {
		return nil, err
	}
	return &RealVaultSession{
		cfg:        cfg,
		auditor:    auditor,
		openReader: openLegacyEnpassBiometric,
		grants:     make(map[string]int),
	}, nil
}

func grantKey(uuid, field string) string {
	return uuid + "\x00" + field
}

func (s *RealVaultSession) grant(uuid, field string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[grantKey(uuid, field)]++
}

func (s *RealVaultSession) consumeGrant(uuid, field string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := grantKey(uuid, field)
	if s.grants[key] <= 0 {
		return false
	}
	s.grants[key]--
	if s.grants[key] == 0 {
		delete(s.grants, key)
	}
	return true
}

// WrapApprover wraps the normal item approver so the single prompt includes
// the plain line that approving also enables the real vault adapter for this
// one opted-in request. A successful approval creates a single-use grant for
// that item/field; denial or error grants nothing.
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
	// Fail closed before setting any real-vault flag or prompting.
	if err := req.Validate(); err != nil {
		return false, err
	}
	combined := req
	combined.EnablesRealVault = true

	approved, err := a.inner.Approve(ctx, combined)
	event := map[string]any{
		"event":              "real_vault_gate",
		"combined":           true,
		"enables_real_vault": true,
		"approved":           approved && err == nil,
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
	if err != nil {
		event["approval_error"] = err.Error()
	}
	if a.session.auditor != nil {
		_ = a.session.auditor.Append(event)
	}
	if err != nil {
		return false, err
	}
	if !approved {
		return false, nil
	}
	a.session.grant(combined.UUID, combined.Field)
	return true, nil
}

func hashArgvForAudit(argv []string) string {
	data, _ := json.Marshal(argv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// Vault returns the lazy real-vault source that can only read an item/field
// with a live single-use grant from combined approval.
func (s *RealVaultSession) Vault() agentvault.Vault {
	return sessionVault{session: s}
}

type sessionVault struct {
	session *RealVaultSession
}

func (v sessionVault) Get(uuid, field string) (string, error) {
	if !v.session.consumeGrant(uuid, field) {
		return "", ErrRealVaultNotApproved
	}
	reader, err := v.session.readerForApprovedRequest()
	if err != nil {
		return "", err
	}
	return reader.GetField(context.Background(), uuid, field)
}

func (s *RealVaultSession) readerForApprovedRequest() (FieldReader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, errors.New("real vault session is closed")
	}
	if s.reader != nil {
		return s.reader, nil
	}
	reader, err := s.openReader(context.Background(), s.cfg)
	if err != nil {
		s.audit(map[string]any{
			"event":  "real_vault_open",
			"method": "biometric",
			"result": "error",
			"error":  err.Error(),
		})
		return nil, fmt.Errorf("open real Enpass vault after combined approval: %w", err)
	}
	if reader == nil {
		return nil, errors.New("real vault opener returned no reader")
	}
	s.reader = reader
	s.audit(map[string]any{
		"event":  "real_vault_open",
		"method": "biometric",
		"result": "ok",
	})
	return reader, nil
}

// Close closes any opened reader and clears pending grants.
func (s *RealVaultSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.grants = make(map[string]int)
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
