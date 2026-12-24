// Package enpassadapter is the gated adapter between the agent vault broker
// and the existing enpass-cli vault unlock/decrypt path.
//
// It is DISABLED by default. Real vault access requires all of:
//  1. an explicit configuration opt-in (Config.ExplicitOptIn),
//  2. the explicit environment gate ENPASS_AGENT_ENABLE_REAL_VAULT=1,
//  3. no MASTERPW / ENP_PIN* variables present in the agent process env,
//  4. an explicit approval decision through the broker Approver,
//  5. a broker-local credential provider and a configured opener.
//
// Dummy vault remains the default everywhere in the broker and MCP shim. This
// phase did not read any real vault, Keychain item, or secret.
package enpassadapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const EnableEnv = "ENPASS_AGENT_ENABLE_REAL_VAULT"

var (
	ErrRealVaultDisabled  = errors.New("real Enpass vault adapter disabled")
	ErrForbiddenUnlockEnv = errors.New("MASTERPW/ENP_PIN* forbidden in agent mode")
	ErrUnsupportedField   = errors.New("unsupported Enpass field for this adapter skeleton")
)

// Config describes an explicit real-vault opt-in. VaultPath is an Enpass CLI
// vault directory, never read unless every gate passes.
type Config struct {
	EnableEnv      string `json:"enable_env,omitempty"`
	VaultPath      string `json:"vault_path"`
	ExplicitOptIn  bool   `json:"explicit_opt_in"`
	ApprovalReason string `json:"approval_reason,omitempty"`
}

// FieldReader is the narrow read-only interface the broker needs from a vault.
// It only reads one already-opted-in item field; there is no list-all or raw
// database handle exposed.
type FieldReader interface {
	GetField(ctx context.Context, uuid, field string) (string, error)
	Close() error
}

// CredentialProvider supplies the master password locally inside the broker
// process. It is never sourced from MASTERPW or ENP_PIN*.
type CredentialProvider interface {
	MasterPassword(ctx context.Context) ([]byte, error)
}

// OpenFunc opens the underlying vault after all gates and approval pass.
type OpenFunc func(ctx context.Context, cfg Config, masterPassword []byte) (FieldReader, error)

// GateDeps holds explicit dependencies so tests can use fakes and never open a
// real vault.
type GateDeps struct {
	Approver    agentvault.Approver
	Credentials CredentialProvider
	Opener      OpenFunc
	Auditor     *agentvault.Auditor
}

// RealVaultSource adapts a gated FieldReader to agentvault.Vault.
type RealVaultSource struct {
	reader FieldReader
}

func (s *RealVaultSource) Get(uuid, field string) (string, error) {
	if s == nil || s.reader == nil {
		return "", errors.New("real vault source not open")
	}
	return s.reader.GetField(context.Background(), uuid, field)
}

func (s *RealVaultSource) GetField(ctx context.Context, uuid, field string) (string, error) {
	if s == nil || s.reader == nil {
		return "", errors.New("real vault source not open")
	}
	return s.reader.GetField(ctx, uuid, field)
}

// Close closes the underlying vault reader and wipes nothing else.
func (s *RealVaultSource) Close() error {
	if s == nil || s.reader == nil {
		return nil
	}
	return s.reader.Close()
}

// OpenGated runs all opt-in, environment, approval and credential gates before
// invoking the opener. Any failure fails closed before touching the vault.
func OpenGated(ctx context.Context, cfg Config, deps GateDeps) (*RealVaultSource, error) {
	if err := runGate(ctx, cfg, deps.Approver, deps.Auditor); err != nil {
		return nil, err
	}
	if deps.Credentials == nil || deps.Opener == nil {
		return nil, errors.New("real vault adapter requires credential provider and opener")
	}

	password, err := deps.Credentials.MasterPassword(ctx)
	if err != nil {
		return nil, fmt.Errorf("obtain broker-local vault credential: %w", err)
	}
	defer ZeroBytes(password)
	if len(password) == 0 {
		return nil, errors.New("empty vault credential")
	}

	reader, err := deps.Opener(ctx, cfg, password)
	if err != nil {
		return nil, fmt.Errorf("open real Enpass vault: %w", err)
	}
	if reader == nil {
		return nil, errors.New("real vault opener returned no reader")
	}
	return &RealVaultSource{reader: reader}, nil
}

// OpenGatedBiometric runs the same explicit opt-in, environment and approval
// gates, then reuses the existing enpass-cli biometric/Keychain vault unlock
// (Touch ID + stored derived DB key) without exposing the key to the agent.
func OpenGatedBiometric(ctx context.Context, cfg Config, approver agentvault.Approver, auditor *agentvault.Auditor) (*RealVaultSource, error) {
	if err := runGate(ctx, cfg, approver, auditor); err != nil {
		return nil, err
	}
	reader, err := openLegacyEnpassBiometric(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if reader == nil {
		return nil, errors.New("real vault biometric opener returned no reader")
	}
	return &RealVaultSource{reader: reader}, nil
}

func validateRealVaultEnablement(cfg Config) error {
	envName := cfg.EnableEnv
	if envName == "" {
		envName = EnableEnv
	}
	if !cfg.ExplicitOptIn || os.Getenv(envName) != "1" {
		return fmt.Errorf("%w: requires explicit config opt-in and %s=1", ErrRealVaultDisabled, envName)
	}
	if bad := agentvault.ForbiddenUnlockEnv(os.Environ()); len(bad) > 0 {
		return fmt.Errorf("%w: unset %s before enabling agent mode", ErrForbiddenUnlockEnv, strings.Join(bad, ", "))
	}
	if cfg.VaultPath == "" {
		return errors.New("real vault path is required")
	}
	return nil
}

func runGate(ctx context.Context, cfg Config, approver agentvault.Approver, auditor *agentvault.Auditor) error {
	if err := validateRealVaultEnablement(cfg); err != nil {
		return err
	}
	if approver == nil {
		return agentvault.ErrApprovalUnavailable
	}

	reason := "Enable real Enpass vault adapter for an explicitly opted-in low-risk key"
	if strings.TrimSpace(cfg.ApprovalReason) != "" {
		reason += ": " + strings.TrimSpace(cfg.ApprovalReason)
	}
	approvalReq := agentvault.ApprovalRequest{
		Agent:          "enpass-agent-broker",
		Cwd:            cfg.VaultPath,
		UUID:           "real-vault-adapter",
		Title:          "Enable real Enpass vault (explicit opt-in required)",
		Field:          "vault",
		Env:            "(real-vault-gate)",
		Reason:         reason,
		Argv:           []string{"enpass-agent-broker:enable-real-vault", cfg.VaultPath},
		TimeoutSeconds: 300,
	}
	approved, err := approver.Approve(ctx, approvalReq)
	auditEvent := map[string]any{
		"event":    "real_vault_gate",
		"approved": approved && err == nil,
		"agent":    approvalReq.Agent,
		"reason":   reason,
		"uuid":     approvalReq.UUID,
		"field":    approvalReq.Field,
	}
	if err != nil {
		auditEvent["approval_error"] = err.Error()
	}
	if auditor != nil {
		_ = auditor.Append(auditEvent)
	}
	if err != nil {
		return err
	}
	if !approved {
		return agentvault.ErrApprovalDenied
	}
	return nil
}

// ZeroBytes overwrites a byte slice in place.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
