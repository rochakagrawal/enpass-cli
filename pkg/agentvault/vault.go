package agentvault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Vault is the read-only secret source used by the executor. The first slice
// is backed only by DummyVault; wiring to a real Enpass vault belongs in the
// signed broker and is intentionally absent here.
type Vault interface {
	Get(uuid, field string) (string, error)
}

var ErrSecretNotFound = errors.New("secret not found")

// DummyEntry is one fake value for the dummy vault. Values must start with
// "dummy-" so this slice can never be pointed at real credentials.
type DummyEntry struct {
	UUID  string `json:"uuid"`
	Field string `json:"field"`
	Value string `json:"value"`
}

// DummyVault is an in-memory fake vault. It never opens an Enpass database,
// SQLCipher file, Keychain item, or environment unlock path.
type DummyVault struct {
	secrets map[string]string
}

func vaultKey(uuid, field string) string {
	return uuid + "\x00" + field
}

// NewDummyVault builds a dummy vault from fake entries.
func NewDummyVault(entries []DummyEntry) (*DummyVault, error) {
	if len(entries) == 0 {
		return nil, errors.New("dummy vault requires at least one entry")
	}
	v := &DummyVault{secrets: make(map[string]string, len(entries))}
	for _, entry := range entries {
		if entry.UUID == "" || entry.Field == "" {
			return nil, errors.New("dummy vault entry requires uuid and field")
		}
		if !strings.HasPrefix(entry.Value, "dummy-") {
			return nil, fmt.Errorf("dummy vault value for %s/%s must start with \"dummy-\"", entry.UUID, entry.Field)
		}
		key := vaultKey(entry.UUID, entry.Field)
		if _, exists := v.secrets[key]; exists {
			return nil, fmt.Errorf("duplicate dummy vault entry for %s/%s", entry.UUID, entry.Field)
		}
		v.secrets[key] = entry.Value
	}
	return v, nil
}

func (v *DummyVault) Get(uuid, field string) (string, error) {
	if v == nil {
		return "", ErrSecretNotFound
	}
	value, ok := v.secrets[vaultKey(uuid, field)]
	if !ok {
		return "", fmt.Errorf("%w for %s/%s", ErrSecretNotFound, uuid, field)
	}
	return value, nil
}

type dummyVaultFile struct {
	Entries []DummyEntry `json:"entries"`
}

// LoadDummyVaultFile reads a dummy-only JSON file of the form
// {"entries":[{"uuid":"...","field":"...","value":"dummy-..."}]}.
func LoadDummyVaultFile(path string) (*DummyVault, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc dummyVaultFile
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse dummy vault file: %w", err)
	}
	return NewDummyVault(doc.Entries)
}

// DefaultDummyEntries returns the fake value used by the demo MCP shim.
func DefaultDummyEntries() []DummyEntry {
	return []DummyEntry{
		{UUID: "dummy-uuid", Field: "password", Value: "dummy-secret-value"},
	}
}

// ApprovalRequest is the complete context shown to the user before approval.
// Audit records bind to its fields (argv is recorded as a hash).
type ApprovalRequest struct {
	Agent          string   `json:"agent"`
	Cwd            string   `json:"cwd"`
	UUID           string   `json:"uuid"`
	Title          string   `json:"title"`
	Field          string   `json:"field"`
	Env            string   `json:"env"`
	Reason         string   `json:"reason"`
	Argv           []string `json:"argv"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// EnablesRealVault adds the plain approval-alert line stating that this
	// single approval also enables the gated real Enpass vault adapter for
	// this one opted-in item/request only.
	EnablesRealVault bool `json:"enables_real_vault,omitempty"`
	// Website-login context (Kind == PolicyKindWebsiteLogin). Full details are
	// shown in the wide approval window; no secret value is ever included.
	Kind          string `json:"kind,omitempty"`
	SiteOrigin    string `json:"site_origin,omitempty"`
	Action        string `json:"action,omitempty"`
	UsernameField string `json:"username_field,omitempty"`
	PasswordField string `json:"password_field,omitempty"`
	RequestID     string `json:"request_id,omitempty"`
	Submit        *bool  `json:"submit,omitempty"`
	FillField     string `json:"fill_field,omitempty"`
	TargetField   string `json:"target_field,omitempty"`
}

// Validate fails closed if any field that must be visible in the approval
// alert is missing.
func (r ApprovalRequest) Validate() error {
	agent, err := NormalizeAgent(r.Agent)
	if err != nil {
		return err
	}
	if agent != strings.TrimSpace(r.Agent) {
		return fmt.Errorf("%w: agent must be named exactly Muse or OpenCode", ErrAgentNotAllowed)
	}
	if strings.TrimSpace(r.UUID) == "" || strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.Field) == "" ||
		strings.TrimSpace(r.Reason) == "" {
		return fmt.Errorf("%w: item/field/reason required", ErrApprovalRequestIncomplete)
	}
	if r.Kind == PolicyKindWebsiteLogin {
		if _, err := NormalizeOrigin(r.SiteOrigin); err != nil {
			return fmt.Errorf("%w: valid site_origin required", ErrApprovalRequestIncomplete)
		}
		if strings.TrimSpace(r.Action) == "" || strings.TrimSpace(r.PasswordField) == "" || strings.TrimSpace(r.UsernameField) == "" {
			return fmt.Errorf("%w: website-login action/username_field/password_field required", ErrApprovalRequestIncomplete)
		}
		if r.FillField != "" && r.FillField != r.UsernameField && r.FillField != r.PasswordField {
			return fmt.Errorf("%w: website-login fill field must be username_field or password_field", ErrApprovalRequestIncomplete)
		}
		return nil
	}
	if strings.TrimSpace(r.Env) == "" || strings.TrimSpace(r.Cwd) == "" {
		return fmt.Errorf("%w: env/cwd required", ErrApprovalRequestIncomplete)
	}
	if len(r.Argv) == 0 || strings.TrimSpace(r.Argv[0]) == "" {
		return fmt.Errorf("%w: argv required", ErrApprovalRequestIncomplete)
	}
	if r.TimeoutSeconds <= 0 {
		return fmt.Errorf("%w: positive timeout required", ErrApprovalRequestIncomplete)
	}
	return nil
}

// Approver gates every secret-bearing command. Production uses the signed
// native Touch ID helper; dummy/test approvers may implement Approve only.
type Approver interface {
	Approve(ctx context.Context, req ApprovalRequest) (bool, error)
}

// ApprovalDecision carries the decision plus non-secret authentication
// metadata (e.g. auth_method="biometrics" from the native helper and any
// LAError code/message).
type ApprovalDecision struct {
	Approved   bool
	AuthMethod string
	Reason     string
	ErrorCode  string
}

// DetailedApprover optionally exposes non-secret authentication metadata.
type DetailedApprover interface {
	ApproveDetailed(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error)
}

// ApproveWithDecision invokes the approver once, using detailed auth metadata
// when available and falling back to the legacy bool interface otherwise.
func ApproveWithDecision(ctx context.Context, approver Approver, req ApprovalRequest) (ApprovalDecision, error) {
	if approver == nil {
		return ApprovalDecision{}, ErrApprovalUnavailable
	}
	if detailed, ok := approver.(DetailedApprover); ok {
		return detailed.ApproveDetailed(ctx, req)
	}
	approved, err := approver.Approve(ctx, req)
	return ApprovalDecision{Approved: approved}, err
}

// DenyApprover denies everything (default deny).
type DenyApprover struct{}

func (DenyApprover) Approve(context.Context, ApprovalRequest) (bool, error) {
	return false, nil
}

// UnavailableApprover is used by the MCP shim until the signed broker's native
// approval sheet exists. It fails closed; it never fakes approval.
type UnavailableApprover struct{}

func (UnavailableApprover) Approve(context.Context, ApprovalRequest) (bool, error) {
	return false, ErrApprovalUnavailable
}

// StubApprover is for tests only. It stands in for the yet-to-be-built native
// approval sheet with an explicit approve/deny decision.
type StubApprover struct {
	Approved   bool
	AuthMethod string
	Err        error
	Requests   []ApprovalRequest
}

func (s *StubApprover) Approve(ctx context.Context, req ApprovalRequest) (bool, error) {
	decision, err := s.ApproveDetailed(ctx, req)
	return decision.Approved, err
}

func (s *StubApprover) ApproveDetailed(_ context.Context, req ApprovalRequest) (ApprovalDecision, error) {
	s.Requests = append(s.Requests, req)
	return ApprovalDecision{Approved: s.Approved, AuthMethod: s.AuthMethod}, s.Err
}
