package agentvault

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

const maxCapturedOutput = 1 << 20 // 1 MiB per stream

// RunRequest asks the broker to inject one opted-in secret into a command.
type RunRequest struct {
	UUID           string   `json:"uuid"`
	Reason         string   `json:"reason"`
	Argv           []string `json:"argv"`
	Cwd            string   `json:"cwd,omitempty"`
	Agent          string   `json:"agent,omitempty"`
	TimeoutSeconds int      `json:"timeout,omitempty"`
}

// RunResult is masked command output. It never contains the raw secret.
type RunResult struct {
	ExitCode int    `json:"exit_code"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
}

// AgentVault enforces policy, approval, injection, masking and auditing.
type AgentVault struct {
	policyMu   sync.RWMutex
	policy     *Policy
	policyPath string
	policyHash string
	vault      Vault
	approver   Approver
	auditor    *Auditor
	baseEnv    func() []string
	platform   string

	websiteMu       sync.Mutex
	websiteRequests map[string][]time.Time
	websiteNow      func() time.Time
}

// NewAgentVault constructs the dummy-vault slice. A nil approver fails closed
// via UnavailableApprover.
func NewAgentVault(items []PolicyItem, vault Vault, approver Approver, auditPath string) (*AgentVault, error) {
	if auditPath == "" {
		return nil, errors.New("audit path is required")
	}
	return NewAgentVaultWithAuditor(items, vault, approver, NewAuditor(auditPath))
}

// NewAgentVaultWithAuditor is like NewAgentVault but lets broker components
// share one Auditor/hash-chain lock.
func NewAgentVaultWithAuditor(items []PolicyItem, vault Vault, approver Approver, auditor *Auditor) (*AgentVault, error) {
	policy, err := NewPolicy(items)
	if err != nil {
		return nil, err
	}
	if vault == nil {
		return nil, errors.New("vault is required")
	}
	if auditor == nil || auditor.Path() == "" {
		return nil, errors.New("audit path is required")
	}
	if approver == nil {
		approver = UnavailableApprover{}
	}
	return NewAgentVaultForPlatformWithAuditor(policy, items, vault, approver, auditor, runtime.GOOS)
}

// NewAgentVaultForPlatform is the test/platform-injectable constructor. Tests
// use platform "darwin" to exercise the Mac-only website-login path on Linux.
// Production callers should use NewAgentVault / NewAgentVaultWithAuditor so
// runtime.GOOS enforces Mac-only behavior.
func NewAgentVaultForPlatform(items []PolicyItem, vault Vault, approver Approver, auditor *Auditor, platform string) (*AgentVault, error) {
	if auditor == nil || auditor.Path() == "" {
		return nil, errors.New("audit path is required")
	}
	policy, err := NewPolicy(items)
	if err != nil {
		return nil, err
	}
	return NewAgentVaultForPlatformWithAuditor(policy, items, vault, approver, auditor, platform)
}

// NewAgentVaultForPlatformWithAuditor builds an AgentVault from an already
// compiled policy for the given platform label.
func NewAgentVaultForPlatformWithAuditor(policy *Policy, items []PolicyItem, vault Vault, approver Approver, auditor *Auditor, platform string) (*AgentVault, error) {
	if policy == nil {
		return nil, errors.New("policy is required")
	}
	if vault == nil {
		return nil, errors.New("vault is required")
	}
	if auditor == nil || auditor.Path() == "" {
		return nil, errors.New("audit path is required")
	}
	if approver == nil {
		approver = UnavailableApprover{}
	}
	if platform == "" {
		platform = runtime.GOOS
	}
	return &AgentVault{
		policy:          policy,
		vault:           vault,
		approver:        approver,
		auditor:         auditor,
		baseEnv:         os.Environ,
		platform:        platform,
		websiteRequests: make(map[string][]time.Time),
		websiteNow:      time.Now,
	}, nil
}

// ListOptedItems returns only policy metadata for opted-in items. When a
// policy file is bound (BindPolicyFile), it reloads first; a failed reload
// fails closed with an empty list rather than the stale policy. Callers that
// can surface errors should use ListOptedItemsWithRefresh instead.
func (v *AgentVault) ListOptedItems() []ItemSummary {
	items, err := v.ListOptedItemsWithRefresh()
	if err != nil {
		return []ItemSummary{}
	}
	return items
}

// RunWithSecret validates policy, obtains explicit approval, injects the secret
// into the child's environment, runs argv directly (no shell), masks output,
// and audits the approval and run without secrets or output.
func (v *AgentVault) RunWithSecret(ctx context.Context, req RunRequest) (RunResult, error) {
	var result RunResult
	if ctx == nil {
		ctx = context.Background()
	}

	if err := v.RefreshPolicy(); err != nil {
		return result, err
	}
	item, ok := v.currentPolicy().lookup(req.UUID)
	if !ok {
		return result, fmt.Errorf("%w: %s", ErrNotOptedIn, req.UUID)
	}
	if item.kind != PolicyKindAPIKey {
		return result, fmt.Errorf("%w: item %s is kind %s, not api_key", ErrWrongPolicyKind, req.UUID, item.kind)
	}
	agent, err := NormalizeAgent(req.Agent)
	if err != nil {
		return result, err
	}
	if strings.TrimSpace(req.Reason) == "" {
		return result, ErrReasonRequired
	}
	reason := strings.TrimSpace(req.Reason)
	if len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return result, ErrCommandNotAllowed
	}
	if !item.commandAllowed(req.Argv[0]) {
		return result, fmt.Errorf("%w: %s", ErrCommandNotAllowed, req.Argv[0])
	}
	cwd, err := resolveWorkingDirectory(req.Cwd)
	if err != nil {
		return result, err
	}

	timeout := item.timeout
	if req.TimeoutSeconds < 0 {
		return result, fmt.Errorf("%w: must be positive", ErrInvalidTimeout)
	}
	if req.TimeoutSeconds > 0 {
		requested := time.Duration(req.TimeoutSeconds) * time.Second
		if requested > item.timeout {
			return result, fmt.Errorf("%w: requested %ds exceeds allowed %ds", ErrInvalidTimeout, req.TimeoutSeconds, int(item.timeout.Seconds()))
		}
		timeout = requested
	}

	argv := append([]string(nil), req.Argv...)
	approvalReq := ApprovalRequest{
		Agent:          agent,
		Cwd:            cwd,
		UUID:           item.item.UUID,
		Title:          item.item.Title,
		Field:          item.item.Field,
		Env:            item.item.Env,
		Reason:         reason,
		Argv:           argv,
		TimeoutSeconds: int(timeout.Seconds()),
	}
	if err := approvalReq.Validate(); err != nil {
		return result, err
	}

	decision, approvalErr := ApproveWithDecision(ctx, v.approver, approvalReq)
	approved := decision.Approved
	event := map[string]any{
		"event":           "approval",
		"approved":        approved && approvalErr == nil,
		"agent":           agent,
		"cwd":             cwd,
		"uuid":            item.item.UUID,
		"title":           item.item.Title,
		"field":           item.item.Field,
		"env":             item.item.Env,
		"reason":          reason,
		"argv_hash":       hashArgv(argv),
		"timeout_seconds": int(timeout.Seconds()),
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
	if approvalErr != nil {
		event["approval_error"] = approvalErr.Error()
	}
	if err := v.auditor.Append(event); err != nil {
		return result, fmt.Errorf("audit approval: %w", err)
	}
	if approvalErr != nil {
		return result, approvalErr
	}
	if !approved {
		return result, ErrApprovalDenied
	}

	secret, err := v.vault.Get(item.item.UUID, item.item.Field)
	if err != nil {
		return result, err
	}

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.Env = BuildCommandEnv(v.baseEnv(), item.item.Env, secret)
	cmd.Dir = cwd
	configureCommand(cmd)

	stdout := &cappedBuffer{limit: maxCapturedOutput}
	stderr := &cappedBuffer{limit: maxCapturedOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	exitCode, timedOut, startErr := classifyRunResult(runCtx, cmd, runErr)
	result = RunResult{
		ExitCode: exitCode,
		Stdout:   maskCaptured(stdout, secret),
		Stderr:   maskCaptured(stderr, secret),
	}

	runEvent := map[string]any{
		"event":     "run",
		"uuid":      item.item.UUID,
		"exit_code": exitCode,
		"timed_out": timedOut,
	}
	if err := v.auditor.Append(runEvent); err != nil {
		return result, fmt.Errorf("audit run: %w", err)
	}
	if startErr != nil {
		return result, fmt.Errorf("start command: %w", startErr)
	}
	if timedOut {
		return result, ErrCommandTimeout
	}
	return result, nil
}

func classifyRunResult(ctx context.Context, cmd *exec.Cmd, runErr error) (int, bool, error) {
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	if runErr == nil {
		return 0, false, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode(), timedOut, nil
	}
	// A timeout can surface as a signal kill/ExitError, which is handled above.
	if timedOut {
		return -1, true, nil
	}
	return -1, false, runErr
}

func hashArgv(argv []string) string {
	data, _ := json.Marshal(argv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// resolveWorkingDirectory returns the exact absolute working directory shown
// in the approval request and used for command execution.
func resolveWorkingDirectory(requested string) (string, error) {
	cwd := strings.TrimSpace(requested)
	if cwd == "" {
		current, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("%w: %v", ErrCwdUnavailable, err)
		}
		cwd = current
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrCwdUnavailable, err)
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: %s", ErrCwdUnavailable, abs)
	}
	return abs, nil
}

// RecordAudit appends an audit event without secrets or output. Broker code
// uses it for caller-verification events.
func (v *AgentVault) RecordAudit(event map[string]any) error {
	return v.auditor.Append(event)
}

// ForbiddenUnlockEnv returns the names of unlock-specific environment
// variables (MASTERPW, ENP_PIN*) present in environ. Agent mode must not
// forward or consult them.
func ForbiddenUnlockEnv(environ []string) []string {
	var found []string
	for _, kv := range environ {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if isProtectedEnvName(name) {
			found = append(found, name)
		}
	}
	return found
}

// SanitizeEnv returns base without unlock-specific variables.
func SanitizeEnv(base []string) []string {
	out := make([]string, 0, len(base))
	for _, kv := range base {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if isProtectedEnvName(name) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// BuildCommandEnv copies the base environment minus unlock-specific variables
// (MASTERPW and ENP_PIN*) and any existing copy of targetName, then injects the
// secret under targetName. Agent mode never forwards unlock credentials.
func BuildCommandEnv(base []string, targetName, secret string) []string {
	sanitized := SanitizeEnv(base)
	out := make([]string, 0, len(sanitized)+1)
	for _, kv := range sanitized {
		name := kv
		if i := strings.IndexByte(kv, '='); i >= 0 {
			name = kv[:i]
		}
		if name == targetName {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, targetName+"="+secret)
	return out
}

type cappedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	remaining := c.limit - c.buf.Len()
	if remaining <= 0 {
		c.truncated = true
		return len(p), nil
	}
	if len(p) > remaining {
		c.buf.Write(p[:remaining])
		c.truncated = true
		return len(p), nil
	}
	c.buf.Write(p)
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	return c.buf.String()
}

func maskCaptured(c *cappedBuffer, secret string) string {
	out := Mask(c.String(), secret)
	if c.truncated {
		out += "\n[output truncated]"
	}
	return out
}
