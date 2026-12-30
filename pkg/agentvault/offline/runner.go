// Package offline implements the Mac-off sync-bundle runner: low-risk
// encrypted bundle item + phone approval (mock relay transport) -> direct
// allowlisted command execution with masked output and metadata-only audit.
//
// The Lightsail/VM runner necessarily holds the recipient private key to
// decrypt after approval; server root can decrypt bundle items without phone
// approval. Phone approval is policy/authorization, not cryptographic
// containment against a compromised server root.
package offline

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

const maxCapturedOutput = 1 << 20

var (
	ErrRunnerConfigInvalid = errors.New("offline runner configuration invalid")
	ErrRequestInvalid      = errors.New("offline run request invalid")
	ErrCommandDenied       = errors.New("offline command not allowed")
)

// RunRequest is the metadata-only request accepted from an agent/runner.
type RunRequest struct {
	Agent          string   `json:"agent"`
	UUID           string   `json:"uuid"`
	Field          string   `json:"field"`
	Reason         string   `json:"reason"`
	Argv           []string `json:"argv"`
	Cwd            string   `json:"cwd,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
}

// ApprovalRelay is the request/decision transport used by the offline runner.
// The mock/Ed25519 phone.RelayClient and the passkey localhost Client both
// implement it.
type ApprovalRelay interface {
	SubmitRequest(ctx context.Context, req phone.ApprovalRequest) error
	WaitForDecision(ctx context.Context, requestID string, timeout, interval time.Duration) (*phone.SignedDecision, error)
}

// Runner verifies a signed bundle, obtains phone approval, decrypts only the
// requested item after approval, executes allowlisted argv directly (no shell)
// with the secret in env only, masks output and audits metadata only.
type Runner struct {
	Bundle               *syncbundle.Bundle
	RecipientPrivateKey  *ecdh.PrivateKey
	IssuerPublicKey      ed25519.PublicKey
	Policy               *syncbundle.ExportPolicy
	Revocations          *syncbundle.RevocationTracker
	PhonePublicKey       ed25519.PublicKey
	Relay                ApprovalRelay
	LoginInjector        agentvault.WebsiteLoginInjector
	ApprovalVerification ApprovalVerifier
	Auditor              *agentvault.Auditor
	Now                  func() time.Time
	RequestTTL           time.Duration
	PollInterval         time.Duration
	BaseEnv              func() []string
	// ApprovalRequested, when set, is called after the approval request is
	// created and before waiting for the decision. It may publish the
	// metadata-only approval URL (e.g. for the MCP result); an error aborts the
	// request before waiting/decryption.
	ApprovalRequested func(requestID, approvalURL string) error

	verifierOnce sync.Once
	verifier     *phone.DecisionVerifier
}

type approvalURLProvider interface {
	ApprovalURLFor(requestID string) string
}

func (r *Runner) notifyApprovalRequested(requestID string) error {
	if r.ApprovalRequested == nil {
		return nil
	}
	provider, ok := r.Relay.(approvalURLProvider)
	if !ok {
		return nil
	}
	url := provider.ApprovalURLFor(requestID)
	if url == "" {
		return nil
	}
	return r.ApprovalRequested(requestID, url)
}

func (r *Runner) now() time.Time {
	if r.Now == nil {
		return time.Now()
	}
	return r.Now()
}

func (r *Runner) decisionVerifier() *phone.DecisionVerifier {
	r.verifierOnce.Do(func() {
		r.verifier = phone.NewDecisionVerifier(r.PhonePublicKey)
		r.verifier.Now = r.now
	})
	return r.verifier
}

func (r *Runner) validateConfig() error {
	if r == nil || r.Bundle == nil || r.RecipientPrivateKey == nil || len(r.IssuerPublicKey) != ed25519.PublicKeySize ||
		r.Policy == nil || r.Relay == nil || r.Auditor == nil {
		return ErrRunnerConfigInvalid
	}
	// The default path stays pinned-Ed25519; a custom passkey ApprovalVerifier
	// replaces the phone Ed25519 public key without weakening the default.
	if r.ApprovalVerification == nil && len(r.PhonePublicKey) != ed25519.PublicKeySize {
		return ErrRunnerConfigInvalid
	}
	return nil
}

func randomRequestID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "dummy-offline-" + hex.EncodeToString(raw), nil
}

func resolveCwd(requested string) (string, error) {
	cwd := strings.TrimSpace(requested)
	if cwd == "" {
		current, err := os.Getwd()
		if err != nil {
			return "", fmt.Errorf("%w: cwd: %v", ErrRequestInvalid, err)
		}
		cwd = current
	}
	abs, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("%w: cwd: %v", ErrRequestInvalid, err)
	}
	info, err := os.Stat(abs)
	if err != nil || !info.IsDir() {
		return "", fmt.Errorf("%w: cwd unavailable %s", ErrRequestInvalid, abs)
	}
	return abs, nil
}

// Run executes one approved offline bundle item request. There is no method
// that returns the decrypted secret.
func (r *Runner) Run(ctx context.Context, req RunRequest) (agentvault.RunResult, error) {
	var result agentvault.RunResult
	if ctx == nil {
		ctx = context.Background()
	}
	if err := r.validateConfig(); err != nil {
		return result, err
	}
	agent, agentErr := agentvault.NormalizeAgent(req.Agent)
	if agentErr != nil {
		return result, agentErr
	}
	req.Agent = agent
	req.Reason = strings.TrimSpace(req.Reason)
	if req.Reason == "" || req.UUID == "" || req.Field == "" || len(req.Argv) == 0 || strings.TrimSpace(req.Argv[0]) == "" {
		return result, fmt.Errorf("%w: agent, reason, uuid, field, argv required", ErrRequestInvalid)
	}
	policyItem, ok := r.Policy.Item(req.UUID, req.Field)
	if !ok {
		_ = r.audit(map[string]any{"event": "sync_run_request", "result": "not_opted_in", "agent": req.Agent, "uuid": req.UUID, "field": req.Field})
		return result, syncbundle.ErrNotEligibleForOffline
	}
	if policyItem.Kind != agentvault.PolicyKindAPIKey {
		_ = r.audit(map[string]any{"event": "sync_run_request", "result": "wrong_kind", "agent": req.Agent, "uuid": req.UUID, "field": req.Field, "kind": policyItem.Kind})
		return result, fmt.Errorf("%w: command execution allows api_key kind only, got %q", syncbundle.ErrNotEligibleForOffline, policyItem.Kind)
	}
	if !r.Policy.CommandAllowed(req.UUID, req.Field, req.Argv[0]) {
		_ = r.audit(map[string]any{"event": "sync_run_request", "result": "command_denied", "agent": req.Agent, "uuid": req.UUID, "field": req.Field, "argc": len(req.Argv)})
		return result, fmt.Errorf("%w: %s", ErrCommandDenied, req.Argv[0])
	}
	cwd, err := resolveCwd(req.Cwd)
	if err != nil {
		return result, err
	}
	timeout := time.Duration(policyItem.MaxTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = time.Duration(agentvault.DefaultTimeoutSeconds) * time.Second
	}
	if req.TimeoutSeconds < 0 {
		return result, fmt.Errorf("%w: timeout", ErrRequestInvalid)
	}
	if req.TimeoutSeconds > 0 {
		requested := time.Duration(req.TimeoutSeconds) * time.Second
		if requested > timeout {
			return result, fmt.Errorf("%w: timeout exceeds policy", ErrRequestInvalid)
		}
		timeout = requested
	}
	argv := append([]string(nil), req.Argv...)
	now := r.now()
	if err := syncbundle.VerifyBundle(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, now); err != nil {
		_ = r.audit(map[string]any{"event": "sync_run_request", "result": "bundle_invalid", "agent": req.Agent, "uuid": req.UUID, "field": req.Field})
		return result, err
	}
	if r.Revocations != nil && r.Revocations.IsRevoked(r.Bundle.ID, req.UUID, req.Field) {
		_ = r.audit(map[string]any{"event": "sync_run_request", "result": "revoked", "agent": req.Agent, "uuid": req.UUID, "field": req.Field})
		return result, syncbundle.ErrItemRevoked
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
		Version:   phone.ProtocolVersion,
		ID:        requestID,
		Agent:     req.Agent,
		UUID:      req.UUID,
		Title:     policyItem.Title,
		Field:     req.Field,
		Env:       policyItem.Env,
		Reason:    req.Reason,
		Argv:      argv,
		Cwd:       cwd,
		CreatedAt: now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
		Kind:      agentvault.PolicyKindAPIKey,
	}
	sealedPhoneReq, err := phone.SealRequest(phoneReq)
	if err != nil {
		return result, err
	}
	if err := sealedPhoneReq.Validate(now); err != nil {
		return result, err
	}
	_ = r.audit(map[string]any{
		"event":           "sync_phone_request",
		"kind":            agentvault.PolicyKindAPIKey,
		"request_id":      requestID,
		"request_hash":    sealedPhoneReq.RequestHash,
		"agent":           req.Agent,
		"uuid":            req.UUID,
		"field":           req.Field,
		"argv_hash":       hashArgv(argv),
		"timeout_seconds": int(timeout.Seconds()),
	})
	if err := r.Relay.SubmitRequest(ctx, sealedPhoneReq); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_request", "result": "submit_error", "request_id": requestID})
		return result, err
	}
	if err := r.notifyApprovalRequested(requestID); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_request", "result": "approval_url_error", "request_id": requestID})
		return result, err
	}
	poll := r.PollInterval
	if poll <= 0 {
		poll = 50 * time.Millisecond
	}
	decision, err := r.Relay.WaitForDecision(ctx, requestID, ttl, poll)
	if err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "result": "wait_error"})
		return result, err
	}
	if decision == nil || decision.RequestID != requestID || decision.Decision != phone.DecisionApprove {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "result": "denied"})
		return result, agentvault.ErrApprovalDenied
	}
	if decision.ExpiresAt > sealedPhoneReq.ExpiresAt {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "result": "decision_expiry_invalid"})
		return result, phone.ErrInvalidDecision
	}
	if err := r.verifyApprovalDecision(decision, sealedPhoneReq.RequestHash); err != nil {
		_ = r.audit(map[string]any{"event": "sync_phone_approval", "approved": false, "request_id": requestID, "result": "verification_failed"})
		return result, err
	}
	_ = r.audit(map[string]any{
		"event":      "sync_phone_approval",
		"approved":   true,
		"request_id": requestID,
		"agent":      req.Agent,
		"uuid":       req.UUID,
		"field":      req.Field,
	})

	// Re-check policy/revocation/expiry immediately before decrypting.
	if r.Revocations != nil && r.Revocations.IsRevoked(r.Bundle.ID, req.UUID, req.Field) {
		_ = r.audit(map[string]any{"event": "sync_decrypt", "result": "revoked", "uuid": req.UUID, "field": req.Field, "request_id": requestID})
		return result, syncbundle.ErrItemRevoked
	}
	var revocations *syncbundle.RevocationList
	if r.Revocations != nil {
		revocations = r.Revocations.Current()
	}
	plain, err := syncbundle.OpenBundleItem(r.Bundle, r.RecipientPrivateKey, r.IssuerPublicKey, revocations, r.now(), req.UUID, req.Field)
	if err != nil {
		_ = r.audit(map[string]any{"event": "sync_decrypt", "result": "error", "uuid": req.UUID, "field": req.Field, "request_id": requestID})
		return result, err
	}
	secret := []byte(plain.Value)
	defer agentvault.ZeroBytes(secret)
	plain.Value = ""
	secretStr := string(secret)
	_ = r.audit(map[string]any{"event": "sync_decrypt", "result": "ok", "uuid": req.UUID, "field": req.Field, "request_id": requestID})

	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	baseEnv := os.Environ
	if r.BaseEnv != nil {
		baseEnv = r.BaseEnv
	}
	cmd.Env = agentvault.BuildCommandEnv(baseEnv(), policyItem.Env, secretStr)
	cmd.Dir = cwd
	stdout := &cappedBuffer{limit: maxCapturedOutput}
	stderr := &cappedBuffer{limit: maxCapturedOutput}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	runErr := cmd.Run()
	exitCode, timedOut, startErr := classifyRun(runCtx, cmd, runErr)
	result = agentvault.RunResult{
		ExitCode: exitCode,
		Stdout:   maskCaptured(stdout, secretStr),
		Stderr:   maskCaptured(stderr, secretStr),
	}
	runEvent := map[string]any{
		"event":      "sync_run",
		"request_id": requestID,
		"uuid":       req.UUID,
		"field":      req.Field,
		"exit_code":  exitCode,
		"timed_out":  timedOut,
	}
	if startErr != nil {
		runEvent["result"] = "start_error"
	} else if timedOut {
		runEvent["result"] = "timeout"
	} else if exitCode != 0 {
		runEvent["result"] = "nonzero_exit"
	} else {
		runEvent["result"] = "ok"
	}
	_ = r.audit(runEvent)
	if startErr != nil {
		return result, fmt.Errorf("start offline command: %w", startErr)
	}
	if timedOut {
		return result, agentvault.ErrCommandTimeout
	}
	return result, nil
}

func (r *Runner) audit(event map[string]any) error {
	if r == nil || r.Auditor == nil {
		return nil
	}
	return r.Auditor.Append(event)
}

func hashArgv(argv []string) string {
	data, _ := json.Marshal(argv)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func classifyRun(ctx context.Context, cmd *exec.Cmd, runErr error) (int, bool, error) {
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	if runErr == nil {
		return 0, false, nil
	}
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		return exitErr.ExitCode(), timedOut, nil
	}
	if timedOut {
		return -1, true, nil
	}
	return -1, false, runErr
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

func maskCaptured(c *cappedBuffer, secret string) string {
	out := agentvault.Mask(c.buf.String(), secret)
	if c.truncated {
		out += "\n[output truncated]"
	}
	return out
}
