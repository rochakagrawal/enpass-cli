package agentvault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"time"
)

// HelperApprover invokes a native macOS approval helper (for example the Swift
// helper under macos/AgentVaultApproval) with the ApprovalRequest JSON on
// stdin and expects {"approved":true|false}[,"reason":"..."] on stdout.
// The helper receives no secret value and no unlock environment variables.
type HelperApprover struct {
	Path    string
	Timeout time.Duration
}

func (h HelperApprover) Approve(ctx context.Context, req ApprovalRequest) (bool, error) {
	decision, err := h.ApproveDetailed(ctx, req)
	return decision.Approved, err
}

func (h HelperApprover) ApproveDetailed(ctx context.Context, req ApprovalRequest) (ApprovalDecision, error) {
	var decision ApprovalDecision
	if h.Path == "" {
		return decision, ErrApprovalUnavailable
	}
	if err := req.Validate(); err != nil {
		return decision, err
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload, err := json.Marshal(req)
	if err != nil {
		return decision, fmt.Errorf("marshal approval request: %w", err)
	}

	cmd := exec.CommandContext(runCtx, h.Path)
	cmd.Env = SanitizeEnv(os.Environ())
	cmd.Stdin = bytes.NewReader(payload)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	configureCommand(cmd)

	if err := cmd.Run(); err != nil {
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) {
			return decision, fmt.Errorf("%w: approval helper timed out", ErrApprovalUnavailable)
		}
		return decision, fmt.Errorf("%w: approval helper: %v", ErrApprovalUnavailable, err)
	}

	var response struct {
		Approved   bool   `json:"approved"`
		Reason     string `json:"reason"`
		AuthMethod string `json:"auth_method"`
		ErrorCode  string `json:"error_code"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &response); err != nil {
		return decision, fmt.Errorf("%w: invalid approval helper response: %v", ErrApprovalUnavailable, err)
	}
	decision = ApprovalDecision{
		Approved:   response.Approved,
		AuthMethod: response.AuthMethod,
		Reason:     response.Reason,
		ErrorCode:  response.ErrorCode,
	}
	if response.ErrorCode != "" {
		msg := response.Reason
		if msg == "" {
			msg = "biometric approval failed"
		}
		return decision, fmt.Errorf("%w: %s (%s)", ErrApprovalUnavailable, msg, response.ErrorCode)
	}
	if !response.Approved {
		if response.Reason != "" {
			return decision, fmt.Errorf("%w: %s", ErrApprovalDenied, response.Reason)
		}
		return decision, nil
	}
	if response.AuthMethod != "biometrics" {
		decision.Approved = false
		return decision, fmt.Errorf("%w: approval helper did not attest auth_method=biometrics", ErrApprovalUnavailable)
	}
	return decision, nil
}
