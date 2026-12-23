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
	if h.Path == "" {
		return false, ErrApprovalUnavailable
	}
	if err := req.Validate(); err != nil {
		return false, err
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	payload, err := json.Marshal(req)
	if err != nil {
		return false, fmt.Errorf("marshal approval request: %w", err)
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
			return false, fmt.Errorf("%w: approval helper timed out", ErrApprovalUnavailable)
		}
		return false, fmt.Errorf("%w: approval helper: %v", ErrApprovalUnavailable, err)
	}

	var decision struct {
		Approved bool   `json:"approved"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &decision); err != nil {
		return false, fmt.Errorf("%w: invalid approval helper response: %v", ErrApprovalUnavailable, err)
	}
	return decision.Approved, nil
}
