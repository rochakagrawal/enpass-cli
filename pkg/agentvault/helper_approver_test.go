package agentvault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	helperModeEnv    = "AGENT_VAULT_TEST_HELPER_MODE"
	helperCaptureEnv = "AGENT_VAULT_TEST_HELPER_CAPTURE"
)

// TestMain doubles as a fake approval helper process so tests do not depend on
// spawning an interpreter through a script shebang.
func TestMain(m *testing.M) {
	if mode := os.Getenv(helperModeEnv); mode != "" {
		os.Exit(runFakeHelperProcess(mode))
	}
	os.Exit(m.Run())
}

func runFakeHelperProcess(mode string) int {
	data, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "helper read error")
		return 2
	}
	switch mode {
	case "approve-env-check":
		if os.Getenv("MASTERPW") != "" || os.Getenv("ENP_PIN") != "" {
			fmt.Print(`{"approved":false,"reason":"unlock env leaked"}`)
			return 0
		}
		if capture := os.Getenv(helperCaptureEnv); capture != "" {
			if err := os.WriteFile(capture, data, 0o600); err != nil {
				fmt.Fprintln(os.Stderr, "helper capture write error")
				return 3
			}
		}
		fmt.Print(`{"approved":true,"auth_method":"biometrics"}`)
		return 0
	case "approve-no-auth":
		fmt.Print(`{"approved":true}`)
		return 0
	case "biometry-lockout":
		fmt.Print(`{"approved":false,"reason":"Touch ID is locked out. Unlock this Mac once with your login password, then retry Touch ID.","error_code":"LAError.biometryLockout (-8)"}`)
		return 0
	case "deny":
		fmt.Print(`{"approved":false}`)
		return 0
	case "bad":
		fmt.Print(`not-json`)
		return 0
	case "fail-stderr":
		fmt.Fprint(os.Stderr, "  invalid approval request: missing item title\n\n")
		return 2
	case "fail-stderr-long":
		fmt.Fprint(os.Stderr, strings.Repeat("validation-detail-", 200))
		return 2
	default:
		fmt.Fprintln(os.Stderr, "unknown helper mode")
		return 4
	}
}

func validHelperRequest() ApprovalRequest {
	return ApprovalRequest{
		Agent:          "muse",
		Cwd:            "/tmp",
		UUID:           "u1",
		Title:          "Dummy API",
		Field:          "password",
		Env:            "DUMMY_KEY",
		Reason:         "test helper",
		Argv:           []string{"python3", "-c", "print(1)"},
		TimeoutSeconds: 120,
	}
}

func TestHelperApproverStripsUnlockEnvAndSendsRequest(t *testing.T) {
	captured := filepath.Join(t.TempDir(), "request.json")
	t.Setenv(helperModeEnv, "approve-env-check")
	t.Setenv(helperCaptureEnv, captured)
	t.Setenv("MASTERPW", "must-not-reach-helper")
	t.Setenv("ENP_PIN", "1234")

	req := ApprovalRequest{
		Agent:          "muse",
		Cwd:            "/tmp/project",
		UUID:           "u1",
		Title:          "Dummy API",
		Field:          "password",
		Env:            "DUMMY_KEY",
		Reason:         "test helper",
		Argv:           []string{"python3", "-c", "print(1)"},
		TimeoutSeconds: 120,
	}
	approver := HelperApprover{Path: os.Args[0], Timeout: 60 * time.Second}
	approved, err := approver.Approve(context.Background(), req)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !approved {
		t.Fatal("helper returned not approved; unlock env may have leaked")
	}
	data, err := os.ReadFile(captured)
	if err != nil {
		t.Fatal(err)
	}
	var gotReq ApprovalRequest
	if err := json.Unmarshal(data, &gotReq); err != nil {
		t.Fatalf("decode captured request: %v; raw=%s", err, data)
	}
	if gotReq.Agent != "muse" || gotReq.Cwd != "/tmp/project" || gotReq.UUID != "u1" ||
		gotReq.Title != "Dummy API" || gotReq.Field != "password" || gotReq.Env != "DUMMY_KEY" ||
		gotReq.Reason != "test helper" || gotReq.TimeoutSeconds != 120 {
		t.Fatalf("unexpected captured request: %+v", gotReq)
	}
	if strings.Join(gotReq.Argv, "\x00") != strings.Join(req.Argv, "\x00") {
		t.Fatalf("captured argv = %v, want %v", gotReq.Argv, req.Argv)
	}
}

func TestHelperApproverDenyAndErrors(t *testing.T) {
	t.Setenv("MASTERPW", "")
	t.Setenv("ENP_PIN", "")

	t.Run("deny", func(t *testing.T) {
		t.Setenv(helperModeEnv, "deny")
		approved, err := HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}.Approve(context.Background(), validHelperRequest())
		if err != nil || approved {
			t.Fatalf("deny Approve = %v, %v; want false, nil", approved, err)
		}
	})
	t.Run("bad output", func(t *testing.T) {
		t.Setenv(helperModeEnv, "bad")
		if _, err := (HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}).Approve(context.Background(), validHelperRequest()); !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("bad output err = %v, want ErrApprovalUnavailable", err)
		}
	})
	t.Run("missing helper", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "missing")
		if _, err := (HelperApprover{Path: missing, Timeout: 30 * time.Second}).Approve(context.Background(), validHelperRequest()); !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("missing helper err = %v, want ErrApprovalUnavailable", err)
		}
	})
	t.Run("missing biometric attestation", func(t *testing.T) {
		t.Setenv(helperModeEnv, "approve-no-auth")
		approved, err := HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}.Approve(context.Background(), validHelperRequest())
		if approved || !errors.Is(err, ErrApprovalUnavailable) || !strings.Contains(err.Error(), "auth_method=biometrics") {
			t.Fatalf("no-auth Approve = %v, %v; want ErrApprovalUnavailable with auth_method=biometrics", approved, err)
		}
	})
	t.Run("biometry lockout code propagated", func(t *testing.T) {
		t.Setenv(helperModeEnv, "biometry-lockout")
		decision, err := HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}.ApproveDetailed(context.Background(), validHelperRequest())
		if decision.Approved || !errors.Is(err, ErrApprovalUnavailable) || !strings.Contains(err.Error(), "LAError.biometryLockout (-8)") {
			t.Fatalf("lockout ApproveDetailed = %+v, %v; want ErrApprovalUnavailable with LAError.biometryLockout", decision, err)
		}
	})
}

func TestHelperApproverSurfacesTrimmedCappedStderrOnFailure(t *testing.T) {
	t.Run("trimmed stderr included", func(t *testing.T) {
		t.Setenv(helperModeEnv, "fail-stderr")
		_, err := (HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}).ApproveDetailed(context.Background(), validHelperRequest())
		if !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("err = %v, want ErrApprovalUnavailable", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "invalid approval request: missing item title") {
			t.Fatalf("error missing helper stderr validation detail: %q", msg)
		}
		if !strings.HasSuffix(msg, "invalid approval request: missing item title") {
			t.Fatalf("helper stderr was not trimmed in error: %q", msg)
		}
		if !strings.Contains(msg, "exit status 2") {
			t.Fatalf("error missing exit status: %q", msg)
		}
	})
	t.Run("long stderr capped", func(t *testing.T) {
		t.Setenv(helperModeEnv, "fail-stderr-long")
		_, err := (HelperApprover{Path: os.Args[0], Timeout: 30 * time.Second}).ApproveDetailed(context.Background(), validHelperRequest())
		if !errors.Is(err, ErrApprovalUnavailable) {
			t.Fatalf("err = %v, want ErrApprovalUnavailable", err)
		}
		msg := err.Error()
		if !strings.Contains(msg, "validation-detail-") {
			t.Fatalf("error missing helper stderr detail: %q", msg)
		}
		if !strings.Contains(msg, "...[truncated]") {
			t.Fatalf("long helper stderr was not marked truncated: %q", msg)
		}
		if len([]rune(msg)) > len("approval unavailable: approval helper: exit status 2: ")+maxHelperStderrLength+len("...[truncated]")+32 {
			t.Fatalf("error length %d exceeds stderr cap: %q", len([]rune(msg)), msg)
		}
	})
}

func TestHelperApproverRejectsIncompleteRequestBeforeLaunch(t *testing.T) {
	// A non-existent helper path proves validation fails before attempting to
	// spawn anything.
	approver := HelperApprover{Path: filepath.Join(t.TempDir(), "never-started"), Timeout: 30 * time.Second}
	cases := []struct {
		name   string
		mutate func(*ApprovalRequest)
		want   error
	}{
		{"missing agent", func(r *ApprovalRequest) { r.Agent = "" }, ErrAgentRequired},
		{"unknown agent", func(r *ApprovalRequest) { r.Agent = "(unknown agent)" }, ErrAgentRequired},
		{"missing uuid", func(r *ApprovalRequest) { r.UUID = "" }, ErrApprovalRequestIncomplete},
		{"missing title", func(r *ApprovalRequest) { r.Title = "" }, ErrApprovalRequestIncomplete},
		{"missing field", func(r *ApprovalRequest) { r.Field = "" }, ErrApprovalRequestIncomplete},
		{"missing env", func(r *ApprovalRequest) { r.Env = "" }, ErrApprovalRequestIncomplete},
		{"missing reason", func(r *ApprovalRequest) { r.Reason = "" }, ErrApprovalRequestIncomplete},
		{"missing cwd", func(r *ApprovalRequest) { r.Cwd = "" }, ErrApprovalRequestIncomplete},
		{"missing argv", func(r *ApprovalRequest) { r.Argv = nil }, ErrApprovalRequestIncomplete},
		{"empty argv0", func(r *ApprovalRequest) { r.Argv = []string{"", "-c", "x"} }, ErrApprovalRequestIncomplete},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := validHelperRequest()
			tc.mutate(&req)
			_, err := approver.Approve(context.Background(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}
