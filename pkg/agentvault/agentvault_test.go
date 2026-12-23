package agentvault

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testSecret = "dummy-s3cr3t/value +x"

func newTestVault(t *testing.T, approver Approver) (*AgentVault, string) {
	t.Helper()
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	vault, err := NewDummyVault([]DummyEntry{
		{UUID: "u1", Field: "password", Value: testSecret},
		{UUID: "other", Field: "password", Value: "dummy-other-value"},
	})
	if err != nil {
		t.Fatalf("NewDummyVault: %v", err)
	}
	policy := []PolicyItem{
		{
			UUID:            "u1",
			Title:           "Dummy API",
			Field:           "password",
			Env:             "DUMMY_KEY",
			AllowedCommands: []string{"python3"},
		},
	}
	av, err := NewAgentVault(policy, vault, approver, auditPath)
	if err != nil {
		t.Fatalf("NewAgentVault: %v", err)
	}
	return av, auditPath
}

func TestInjectsSecretAndMasksOutputVariants(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, auditPath := newTestVault(t, approver)

	script := `import os, sys, base64, urllib.parse
s = os.environ["DUMMY_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
print(s, file=sys.stderr)
`
	result, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "run dummy smoke test",
		Argv:   []string{"python3", "-c", script},
	})
	if err != nil {
		t.Fatalf("RunWithSecret: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr = %q", result.ExitCode, result.Stderr)
	}

	wantValues := []string{
		testSecret,
		base64.StdEncoding.EncodeToString([]byte(testSecret)),
		url.QueryEscape(testSecret),
		(&url.URL{Path: testSecret}).EscapedPath(),
	}
	for _, v := range wantValues {
		if strings.Contains(result.Stdout, v) {
			t.Errorf("stdout leaked variant %q: %q", v, result.Stdout)
		}
		if strings.Contains(result.Stderr, v) {
			t.Errorf("stderr leaked variant %q: %q", v, result.Stderr)
		}
	}
	if got := strings.Count(result.Stdout, "[REDACTED]"); got != 3 {
		t.Errorf("stdout redaction count = %d, want 3; stdout=%q", got, result.Stdout)
	}
	if got := strings.Count(result.Stderr, "[REDACTED]"); got != 1 {
		t.Errorf("stderr redaction count = %d, want 1; stderr=%q", got, result.Stderr)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	gotReq := approver.Requests[0]
	if gotReq.UUID != "u1" || gotReq.Env != "DUMMY_KEY" || gotReq.Reason != "run dummy smoke test" {
		t.Errorf("unexpected approval request: %+v", gotReq)
	}
	if strings.Contains(strings.Join(gotReq.Argv, " "), testSecret) {
		t.Errorf("approval request argv unexpectedly contains secret")
	}

	audit := readAudit(t, auditPath)
	assertAuditHasNoSecret(t, audit)
	assertAuditChain(t, auditPath)
}

func TestDeniedApproval(t *testing.T) {
	approver := &StubApprover{Approved: false}
	av, auditPath := newTestVault(t, approver)

	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "should be denied",
		Argv:   []string{"python3", "-c", "print('should not run')"},
	})
	if !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("err = %v, want ErrApprovalDenied", err)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	audit := readAudit(t, auditPath)
	if !strings.Contains(audit, `"approved":false`) {
		t.Errorf("audit missing denied approval: %s", audit)
	}
	if strings.Contains(audit, `"event":"run"`) {
		t.Errorf("audit recorded run after denial: %s", audit)
	}
}

func TestNonOptedItemDenied(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, _ := newTestVault(t, approver)

	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "other",
		Reason: "not opted in",
		Argv:   []string{"python3", "-c", "print('no')"},
	})
	if !errors.Is(err, ErrNotOptedIn) {
		t.Fatalf("err = %v, want ErrNotOptedIn", err)
	}
	if len(approver.Requests) != 0 {
		t.Fatalf("approval should not be requested for non-opted item")
	}
}

func TestCommandAllowlistEnforced(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, _ := newTestVault(t, approver)

	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "shell should be blocked",
		Argv:   []string{"/bin/sh", "-c", "env"},
	})
	if !errors.Is(err, ErrCommandNotAllowed) {
		t.Fatalf("err = %v, want ErrCommandNotAllowed", err)
	}
	if len(approver.Requests) != 0 {
		t.Fatalf("approval should not be requested for disallowed command")
	}

	_, err = av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "empty argv",
		Argv:   nil,
	})
	if !errors.Is(err, ErrCommandNotAllowed) {
		t.Fatalf("empty argv err = %v, want ErrCommandNotAllowed", err)
	}
}

func TestReasonRequired(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, _ := newTestVault(t, approver)

	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "   ",
		Argv:   []string{"python3", "-c", "print('no')"},
	})
	if !errors.Is(err, ErrReasonRequired) {
		t.Fatalf("err = %v, want ErrReasonRequired", err)
	}
	if len(approver.Requests) != 0 {
		t.Fatalf("approval should not be requested without reason")
	}
}

func TestAgentModeStripsUnlockEnvironment(t *testing.T) {
	t.Setenv("MASTERPW", "master-password-must-not-reach-agent")
	t.Setenv("ENP_PIN", "1234")
	t.Setenv("ENP_PIN_PEPPER", "pepper")
	t.Setenv("ENP_PIN_ITER_COUNT", "1000")

	approver := &StubApprover{Approved: true}
	av, auditPath := newTestVault(t, approver)

	script := `import os
for name in ("MASTERPW", "ENP_PIN", "ENP_PIN_PEPPER", "ENP_PIN_ITER_COUNT"):
    print(name, name in os.environ)
`
	result, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "verify unlock env stripped",
		Argv:   []string{"python3", "-c", script},
	})
	if err != nil {
		t.Fatalf("RunWithSecret: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr=%q", result.ExitCode, result.Stderr)
	}
	for _, line := range strings.Split(strings.TrimSpace(result.Stdout), "\n") {
		if strings.HasSuffix(line, "True") {
			t.Errorf("unlock env leaked to child: %q", line)
		}
	}
	audit := readAudit(t, auditPath)
	for _, leak := range []string{"master-password-must-not-reach-agent", "1234", "pepper"} {
		if strings.Contains(audit, leak) {
			t.Errorf("audit leaked environment value %q", leak)
		}
	}
}

func TestPolicyRejectsUnlockEnvNames(t *testing.T) {
	for _, env := range []string{"MASTERPW", "ENP_PIN", "ENP_PIN_PEPPER", "enp_pin_iter_count", "bad-name", ""} {
		_, err := NewPolicy([]PolicyItem{{
			UUID:            "u1",
			Title:           "Dummy",
			Field:           "password",
			Env:             env,
			AllowedCommands: []string{"python3"},
		}})
		if err == nil {
			t.Errorf("env %q accepted, want rejection", env)
		}
	}
}

func TestDummyVaultRejectsNonDummyValues(t *testing.T) {
	_, err := NewDummyVault([]DummyEntry{{UUID: "u1", Field: "password", Value: "real-looking-value"}})
	if err == nil {
		t.Fatal("NewDummyVault accepted a value without dummy- prefix")
	}
}

func TestLoadDummyVaultFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dummy.json")
	data := `{"entries":[{"uuid":"u1","field":"password","value":"dummy-from-file"}]}`
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	vault, err := LoadDummyVaultFile(path)
	if err != nil {
		t.Fatalf("LoadDummyVaultFile: %v", err)
	}
	got, err := vault.Get("u1", "password")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got != "dummy-from-file" {
		t.Fatalf("got %q, want dummy-from-file", got)
	}
}

func TestUnavailableApproverFailsClosed(t *testing.T) {
	av, auditPath := newTestVault(t, UnavailableApprover{})
	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "no native approval yet",
		Argv:   []string{"python3", "-c", "print('no')"},
	})
	if !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("err = %v, want ErrApprovalUnavailable", err)
	}
	if audit := readAudit(t, auditPath); strings.Contains(audit, testSecret) {
		t.Fatal("audit leaked secret")
	}
}

func TestMissingRequiredApprovalFieldsFailClosed(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, _ := newTestVault(t, approver)
	base := RunRequest{
		Agent:  "test-agent",
		UUID:   "u1",
		Reason: "approval field test",
		Argv:   []string{"python3", "-c", "print('no')"},
		Cwd:    "/tmp",
	}
	cases := []struct {
		name   string
		mutate func(*RunRequest)
		want   error
	}{
		{"missing agent", func(r *RunRequest) { r.Agent = "" }, ErrAgentRequired},
		{"blank agent", func(r *RunRequest) { r.Agent = "   " }, ErrAgentRequired},
		{"unknown agent", func(r *RunRequest) { r.Agent = "unknown" }, ErrAgentRequired},
		{"missing reason", func(r *RunRequest) { r.Reason = "  " }, ErrReasonRequired},
		{"missing argv", func(r *RunRequest) { r.Argv = nil }, ErrCommandNotAllowed},
		{"empty argv0", func(r *RunRequest) { r.Argv = []string{"", "x"} }, ErrCommandNotAllowed},
		{"missing cwd directory", func(r *RunRequest) { r.Cwd = "/definitely/not/a/real/dir" }, ErrCwdUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := base
			req.Argv = append([]string(nil), base.Argv...)
			tc.mutate(&req)
			_, err := av.RunWithSecret(context.Background(), req)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if len(approver.Requests) != 0 {
		t.Fatalf("approval request issued for invalid request: %+v", approver.Requests)
	}
}

func TestApprovalRequestGetsEffectiveCwdAndAgent(t *testing.T) {
	approver := &StubApprover{Approved: true}
	av, _ := newTestVault(t, approver)
	result, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent:  "opencode-mac-session",
		UUID:   "u1",
		Reason: "cwd injection test",
		Argv:   []string{"python3", "-c", "import os; print(os.getcwd())"},
	})
	if err != nil || result.ExitCode != 0 {
		t.Fatalf("RunWithSecret = %+v, %v", result, err)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	got := approver.Requests[0]
	wantCwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if got.Agent != "opencode-mac-session" || got.Cwd != wantCwd || got.Title != "Dummy API" || got.UUID != "u1" ||
		got.Field != "password" || got.Env != "DUMMY_KEY" || got.Reason != "cwd injection test" ||
		len(got.Argv) != 3 || got.TimeoutSeconds != DefaultTimeoutSeconds {
		t.Fatalf("approval request missing required fields: %+v", got)
	}
	if strings.TrimSpace(result.Stdout) != wantCwd {
		t.Fatalf("child cwd stdout = %q, want %q", result.Stdout, wantCwd)
	}
}

func TestPolicyRequiresTitle(t *testing.T) {
	_, err := NewPolicy([]PolicyItem{{
		UUID:            "u1",
		Field:           "password",
		Env:             "DUMMY_KEY",
		AllowedCommands: []string{"python3"},
	}})
	if err == nil {
		t.Fatal("NewPolicy accepted item without title")
	}
}

func readAudit(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read audit: %v", err)
	}
	return string(data)
}

func assertAuditHasNoSecret(t *testing.T, audit string) {
	t.Helper()
	variants := append([]string{testSecret}, SecretVariants(testSecret)...)
	variants = append(variants,
		base64.StdEncoding.EncodeToString([]byte(testSecret)),
		url.QueryEscape(testSecret),
		(&url.URL{Path: testSecret}).EscapedPath(),
	)
	for _, v := range variants {
		if strings.Contains(audit, v) {
			t.Errorf("audit leaked secret variant %q: %s", v, audit)
		}
	}
	if strings.Contains(audit, "[REDACTED]") {
		t.Errorf("audit contains command output: %s", audit)
	}
	if !strings.Contains(audit, `"event":"approval"`) || !strings.Contains(audit, `"event":"run"`) {
		t.Errorf("audit missing approval/run events: %s", audit)
	}
}

func assertAuditChain(t *testing.T, path string) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	dec := json.NewDecoder(f)
	dec.UseNumber()
	prev := "GENESIS"
	count := 0
	for dec.More() {
		var record map[string]any
		if err := dec.Decode(&record); err != nil {
			t.Fatalf("decode audit record: %v", err)
		}
		count++
		if record["prev"] != prev {
			t.Errorf("record %d prev = %v, want %s", count, record["prev"], prev)
		}
		hash, _ := record["hash"].(string)
		delete(record, "hash")
		canonical, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(canonical)
		want := hex.EncodeToString(sum[:])
		if hash != want {
			t.Errorf("record %d hash = %s, want %s", count, hash, want)
		}
		prev = hash
	}
	if count < 2 {
		t.Fatalf("audit records = %d, want at least 2", count)
	}
}
