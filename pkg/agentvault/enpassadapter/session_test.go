package enpassadapter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const combinedDummySecret = "dummy-combined-secret"

func newCombinedTest(t *testing.T, approved bool) (*RealVaultSession, *agentvault.StubApprover, *fakeReader, *[]string, *agentvault.AgentVault, string) {
	t.Helper()
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")

	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditor := agentvault.NewAuditor(auditPath)
	session, err := NewRealVaultSession(Config{
		VaultPath:     "/tmp/dummy-vault",
		ExplicitOptIn: true,
	}, auditor)
	if err != nil {
		t.Fatalf("NewRealVaultSession: %v", err)
	}
	reader := &fakeReader{value: combinedDummySecret}
	openAuthMethods := []string{}
	session.openReader = func(_ context.Context, _ Config, authMethod string) (FieldReader, error) {
		openAuthMethods = append(openAuthMethods, authMethod)
		return reader, nil
	}
	stub := &agentvault.StubApprover{Approved: approved}
	if approved {
		stub.AuthMethod = "biometrics"
	}
	approver := session.WrapApprover(stub)
	policy := []agentvault.PolicyItem{{
		UUID:            "u1",
		Title:           "Airlabs API key",
		Field:           "password",
		Env:             "AIRLABS_API_KEY",
		AllowedCommands: []string{"python3"},
	}}
	av, err := agentvault.NewAgentVaultWithAuditor(policy, session.Vault(), approver, auditor)
	if err != nil {
		t.Fatalf("NewAgentVaultWithAuditor: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, stub, reader, &openAuthMethods, av, auditPath
}

func combinedRequest() agentvault.RunRequest {
	return agentvault.RunRequest{
		Agent:          "Muse",
		UUID:           "u1",
		Reason:         "Muse Airlabs API test call",
		Argv:           []string{"python3", "-c", "import os; print(os.environ['AIRLABS_API_KEY'])"},
		Cwd:            "/tmp",
		TimeoutSeconds: 30,
	}
}

func TestCombinedApprovalSinglePromptAndAudit(t *testing.T) {
	session, stub, reader, openCalls, av, auditPath := newCombinedTest(t, true)
	result, err := av.RunWithSecret(context.Background(), combinedRequest())
	if err != nil {
		t.Fatalf("RunWithSecret: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit=%d stderr=%q", result.ExitCode, result.Stderr)
	}
	if strings.Contains(result.Stdout, combinedDummySecret) || !strings.Contains(result.Stdout, "[REDACTED]") {
		t.Fatalf("output not masked: %q", result.Stdout)
	}
	if len(stub.Requests) != 1 {
		t.Fatalf("approver invocations = %d, want exactly 1 combined prompt", len(stub.Requests))
	}
	req := stub.Requests[0]
	if !req.EnablesRealVault {
		t.Fatalf("combined approval did not set EnablesRealVault: %+v", req)
	}
	if req.Agent != "Muse" || req.Title != "Airlabs API key" || req.UUID != "u1" ||
		req.Field != "password" || req.Env != "AIRLABS_API_KEY" ||
		req.Reason != "Muse Airlabs API test call" || req.Cwd != "/tmp" ||
		req.TimeoutSeconds != 30 || len(req.Argv) != 3 || req.Argv[0] != "python3" {
		t.Fatalf("combined approval context incomplete: %+v", req)
	}
	if len(*openCalls) != 1 || (*openCalls)[0] != "biometrics" {
		t.Fatalf("real vault opener auth methods = %v, want one biometrics", *openCalls)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("session.Close: %v", err)
	}
	if !reader.closed {
		t.Fatal("reader was not closed")
	}

	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(data)
	if strings.Count(audit, `"event":"real_vault_gate"`) != 1 || strings.Count(audit, `"event":"approval"`) != 1 {
		t.Fatalf("expected one combined gate audit and one approval audit: %s", audit)
	}
	for _, want := range []string{
		`"combined":true`,
		`"enables_real_vault":true`,
		`"approved":true`,
		`"auth_method":"biometrics"`,
		`"agent":"Muse"`,
		`"title":"Airlabs API key"`,
		`"reason":"Muse Airlabs API test call"`,
		`"event":"real_vault_open"`,
		`"vault_unlock_auth":"reused_single_biometric_approval"`,
		`"single_prompt_reused":true`,
		`"result":"ok"`,
		`"event":"run"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
	for _, variant := range append([]string{combinedDummySecret}, agentvault.SecretVariants(combinedDummySecret)...) {
		if strings.Contains(audit, variant) {
			t.Fatalf("audit leaked secret variant %q", variant)
		}
	}
}

func TestCombinedApprovalDenialDeniesBoth(t *testing.T) {
	_, stub, _, openCalls, av, auditPath := newCombinedTest(t, false)
	_, err := av.RunWithSecret(context.Background(), combinedRequest())
	if !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("err = %v, want ErrApprovalDenied", err)
	}
	if len(stub.Requests) != 1 || !stub.Requests[0].EnablesRealVault {
		t.Fatalf("unexpected approval requests: %+v", stub.Requests)
	}
	if len(*openCalls) != 0 {
		t.Fatalf("real vault opened after denial: openAuthMethods=%v", *openCalls)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(data)
	if !strings.Contains(audit, `"event":"real_vault_gate"`) || !strings.Contains(audit, `"approved":false`) {
		t.Fatalf("denial not audited as combined gate: %s", audit)
	}
	if strings.Contains(audit, `"event":"approval","approved":true`) || strings.Contains(audit, `"event":"run"`) {
		t.Fatalf("denied request recorded as approved/run: %s", audit)
	}
}

func TestCombinedApprovalMissingContextFailsClosed(t *testing.T) {
	_, stub, _, openCalls, av, _ := newCombinedTest(t, true)
	base := combinedRequest()
	cases := []struct {
		name   string
		mutate func(*agentvault.RunRequest)
		want   error
	}{
		{"missing agent", func(r *agentvault.RunRequest) { r.Agent = "" }, agentvault.ErrAgentRequired},
		{"unknown agent", func(r *agentvault.RunRequest) { r.Agent = "unknown" }, agentvault.ErrAgentRequired},
		{"missing reason", func(r *agentvault.RunRequest) { r.Reason = "  " }, agentvault.ErrReasonRequired},
		{"missing argv", func(r *agentvault.RunRequest) { r.Argv = nil }, agentvault.ErrCommandNotAllowed},
		{"empty argv0", func(r *agentvault.RunRequest) { r.Argv = []string{"", "x"} }, agentvault.ErrCommandNotAllowed},
		{"missing cwd dir", func(r *agentvault.RunRequest) { r.Cwd = "/definitely/not/a/real/dir" }, agentvault.ErrCwdUnavailable},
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
	if len(stub.Requests) != 0 {
		t.Fatalf("approver invoked for invalid context: %+v", stub.Requests)
	}
	if len(*openCalls) != 0 {
		t.Fatalf("real vault opened for invalid context: openAuthMethods=%v", *openCalls)
	}
}

func TestRealVaultGrantSingleUseAndNotBeforeApproval(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	session, err := NewRealVaultSession(Config{
		VaultPath:     "/tmp/dummy-vault",
		ExplicitOptIn: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	reader := &fakeReader{value: combinedDummySecret}
	opens := 0
	session.openReader = func(_ context.Context, _ Config, authMethod string) (FieldReader, error) {
		if authMethod != "biometrics" {
			t.Fatalf("openReader authMethod = %q, want biometrics", authMethod)
		}
		opens++
		return reader, nil
	}
	t.Cleanup(func() { _ = session.Close() })

	if _, err := session.Vault().Get("u1", "password"); !errors.Is(err, ErrRealVaultNotApproved) {
		t.Fatalf("Get without grant err = %v, want ErrRealVaultNotApproved", err)
	}
	if opens != 0 {
		t.Fatalf("opened without grant: opens=%d", opens)
	}
	session.grant("u1", "password", "biometrics")
	got, err := session.Vault().Get("u1", "password")
	if err != nil || got != combinedDummySecret || opens != 1 {
		t.Fatalf("Get with grant = %q, err=%v, opens=%d", got, err, opens)
	}
	if _, err := session.Vault().Get("u1", "password"); !errors.Is(err, ErrRealVaultNotApproved) {
		t.Fatalf("second Get err = %v, want ErrRealVaultNotApproved", err)
	}
}

func TestNewRealVaultSessionFailsClosedOnGates(t *testing.T) {
	clearAgentEnvForTest(t)
	cfg := Config{VaultPath: "/tmp/dummy-vault", ExplicitOptIn: true}
	if _, err := NewRealVaultSession(cfg, nil); !errors.Is(err, ErrRealVaultDisabled) {
		t.Fatalf("disabled err = %v, want ErrRealVaultDisabled", err)
	}
	t.Setenv(EnableEnv, "1")
	cfg.ExplicitOptIn = false
	if _, err := NewRealVaultSession(cfg, nil); !errors.Is(err, ErrRealVaultDisabled) {
		t.Fatalf("config disabled err = %v, want ErrRealVaultDisabled", err)
	}
	cfg.ExplicitOptIn = true
	t.Setenv("ENP_PIN", "forbidden")
	if _, err := NewRealVaultSession(cfg, nil); !errors.Is(err, ErrForbiddenUnlockEnv) {
		t.Fatalf("forbidden env err = %v, want ErrForbiddenUnlockEnv", err)
	}
}

func TestNonBiometricApprovalFailsClosedNoSecondPrompt(t *testing.T) {
	_, stub, _, openAuthMethods, av, auditPath := newCombinedTest(t, true)
	// Simulate an approver that says approved but did not attest biometrics.
	stub.AuthMethod = ""
	_, err := av.RunWithSecret(context.Background(), combinedRequest())
	if !errors.Is(err, agentvault.ErrApprovalUnavailable) {
		t.Fatalf("err = %v, want ErrApprovalUnavailable for non-biometric approval", err)
	}
	if len(stub.Requests) != 1 {
		t.Fatalf("approver calls = %d, want 1", len(stub.Requests))
	}
	if len(*openAuthMethods) != 0 {
		t.Fatalf("vault opener called after non-biometric approval: %v", *openAuthMethods)
	}
	data, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(data)
	if !strings.Contains(audit, `"approved":false`) || strings.Contains(audit, `"event":"run"`) {
		t.Fatalf("non-biometric approval should audit denied and no run: %s", audit)
	}
}

func TestSessionRejectsNonBiometricGrantWithoutOpening(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	session, err := NewRealVaultSession(Config{VaultPath: "/tmp/dummy-vault", ExplicitOptIn: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	opens := 0
	session.openReader = func(context.Context, Config, string) (FieldReader, error) {
		opens++
		return &fakeReader{value: combinedDummySecret}, nil
	}
	t.Cleanup(func() { _ = session.Close() })
	session.grant("u1", "password", "password-fallback")
	if _, err := session.Vault().Get("u1", "password"); !errors.Is(err, ErrBiometricApprovalRequired) {
		t.Fatalf("Get err = %v, want ErrBiometricApprovalRequired", err)
	}
	if opens != 0 {
		t.Fatalf("openReader called %d times, want 0 (no second prompt)", opens)
	}
}
