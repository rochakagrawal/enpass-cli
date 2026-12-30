package agentvault

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyMuseAndOpenCodeAgentsAllowed(t *testing.T) {
	for raw, want := range map[string]string{
		"Muse": "Muse", "muse": "Muse", "OpenCode": "OpenCode", "opencode": "OpenCode",
	} {
		got, err := NormalizeAgent(raw)
		if err != nil || got != want {
			t.Fatalf("NormalizeAgent(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, bad := range []string{"other-agent", "Muse VM/Lightsail", "muse-cloud-agent", "Claude", "codex"} {
		if _, err := NormalizeAgent(bad); !errors.Is(err, ErrAgentNotAllowed) {
			t.Fatalf("NormalizeAgent(%q) err=%v, want ErrAgentNotAllowed", bad, err)
		}
	}
	for _, missing := range []string{"", "   ", "unknown", "(unknown agent)", "(unknown)"} {
		if _, err := NormalizeAgent(missing); !errors.Is(err, ErrAgentRequired) {
			t.Fatalf("NormalizeAgent(%q) err=%v, want ErrAgentRequired", missing, err)
		}
	}

	approver := &StubApprover{Approved: true}
	av, auditPath := newTestVault(t, approver)
	for _, agent := range []string{"Muse", "OpenCode", "opencode"} {
		if _, err := av.RunWithSecret(context.Background(), RunRequest{
			Agent: agent, UUID: "u1", Reason: "allowed agent test", Argv: []string{"python3", "-c", "print('ok')"},
		}); err != nil {
			t.Fatalf("allowed agent %q rejected: %v", agent, err)
		}
	}
	for _, bad := range []string{"other-agent", "muse-cloud-agent"} {
		if _, err := av.RunWithSecret(context.Background(), RunRequest{
			Agent: bad, UUID: "u1", Reason: "denied agent test", Argv: []string{"python3", "-c", "print('no')"},
		}); !errors.Is(err, ErrAgentNotAllowed) {
			t.Fatalf("unauthorized agent %q err=%v, want ErrAgentNotAllowed", bad, err)
		}
	}
	audit, _ := os.ReadFile(auditPath)
	for _, bad := range []string{"other-agent", "muse-cloud-agent"} {
		if strings.Contains(string(audit), bad) {
			t.Fatalf("rejected agent %q reached audit", bad)
		}
	}

	loginApprover := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	loginVault, err := NewDummyVault([]DummyEntry{
		{UUID: "dummy-login-uuid", Field: "username", Value: "dummy-user@example.test"},
		{UUID: "dummy-login-uuid", Field: "password", Value: "dummy-pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	loginAV, err := NewAgentVaultForPlatform(DefaultDummyWebsiteLoginPolicy(), loginVault, loginApprover,
		NewAuditor(filepath.Join(t.TempDir(), "login-audit.jsonl")), "darwin")
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"other-agent", "muse-cloud-agent"} {
		if _, err := loginAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
			Agent: bad, UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "denied agent",
		}, rejectLoginInjector{}); !errors.Is(err, ErrAgentNotAllowed) {
			t.Fatalf("website-login unauthorized agent %q err=%v, want ErrAgentNotAllowed", bad, err)
		}
	}
	if len(loginApprover.Requests) != 0 {
		t.Fatal("unauthorized website-login agent reached approval")
	}
}

type rejectLoginInjector struct{}

func (rejectLoginInjector) Inject(context.Context, WebsiteLoginInjection) (WebsiteLoginReceipt, error) {
	return WebsiteLoginReceipt{}, errors.New("must not be called")
}

func TestAPIKeyMacCommandPathFormalizedDummy(t *testing.T) {
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	vault, err := NewDummyVault([]DummyEntry{{UUID: "dummy-airlabs-uuid", Field: "password", Value: "dummy-airlabs-key/value +x"}})
	if err != nil {
		t.Fatal(err)
	}
	policy := []PolicyItem{{
		UUID:              "dummy-airlabs-uuid",
		Title:             "Dummy Airlabs API key",
		Kind:              PolicyKindAPIKey,
		Field:             "password",
		Env:               "AIRLABS_API_KEY",
		AllowedCommands:   []string{"python3"},
		MaxTimeoutSeconds: 30,
	}}
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, err := NewAgentVault(policy, vault, approver, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	script := `import os
s = os.environ["AIRLABS_API_KEY"]
print(s)
print(s[::-1])
`
	result, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent: "OpenCode", UUID: "dummy-airlabs-uuid", Reason: "dummy Airlabs API ping",
		Argv: []string{"python3", "-c", script},
	})
	if err != nil {
		t.Fatalf("RunWithSecret: %v", err)
	}
	if result.ExitCode != 0 || strings.Contains(result.Stdout, "dummy-airlabs-key") || !strings.Contains(result.Stdout, "[REDACTED]") {
		t.Fatalf("unexpected masked result: %+v", result)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	req := approver.Requests[0]
	if req.Agent != "OpenCode" || req.Env != "AIRLABS_API_KEY" || req.UUID != "dummy-airlabs-uuid" || len(req.Argv) != 3 {
		t.Fatalf("approval context unexpected: %+v", req)
	}
	audit, _ := os.ReadFile(auditPath)
	for _, leak := range []string{"dummy-airlabs-key", "value +x"} {
		if strings.Contains(string(audit), leak) {
			t.Fatalf("audit leaked secret %q: %s", leak, audit)
		}
	}
	for _, want := range []string{`"event":"approval"`, `"event":"run"`, `"agent":"OpenCode"`, `"env":"AIRLABS_API_KEY"`, `"argv_hash"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}
