package broker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

func TestPinnedCallerIdentityAllowlistOnlyMCPAndBridge(t *testing.T) {
	valid := []string{
		"codesign:2XBV69FNQQ:enpass-agent-mcp",
		"codesign:2XBV69FNQQ:enpass-agent-bridge",
	}
	if err := ValidateCallerIdentityAllowlist(valid); err != nil {
		t.Fatalf("valid mcp+bridge allowlist rejected: %v", err)
	}
	if err := ValidateCallerIdentityAllowlist([]string{"codesign:2XBV69FNQQ:enpass-agent-mcp"}); err != nil {
		t.Fatalf("mcp-only allowlist rejected: %v", err)
	}
	bad := [][]string{
		{},
		{"codesign:2XBV69FNQQ:enpass-agent-approval"},
		{"codesign:2XBV69FNQQ:some-other-agent"},
		{"codesign:2XBV69FNQQ:enpass-agent-bridge"},
		{"codesign:2XBV69FNQQ:enpass-agent-mcp", "codesign:AAAAAAAAAA:enpass-agent-bridge"},
		{"Muse"},
	}
	for i, identities := range bad {
		if err := ValidateCallerIdentityAllowlist(identities); !errors.Is(err, agentvault.ErrAgentNotAllowed) {
			t.Errorf("bad allowlist %d (%v) err=%v, want ErrAgentNotAllowed", i, identities, err)
		}
	}
	if !IsPinnedMCPIdentity("codesign:2XBV69FNQQ:enpass-agent-mcp") || IsPinnedMCPIdentity("codesign:2XBV69FNQQ:enpass-agent-bridge") {
		t.Fatal("IsPinnedMCPIdentity mismatch")
	}
	if !IsPinnedBridgeIdentity("codesign:2XBV69FNQQ:enpass-agent-bridge") || IsPinnedBridgeIdentity("codesign:2XBV69FNQQ:enpass-agent-mcp") {
		t.Fatal("IsPinnedBridgeIdentity mismatch")
	}
}

func TestResolveCredentialAgentRequiresMuseOrOpenCodeThroughSignedMCP(t *testing.T) {
	mcpCaller := Caller{PID: 11, UID: 501, Identity: "codesign:2XBV69FNQQ:enpass-agent-mcp", SignatureVerified: true}
	for claimed, want := range map[string]string{"Muse": "Muse", "OpenCode": "OpenCode", "opencode": "OpenCode"} {
		got, err := ResolveCredentialAgent(mcpCaller, claimed)
		if err != nil || got != want {
			t.Fatalf("ResolveCredentialAgent(mcp, %q) = %q, %v; want %q", claimed, got, err, want)
		}
	}
	if _, err := ResolveCredentialAgent(mcpCaller, "other-agent"); !errors.Is(err, agentvault.ErrAgentNotAllowed) {
		t.Fatalf("mcp unauthorized agent claim err=%v, want ErrAgentNotAllowed", err)
	}
	if _, err := ResolveCredentialAgent(mcpCaller, ""); !errors.Is(err, agentvault.ErrAgentRequired) {
		t.Fatalf("mcp empty agent claim err=%v, want ErrAgentRequired", err)
	}
	bridgeCaller := Caller{PID: 12, UID: 501, Identity: "codesign:2XBV69FNQQ:enpass-agent-bridge", SignatureVerified: true}
	if _, err := ResolveCredentialAgent(bridgeCaller, "Muse"); !errors.Is(err, agentvault.ErrAgentNotAllowed) {
		t.Fatalf("bridge credential request err=%v, want ErrAgentNotAllowed", err)
	}
	otherCaller := Caller{PID: 13, UID: 501, Identity: "codesign:2XBV69FNQQ:other-tool", SignatureVerified: true}
	if _, err := ResolveCredentialAgent(otherCaller, "Muse"); !errors.Is(err, agentvault.ErrAgentNotAllowed) {
		t.Fatalf("other caller err=%v, want ErrAgentNotAllowed", err)
	}
	if got, err := ResolveCredentialAgent(Caller{Identity: "Muse", SignatureVerified: true}, "other"); err != nil || got != "Muse" {
		t.Fatalf("direct Muse caller = %q, %v; want Muse", got, err)
	}
}

func TestBrokerRejectsUnauthorizedAgentClaimBeforeApproval(t *testing.T) {
	stub := &agentvault.StubApprover{Approved: true}
	approver := &TokenApprover{Inner: stub, Store: NewTokenStore(), TTL: time.Minute}
	client, _, _ := startTestBroker(t, approver, AllowAllVerifier{Identity: "codesign:2XBV69FNQQ:enpass-agent-mcp"})
	if _, err := client.RunWithSecret(context.Background(), agentvault.RunRequest{
		Agent: "other-tool", UUID: "u1", Reason: "must be rejected",
		Argv: []string{"python3", "-c", "print('no')"},
	}); err == nil || !strings.Contains(err.Error(), "agent not allowed") {
		t.Fatalf("unauthorized agent claim err=%v, want agent-not-allowed rejection", err)
	}
	if len(stub.Requests) != 0 {
		t.Fatalf("unauthorized agent reached approval: %+v", stub.Requests)
	}
	// Signed MCP caller with canonical Muse claim is accepted.
	if _, err := client.RunWithSecret(context.Background(), agentvault.RunRequest{
		Agent: "Muse", UUID: "u1", Reason: "allowed mcp claim",
		Argv: []string{"python3", "-c", "print('ok')"},
	}); err != nil {
		t.Fatalf("authorized MCP Muse request rejected: %v", err)
	}
	if len(stub.Requests) != 1 || stub.Requests[0].Agent != "Muse" {
		t.Fatalf("approval did not record Muse: %+v", stub.Requests)
	}
}
