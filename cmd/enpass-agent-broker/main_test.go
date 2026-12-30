package main

import (
	"context"
	"reflect"
	"testing"

	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
)

func TestAllowCallerIdentityFlagIsRepeatableAndKeepsBridgeIdentity(t *testing.T) {
	var identities stringListFlag
	for _, value := range []string{
		"codesign:2XBV69FNQQ:enpass-agent-mcp",
		"codesign:2XBV69FNQQ:enpass-agent-bridge",
		"  codesign:2XBV69FNQQ:enpass-agent-bridge  ",
		"",
	} {
		if err := identities.Set(value); err != nil {
			t.Fatalf("Set(%q): %v", value, err)
		}
	}
	allowed := allowedIdentitiesFromFlags(identities)
	want := map[string]bool{
		"codesign:2XBV69FNQQ:enpass-agent-mcp":    true,
		"codesign:2XBV69FNQQ:enpass-agent-bridge": true,
	}
	if !reflect.DeepEqual(allowed, want) {
		t.Fatalf("allowedIdentitiesFromFlags(%v) = %#v, want %#v", []string(identities), allowed, want)
	}
	// Both the MCP caller and bridge signing identities must survive the
	// PolicyVerifier allowlist and accept either verified caller.
	verifier := &broker.PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{501: true},
		AllowedIdentities: allowed,
		RequireSignature:  true,
		Signatures: broker.StaticSignatureChecker{Identities: map[int]string{
			101: "codesign:2XBV69FNQQ:enpass-agent-mcp",
			102: "codesign:2XBV69FNQQ:enpass-agent-bridge",
		}},
	}
	for pid, identity := range map[int]string{
		101: "codesign:2XBV69FNQQ:enpass-agent-mcp",
		102: "codesign:2XBV69FNQQ:enpass-agent-bridge",
	} {
		caller, err := verifier.Verify(context.Background(), broker.Peer{PID: pid, UID: 501})
		if err != nil || caller.Identity != identity || !caller.SignatureVerified {
			t.Fatalf("bridge/caller PID %d identity %q rejected/dropped: caller=%+v err=%v", pid, identity, caller, err)
		}
	}
}
