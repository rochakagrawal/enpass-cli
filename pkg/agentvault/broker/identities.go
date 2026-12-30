package broker

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

var pinnedCallerIdentityPattern = regexp.MustCompile(`^codesign:([A-Z0-9]{10}):(enpass-agent-mcp|enpass-agent-bridge)$`)

// IsPinnedMCPIdentity reports whether identity is the signed enpass-agent-mcp
// caller identity (the only credential-request entry point for Muse/OpenCode).
func IsPinnedMCPIdentity(identity string) bool {
	m := pinnedCallerIdentityPattern.FindStringSubmatch(strings.TrimSpace(identity))
	return len(m) == 3 && m[2] == "enpass-agent-mcp"
}

// IsPinnedBridgeIdentity reports whether identity is the signed local browser
// bridge identity.
func IsPinnedBridgeIdentity(identity string) bool {
	m := pinnedCallerIdentityPattern.FindStringSubmatch(strings.TrimSpace(identity))
	return len(m) == 3 && m[2] == "enpass-agent-bridge"
}

// ValidateCallerIdentityAllowlist enforces that normal broker mode only pins
// the signed enpass-agent-mcp and enpass-agent-bridge identities from one
// Developer ID team. Any other identity is rejected at startup.
func ValidateCallerIdentityAllowlist(identities []string) error {
	if len(identities) == 0 {
		return fmt.Errorf("%w: no caller identities configured", agentvault.ErrAgentNotAllowed)
	}
	team := ""
	haveMCP := false
	for _, raw := range identities {
		identity := strings.TrimSpace(raw)
		if identity == "" {
			continue
		}
		m := pinnedCallerIdentityPattern.FindStringSubmatch(identity)
		if len(m) != 3 {
			return fmt.Errorf("%w: caller identity %q is not codesign:<TEAMID>:enpass-agent-mcp or enpass-agent-bridge", agentvault.ErrAgentNotAllowed, identity)
		}
		if team == "" {
			team = m[1]
		} else if m[1] != team {
			return fmt.Errorf("%w: caller identity %q team %s differs from %s", agentvault.ErrAgentNotAllowed, identity, m[1], team)
		}
		if m[2] == "enpass-agent-mcp" {
			haveMCP = true
		}
	}
	if !haveMCP {
		return fmt.Errorf("%w: enpass-agent-mcp identity is required so Muse/OpenCode have the single MCP entry point", agentvault.ErrAgentNotAllowed)
	}
	return nil
}

// ResolveCredentialAgent enforces the Rochak 30 Dec caller restriction: the
// verified caller must be the signed enpass-agent-mcp shim (which supplies the
// configured Muse or OpenCode agent name) or a test/allowlisted identity that
// is itself exactly Muse/OpenCode. Any other identity or agent name fails
// closed in approval/audit.
func ResolveCredentialAgent(caller Caller, claimed string) (string, error) {
	claimedAgent, claimErr := agentvault.NormalizeAgent(claimed)
	callerIdentity := strings.TrimSpace(caller.Identity)
	if direct, err := agentvault.NormalizeAgent(callerIdentity); err == nil && direct == callerIdentity {
		return direct, nil
	}
	if !IsPinnedMCPIdentity(callerIdentity) {
		return "", fmt.Errorf("%w: caller %q is not the signed enpass-agent-mcp entry point", agentvault.ErrAgentNotAllowed, callerIdentity)
	}
	if claimErr != nil {
		return "", claimErr
	}
	return claimedAgent, nil
}
