package agentvault

import (
	"errors"
	"fmt"
	"strings"
)

// Only Muse and OpenCode may request agent-vault credentials on any platform
// (Mac, Windows in future, or Lightsail). The MCP shim is the single entry
// point both use; the broker/runner still validate the canonical agent name in
// approvals and audit records.
const (
	AgentMuse     = "Muse"
	AgentOpenCode = "OpenCode"
)

// ErrAgentNotAllowed is returned for a well-formed but unauthorized agent
// name. Missing/unknown labels continue to return ErrAgentRequired.
var ErrAgentNotAllowed = errors.New("agent not allowed: only Muse and OpenCode may request credentials")

// NormalizeAgent validates raw and returns the canonical "Muse" or "OpenCode"
// label. Case is normalized for convenience; no other name/suffix is accepted.
func NormalizeAgent(raw string) (string, error) {
	agent := strings.TrimSpace(raw)
	if agent == "" || strings.EqualFold(agent, "unknown") ||
		strings.EqualFold(agent, "(unknown agent)") || strings.EqualFold(agent, "(unknown)") {
		return "", ErrAgentRequired
	}
	switch strings.ToLower(agent) {
	case "muse":
		return AgentMuse, nil
	case "opencode":
		return AgentOpenCode, nil
	default:
		return "", fmt.Errorf("%w: %q", ErrAgentNotAllowed, agent)
	}
}

// IsAllowedAgent reports whether raw normalizes to Muse or OpenCode.
func IsAllowedAgent(raw string) bool {
	_, err := NormalizeAgent(raw)
	return err == nil
}
