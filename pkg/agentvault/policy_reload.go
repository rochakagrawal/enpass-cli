package agentvault

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
)

// ErrPolicyReload wraps a failed live policy reload. Callers fail closed on
// it (no stale ticked item is used); the in-memory policy is left untouched.
var ErrPolicyReload = errors.New("policy reload failed")

// BindPolicyFile attaches a policy JSON file (the Raycast-written
// ~/.agent-vault-policy.json on the Mac) to this AgentVault and loads it.
// After binding, every list/run/website-login operation re-reads the file
// (hash-compared) so a Raycast tick/untick is visible on the next request
// without restarting the broker. An empty items list is a valid policy.
func (v *AgentVault) BindPolicyFile(path string) error {
	if v == nil {
		return errors.New("agent vault is nil")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("%w: read %s: %v", ErrPolicyReload, path, err)
	}
	items, err := ParsePolicyBytes(data, true)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyReload, err)
	}
	policy, err := NewPolicy(items)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrPolicyReload, err)
	}
	sum := sha256.Sum256(data)
	v.policyMu.Lock()
	v.policyPath = path
	v.policyHash = hex.EncodeToString(sum[:])
	v.policy = policy
	v.policyMu.Unlock()
	return nil
}

// PolicyPath returns the bound live policy file path, or "" when the policy
// is fixed at construction (dummy/in-process mode).
func (v *AgentVault) PolicyPath() string {
	if v == nil {
		return ""
	}
	v.policyMu.RLock()
	defer v.policyMu.RUnlock()
	return v.policyPath
}

// RefreshPolicy re-reads the bound policy file if its content changed since
// the last successful load. It is a no-op when no file is bound. On any
// read/parse/compile error it returns ErrPolicyReload and keeps the previous
// policy in memory; callers must fail closed rather than use that stale
// policy (an untick that left an unreadable file must not keep an item live).
func (v *AgentVault) RefreshPolicy() error {
	if v == nil {
		return nil
	}
	v.policyMu.Lock()
	defer v.policyMu.Unlock()
	path := v.policyPath
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		wrapped := fmt.Errorf("%w: read %s: %v", ErrPolicyReload, path, err)
		v.recordPolicyReloadAudit("policy_reload_failed", wrapped)
		return wrapped
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	if hash == v.policyHash {
		return nil
	}
	items, err := ParsePolicyBytes(data, true)
	if err != nil {
		wrapped := fmt.Errorf("%w: %v", ErrPolicyReload, err)
		v.recordPolicyReloadAudit("policy_reload_failed", wrapped)
		return wrapped
	}
	policy, err := NewPolicy(items)
	if err != nil {
		wrapped := fmt.Errorf("%w: %v", ErrPolicyReload, err)
		v.recordPolicyReloadAudit("policy_reload_failed", wrapped)
		return wrapped
	}
	v.policy = policy
	v.policyHash = hash
	// Metadata only: item count, never titles/origins/values.
	if v.auditor != nil {
		_ = v.auditor.Append(map[string]any{
			"event": "policy_reloaded", "source": "policy_file", "count": len(items),
		})
	}
	return nil
}

func (v *AgentVault) recordPolicyReloadAudit(event string, err error) {
	if v.auditor == nil {
		return
	}
	entry := map[string]any{"event": event, "source": "policy_file"}
	if err != nil {
		entry["error"] = err.Error()
	}
	_ = v.auditor.Append(entry)
}

func (v *AgentVault) currentPolicy() *Policy {
	v.policyMu.RLock()
	defer v.policyMu.RUnlock()
	return v.policy
}

// ListOptedItemsWithRefresh reloads the bound policy file first, then lists.
// A failed reload is returned as an error (fail closed) instead of listing
// the stale pre-reload items.
func (v *AgentVault) ListOptedItemsWithRefresh() ([]ItemSummary, error) {
	if err := v.RefreshPolicy(); err != nil {
		return nil, err
	}
	return v.currentPolicy().List(), nil
}
