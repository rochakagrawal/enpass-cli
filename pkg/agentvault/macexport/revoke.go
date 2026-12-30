// Revocation generation for Remote Vault removal. This path is metadata-only:
// it holds no vault reader, reads no secret field, needs no Touch ID vault
// unlock and no recipient key. It signs the next revocation revision (N+1)
// with the Mac issuer Ed25519 key so the Lightsail runner/apply script can
// advance revocation-state and reject the permanent bundle forever after.
package macexport

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

// RevokeConfig configures RevokeSelected. ExistingRevocationsPath, when set,
// is loaded and signature-verified before building revision N+1; when empty,
// RevocationsOutPath (if it already exists), then <OutDir>/<BundleID>.revocations.json,
// then a sole *.revocations.json in OutDir are tried in that order.
type RevokeConfig struct {
	UUID                    string
	BundleID                string // optional; empty revokes the UUID in every bundle
	Field                   string // optional; empty revokes every field of the UUID
	Reason                  string
	IssuerPrivateKey        ed25519.PrivateKey
	OutDir                  string
	ExistingRevocationsPath string
	RevocationsOutPath      string
	Now                     time.Time
	Auditor                 *agentvault.Auditor
}

// RevokeResult is the metadata-only receipt for a created revocation list.
type RevokeResult struct {
	UUID             string   `json:"uuid"`
	BundleID         string   `json:"bundle_id,omitempty"`
	Field            string   `json:"field,omitempty"`
	Reason           string   `json:"reason"`
	PreviousRevision int64    `json:"previous_revision"`
	Revision         int64    `json:"revision"`
	RevokedAt        int64    `json:"revoked_at"`
	RevokedUUIDs     []string `json:"revoked_uuids"`
	RevocationsPath  string   `json:"revocations_path"`
}

var ErrRevokeInvalid = errors.New("invalid Remote Vault revocation request")

func revokeOutPath(cfg RevokeConfig) (string, error) {
	if path := strings.TrimSpace(cfg.RevocationsOutPath); path != "" {
		return path, nil
	}
	if dir := strings.TrimSpace(cfg.OutDir); dir != "" {
		name := strings.TrimSpace(cfg.BundleID)
		if name == "" {
			name = strings.TrimSpace(cfg.UUID)
		}
		if name == "" || strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
			return "", fmt.Errorf("%w: unsafe revocation output name", ErrRevokeInvalid)
		}
		return filepath.Join(dir, name+".revocations.json"), nil
	}
	return "", fmt.Errorf("%w: output directory or revocations-out path required", ErrRevokeInvalid)
}

// findExistingRevocations locates the prior signed list to build N+1 on. It
// returns "" when no prior list exists (first revocation becomes revision 1).
func findExistingRevocations(cfg RevokeConfig, outPath string) (string, error) {
	if path := strings.TrimSpace(cfg.ExistingRevocationsPath); path != "" {
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("%w: existing revocations %s: %v", ErrRevokeInvalid, path, err)
		}
		return path, nil
	}
	candidates := []string{outPath}
	if dir := strings.TrimSpace(cfg.OutDir); dir != "" && strings.TrimSpace(cfg.BundleID) != "" {
		candidates = append(candidates, filepath.Join(dir, strings.TrimSpace(cfg.BundleID)+".revocations.json"))
	}
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			return candidate, nil
		}
	}
	if dir := strings.TrimSpace(cfg.OutDir); dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil && !os.IsNotExist(err) {
			return "", err
		}
		var matches []string
		for _, entry := range entries {
			if !entry.IsDir() && strings.HasSuffix(entry.Name(), ".revocations.json") {
				matches = append(matches, filepath.Join(dir, entry.Name()))
			}
		}
		sort.Strings(matches)
		if len(matches) == 1 {
			return matches[0], nil
		}
	}
	return "", nil
}

// RevokeSelected creates and signs revocation revision N+1 for one item
// (UUID, optionally scoped to a bundle and/or field), preserving all prior
// entries. No secret is read: this function has no vault reader at all. A
// prior list that fails issuer-signature verification fails closed and is
// left untouched.
func RevokeSelected(cfg RevokeConfig) (RevokeResult, error) {
	var result RevokeResult
	uuid := strings.TrimSpace(cfg.UUID)
	if uuid == "" {
		return result, fmt.Errorf("%w: uuid required", ErrRevokeInvalid)
	}
	if len(cfg.IssuerPrivateKey) != ed25519.PrivateKeySize {
		return result, errors.New("issuer ed25519 private key is required")
	}
	outPath, err := revokeOutPath(cfg)
	if err != nil {
		return result, err
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	issuerPub := cfg.IssuerPrivateKey.Public().(ed25519.PublicKey)
	var existing *syncbundle.RevocationList
	if existingPath, err := findExistingRevocations(cfg, outPath); err != nil {
		return result, err
	} else if existingPath != "" {
		existing, err = syncbundle.LoadSignedRevocationFile(existingPath, issuerPub)
		if err != nil {
			return result, fmt.Errorf("existing revocations %s rejected (refusing to overwrite): %w", existingPath, err)
		}
	}
	reason := strings.TrimSpace(cfg.Reason)
	if reason == "" {
		reason = "removed from Remote Vault in Raycast"
	}
	next := syncbundle.BuildRevocationList(existing, syncbundle.Revocation{
		BundleID:  strings.TrimSpace(cfg.BundleID),
		ItemUUID:  uuid,
		Field:     strings.TrimSpace(cfg.Field),
		Reason:    reason,
		RevokedAt: now.Unix(),
	}, now)
	if err := syncbundle.SignRevocationList(cfg.IssuerPrivateKey, next); err != nil {
		return result, err
	}
	if dir := filepath.Dir(outPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return result, err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return result, err
		}
	}
	if err := syncbundle.SaveRevocationFile(outPath, next); err != nil {
		return result, err
	}
	if err := os.Chmod(outPath, 0o600); err != nil {
		return result, err
	}
	var prevRevision int64
	if existing != nil {
		prevRevision = existing.Revision
	}
	result = RevokeResult{
		UUID:             uuid,
		BundleID:         strings.TrimSpace(cfg.BundleID),
		Field:            strings.TrimSpace(cfg.Field),
		Reason:           reason,
		PreviousRevision: prevRevision,
		Revision:         next.Revision,
		RevokedAt:        now.Unix(),
		RevokedUUIDs:     next.RevokedUUIDs(),
		RevocationsPath:  outPath,
	}
	if cfg.Auditor != nil {
		_ = cfg.Auditor.Append(map[string]any{
			"event":             "mac_sync_revoke",
			"uuid":              uuid,
			"bundle_id":         result.BundleID,
			"field":             result.Field,
			"reason":            reason,
			"previous_revision": prevRevision,
			"revision":          next.Revision,
			"revoked_uuids":     result.RevokedUUIDs,
			"revocations_path":  outPath,
		})
	}
	return result, nil
}
