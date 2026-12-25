package syncbundle

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const (
	ExportRiskLow = "low_risk"
)

var (
	ErrExportPolicyInvalid     = errors.New("invalid sync export policy")
	ErrNotEligibleForOffline   = errors.New("item is not eligible for Mac-off sync bundle")
	ErrExportMasterOrFullVault = agentvault.ErrMasterOrFullVaultDenied
)

// ExportPolicyItem is one explicit Mac-side opt-in for an encrypted sync
// bundle. Only low-risk, individually rotatable command/API key items are
// eligible. Master password, derived/full-vault material, website-login and
// other categories are rejected fail-closed.
type ExportPolicyItem struct {
	UUID              string   `json:"uuid"`
	Title             string   `json:"title"`
	Field             string   `json:"field"`
	Env               string   `json:"env"`
	Kind              string   `json:"kind,omitempty"`
	RiskClass         string   `json:"risk_class"`
	MacOffAllowed     bool     `json:"mac_off_allowed"`
	SyncAllowed       *bool    `json:"sync_allowed,omitempty"`
	AllowedCommands   []string `json:"allowed_commands"`
	MaxTimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	MaxExpirySeconds  int      `json:"max_expiry_seconds"`
}

type compiledExportItem struct {
	item     ExportPolicyItem
	patterns []*regexp.Regexp
	timeout  time.Duration
}

// ExportPolicy is immutable and default-deny.
type ExportPolicy struct {
	items map[string]compiledExportItem
	order []string
}

var exportEnvPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func exportItemKey(uuid, field string) string { return uuid + "\x00" + field }

func isForbiddenVaultMaterial(value string) bool {
	lower := strings.ToLower(strings.TrimSpace(value))
	compact := strings.NewReplacer("_", "", "-", "", " ", "").Replace(lower)
	for _, forbidden := range []string{
		"masterpw", "masterpassword", "fullvault", "vaultdatabase", "vaultkey",
		"derivedkey", "dbkey", "keyfile", "sqlcipher", "vault.db", "vaultdb",
	} {
		if strings.Contains(compact, forbidden) {
			return true
		}
	}
	return lower == "vault" || lower == "master" || lower == "master_password" || lower == "masterpw"
}

func validateExportEnv(name string) error {
	if !exportEnvPattern.MatchString(name) {
		return fmt.Errorf("%w: invalid env %q", ErrExportPolicyInvalid, name)
	}
	upper := strings.ToUpper(strings.TrimSpace(name))
	if upper == "MASTERPW" || strings.HasPrefix(upper, "ENP_PIN") {
		return fmt.Errorf("%w: protected env %q", ErrExportPolicyInvalid, name)
	}
	return nil
}

// NewExportPolicy validates an explicit low-risk offline export allowlist.
func NewExportPolicy(items []ExportPolicyItem) (*ExportPolicy, error) {
	p := &ExportPolicy{items: make(map[string]compiledExportItem, len(items))}
	for _, item := range items {
		if item.UUID == "" || strings.TrimSpace(item.Title) == "" || item.Field == "" || item.Env == "" {
			return nil, fmt.Errorf("%w: uuid/title/field/env required", ErrExportPolicyInvalid)
		}
		item.Title = strings.TrimSpace(item.Title)
		item.Kind = strings.TrimSpace(item.Kind)
		if item.Kind == "" {
			item.Kind = agentvault.PolicyKindCommandSecret
		}
		if item.Kind != agentvault.PolicyKindCommandSecret {
			return nil, fmt.Errorf("%w: item %s kind %q is never eligible for Mac-off sync", ErrNotEligibleForOffline, item.UUID, item.Kind)
		}
		if item.Kind == agentvault.PolicyKindWebsiteLogin || strings.Contains(strings.ToLower(item.Title), "coleman") {
			return nil, fmt.Errorf("%w: website-login/Coleman-type item %s is never sync-eligible", ErrNotEligibleForOffline, item.UUID)
		}
		if item.RiskClass != ExportRiskLow {
			return nil, fmt.Errorf("%w: item %s requires risk_class=%q", ErrExportPolicyInvalid, item.UUID, ExportRiskLow)
		}
		if !item.MacOffAllowed {
			return nil, fmt.Errorf("%w: item %s requires mac_off_allowed=true", ErrNotEligibleForOffline, item.UUID)
		}
		if item.SyncAllowed != nil && !*item.SyncAllowed {
			return nil, fmt.Errorf("%w: item %s has sync_allowed=false", ErrNotEligibleForOffline, item.UUID)
		}
		if err := validateExportEnv(item.Env); err != nil {
			return nil, err
		}
		if isForbiddenVaultMaterial(item.UUID) || isForbiddenVaultMaterial(item.Field) || isForbiddenVaultMaterial(item.Title) || isForbiddenVaultMaterial(item.Env) {
			return nil, fmt.Errorf("%w: item %s looks like master/full-vault material", ErrExportMasterOrFullVault, item.UUID)
		}
		if len(item.AllowedCommands) == 0 {
			return nil, fmt.Errorf("%w: item %s allowed_commands required", ErrExportPolicyInvalid, item.UUID)
		}
		patterns := make([]*regexp.Regexp, 0, len(item.AllowedCommands))
		for _, pattern := range item.AllowedCommands {
			re, err := regexp.Compile("^(?:" + pattern + ")$")
			if err != nil {
				return nil, fmt.Errorf("%w: item %s invalid command pattern %q: %v", ErrExportPolicyInvalid, item.UUID, pattern, err)
			}
			patterns = append(patterns, re)
		}
		if item.MaxTimeoutSeconds < 0 {
			return nil, fmt.Errorf("%w: item %s negative timeout", ErrExportPolicyInvalid, item.UUID)
		}
		timeoutSeconds := item.MaxTimeoutSeconds
		if timeoutSeconds == 0 {
			timeoutSeconds = agentvault.DefaultTimeoutSeconds
		}
		item.MaxTimeoutSeconds = timeoutSeconds
		if item.MaxExpirySeconds <= 0 {
			return nil, fmt.Errorf("%w: item %s max_expiry_seconds must be positive", ErrExportPolicyInvalid, item.UUID)
		}
		key := exportItemKey(item.UUID, item.Field)
		if _, exists := p.items[key]; exists {
			return nil, fmt.Errorf("%w: duplicate item %s/%s", ErrExportPolicyInvalid, item.UUID, item.Field)
		}
		item.AllowedCommands = append([]string(nil), item.AllowedCommands...)
		p.items[key] = compiledExportItem{
			item:     item,
			patterns: patterns,
			timeout:  time.Duration(timeoutSeconds) * time.Second,
		}
		p.order = append(p.order, key)
	}
	return p, nil
}

// LoadExportPolicyFile reads {"items":[...]} from a Mac-side offline export
// policy file.
func LoadExportPolicyFile(path string) (*ExportPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []ExportPolicyItem `json:"items"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse export policy file: %w", err)
	}
	if len(doc.Items) == 0 {
		return nil, fmt.Errorf("%w: policy has no items", ErrExportPolicyInvalid)
	}
	return NewExportPolicy(doc.Items)
}

// Item returns the validated policy entry for an exact UUID/field pair.
func (p *ExportPolicy) Item(uuid, field string) (ExportPolicyItem, bool) {
	if p == nil {
		return ExportPolicyItem{}, false
	}
	compiled, ok := p.items[exportItemKey(uuid, field)]
	return compiled.item, ok
}

// CommandAllowed checks an exact argv[0] against the item's allowed command
// regex allowlist.
func (p *ExportPolicy) CommandAllowed(uuid, field, program string) bool {
	if p == nil {
		return false
	}
	compiled, ok := p.items[exportItemKey(uuid, field)]
	if !ok {
		return false
	}
	return compiled.commandAllowed(program)
}

func (c compiledExportItem) commandAllowed(program string) bool {
	for _, re := range c.patterns {
		if re.MatchString(program) {
			return true
		}
	}
	return false
}

// ValidateSeal enforces the eligibility allowlist and bundle lifetime limit
// before SealBundle encrypts any dummy value.
func (p *ExportPolicy) ValidateSeal(params SealParams) error {
	if p == nil {
		return fmt.Errorf("%w: export policy is required", ErrExportPolicyInvalid)
	}
	if len(params.Items) == 0 {
		return fmt.Errorf("%w: no items", ErrExportPolicyInvalid)
	}
	created := params.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	if params.ExpiresAt.IsZero() || !params.ExpiresAt.After(created) {
		return fmt.Errorf("%w: expiry must be after creation", ErrExportPolicyInvalid)
	}
	lifetime := params.ExpiresAt.Sub(created)
	for _, item := range params.Items {
		compiled, ok := p.items[exportItemKey(item.UUID, item.Field)]
		if !ok {
			return fmt.Errorf("%w: item %s/%s absent from export policy", ErrNotEligibleForOffline, item.UUID, item.Field)
		}
		if lifetime > time.Duration(compiled.item.MaxExpirySeconds)*time.Second {
			return fmt.Errorf("%w: bundle lifetime %s exceeds max_expiry_seconds %d for %s/%s", ErrExportPolicyInvalid, lifetime, compiled.item.MaxExpirySeconds, item.UUID, item.Field)
		}
		if isForbiddenVaultMaterial(item.Value) {
			return fmt.Errorf("%w: item %s/%s looks like master/full-vault material", ErrExportMasterOrFullVault, item.UUID, item.Field)
		}
	}
	return nil
}

// SealBundleWithPolicy validates the explicit export policy then seals the
// dummy-only per-item encrypted bundle.
func SealBundleWithPolicy(policy *ExportPolicy, params SealParams) (*Bundle, error) {
	if err := policy.ValidateSeal(params); err != nil {
		return nil, err
	}
	return SealBundle(params)
}

// ManifestItem is metadata-only manifest content; no secret values.
type ManifestItem struct {
	UUID              string   `json:"uuid"`
	Title             string   `json:"title"`
	Field             string   `json:"field"`
	Env               string   `json:"env"`
	AllowedCommands   []string `json:"allowed_commands"`
	MaxTimeoutSeconds int      `json:"timeout_seconds"`
}

// Manifest is the plaintext metadata-only sidecar for a sealed bundle.
type Manifest struct {
	Version                       int            `json:"version"`
	BundleID                      string         `json:"bundle_id"`
	CreatedAt                     int64          `json:"created_at"`
	ExpiresAt                     int64          `json:"expires_at"`
	IssuerPublicKeyFingerprint    string         `json:"issuer_public_key_fingerprint"`
	RecipientPublicKeyFingerprint string         `json:"recipient_public_key_fingerprint"`
	Items                         []ManifestItem `json:"items"`
}

func sha256Fingerprint(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// BuildManifest creates metadata-only bundle manifest from policy + bundle.
func BuildManifest(bundle *Bundle, issuerPublicKey []byte, policy *ExportPolicy) (*Manifest, error) {
	if bundle == nil || policy == nil {
		return nil, fmt.Errorf("%w: bundle and policy required", ErrExportPolicyInvalid)
	}
	manifest := &Manifest{
		Version:                       FormatVersion,
		BundleID:                      bundle.ID,
		CreatedAt:                     bundle.CreatedAt,
		ExpiresAt:                     bundle.ExpiresAt,
		IssuerPublicKeyFingerprint:    sha256Fingerprint(issuerPublicKey),
		RecipientPublicKeyFingerprint: sha256Fingerprint(bundle.RecipientPublicKey),
		Items:                         make([]ManifestItem, 0, len(bundle.Items)),
	}
	for _, sealed := range bundle.Items {
		item, ok := policy.Item(sealed.UUID, sealed.Field)
		if !ok {
			return nil, fmt.Errorf("%w: manifest item %s/%s not in export policy", ErrNotEligibleForOffline, sealed.UUID, sealed.Field)
		}
		manifest.Items = append(manifest.Items, ManifestItem{
			UUID:              item.UUID,
			Title:             item.Title,
			Field:             item.Field,
			Env:               item.Env,
			AllowedCommands:   append([]string(nil), item.AllowedCommands...),
			MaxTimeoutSeconds: item.MaxTimeoutSeconds,
		})
	}
	return manifest, nil
}

// WriteBundleAndManifest writes bundle + metadata manifest with 0600 perms.
func WriteBundleAndManifest(dir string, bundle *Bundle, manifest *Manifest) (string, string, error) {
	if bundle == nil || manifest == nil {
		return "", "", fmt.Errorf("%w: bundle and manifest required", ErrExportPolicyInvalid)
	}
	if !regexp.MustCompile(`^[A-Za-z0-9._-]+$`).MatchString(bundle.ID) {
		return "", "", fmt.Errorf("%w: unsafe bundle id", ErrExportPolicyInvalid)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", err
	}
	bundleData, err := json.Marshal(bundle)
	if err != nil {
		return "", "", err
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return "", "", err
	}
	bundlePath := dir + string(os.PathSeparator) + bundle.ID + ".avb"
	manifestPath := dir + string(os.PathSeparator) + bundle.ID + ".manifest.json"
	if err := os.WriteFile(bundlePath, bundleData, 0o600); err != nil {
		return "", "", err
	}
	if err := os.WriteFile(manifestPath, append(manifestData, '\n'), 0o600); err != nil {
		return "", "", err
	}
	if err := os.Chmod(bundlePath, 0o600); err != nil {
		return "", "", err
	}
	if err := os.Chmod(manifestPath, 0o600); err != nil {
		return "", "", err
	}
	return bundlePath, manifestPath, nil
}
