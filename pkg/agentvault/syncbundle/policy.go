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

	// EnableRealSyncEnv is the explicit real-item sync gate. Default unset/any
	// value other than "1" keeps the dummy-* value enforcement intact.
	EnableRealSyncEnv = "ENPASS_AGENT_ENABLE_REAL_SYNC"

	// PermanentSyncLifetime is the effective "permanent" Remote Vault bundle
	// lifetime (100 years). Rochak decided 30 Dec 2026 that synced Remote Vault
	// entries remain permanently available on Lightsail; signed revocation is
	// the off-switch. Approval is still required per use and expiry is not
	// used as the revocation mechanism.
	PermanentSyncLifetime = 100 * 365 * 24 * time.Hour

	// PermanentSyncMaxExpirySeconds is PermanentSyncLifetime in seconds
	// (3,153,600,000) for policy files/Raycast defaults.
	PermanentSyncMaxExpirySeconds = 100 * 365 * 24 * 60 * 60

	// RealSyncMaxLifetime is the hard upper bound for real-item bundles. It is
	// now effectively permanent (100 years), superseding the earlier 1h cap.
	RealSyncMaxLifetime = PermanentSyncLifetime
)

var (
	ErrExportPolicyInvalid     = errors.New("invalid sync export policy")
	ErrNotEligibleForOffline   = errors.New("item is not eligible for Mac-off sync bundle")
	ErrExportMasterOrFullVault = agentvault.ErrMasterOrFullVaultDenied
)

// ExportPolicyItem is one explicit Mac-side opt-in for an encrypted sync
// bundle. Command/API-key items and website-login items are eligible only when
// explicitly listed for sync. For website_login, sync_allowed defaults false
// and must be explicitly true (set by Rochak's per-item Raycast checkbox).
// Master password, derived/full-vault material and unknown kinds are rejected
// fail-closed.
type ExportPolicyItem struct {
	UUID                    string   `json:"uuid"`
	Title                   string   `json:"title"`
	Field                   string   `json:"field,omitempty"`
	Env                     string   `json:"env,omitempty"`
	Kind                    string   `json:"kind,omitempty"`
	RiskClass               string   `json:"risk_class"`
	MacOffAllowed           bool     `json:"mac_off_allowed"`
	MacAllowed              *bool    `json:"mac_allowed,omitempty"`
	SyncAllowed             *bool    `json:"sync_allowed,omitempty"`
	CommandExecutionAllowed *bool    `json:"command_execution_allowed,omitempty"`
	AllowedCommands         []string `json:"allowed_commands,omitempty"`
	MaxTimeoutSeconds       int      `json:"timeout_seconds,omitempty"`
	MaxExpirySeconds        int      `json:"max_expiry_seconds"`
	Origin                  string   `json:"origin,omitempty"`
	AllowedOrigins          []string `json:"allowed_origins,omitempty"`
	UsernameField           string   `json:"username_field,omitempty"`
	PasswordField           string   `json:"password_field,omitempty"`
	// RemoteVaultRevoked is written by Raycast (and the Lightsail apply
	// script) when the item is unticked/removed from Remote Vault. A revoked
	// item is never sync-eligible, even if stale sync flags remain.
	RemoteVaultRevoked bool `json:"remote_vault_revoked,omitempty"`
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
		if item.UUID == "" || strings.TrimSpace(item.Title) == "" {
			return nil, fmt.Errorf("%w: uuid/title required", ErrExportPolicyInvalid)
		}
		item.Title = strings.TrimSpace(item.Title)
		item.Kind = strings.TrimSpace(item.Kind)
		if item.Kind == "" {
			item.Kind = agentvault.PolicyKindAPIKey
		}
		if item.Kind != agentvault.PolicyKindAPIKey && item.Kind != agentvault.PolicyKindCommandSecret &&
			item.Kind != agentvault.PolicyKindWebsiteLogin {
			return nil, fmt.Errorf("%w: item %s kind %q is not supported for Mac-off sync", ErrNotEligibleForOffline, item.UUID, item.Kind)
		}
		if item.RemoteVaultRevoked {
			return nil, fmt.Errorf("%w: item %s is revoked from Remote Vault", ErrNotEligibleForOffline, item.UUID)
		}
		if item.RiskClass != ExportRiskLow {
			return nil, fmt.Errorf("%w: item %s requires risk_class=%q", ErrExportPolicyInvalid, item.UUID, ExportRiskLow)
		}
		if item.MaxExpirySeconds <= 0 {
			return nil, fmt.Errorf("%w: item %s max_expiry_seconds must be positive", ErrExportPolicyInvalid, item.UUID)
		}
		if item.MaxTimeoutSeconds < 0 {
			return nil, fmt.Errorf("%w: item %s negative timeout", ErrExportPolicyInvalid, item.UUID)
		}
		timeoutSeconds := item.MaxTimeoutSeconds
		if timeoutSeconds == 0 {
			timeoutSeconds = agentvault.DefaultTimeoutSeconds
		}
		item.MaxTimeoutSeconds = timeoutSeconds

		if item.Kind == agentvault.PolicyKindWebsiteLogin {
			if item.MacAllowed != nil && !*item.MacAllowed {
				return nil, fmt.Errorf("%w: website_login item %s requires mac_allowed=true before sync", ErrNotEligibleForOffline, item.UUID)
			}
			if item.CommandExecutionAllowed != nil && *item.CommandExecutionAllowed {
				return nil, fmt.Errorf("%w: website_login item %s must have command_execution_allowed=false", ErrExportPolicyInvalid, item.UUID)
			}
			// Per-item sync gate: default false, Rochak explicitly enables sync.
			if item.SyncAllowed == nil || !*item.SyncAllowed {
				return nil, fmt.Errorf("%w: website_login item %s requires explicit sync_allowed=true", ErrNotEligibleForOffline, item.UUID)
			}
			if strings.TrimSpace(item.Env) != "" {
				return nil, fmt.Errorf("%w: website_login item %s cannot set env", ErrExportPolicyInvalid, item.UUID)
			}
			if isForbiddenVaultMaterial(item.UUID) || isForbiddenVaultMaterial(item.Field) || isForbiddenVaultMaterial(item.Title) || isForbiddenVaultMaterial(item.Env) {
				return nil, fmt.Errorf("%w: item %s looks like master/full-vault material", ErrExportMasterOrFullVault, item.UUID)
			}
			usernameField := strings.TrimSpace(item.UsernameField)
			passwordField := strings.TrimSpace(item.PasswordField)
			if usernameField == "" || passwordField == "" || usernameField == passwordField {
				return nil, fmt.Errorf("%w: website_login item %s requires distinct username_field/password_field", ErrExportPolicyInvalid, item.UUID)
			}
			if strings.TrimSpace(item.Field) == "" {
				item.Field = passwordField
			}
			if item.Field != usernameField && item.Field != passwordField {
				return nil, fmt.Errorf("%w: website_login item %s field must be username_field or password_field", ErrExportPolicyInvalid, item.UUID)
			}
			rawOrigins := make([]string, 0, len(item.AllowedOrigins)+1)
			if strings.TrimSpace(item.Origin) != "" {
				rawOrigins = append(rawOrigins, item.Origin)
			}
			rawOrigins = append(rawOrigins, item.AllowedOrigins...)
			if len(rawOrigins) == 0 {
				return nil, fmt.Errorf("%w: website_login item %s requires origin/allowed_origins", ErrExportPolicyInvalid, item.UUID)
			}
			normalizedOrigins := make([]string, 0, len(rawOrigins))
			seenOrigins := make(map[string]bool, len(rawOrigins))
			for _, raw := range rawOrigins {
				origin, err := agentvault.NormalizeOrigin(raw)
				if err != nil {
					return nil, fmt.Errorf("%w: website_login item %s: %v", ErrExportPolicyInvalid, item.UUID, err)
				}
				if !seenOrigins[origin] {
					seenOrigins[origin] = true
					normalizedOrigins = append(normalizedOrigins, origin)
				}
			}
			item.AllowedOrigins = normalizedOrigins
			if strings.TrimSpace(item.Origin) == "" {
				item.Origin = normalizedOrigins[0]
			}
			item.UsernameField = usernameField
			item.PasswordField = passwordField
		} else {
			if item.Field == "" || item.Env == "" {
				return nil, fmt.Errorf("%w: item %s requires field and env", ErrExportPolicyInvalid, item.UUID)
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
		}

		patterns := make([]*regexp.Regexp, 0, len(item.AllowedCommands))
		for _, pattern := range item.AllowedCommands {
			re, err := regexp.Compile("^(?:" + pattern + ")$")
			if err != nil {
				return nil, fmt.Errorf("%w: item %s invalid command pattern %q: %v", ErrExportPolicyInvalid, item.UUID, pattern, err)
			}
			patterns = append(patterns, re)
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
// policy file. Items explicitly marked sync_allowed=false (or website-login
// items without sync_allowed=true) are skipped; at least one sync-eligible
// item is required. This lets the Raycast agent policy file hold both
// Mac-only and sync-enabled items.
func LoadExportPolicyFile(path string) (*ExportPolicy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse export policy file: %w", err)
	}
	if len(doc.Items) == 0 {
		return nil, fmt.Errorf("%w: policy has no items", ErrExportPolicyInvalid)
	}
	eligible := make([]ExportPolicyItem, 0, len(doc.Items))
	for _, raw := range doc.Items {
		var probe struct {
			Kind               string `json:"kind"`
			SyncAllowed        *bool  `json:"sync_allowed"`
			RemoteVaultRevoked bool   `json:"remote_vault_revoked"`
		}
		if err := json.Unmarshal(raw, &probe); err != nil {
			return nil, fmt.Errorf("parse export policy item: %w", err)
		}
		// sync_allowed defaults false per item; Raycast writes true only when
		// the second checkbox was explicitly ticked. Skip non-sync items so one
		// policy file can hold Mac-only/legacy command items plus sync-enabled
		// website_login items. Items marked remote_vault_revoked (unticked in
		// Raycast / applied on Lightsail) are skipped the same way.
		if probe.RemoteVaultRevoked || probe.SyncAllowed == nil || !*probe.SyncAllowed {
			continue
		}
		var item ExportPolicyItem
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, fmt.Errorf("parse export policy item: %w", err)
		}
		eligible = append(eligible, item)
	}
	if len(eligible) == 0 {
		return nil, fmt.Errorf("%w: policy has no sync-eligible items", ErrExportPolicyInvalid)
	}
	return NewExportPolicy(eligible)
}

// lookup resolves an exact UUID/field policy entry. A website_login entry
// written by Raycast carries username_field/password_field metadata on one
// entry, so both field names for that UUID resolve to it.
func (p *ExportPolicy) lookup(uuid, field string) (compiledExportItem, bool) {
	if p == nil {
		return compiledExportItem{}, false
	}
	if compiled, ok := p.items[exportItemKey(uuid, field)]; ok {
		return compiled, true
	}
	for _, key := range p.order {
		compiled := p.items[key]
		if compiled.item.UUID != uuid || compiled.item.Kind != agentvault.PolicyKindWebsiteLogin {
			continue
		}
		if field == compiled.item.UsernameField || field == compiled.item.PasswordField {
			return compiled, true
		}
	}
	return compiledExportItem{}, false
}

// Item returns the validated policy entry for an exact UUID/field pair (or a
// website_login entry matching its username_field/password_field).
func (p *ExportPolicy) Item(uuid, field string) (ExportPolicyItem, bool) {
	compiled, ok := p.lookup(uuid, field)
	if !ok {
		return ExportPolicyItem{}, false
	}
	item := compiled.item
	item.Field = field
	return item, true
}

// WebsiteLoginItem returns the first website_login policy entry for UUID.
func (p *ExportPolicy) WebsiteLoginItem(uuid string) (ExportPolicyItem, bool) {
	if p == nil {
		return ExportPolicyItem{}, false
	}
	for _, key := range p.order {
		compiled := p.items[key]
		if compiled.item.UUID == uuid && compiled.item.Kind == agentvault.PolicyKindWebsiteLogin {
			return compiled.item, true
		}
	}
	return ExportPolicyItem{}, false
}

// CommandAllowed checks an exact argv[0] against the item's allowed command
// regex allowlist. Only api_key items are command-executable; website_login
// items are fill+submit only and legacy command_secret items are never
// executed under the api_key gate.
func (p *ExportPolicy) CommandAllowed(uuid, field, program string) bool {
	if p == nil {
		return false
	}
	compiled, ok := p.items[exportItemKey(uuid, field)]
	if !ok || compiled.item.Kind != agentvault.PolicyKindAPIKey {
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

// ValidateSeal enforces the eligibility allowlist and per-item policy
// max_expiry_seconds before SealBundle encrypts any value.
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
		compiled, ok := p.lookup(item.UUID, item.Field)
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

// RealSyncEnabled reports whether the explicit real-sync environment gate is
// set to exactly "1". Any unset/other value leaves the dummy-* gate active.
func RealSyncEnabled() bool {
	return strings.TrimSpace(lookupEnvValue(os.Environ(), EnableRealSyncEnv)) == "1"
}

func lookupEnvValue(environ []string, name string) string {
	prefix := name + "="
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			return kv[len(prefix):]
		}
	}
	return ""
}

// ValidateRealSeal enforces the additional real-item gates: every sealed item
// must be an explicitly approved website_login or api_key item with
// sync_allowed=true and mac_off_allowed=true, low-risk class, lifetime within
// RealSyncMaxLifetime (permanent/100y unless a stricter policy overrides), and
// a non-empty value. Master/full-vault names were already rejected by
// ValidateSeal. Revocation, not expiry, is the off-switch for permanent items.
func (p *ExportPolicy) ValidateRealSeal(params SealParams) error {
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
	if params.ExpiresAt.Sub(created) > RealSyncMaxLifetime {
		return fmt.Errorf("%w: real sync bundle lifetime must be <= %s", ErrExportPolicyInvalid, RealSyncMaxLifetime)
	}
	for _, item := range params.Items {
		compiled, ok := p.lookup(item.UUID, item.Field)
		if !ok {
			return fmt.Errorf("%w: item %s/%s absent from export policy", ErrNotEligibleForOffline, item.UUID, item.Field)
		}
		policyItem := compiled.item
		switch policyItem.Kind {
		case agentvault.PolicyKindWebsiteLogin:
			if policyItem.SyncAllowed == nil || !*policyItem.SyncAllowed {
				return fmt.Errorf("%w: real sync item %s/%s requires sync_allowed=true", ErrNotEligibleForOffline, item.UUID, item.Field)
			}
			if !policyItem.MacOffAllowed {
				return fmt.Errorf("%w: real sync item %s/%s requires mac_off_allowed=true", ErrNotEligibleForOffline, item.UUID, item.Field)
			}
			if policyItem.CommandExecutionAllowed != nil && *policyItem.CommandExecutionAllowed {
				return fmt.Errorf("%w: real sync item %s/%s has command_execution_allowed=true", ErrExportPolicyInvalid, item.UUID, item.Field)
			}
		case agentvault.PolicyKindAPIKey:
			if policyItem.SyncAllowed == nil || !*policyItem.SyncAllowed {
				return fmt.Errorf("%w: real sync item %s/%s requires sync_allowed=true", ErrNotEligibleForOffline, item.UUID, item.Field)
			}
			if !policyItem.MacOffAllowed {
				return fmt.Errorf("%w: real sync item %s/%s requires mac_off_allowed=true", ErrNotEligibleForOffline, item.UUID, item.Field)
			}
			if policyItem.CommandExecutionAllowed != nil && !*policyItem.CommandExecutionAllowed {
				return fmt.Errorf("%w: api_key command item %s/%s has command_execution_allowed=false", ErrNotEligibleForOffline, item.UUID, item.Field)
			}
			if strings.TrimSpace(policyItem.Env) == "" || len(policyItem.AllowedCommands) == 0 {
				return fmt.Errorf("%w: api_key item %s/%s requires env and allowed_commands", ErrExportPolicyInvalid, item.UUID, item.Field)
			}
		default:
			return fmt.Errorf("%w: real sync allows only api_key command items or website_login fill+submit items, got kind %q for %s/%s", ErrNotEligibleForOffline, policyItem.Kind, item.UUID, item.Field)
		}
		if policyItem.RiskClass != ExportRiskLow {
			return fmt.Errorf("%w: real sync item %s/%s requires risk_class=%q", ErrExportPolicyInvalid, item.UUID, item.Field, ExportRiskLow)
		}
		if strings.TrimSpace(item.Value) == "" {
			return fmt.Errorf("%w: real sync item %s/%s has an empty value", ErrInvalidItem, item.UUID, item.Field)
		}
	}
	return nil
}

// SealBundleWithPolicy validates the explicit export policy then seals the
// per-item encrypted bundle. By default only dummy-* values are accepted.
// Setting ENPASS_AGENT_ENABLE_REAL_SYNC=1 switches to the explicitly gated
// real-item path, which additionally requires sync_allowed=true and
// mac_off_allowed=true and allows permanent (100y) bundles; revocation remains
// the off-switch.
func SealBundleWithPolicy(policy *ExportPolicy, params SealParams) (*Bundle, error) {
	if err := policy.ValidateSeal(params); err != nil {
		return nil, err
	}
	realMode := RealSyncEnabled()
	if realMode {
		if err := policy.ValidateRealSeal(params); err != nil {
			return nil, err
		}
	}
	bundle, err := sealBundle(params, realMode)
	if err != nil {
		return nil, err
	}
	if params.Auditor != nil {
		itemsMeta := make([]map[string]any, 0, len(bundle.Items))
		for _, sealed := range bundle.Items {
			itemsMeta = append(itemsMeta, map[string]any{"uuid": sealed.UUID, "field": sealed.Field})
		}
		_ = params.Auditor.Append(map[string]any{
			"event":          "sync_bundle_seal",
			"bundle_id":      bundle.ID,
			"real_mode":      realMode,
			"item_count":     len(bundle.Items),
			"expires_at":     bundle.ExpiresAt,
			"recipient_fp":   sha256Fingerprint(bundle.RecipientPublicKey),
			"items_metadata": itemsMeta,
		})
	}
	return bundle, nil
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
