// Package macexport implements the explicit Mac-side real-sync export path for
// approved website_login/api_key items. It reads only the selected fields from
// the caller-provided vault reader after the explicit env gate and Touch ID
// unlock (done by the command), seals an encrypted bundle with the real sync
// gate (permanent/100y by default; revocation is the off-switch), writes 0600
// artifact files and metadata-only audit, and never logs/returns secret values.
package macexport

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

var (
	ErrNotSelected  = errors.New("website-login item is not selected for real Mac-off export")
	ErrReaderNeeded = errors.New("vault field reader required")
)

type SecretReader interface {
	GetField(ctx context.Context, uuid, field string) (string, error)
}

type Config struct {
	Policy             *syncbundle.ExportPolicy
	UUID               string
	Field              string
	Reader             SecretReader
	RecipientPublicKey *ecdh.PublicKey
	IssuerPrivateKey   ed25519.PrivateKey
	OutDir             string
	BundleID           string
	Now                time.Time
	ExpiresIn          time.Duration
	Auditor            *agentvault.Auditor
}

type Result struct {
	BundleID         string   `json:"bundle_id"`
	UUID             string   `json:"uuid"`
	Title            string   `json:"title"`
	Origin           string   `json:"origin"`
	Field            string   `json:"field,omitempty"`
	Fields           []string `json:"fields"`
	ExpiresAt        int64    `json:"expires_at"`
	BundlePath       string   `json:"bundle_path"`
	ManifestPath     string   `json:"manifest_path"`
	RevocationsPath  string   `json:"revocations_path"`
	ExpiresInSeconds int      `json:"expires_in_seconds"`
	ManifestVersion  int      `json:"manifest_version"`
}

// ValidateSelection checks the explicit real-sync env gate and item policy
// before any Touch ID/vault access happens.
func ValidateSelection(policy *syncbundle.ExportPolicy, uuid string) (syncbundle.ExportPolicyItem, error) {
	if !syncbundle.RealSyncEnabled() {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: set %s=1 for explicit real website-login sync", syncbundle.ErrNotEligibleForOffline, syncbundle.EnableRealSyncEnv)
	}
	if policy == nil || strings.TrimSpace(uuid) == "" {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: policy and uuid required", ErrNotSelected)
	}
	item, ok := policy.WebsiteLoginItem(strings.TrimSpace(uuid))
	if !ok || item.Kind != agentvault.PolicyKindWebsiteLogin {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: uuid %s is not a website_login item in policy", ErrNotSelected, uuid)
	}
	if item.SyncAllowed == nil || !*item.SyncAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s sync_allowed must be true", ErrNotSelected, uuid)
	}
	if !item.MacOffAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s mac_off_allowed must be true", ErrNotSelected, uuid)
	}
	if item.MacAllowed != nil && !*item.MacAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s mac_allowed must be true", ErrNotSelected, uuid)
	}
	if item.CommandExecutionAllowed != nil && *item.CommandExecutionAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s command_execution_allowed must be false", ErrNotSelected, uuid)
	}
	if item.UsernameField == "" || item.PasswordField == "" || item.UsernameField == item.PasswordField {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s missing login field metadata", ErrNotSelected, uuid)
	}
	if len(item.AllowedOrigins) == 0 {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s missing allowed origin", ErrNotSelected, uuid)
	}
	return item, nil
}

func resolveExpiresIn(expiresIn time.Duration) (time.Duration, error) {
	if expiresIn < 0 {
		return 0, fmt.Errorf("%w: expiry must not be negative", syncbundle.ErrExportPolicyInvalid)
	}
	if expiresIn == 0 {
		expiresIn = syncbundle.PermanentSyncLifetime
	}
	if expiresIn > syncbundle.RealSyncMaxLifetime {
		return 0, fmt.Errorf("%w: expiry %s exceeds real sync max %s", syncbundle.ErrExportPolicyInvalid, expiresIn, syncbundle.RealSyncMaxLifetime)
	}
	return expiresIn, nil
}

func randomBundleID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return "website-login-" + hex.EncodeToString(raw), nil
}

// ExportSelected seals one explicitly selected website_login item (username +
// password fields) into an encrypted real-sync bundle (permanent/100y by
// default; 0 means permanent), manifest, signed revocation revision 1, and
// metadata-only audit receipt.
func ExportSelected(ctx context.Context, cfg Config) (Result, error) {
	var result Result
	if ctx == nil {
		ctx = context.Background()
	}
	item, err := ValidateSelection(cfg.Policy, cfg.UUID)
	if err != nil {
		return result, err
	}
	if cfg.Reader == nil {
		return result, ErrReaderNeeded
	}
	if cfg.RecipientPublicKey == nil {
		return result, errors.New("recipient public key is required")
	}
	if len(cfg.IssuerPrivateKey) != ed25519.PrivateKeySize {
		return result, errors.New("issuer ed25519 private key is required")
	}
	if strings.TrimSpace(cfg.OutDir) == "" {
		return result, errors.New("output directory is required")
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	expiresIn, err := resolveExpiresIn(cfg.ExpiresIn)
	if err != nil {
		return result, err
	}
	bundleID := strings.TrimSpace(cfg.BundleID)
	if bundleID == "" {
		bundleID, err = randomBundleID()
		if err != nil {
			return result, err
		}
	}

	username, err := cfg.Reader.GetField(ctx, item.UUID, item.UsernameField)
	if err != nil {
		return result, fmt.Errorf("read selected username field: %w", err)
	}
	password, err := cfg.Reader.GetField(ctx, item.UUID, item.PasswordField)
	if err != nil {
		return result, fmt.Errorf("read selected password field: %w", err)
	}
	if strings.TrimSpace(username) == "" || strings.TrimSpace(password) == "" {
		return result, errors.New("selected login fields are empty")
	}
	params := syncbundle.SealParams{
		ID: bundleID,
		Items: []syncbundle.PlainItem{
			{UUID: item.UUID, Field: item.UsernameField, Value: username},
			{UUID: item.UUID, Field: item.PasswordField, Value: password},
		},
		RecipientPublicKey: cfg.RecipientPublicKey,
		IssuerPrivateKey:   cfg.IssuerPrivateKey,
		CreatedAt:          now,
		ExpiresAt:          now.Add(expiresIn),
		Auditor:            cfg.Auditor,
	}
	// Clear local plaintext variables after sealing regardless of outcome.
	defer func() {
		username = ""
		password = ""
		for i := range params.Items {
			params.Items[i].Value = ""
		}
	}()
	policy := cfg.Policy
	bundle, err := syncbundle.SealBundleWithPolicy(policy, params)
	if err != nil {
		return result, err
	}
	issuerPub := cfg.IssuerPrivateKey.Public().(ed25519.PublicKey)
	manifest, err := syncbundle.BuildManifest(bundle, issuerPub, policy)
	if err != nil {
		return result, err
	}
	if err := os.MkdirAll(cfg.OutDir, 0o700); err != nil {
		return result, err
	}
	if err := os.Chmod(cfg.OutDir, 0o700); err != nil {
		return result, err
	}
	bundlePath, manifestPath, err := syncbundle.WriteBundleAndManifest(cfg.OutDir, bundle, manifest)
	if err != nil {
		return result, err
	}
	revocations := &syncbundle.RevocationList{
		Version:  syncbundle.RevocationListVersion,
		Revision: 1,
		IssuedAt: now.Unix(),
	}
	if err := syncbundle.SignRevocationList(cfg.IssuerPrivateKey, revocations); err != nil {
		return result, err
	}
	revocationsPath := filepath.Join(cfg.OutDir, bundle.ID+".revocations.json")
	if err := syncbundle.SaveRevocationFile(revocationsPath, revocations); err != nil {
		return result, err
	}
	if err := os.Chmod(revocationsPath, 0o600); err != nil {
		return result, err
	}
	result = Result{
		BundleID:         bundle.ID,
		UUID:             item.UUID,
		Title:            item.Title,
		Origin:           item.Origin,
		Fields:           []string{item.UsernameField, item.PasswordField},
		ExpiresAt:        bundle.ExpiresAt,
		BundlePath:       bundlePath,
		ManifestPath:     manifestPath,
		RevocationsPath:  revocationsPath,
		ExpiresInSeconds: int(expiresIn.Seconds()),
		ManifestVersion:  manifest.Version,
	}
	if cfg.Auditor != nil {
		_ = cfg.Auditor.Append(map[string]any{
			"event":         "mac_sync_export",
			"real_mode":     true,
			"bundle_id":     bundle.ID,
			"uuid":          item.UUID,
			"origin":        item.Origin,
			"fields":        result.Fields,
			"expires_at":    bundle.ExpiresAt,
			"manifest_path": manifestPath,
		})
	}
	return result, nil
}

// ValidateAPIKeySelection checks the explicit real-sync gate for a synced
// command/API-key item (kind api_key only; website_login items stay fill+submit
// only and are never exported for command execution).
func ValidateAPIKeySelection(policy *syncbundle.ExportPolicy, uuid, field string) (syncbundle.ExportPolicyItem, error) {
	if !syncbundle.RealSyncEnabled() {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: set %s=1 for explicit real API-key sync", syncbundle.ErrNotEligibleForOffline, syncbundle.EnableRealSyncEnv)
	}
	if policy == nil || strings.TrimSpace(uuid) == "" || strings.TrimSpace(field) == "" {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: policy, uuid and field required", ErrNotSelected)
	}
	item, ok := policy.Item(strings.TrimSpace(uuid), strings.TrimSpace(field))
	if !ok || item.Kind != agentvault.PolicyKindAPIKey {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: %s/%s is not an api_key item in policy", ErrNotSelected, uuid, field)
	}
	if item.SyncAllowed == nil || !*item.SyncAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s sync_allowed must be true", ErrNotSelected, uuid)
	}
	if !item.MacOffAllowed {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s mac_off_allowed must be true", ErrNotSelected, uuid)
	}
	if item.RiskClass != syncbundle.ExportRiskLow {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s requires low_risk", ErrNotSelected, uuid)
	}
	if strings.TrimSpace(item.Env) == "" || len(item.AllowedCommands) == 0 {
		return syncbundle.ExportPolicyItem{}, fmt.Errorf("%w: item %s requires env and allowed_commands", ErrNotSelected, uuid)
	}
	return item, nil
}

// ExportSelectedAPIKey seals one explicitly selected api_key command item into
// an encrypted real-sync bundle (permanent/100y by default; 0 means permanent)
// after the explicit env gate and Touch ID unlock (done by the caller). Only
// metadata is returned/audited.
func ExportSelectedAPIKey(ctx context.Context, cfg Config) (Result, error) {
	var result Result
	if ctx == nil {
		ctx = context.Background()
	}
	item, err := ValidateAPIKeySelection(cfg.Policy, cfg.UUID, cfg.Field)
	if err != nil {
		return result, err
	}
	if cfg.Reader == nil {
		return result, ErrReaderNeeded
	}
	if cfg.RecipientPublicKey == nil {
		return result, errors.New("recipient public key is required")
	}
	if len(cfg.IssuerPrivateKey) != ed25519.PrivateKeySize {
		return result, errors.New("issuer ed25519 private key is required")
	}
	if strings.TrimSpace(cfg.OutDir) == "" {
		return result, errors.New("output directory is required")
	}
	now := cfg.Now
	if now.IsZero() {
		now = time.Now()
	}
	expiresIn, err := resolveExpiresIn(cfg.ExpiresIn)
	if err != nil {
		return result, err
	}
	bundleID := strings.TrimSpace(cfg.BundleID)
	if bundleID == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return result, err
		}
		bundleID = "api-key-" + hex.EncodeToString(raw)
	}
	value, err := cfg.Reader.GetField(ctx, item.UUID, item.Field)
	if err != nil {
		return result, fmt.Errorf("read selected api_key field: %w", err)
	}
	if strings.TrimSpace(value) == "" {
		return result, errors.New("selected api_key field is empty")
	}
	params := syncbundle.SealParams{
		ID: bundleID,
		Items: []syncbundle.PlainItem{
			{UUID: item.UUID, Field: item.Field, Value: value},
		},
		RecipientPublicKey: cfg.RecipientPublicKey,
		IssuerPrivateKey:   cfg.IssuerPrivateKey,
		CreatedAt:          now,
		ExpiresAt:          now.Add(expiresIn),
		Auditor:            cfg.Auditor,
	}
	defer func() {
		value = ""
		for i := range params.Items {
			params.Items[i].Value = ""
		}
	}()
	policy := cfg.Policy
	bundle, err := syncbundle.SealBundleWithPolicy(policy, params)
	if err != nil {
		return result, err
	}
	issuerPub := cfg.IssuerPrivateKey.Public().(ed25519.PublicKey)
	manifest, err := syncbundle.BuildManifest(bundle, issuerPub, policy)
	if err != nil {
		return result, err
	}
	if err := os.MkdirAll(cfg.OutDir, 0o700); err != nil {
		return result, err
	}
	if err := os.Chmod(cfg.OutDir, 0o700); err != nil {
		return result, err
	}
	bundlePath, manifestPath, err := syncbundle.WriteBundleAndManifest(cfg.OutDir, bundle, manifest)
	if err != nil {
		return result, err
	}
	revocations := &syncbundle.RevocationList{
		Version:  syncbundle.RevocationListVersion,
		Revision: 1,
		IssuedAt: now.Unix(),
	}
	if err := syncbundle.SignRevocationList(cfg.IssuerPrivateKey, revocations); err != nil {
		return result, err
	}
	revocationsPath := filepath.Join(cfg.OutDir, bundle.ID+".revocations.json")
	if err := syncbundle.SaveRevocationFile(revocationsPath, revocations); err != nil {
		return result, err
	}
	if err := os.Chmod(revocationsPath, 0o600); err != nil {
		return result, err
	}
	result = Result{
		BundleID:         bundle.ID,
		UUID:             item.UUID,
		Title:            item.Title,
		Field:            item.Field,
		Fields:           []string{item.Field},
		ExpiresAt:        bundle.ExpiresAt,
		BundlePath:       bundlePath,
		ManifestPath:     manifestPath,
		RevocationsPath:  revocationsPath,
		ExpiresInSeconds: int(expiresIn.Seconds()),
		ManifestVersion:  manifest.Version,
	}
	if cfg.Auditor != nil {
		_ = cfg.Auditor.Append(map[string]any{
			"event":         "mac_sync_export",
			"kind":          agentvault.PolicyKindAPIKey,
			"real_mode":     true,
			"bundle_id":     bundle.ID,
			"uuid":          item.UUID,
			"field":         item.Field,
			"env":           item.Env,
			"expires_at":    bundle.ExpiresAt,
			"manifest_path": manifestPath,
		})
	}
	return result, nil
}
