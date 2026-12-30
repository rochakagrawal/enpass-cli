package syncbundle

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const testOnlyRealLookingValue = "not-dummy-real-looking-test-value"

func realWebsitePolicyItem() ExportPolicyItem {
	return ExportPolicyItem{
		UUID:                    "real-login-uuid",
		Title:                   "Real Login Test",
		Field:                   "password",
		Kind:                    "website_login",
		RiskClass:               ExportRiskLow,
		MacAllowed:              boolPtr(true),
		MacOffAllowed:           true,
		SyncAllowed:             boolPtr(true),
		CommandExecutionAllowed: boolPtr(false),
		MaxExpirySeconds:        3600,
		Origin:                  "https://example.test",
		AllowedOrigins:          []string{"https://example.test"},
		UsernameField:           "username",
		PasswordField:           "password",
	}
}

func boolPtr(v bool) *bool { return &v }

func realSealParams(t *testing.T, value string) (SealParams, *ecdh.PrivateKey, ed25519.PublicKey) {
	t.Helper()
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	return SealParams{
		ID:                 "real-sync-test-bundle",
		Items:              []PlainItem{{UUID: "real-login-uuid", Field: "password", Value: value}},
		RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey:   priv,
		CreatedAt:          now,
		ExpiresAt:          now.Add(30 * time.Minute),
	}, recipient, pub
}

func TestRealSyncGateRejectsWithoutEnvAndAcceptsOnlyGatedWebsiteLogin(t *testing.T) {
	item := realWebsitePolicyItem()
	policy, err := NewExportPolicy([]ExportPolicyItem{item})
	if err != nil {
		t.Fatalf("NewExportPolicy: %v", err)
	}
	params, recipient, issuerPub := realSealParams(t, testOnlyRealLookingValue)

	// Default / unset / misleading non-"1" env values keep the dummy gate.
	for _, envVal := range []string{"", "0", "true", "yes"} {
		t.Setenv(EnableRealSyncEnv, envVal)
		if _, err := SealBundleWithPolicy(policy, params); !errors.Is(err, ErrInvalidItem) {
			t.Fatalf("env=%q real-looking value err=%v, want ErrInvalidItem", envVal, err)
		}
	}

	// Gate on: accepts explicitly opted-in website_login with sync_allowed and
	// mac_off_allowed true; bundle ciphertext contains no plaintext; audit is
	// metadata-only.
	t.Setenv(EnableRealSyncEnv, "1")
	auditDir := t.TempDir()
	auditPath := filepath.Join(auditDir, "seal-audit.jsonl")
	params.Auditor = agentvault.NewAuditor(auditPath)
	bundle, err := SealBundleWithPolicy(policy, params)
	if err != nil {
		t.Fatalf("gated real seal rejected: %v", err)
	}
	raw, _ := json.Marshal(bundle)
	if strings.Contains(string(raw), testOnlyRealLookingValue) {
		t.Fatal("sealed bundle contains plaintext value")
	}
	opened, err := OpenBundleItem(bundle, recipient, issuerPub, nil, params.CreatedAt.Add(time.Minute), "real-login-uuid", "password")
	if err != nil || opened.Value != testOnlyRealLookingValue {
		t.Fatalf("OpenBundleItem = %+v, %v", opened, err)
	}
	auditBytes, _ := os.ReadFile(auditPath)
	audit := string(auditBytes)
	if strings.Contains(audit, testOnlyRealLookingValue) || strings.Contains(audit, "real-login-uuid") {
		// UUID metadata is allowed; secret value must never appear.
		if strings.Contains(audit, testOnlyRealLookingValue) {
			t.Fatalf("audit leaked value: %s", audit)
		}
	}
	if !strings.Contains(audit, `"event":"sync_bundle_seal"`) || !strings.Contains(audit, `"real_mode":true`) {
		t.Fatalf("audit missing metadata seal event: %s", audit)
	}

	// Same gated env still accepts dummy-* values for dummy-first tests.
	dummyParams, _, _ := realSealParams(t, "dummy-still-allowed")
	if _, err := SealBundleWithPolicy(policy, dummyParams); err != nil {
		t.Fatalf("gated dummy seal rejected: %v", err)
	}
}

func TestRealSyncRejectsSyncNotAllowedMacOffNotAllowedAndNonWebsiteKinds(t *testing.T) {
	t.Setenv(EnableRealSyncEnv, "1")
	params, _, _ := realSealParams(t, testOnlyRealLookingValue)

	syncFalse := realWebsitePolicyItem()
	syncFalse.SyncAllowed = boolPtr(false)
	if _, err := NewExportPolicy([]ExportPolicyItem{syncFalse}); !errors.Is(err, ErrNotEligibleForOffline) {
		// LoadExportPolicyFile skips sync_allowed=false; direct policy
		// construction must reject it.
		t.Fatalf("sync_allowed=false policy err=%v, want ErrNotEligibleForOffline", err)
	}

	macOffFalse := realWebsitePolicyItem()
	macOffFalse.MacOffAllowed = false
	policyMacOff, err := NewExportPolicy([]ExportPolicyItem{macOffFalse})
	if err != nil {
		t.Fatalf("NewExportPolicy mac_off_allowed=false: %v", err)
	}
	if _, err := SealBundleWithPolicy(policyMacOff, params); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("mac_off_allowed=false seal err=%v, want ErrNotEligibleForOffline", err)
	}

	cmdTrue := realWebsitePolicyItem()
	cmdTrue.CommandExecutionAllowed = boolPtr(true)
	if _, err := NewExportPolicy([]ExportPolicyItem{cmdTrue}); !errors.Is(err, ErrExportPolicyInvalid) {
		t.Fatalf("command_execution_allowed=true policy err=%v, want ErrExportPolicyInvalid", err)
	}

	commandItem := ExportPolicyItem{
		UUID: "real-login-uuid", Title: "Command Item", Field: "password", Env: "DUMMY_KEY",
		Kind: "command_secret", RiskClass: ExportRiskLow, MacOffAllowed: true, SyncAllowed: boolPtr(true),
		AllowedCommands: []string{"python3"}, MaxExpirySeconds: 3600,
	}
	cmdPolicy, err := NewExportPolicy([]ExportPolicyItem{commandItem})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := SealBundleWithPolicy(cmdPolicy, params); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("gated command_secret seal err=%v, want ErrNotEligibleForOffline", err)
	}

	// Real mode enforces short <=1h expiry even if policy allows longer.
	longItem := realWebsitePolicyItem()
	longItem.MaxExpirySeconds = 7200
	longPolicy, err := NewExportPolicy([]ExportPolicyItem{longItem})
	if err != nil {
		t.Fatal(err)
	}
	now := params.CreatedAt
	longParams := params
	longParams.ExpiresAt = now.Add(2 * time.Hour)
	if _, err := SealBundleWithPolicy(longPolicy, longParams); !errors.Is(err, ErrExportPolicyInvalid) {
		t.Fatalf("long real expiry err=%v, want ErrExportPolicyInvalid", err)
	}
}

func TestRealSyncRevocationAndRollback(t *testing.T) {
	t.Setenv(EnableRealSyncEnv, "1")
	item := realWebsitePolicyItem()
	// Policy entry without explicit field uses password_field for both fields.
	item.Field = ""
	policy, err := NewExportPolicy([]ExportPolicyItem{item})
	if err != nil {
		t.Fatal(err)
	}
	params, recipient, issuerPub := realSealParams(t, testOnlyRealLookingValue)
	params.Items = []PlainItem{
		{UUID: "real-login-uuid", Field: "username", Value: "not-dummy-user"},
		{UUID: "real-login-uuid", Field: "password", Value: testOnlyRealLookingValue},
	}
	// Both username_field and password_field map to one website_login policy.
	bundle, err := SealBundleWithPolicy(policy, params)
	if err != nil {
		t.Fatalf("seal both login fields: %v", err)
	}
	_, issuerPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = issuerPriv // bundle signature key above is independent; use it below via revocation key
	revPriv := params.IssuerPrivateKey
	now := params.CreatedAt
	tracker := NewRevocationTracker(issuerPub)
	rev1 := &RevocationList{Version: RevocationListVersion, Revision: 1, IssuedAt: now.Unix()}
	if err := SignRevocationList(revPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBundleItem(bundle, recipient, issuerPub, tracker.Current(), now.Add(time.Minute), "real-login-uuid", "password"); err != nil {
		t.Fatalf("valid real item open: %v", err)
	}
	rev2 := &RevocationList{
		Version: RevocationListVersion, Revision: 2, IssuedAt: now.Add(time.Minute).Unix(),
		Revoked: []Revocation{{BundleID: bundle.ID, ItemUUID: "real-login-uuid", Field: "password", Reason: "test revoke"}},
	}
	if err := SignRevocationList(revPriv, rev2); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev2); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBundleItem(bundle, recipient, issuerPub, tracker.Current(), now.Add(2*time.Minute), "real-login-uuid", "password"); !errors.Is(err, ErrItemRevoked) {
		t.Fatalf("revoked real item err=%v, want ErrItemRevoked", err)
	}
	if err := tracker.Apply(rev1); !errors.Is(err, ErrRevocationRollback) {
		t.Fatalf("rollback real revocation err=%v, want ErrRevocationRollback", err)
	}
}

func TestRealSyncGateAcceptsAPIKeyKindOnly(t *testing.T) {
	t.Setenv(EnableRealSyncEnv, "1")
	const apiSecret = "not-dummy-api-key-real-looking-test-value"
	item := ExportPolicyItem{
		UUID: "real-api-key-uuid", Title: "Real API Key Test", Field: "password", Env: "DUMMY_API_KEY",
		Kind: agentvault.PolicyKindAPIKey, RiskClass: ExportRiskLow, MacOffAllowed: true,
		SyncAllowed: boolPtr(true), CommandExecutionAllowed: boolPtr(true),
		AllowedCommands: []string{"python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 3600,
	}
	policy, err := NewExportPolicy([]ExportPolicyItem{item})
	if err != nil {
		t.Fatalf("api_key export policy rejected: %v", err)
	}
	if !policy.CommandAllowed(item.UUID, "password", "python3") || policy.CommandAllowed(item.UUID, "password", "/bin/sh") {
		t.Fatal("api_key command allowlist mismatch")
	}
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	params := SealParams{
		ID:                 "real-api-key-bundle",
		Items:              []PlainItem{{UUID: item.UUID, Field: "password", Value: apiSecret}},
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	}
	bundle, err := SealBundleWithPolicy(policy, params)
	if err != nil {
		t.Fatalf("gated real api_key seal rejected: %v", err)
	}
	raw, _ := json.Marshal(bundle)
	if strings.Contains(string(raw), apiSecret) {
		t.Fatal("sealed api_key bundle contains plaintext")
	}
	opened, err := OpenBundleItem(bundle, recipient, issuerPub, nil, now.Add(time.Minute), item.UUID, "password")
	if err != nil || opened.Value != apiSecret {
		t.Fatalf("OpenBundleItem api_key = %+v, %v", opened, err)
	}

	// Fail closed: api_key without sync_allowed/mac_off_allowed or with
	// command_execution_allowed=false is rejected.
	for name, mod := range map[string]func(*ExportPolicyItem){
		"sync false":      func(i *ExportPolicyItem) { i.SyncAllowed = boolPtr(false) },
		"mac off false":   func(i *ExportPolicyItem) { i.MacOffAllowed = false },
		"command false":   func(i *ExportPolicyItem) { i.CommandExecutionAllowed = boolPtr(false) },
		"long expiry":     func(i *ExportPolicyItem) { i.MaxExpirySeconds = 7200 },
		"no env":          func(i *ExportPolicyItem) { i.Env = "" },
		"no allowed cmds": func(i *ExportPolicyItem) { i.AllowedCommands = nil },
	} {
		modified := item
		mod(&modified)
		p, err := NewExportPolicy([]ExportPolicyItem{modified})
		if err != nil {
			// sync false is rejected already at policy construction.
			continue
		}
		seal := params
		if name == "long expiry" {
			seal.ExpiresAt = now.Add(2 * time.Hour)
		}
		if _, err := SealBundleWithPolicy(p, seal); err == nil {
			t.Errorf("%s: api_key seal accepted, want rejection", name)
		}
	}
}
