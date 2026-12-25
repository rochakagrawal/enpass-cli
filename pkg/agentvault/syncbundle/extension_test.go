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
)

func validExportPolicyItem() ExportPolicyItem {
	return ExportPolicyItem{
		UUID:              "dummy-api",
		Title:             "Dummy API",
		Field:             "password",
		Env:               "DUMMY_API_KEY",
		RiskClass:         ExportRiskLow,
		MacOffAllowed:     true,
		AllowedCommands:   []string{"python3"},
		MaxTimeoutSeconds: 30,
		MaxExpirySeconds:  86400,
	}
}

func TestExportPolicyRejectsMasterFullVaultAndWebsiteLogin(t *testing.T) {
	if _, err := NewExportPolicy([]ExportPolicyItem{validExportPolicyItem()}); err != nil {
		t.Fatalf("valid export policy rejected: %v", err)
	}
	bad := []struct {
		name string
		mod  func(*ExportPolicyItem)
		want error
	}{
		{"unknown kind", func(p *ExportPolicyItem) { p.Kind = "ssh_key" }, ErrNotEligibleForOffline},
		{"high risk", func(p *ExportPolicyItem) { p.RiskClass = "high_risk" }, ErrExportPolicyInvalid},
		{"missing risk", func(p *ExportPolicyItem) { p.RiskClass = "" }, ErrExportPolicyInvalid},
		{"mac off false", func(p *ExportPolicyItem) { p.MacOffAllowed = false }, ErrNotEligibleForOffline},
		{"sync allowed false", func(p *ExportPolicyItem) { v := false; p.SyncAllowed = &v }, ErrNotEligibleForOffline},
		{"master field", func(p *ExportPolicyItem) { p.Field = "master_password" }, ErrExportMasterOrFullVault},
		{"full vault title", func(p *ExportPolicyItem) { p.Title = "Full Vault Database" }, ErrExportMasterOrFullVault},
		{"vault key uuid", func(p *ExportPolicyItem) { p.UUID = "vault_key" }, ErrExportMasterOrFullVault},
		{"protected env", func(p *ExportPolicyItem) { p.Env = "MASTERPW" }, ErrExportPolicyInvalid},
		{"no commands", func(p *ExportPolicyItem) { p.AllowedCommands = nil }, ErrExportPolicyInvalid},
		{"bad pattern", func(p *ExportPolicyItem) { p.AllowedCommands = []string{"("} }, ErrExportPolicyInvalid},
		{"no max expiry", func(p *ExportPolicyItem) { p.MaxExpirySeconds = 0 }, ErrExportPolicyInvalid},
		{"negative timeout", func(p *ExportPolicyItem) { p.MaxTimeoutSeconds = -1 }, ErrExportPolicyInvalid},
	}
	for _, tc := range bad {
		t.Run(tc.name, func(t *testing.T) {
			item := validExportPolicyItem()
			tc.mod(&item)
			_, err := NewExportPolicy([]ExportPolicyItem{item})
			if err == nil || !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
	dup := validExportPolicyItem()
	if _, err := NewExportPolicy([]ExportPolicyItem{validExportPolicyItem(), dup}); !errors.Is(err, ErrExportPolicyInvalid) {
		t.Fatalf("duplicate err = %v, want ErrExportPolicyInvalid", err)
	}
}

func validWebsiteLoginExportItem() ExportPolicyItem {
	return ExportPolicyItem{
		UUID:              "dummy-coleman-uuid",
		Title:             "Coleman Research",
		Field:             "password",
		Kind:              "website_login",
		RiskClass:         ExportRiskLow,
		MacOffAllowed:     true,
		AllowedCommands:   nil,
		MaxTimeoutSeconds: 30,
		MaxExpirySeconds:  3600,
		Origin:            "https://coleman.example",
		AllowedOrigins:    []string{"https://coleman.example"},
		UsernameField:     "username",
		PasswordField:     "password",
	}
}

func TestWebsiteLoginSyncAllowedPerItemDefaultFalse(t *testing.T) {
	// Default (no sync_allowed) and false are denied.
	item := validWebsiteLoginExportItem()
	if _, err := NewExportPolicy([]ExportPolicyItem{item}); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("website_login default sync err = %v, want ErrNotEligibleForOffline", err)
	}
	falseVal := false
	item.SyncAllowed = &falseVal
	if _, err := NewExportPolicy([]ExportPolicyItem{item}); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("website_login sync=false err = %v, want ErrNotEligibleForOffline", err)
	}
	trueVal := true
	item.SyncAllowed = &trueVal
	falseMac := false
	item.MacAllowed = &falseMac
	if _, err := NewExportPolicy([]ExportPolicyItem{item}); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("website_login mac_allowed=false err = %v, want ErrNotEligibleForOffline", err)
	}
	item.MacAllowed = nil
	item.Origin = ""
	item.AllowedOrigins = []string{"https://coleman.example/login"}
	if _, err := NewExportPolicy([]ExportPolicyItem{item}); !errors.Is(err, ErrExportPolicyInvalid) {
		t.Fatalf("website_login non-origin err = %v, want ErrExportPolicyInvalid", err)
	}
	item = validWebsiteLoginExportItem()
	item.SyncAllowed = &trueVal
	policy, err := NewExportPolicy([]ExportPolicyItem{item})
	if err != nil {
		t.Fatalf("website_login sync=true rejected: %v", err)
	}
	if got, ok := policy.Item("dummy-coleman-uuid", "password"); !ok || got.Kind != "website_login" || len(got.AllowedOrigins) != 1 || got.AllowedOrigins[0] != "https://coleman.example" {
		t.Fatalf("unexpected website-login export policy item: %+v ok=%v", got, ok)
	}

	// Mixed Raycast policy file: the Mac-only non-sync item is skipped while
	// the explicitly sync-allowed item loads. Both preserve master/full-vault
	// and unknown-kind denials.
	mixed := `{"items":[
		{"uuid":"dummy-only-mac","title":"Mac Only","kind":"website_login","origin":"https://mac.example","allowed_origins":["https://mac.example"],"mac_allowed":true,"mac_only":true,"sync_allowed":false,"risk_class":"low_risk","username_field":"username","password_field":"password","field":"password","max_expiry_seconds":3600},
		{"uuid":"dummy-coleman-uuid","title":"Coleman Research","kind":"website_login","origin":"https://coleman.example","allowed_origins":["https://coleman.example"],"mac_allowed":true,"mac_only":true,"mac_off_allowed":true,"sync_allowed":true,"risk_class":"low_risk","username_field":"username","password_field":"password","field":"password","max_expiry_seconds":3600}
	]}`
	path := filepath.Join(t.TempDir(), "agent-policy.json")
	if err := os.WriteFile(path, []byte(mixed), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadExportPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadExportPolicyFile mixed: %v", err)
	}
	if _, ok := loaded.Item("dummy-only-mac", "password"); ok {
		t.Fatal("sync_allowed=false item loaded into export policy")
	}
	if got, ok := loaded.Item("dummy-coleman-uuid", "password"); !ok || got.SyncAllowed == nil || !*got.SyncAllowed {
		t.Fatalf("sync-allowed website login missing: %+v ok=%v", got, ok)
	}
}

func TestSealBundleWithPolicyManifestAndFiles(t *testing.T) {
	env := newBundleTestEnv(t)
	policy, err := NewExportPolicy([]ExportPolicyItem{
		validExportPolicyItem(),
		{UUID: "dummy-db", Title: "Dummy DB", Field: "token", Env: "DUMMY_DB_TOKEN", RiskClass: ExportRiskLow,
			MacOffAllowed: true, AllowedCommands: []string{"python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 86400},
	})
	if err != nil {
		t.Fatal(err)
	}
	params := SealParams{
		ID: "bundle-policy-1",
		Items: []PlainItem{
			{UUID: "dummy-api", Field: "password", Value: bundleSecretOne},
			{UUID: "dummy-db", Field: "token", Value: bundleSecretTwo},
		},
		RecipientPublicKey: env.recipientKey.PublicKey(),
		IssuerPrivateKey:   env.issuerPriv,
		CreatedAt:          env.now,
		ExpiresAt:          env.now.Add(24 * time.Hour),
	}
	bundle, err := SealBundleWithPolicy(policy, params)
	if err != nil {
		t.Fatalf("SealBundleWithPolicy: %v", err)
	}
	manifest, err := BuildManifest(bundle, env.issuerPub, policy)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	manifestJSON, _ := json.Marshal(manifest)
	for _, secret := range []string{bundleSecretOne, bundleSecretTwo} {
		if strings.Contains(string(manifestJSON), secret) {
			t.Fatalf("manifest leaked secret %q", secret)
		}
		if strings.Contains(string(mustJSON(t, bundle)), secret) {
			t.Fatalf("bundle leaked plaintext %q", secret)
		}
	}
	dir := t.TempDir()
	bundlePath, manifestPath, err := WriteBundleAndManifest(dir, bundle, manifest)
	if err != nil {
		t.Fatalf("WriteBundleAndManifest: %v", err)
	}
	for _, path := range []string{bundlePath, manifestPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", path, info.Mode().Perm())
		}
		data, _ := os.ReadFile(path)
		for _, secret := range []string{bundleSecretOne, bundleSecretTwo} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("%s leaked secret %q", path, secret)
			}
		}
	}

	// Expiry beyond item max_expiry_seconds is rejected.
	tooLong := params
	tooLong.ID = "too-long"
	tooLong.ExpiresAt = env.now.Add(25 * time.Hour)
	if _, err := SealBundleWithPolicy(policy, tooLong); !errors.Is(err, ErrExportPolicyInvalid) {
		t.Fatalf("long expiry err = %v, want ErrExportPolicyInvalid", err)
	}
	// Item absent from policy rejected.
	extra := params
	extra.ID = "extra"
	extra.Items = append(append([]PlainItem(nil), params.Items...), PlainItem{UUID: "not-allowed", Field: "password", Value: "dummy-x"})
	if _, err := SealBundleWithPolicy(policy, extra); !errors.Is(err, ErrNotEligibleForOffline) {
		t.Fatalf("extra item err = %v, want ErrNotEligibleForOffline", err)
	}
	if policy.CommandAllowed("dummy-api", "password", "python3") != true || policy.CommandAllowed("dummy-api", "password", "/bin/sh") != false {
		t.Fatal("CommandAllowed allowlist mismatch")
	}
	loaded, err := LoadExportPolicyFile(writeTempFile(t, `{"items":[{"uuid":"dummy-api","title":"Dummy API","field":"password","env":"DUMMY_API_KEY","risk_class":"low_risk","mac_off_allowed":true,"sync_allowed":true,"allowed_commands":["python3"],"timeout_seconds":30,"max_expiry_seconds":3600}]}`))
	if err != nil || loaded.CommandAllowed("dummy-api", "password", "python3") != true {
		t.Fatalf("LoadExportPolicyFile = %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeTempFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSignedRevocationRollbackAndPersistence(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	list1 := &RevocationList{
		Version:  RevocationListVersion,
		Revision: 1,
		IssuedAt: now.Unix(),
		Revoked: []Revocation{{
			BundleID: "bundle-1", ItemUUID: "dummy-api", Field: "password", Reason: "rotated", RevokedAt: now.Unix(),
		}},
	}
	if err := SignRevocationList(priv, list1); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRevocationList(pub, list1); err != nil {
		t.Fatalf("VerifyRevocationList: %v", err)
	}
	statePath := filepath.Join(t.TempDir(), "revocation-state.json")
	tracker, err := NewFileRevocationTracker(pub, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(list1); err != nil {
		t.Fatalf("tracker.Apply list1: %v", err)
	}
	if !tracker.IsRevoked("bundle-1", "dummy-api", "password") || tracker.LastRevision() != 1 {
		t.Fatalf("tracker state unexpected: rev=%d", tracker.LastRevision())
	}
	// Idempotent same revision/hash allowed.
	if err := tracker.Apply(list1); err != nil {
		t.Fatalf("idempotent apply: %v", err)
	}
	// Same revision different payload rejected.
	tamperedSameRev := cloneRevocationList(list1)
	tamperedSameRev.Revoked = append(tamperedSameRev.Revoked, Revocation{BundleID: "bundle-2", RevokedAt: now.Unix()})
	// Re-sign with same revision but different payload (issuer mistake/equivocation).
	if err := SignRevocationList(priv, tamperedSameRev); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(tamperedSameRev); !errors.Is(err, ErrRevocationRollback) {
		t.Fatalf("same revision diff payload err = %v, want ErrRevocationRollback", err)
	}

	// Revision 2 then rollback to revision 1 rejected.
	list2 := &RevocationList{Version: RevocationListVersion, Revision: 2, IssuedAt: now.Add(time.Minute).Unix()}
	if err := SignRevocationList(priv, list2); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(list2); err != nil {
		t.Fatalf("apply rev2: %v", err)
	}
	if err := tracker.Apply(list1); !errors.Is(err, ErrRevocationRollback) {
		t.Fatalf("rollback apply rev1 err = %v, want ErrRevocationRollback", err)
	}
	// Restart from persisted state still rejects rev1 and accepts rev2.
	restarted, err := NewFileRevocationTracker(pub, statePath)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.LastRevision() != 2 {
		t.Fatalf("restarted last revision = %d, want 2", restarted.LastRevision())
	}
	if err := restarted.Apply(list1); !errors.Is(err, ErrRevocationRollback) {
		t.Fatalf("restarted rollback err = %v, want ErrRevocationRollback", err)
	}
	if err := restarted.Apply(list2); err != nil {
		t.Fatalf("restarted idempotent rev2: %v", err)
	}
	// Wrong issuer/tampered signature rejected.
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	if err := VerifyRevocationList(otherPub, list1); !errors.Is(err, ErrRevocationSignature) {
		t.Fatalf("wrong issuer err = %v, want ErrRevocationSignature", err)
	}
	tampered := cloneRevocationList(list1)
	tampered.Revoked[0].Reason = "changed"
	if err := VerifyRevocationList(pub, tampered); !errors.Is(err, ErrRevocationSignature) {
		t.Fatalf("tampered list err = %v, want ErrRevocationSignature", err)
	}
	// File roundtrip/verification.
	path := filepath.Join(t.TempDir(), "revoked.json")
	if err := SaveRevocationFile(path, list2); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadSignedRevocationFile(path, pub)
	if err != nil || loaded.Revision != 2 {
		t.Fatalf("LoadSignedRevocationFile = %+v, %v", loaded, err)
	}
	if _, err := LoadSignedRevocationFile(path, otherPub); !errors.Is(err, ErrRevocationSignature) {
		t.Fatalf("LoadSigned wrong issuer err = %v", err)
	}
}

func TestOpenBundleItemDecryptsOnlyRequestedItem(t *testing.T) {
	env := newBundleTestEnv(t)
	// Corrupt the unrequested ciphertext, then re-sign with the valid issuer.
	corrupted := *env.bundle
	corrupted.Items = append([]SealedItem(nil), env.bundle.Items...)
	corrupted.Items[1].Ciphertext = append([]byte(nil), env.bundle.Items[1].Ciphertext...)
	corrupted.Items[1].Ciphertext[0] ^= 0x5a
	corrupted.Signature = nil
	payload, err := bundleSigningBytes(&corrupted)
	if err != nil {
		t.Fatal(err)
	}
	corrupted.Signature = ed25519.Sign(env.issuerPriv, payload)

	// Opening the requested first item decrypts only that item and succeeds.
	item, err := OpenBundleItem(&corrupted, env.recipientKey, env.issuerPub, nil, env.now, "dummy-api", "password")
	if err != nil {
		t.Fatalf("OpenBundleItem requested: %v", err)
	}
	if item.Value != bundleSecretOne {
		t.Fatalf("requested value mismatch")
	}
	// Bulk OpenBundle decrypts all and must hit the corrupted other item.
	if _, err := OpenBundle(&corrupted, env.recipientKey, env.issuerPub, nil, env.now); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("bulk OpenBundle err = %v, want ErrDecrypt", err)
	}
	// Missing item fails closed.
	if _, err := OpenBundleItem(&corrupted, env.recipientKey, env.issuerPub, nil, env.now, "dummy-missing", "password"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("missing item err = %v", err)
	}
	// Duplicate items in a validly signed bundle rejected.
	dup := env.rawBundleWithDuplicate(t)
	if _, err := OpenBundleItem(dup, env.recipientKey, env.issuerPub, nil, env.now, "dummy-api", "password"); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("duplicate bundle err = %v, want ErrInvalidItem", err)
	}
}

func (e *bundleTestEnv) rawBundleWithDuplicate(t *testing.T) *Bundle {
	t.Helper()
	dup := *e.bundle
	dup.Items = []SealedItem{e.bundle.Items[0], e.bundle.Items[0]}
	dup.Signature = nil
	payload, err := bundleSigningBytes(&dup)
	if err != nil {
		t.Fatal(err)
	}
	dup.Signature = ed25519.Sign(e.issuerPriv, payload)
	return &dup
}

func TestSealBundleWithPolicyStableRecipientKey(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewExportPolicy([]ExportPolicyItem{validExportPolicyItem()})
	if err != nil {
		t.Fatal(err)
	}
	_, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	if _, err := SealBundleWithPolicy(policy, SealParams{
		RecipientPublicKey: key.PublicKey(), IssuerPrivateKey: issuerPriv,
		CreatedAt: now, ExpiresAt: now.Add(time.Hour),
		Items: []PlainItem{{UUID: "dummy-api", Field: "password", Value: "real-looking-secret"}},
	}); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("non-dummy value err = %v, want ErrInvalidItem", err)
	}
}
