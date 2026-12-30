package macexport

import (
	"context"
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
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

const (
	testLoginUser = "test-only-user-value"
	testLoginPass = "test-only-password-value"
)

type fakeReader struct {
	calls int
	user  string
	pass  string
	err   error
}

func (f *fakeReader) GetField(_ context.Context, _ string, field string) (string, error) {
	f.calls++
	if f.err != nil {
		return "", f.err
	}
	if field == "username" {
		return f.user, nil
	}
	if field == "password" {
		return f.pass, nil
	}
	return "", errors.New("unexpected field")
}

func boolPtr(v bool) *bool { return &v }

func exportTestEnv(t *testing.T) (*syncbundle.ExportPolicy, ed25519.PrivateKey, ed25519.PublicKey, *ecdh.PrivateKey) {
	t.Helper()
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "coleman-uuid", Title: "Coleman Research", Field: "password",
		Kind: "website_login", RiskClass: syncbundle.ExportRiskLow,
		MacAllowed: boolPtr(true), MacOffAllowed: true, SyncAllowed: boolPtr(true),
		CommandExecutionAllowed: boolPtr(false),
		Origin:                  "https://experts.coleman.colemanerm.com",
		AllowedOrigins:          []string{"https://experts.coleman.colemanerm.com"},
		UsernameField:           "username", PasswordField: "password", MaxExpirySeconds: syncbundle.PermanentSyncMaxExpirySeconds,
	}})
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return policy, issuerPriv, issuerPub, recipient
}

func TestExportSelectedGatedRealWebsiteLoginMetadataOnly(t *testing.T) {
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	policy, issuerPriv, issuerPub, recipient := exportTestEnv(t)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	reader := &fakeReader{user: testLoginUser, pass: testLoginPass}
	now := time.Unix(1_800_000_000, 0)
	result, err := ExportSelected(context.Background(), Config{
		Policy: policy, UUID: "coleman-uuid", Reader: reader,
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		OutDir: dir, BundleID: "coleman-dummy-export-test", Now: now, ExpiresIn: 30 * time.Minute,
		Auditor: agentvault.NewAuditor(auditPath),
	})
	if err != nil {
		t.Fatalf("ExportSelected: %v", err)
	}
	if reader.calls != 2 || len(result.Fields) != 2 || result.BundleID != "coleman-dummy-export-test" ||
		result.UUID != "coleman-uuid" || result.Origin != "https://experts.coleman.colemanerm.com" {
		t.Fatalf("unexpected export result/reader: %+v calls=%d", result, reader.calls)
	}
	for _, path := range []string{result.BundlePath, result.ManifestPath, result.RevocationsPath, auditPath} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		data, _ := os.ReadFile(path)
		for _, value := range []string{testLoginUser, testLoginPass} {
			if strings.Contains(string(data), value) {
				t.Fatalf("%s leaked plaintext value %q", path, value)
			}
		}
		if path == result.BundlePath || path == result.ManifestPath || path == result.RevocationsPath {
			if info.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode=%o want 0600", path, info.Mode().Perm())
			}
		}
	}
	manifest := syncbundle.Manifest{}
	manifestBytes, _ := os.ReadFile(result.ManifestPath)
	if !strings.Contains(string(manifestBytes), "Coleman Research") || !strings.Contains(string(manifestBytes), "sha256:") {
		t.Fatalf("manifest unexpected: %s", manifestBytes)
	}
	_ = manifest
	if _, err := syncbundle.LoadSignedRevocationFile(result.RevocationsPath, issuerPub); err != nil {
		t.Fatalf("signed revocations invalid: %v", err)
	}
	// Bundle decrypts both fields only with recipient key.
	bundleBytes, _ := os.ReadFile(result.BundlePath)
	var bundle syncbundle.Bundle
	if err := jsonUnmarshal(bundleBytes, &bundle); err != nil {
		t.Fatal(err)
	}
	u, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, nil, now.Add(time.Minute), "coleman-uuid", "username")
	if err != nil || u.Value != testLoginUser {
		t.Fatalf("open username = %+v %v", u, err)
	}
	p, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, nil, now.Add(time.Minute), "coleman-uuid", "password")
	if err != nil || p.Value != testLoginPass {
		t.Fatalf("open password = %+v %v", p, err)
	}
	audit, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(audit), `"event":"sync_bundle_seal"`) || !strings.Contains(string(audit), `"event":"mac_sync_export"`) {
		t.Fatalf("audit missing metadata events: %s", audit)
	}
}

func jsonUnmarshal(data []byte, out any) error {
	return json.Unmarshal(data, out)
}

func TestExportSelectedZeroExpiryIsPermanent(t *testing.T) {
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	policy, issuerPriv, _, recipient := exportTestEnv(t)
	dir := t.TempDir()
	reader := &fakeReader{user: testLoginUser, pass: testLoginPass}
	now := time.Unix(1_800_000_000, 0)
	result, err := ExportSelected(context.Background(), Config{
		Policy: policy, UUID: "coleman-uuid", Reader: reader,
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		OutDir: dir, BundleID: "permanent-zero-expiry", Now: now, ExpiresIn: 0,
	})
	if err != nil {
		t.Fatalf("ExportSelected permanent: %v", err)
	}
	if result.ExpiresInSeconds != syncbundle.PermanentSyncMaxExpirySeconds ||
		result.ExpiresAt != now.Add(syncbundle.PermanentSyncLifetime).Unix() {
		t.Fatalf("permanent export expiry = %d / %d", result.ExpiresInSeconds, result.ExpiresAt)
	}
}

func TestExportSelectedGatesBeforeReader(t *testing.T) {
	policy, issuerPriv, _, recipient := exportTestEnv(t)
	base := Config{
		Policy: policy, UUID: "coleman-uuid", RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey: issuerPriv, OutDir: t.TempDir(),
	}
	// Env gate off: rejected before reader call.
	t.Setenv(syncbundle.EnableRealSyncEnv, "")
	reader := &fakeReader{user: testLoginUser, pass: testLoginPass}
	base.Reader = reader
	if _, err := ExportSelected(context.Background(), base); !errors.Is(err, syncbundle.ErrNotEligibleForOffline) || reader.calls != 0 {
		t.Fatalf("env off err=%v calls=%d", err, reader.calls)
	}
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	// Wrong UUID / not selected.
	base.UUID = "other-uuid"
	if _, err := ExportSelected(context.Background(), base); !errors.Is(err, ErrNotSelected) || reader.calls != 0 {
		t.Fatalf("wrong uuid err=%v calls=%d", err, reader.calls)
	}
	base.UUID = "coleman-uuid"
	// Expiry beyond the permanent (100y) hard ceiling rejected before reading.
	tooLong := base
	tooLong.ExpiresIn = syncbundle.PermanentSyncLifetime + time.Hour
	if _, err := ExportSelected(context.Background(), tooLong); !errors.Is(err, syncbundle.ErrExportPolicyInvalid) || reader.calls != 0 {
		t.Fatalf("over-permanent expiry err=%v calls=%d", err, reader.calls)
	}
	// Negative expiry rejected before reading.
	negative := base
	negative.ExpiresIn = -time.Minute
	if _, err := ExportSelected(context.Background(), negative); !errors.Is(err, syncbundle.ErrExportPolicyInvalid) || reader.calls != 0 {
		t.Fatalf("negative expiry err=%v calls=%d", err, reader.calls)
	}
	// mac_off_allowed false rejected before reading.
	itemNoMacOff := syncbundle.ExportPolicyItem{
		UUID: "macoff-uuid", Title: "No MacOff", Field: "password", Kind: "website_login",
		RiskClass: syncbundle.ExportRiskLow, MacAllowed: boolPtr(true), MacOffAllowed: false,
		SyncAllowed: boolPtr(true), CommandExecutionAllowed: boolPtr(false),
		Origin: "https://example.test", AllowedOrigins: []string{"https://example.test"},
		UsernameField: "username", PasswordField: "password", MaxExpirySeconds: 3600,
	}
	noMacPolicy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{itemNoMacOff})
	if err != nil {
		t.Fatal(err)
	}
	noMac := base
	noMac.Policy = noMacPolicy
	noMac.UUID = "macoff-uuid"
	noMac.Reader = &fakeReader{user: testLoginUser, pass: testLoginPass}
	if _, err := ExportSelected(context.Background(), noMac); !errors.Is(err, ErrNotSelected) || noMac.Reader.(*fakeReader).calls != 0 {
		t.Fatalf("mac_off false err=%v calls=%d", err, noMac.Reader.(*fakeReader).calls)
	}
	// Reader failure aborts with no bundle written.
	base.Reader = &fakeReader{err: errors.New("vault read failed")}
	if _, err := ExportSelected(context.Background(), base); err == nil {
		t.Fatal("reader failure was accepted")
	}
}

func TestExportSelectedAPIKeyGatedDummyMetadataOnly(t *testing.T) {
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	const apiSecret = "dummy-export-api-key/value +x"
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "airlabs-like-uuid", Title: "Dummy Airlabs API key", Kind: agentvault.PolicyKindAPIKey,
		Field: "password", Env: "AIRLABS_API_KEY", RiskClass: syncbundle.ExportRiskLow,
		MacOffAllowed: true, SyncAllowed: boolPtr(true), CommandExecutionAllowed: boolPtr(true),
		AllowedCommands: []string{"/opt/homebrew/bin/python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	reader := &fakeReader{user: "dummy-user", pass: apiSecret}
	now := time.Unix(1_800_000_000, 0)
	result, err := ExportSelectedAPIKey(context.Background(), Config{
		Policy: policy, UUID: "airlabs-like-uuid", Field: "password", Reader: reader,
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		OutDir: dir, BundleID: "api-key-dummy-export", Now: now, ExpiresIn: 30 * time.Minute,
		Auditor: agentvault.NewAuditor(auditPath),
	})
	if err != nil {
		t.Fatalf("ExportSelectedAPIKey: %v", err)
	}
	if reader.calls != 1 || result.Field != "password" || result.UUID != "airlabs-like-uuid" || len(result.Fields) != 1 {
		t.Fatalf("unexpected api_key export result/reader: %+v calls=%d", result, reader.calls)
	}
	for _, path := range []string{result.BundlePath, result.ManifestPath, result.RevocationsPath, auditPath} {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), apiSecret) {
			t.Fatalf("%s leaked plaintext api key", path)
		}
	}
	bundleBytes, _ := os.ReadFile(result.BundlePath)
	var bundle syncbundle.Bundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		t.Fatal(err)
	}
	opened, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, nil, now.Add(time.Minute), "airlabs-like-uuid", "password")
	if err != nil || opened.Value != apiSecret {
		t.Fatalf("open exported api key = %+v, %v", opened, err)
	}
	audit, _ := os.ReadFile(auditPath)
	for _, want := range []string{`"event":"mac_sync_export"`, `"kind":"api_key"`, `"env":"AIRLABS_API_KEY"`} {
		if !strings.Contains(string(audit), want) {
			t.Errorf("api_key audit missing %s: %s", want, audit)
		}
	}
	// Website-login selection path cannot export an api_key item for command use.
	if _, err := ValidateAPIKeySelection(policy, "airlabs-like-uuid", "username"); !errors.Is(err, ErrNotSelected) {
		t.Fatalf("wrong api_key field err=%v, want ErrNotSelected", err)
	}
}
