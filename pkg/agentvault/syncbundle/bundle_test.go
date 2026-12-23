package syncbundle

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
)

const (
	bundleSecretOne = "dummy-secret-one"
	bundleSecretTwo = "dummy-secret-two/value +x"
)

type bundleTestEnv struct {
	now          time.Time
	bundle       *Bundle
	recipientKey *ecdh.PrivateKey
	issuerPub    ed25519.PublicKey
	issuerPriv   ed25519.PrivateKey
}

func newBundleTestEnv(t *testing.T) *bundleTestEnv {
	t.Helper()
	recipientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	params := SealParams{
		ID: "bundle-1",
		Items: []PlainItem{
			{UUID: "dummy-api", Field: "password", Value: bundleSecretOne},
			{UUID: "dummy-db", Field: "token", Value: bundleSecretTwo},
		},
		RecipientPublicKey: recipientKey.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          now,
		ExpiresAt:          now.Add(24 * time.Hour),
	}
	bundle, err := SealBundle(params)
	if err != nil {
		t.Fatalf("SealBundle: %v", err)
	}
	return &bundleTestEnv{
		now:          now,
		bundle:       bundle,
		recipientKey: recipientKey,
		issuerPub:    issuerPub,
		issuerPriv:   issuerPriv,
	}
}

func TestBundleRoundTripPerItemEncryption(t *testing.T) {
	env := newBundleTestEnv(t)
	if env.bundle.Version != FormatVersion {
		t.Fatalf("version = %d, want %d", env.bundle.Version, FormatVersion)
	}
	if len(env.bundle.Items) != 2 {
		t.Fatalf("items = %d, want 2", len(env.bundle.Items))
	}
	if string(env.bundle.Items[0].EphemeralPublicKey) == string(env.bundle.Items[1].EphemeralPublicKey) {
		t.Fatal("items reused ephemeral public key")
	}
	if string(env.bundle.Items[0].Nonce) == string(env.bundle.Items[1].Nonce) {
		t.Fatal("items reused nonce")
	}

	encoded, err := json.Marshal(env.bundle)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{bundleSecretOne, bundleSecretTwo} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("serialized bundle contains plaintext %q", secret)
		}
	}
	var decoded Bundle
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	items, err := OpenBundle(&decoded, env.recipientKey, env.issuerPub, nil, env.now)
	if err != nil {
		t.Fatalf("OpenBundle: %v", err)
	}
	if len(items) != 2 {
		t.Fatalf("opened items = %d, want 2", len(items))
	}
	got := map[string]string{}
	for _, item := range items {
		got[item.UUID+"/"+item.Field] = item.Value
	}
	if got["dummy-api/password"] != bundleSecretOne || got["dummy-db/token"] != bundleSecretTwo {
		t.Fatalf("unexpected opened items: %+v", items)
	}
}

func TestBundleExpiryVersionAndTamper(t *testing.T) {
	env := newBundleTestEnv(t)
	if _, err := OpenBundle(env.bundle, env.recipientKey, env.issuerPub, nil, env.now.Add(24*time.Hour)); !errors.Is(err, ErrBundleExpired) {
		t.Fatalf("expired OpenBundle err = %v, want ErrBundleExpired", err)
	}

	badVersion := *env.bundle
	badVersion.Version = 2
	if _, err := OpenBundle(&badVersion, env.recipientKey, env.issuerPub, nil, env.now); !errors.Is(err, ErrUnsupportedVersion) {
		t.Fatalf("version err = %v, want ErrUnsupportedVersion", err)
	}

	tampered := *env.bundle
	tampered.Signature = append([]byte(nil), env.bundle.Signature...)
	tampered.Signature[0] ^= 0xff
	if _, err := OpenBundle(&tampered, env.recipientKey, env.issuerPub, nil, env.now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("tampered signature err = %v, want ErrInvalidSignature", err)
	}

	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBundle(env.bundle, env.recipientKey, otherPub, nil, env.now); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("wrong issuer err = %v, want ErrInvalidSignature", err)
	}

	otherKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenBundle(env.bundle, otherKey, env.issuerPub, nil, env.now); !errors.Is(err, ErrWrongRecipientKey) {
		t.Fatalf("wrong recipient err = %v, want ErrWrongRecipientKey", err)
	}

	// A validly signed but corrupted ciphertext must fail AEAD decryption.
	corrupted := *env.bundle
	corrupted.Items = append([]SealedItem(nil), env.bundle.Items...)
	corrupted.Items[0].Ciphertext = append([]byte(nil), env.bundle.Items[0].Ciphertext...)
	corrupted.Items[0].Ciphertext[0] ^= 0x01
	corrupted.Signature = nil
	payload, err := bundleSigningBytes(&corrupted)
	if err != nil {
		t.Fatal(err)
	}
	corrupted.Signature = ed25519.Sign(env.issuerPriv, payload)
	if _, err := OpenBundle(&corrupted, env.recipientKey, env.issuerPub, nil, env.now); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("corrupted ciphertext err = %v, want ErrDecrypt", err)
	}
}

func TestBundleSealRejectsNonDummyAndInvalidInput(t *testing.T) {
	recipientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	base := SealParams{
		RecipientPublicKey: recipientKey.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
	}
	nonDummy := base
	nonDummy.Items = []PlainItem{{UUID: "u1", Field: "password", Value: "real-looking-secret"}}
	if _, err := SealBundle(nonDummy); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("non-dummy SealBundle err = %v, want ErrInvalidItem", err)
	}
	duplicate := base
	duplicate.Items = []PlainItem{
		{UUID: "u1", Field: "password", Value: "dummy-a"},
		{UUID: "u1", Field: "password", Value: "dummy-b"},
	}
	if _, err := SealBundle(duplicate); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("duplicate SealBundle err = %v, want ErrInvalidItem", err)
	}
	badExpiry := base
	badExpiry.Items = []PlainItem{{UUID: "u1", Field: "password", Value: "dummy-a"}}
	badExpiry.ExpiresAt = now
	if _, err := SealBundle(badExpiry); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("bad expiry SealBundle err = %v, want ErrInvalidItem", err)
	}
}

func newBundleFlow(env *bundleTestEnv, approver agentvault.Approver, revocations *RevocationList, auditPath string) *VMDecryptFlow {
	flow := &VMDecryptFlow{
		Bundle:              env.bundle,
		RecipientPrivateKey: env.recipientKey,
		IssuerPublicKey:     env.issuerPub,
		Revocations:         revocations,
		Approver:            approver,
		Now:                 func() time.Time { return env.now },
	}
	if auditPath != "" {
		flow.Auditor = agentvault.NewAuditor(auditPath)
	}
	return flow
}

func TestRevocationListAndFlow(t *testing.T) {
	env := newBundleTestEnv(t)
	revocations := &RevocationList{
		Version: RevocationListVersion,
		Revoked: []Revocation{{
			BundleID:  env.bundle.ID,
			ItemUUID:  "dummy-api",
			Field:     "password",
			Reason:    "dummy key compromised",
			RevokedAt: env.now.Unix(),
		}},
	}
	path := filepath.Join(t.TempDir(), "revocations.json")
	if err := SaveRevocationFile(path, revocations); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadRevocationFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.IsRevoked(env.bundle.ID, "dummy-api", "password") {
		t.Fatal("loaded revocation list did not match revoked item")
	}
	if loaded.IsRevoked(env.bundle.ID, "dummy-db", "token") {
		t.Fatal("revocation list matched unrelated item")
	}

	// Bulk open skips the revoked item.
	items, err := OpenBundle(env.bundle, env.recipientKey, env.issuerPub, loaded, env.now)
	if err != nil {
		t.Fatalf("OpenBundle with revocations: %v", err)
	}
	if len(items) != 1 || items[0].UUID != "dummy-db" {
		t.Fatalf("OpenBundle did not skip revoked item: %+v", items)
	}

	approver := &agentvault.StubApprover{Approved: true}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	flow := newBundleFlow(env, approver, loaded, auditPath)
	_, err = flow.DecryptItem(context.Background(), DecryptRequest{
		Agent:  "vm",
		UUID:   "dummy-api",
		Field:  "password",
		Reason: "should be revoked",
	})
	if !errors.Is(err, ErrItemRevoked) {
		t.Fatalf("revoked DecryptItem err = %v, want ErrItemRevoked", err)
	}
	if len(approver.Requests) != 0 {
		t.Fatalf("revoked item should not request approval, got %d requests", len(approver.Requests))
	}
	assertFileHasNoSecrets(t, auditPath, bundleSecretOne, bundleSecretTwo)
}

func TestVMDecryptFlowRequiresApprovalAndAuditsSafely(t *testing.T) {
	env := newBundleTestEnv(t)
	approver := &agentvault.StubApprover{Approved: true}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	flow := newBundleFlow(env, approver, nil, auditPath)

	got, err := flow.DecryptItem(context.Background(), DecryptRequest{
		Agent:  "vm-agent",
		UUID:   "dummy-db",
		Field:  "token",
		Reason: "run VM test",
	})
	if err != nil {
		t.Fatalf("DecryptItem: %v", err)
	}
	if got != bundleSecretTwo {
		t.Fatalf("decrypted value = %q, want dummy value", got)
	}
	if len(approver.Requests) != 1 || approver.Requests[0].Agent != "vm-agent" || approver.Requests[0].UUID != "dummy-db" {
		t.Fatalf("unexpected approval requests: %+v", approver.Requests)
	}

	audit := assertFileHasNoSecrets(t, auditPath, bundleSecretOne, bundleSecretTwo)
	for _, want := range []string{`"event":"bundle_approval"`, `"approved":true`, `"event":"bundle_decrypt"`, `"result":"ok"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}

	denied := &agentvault.StubApprover{Approved: false}
	deniedPath := filepath.Join(t.TempDir(), "denied.jsonl")
	deniedFlow := newBundleFlow(env, denied, nil, deniedPath)
	_, err = deniedFlow.DecryptItem(context.Background(), DecryptRequest{
		Agent:  "vm-agent",
		UUID:   "dummy-api",
		Field:  "password",
		Reason: "denied",
	})
	if !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("denied DecryptItem err = %v, want ErrApprovalDenied", err)
	}
	deniedAudit := assertFileHasNoSecrets(t, deniedPath, bundleSecretOne, bundleSecretTwo)
	if !strings.Contains(deniedAudit, `"approved":false`) || strings.Contains(deniedAudit, `"event":"bundle_decrypt"`) {
		t.Fatalf("unexpected denied audit: %s", deniedAudit)
	}

	missingFlow := newBundleFlow(env, &agentvault.StubApprover{Approved: true}, nil, "")
	_, err = missingFlow.DecryptItem(context.Background(), DecryptRequest{
		Agent:  "vm-agent",
		UUID:   "dummy-missing",
		Field:  "token",
		Reason: "missing item",
	})
	if !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("missing item err = %v, want ErrItemNotFound", err)
	}

	env.now = env.now.Add(25 * time.Hour)
	_, err = flow.DecryptItem(context.Background(), DecryptRequest{
		Agent:  "vm-agent",
		UUID:   "dummy-api",
		Field:  "password",
		Reason: "expired",
	})
	if !errors.Is(err, ErrBundleExpired) {
		t.Fatalf("expired flow err = %v, want ErrBundleExpired", err)
	}
}

func assertFileHasNoSecrets(t *testing.T, path string, secrets ...string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	audit := string(data)
	for _, secret := range secrets {
		for _, variant := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(audit, variant) {
				t.Errorf("audit leaked secret variant %q: %s", variant, audit)
			}
		}
	}
	return audit
}
