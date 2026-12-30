package macexport

import (
	"context"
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

// TestRevokeSelectedDummyPermanentBundleRejected proves the removal flow with
// dummy values only: a permanent (100y) bundle opens, then a signed
// revocation revision N+1 created without any secret reader makes the runner
// reject it forever (rollback to revision 1 is also rejected).
func TestRevokeSelectedDummyPermanentBundleRejected(t *testing.T) {
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	policy, issuerPriv, issuerPub, recipient := exportTestEnv(t)
	dir := t.TempDir()
	auditPath := filepath.Join(dir, "audit.jsonl")
	reader := &fakeReader{user: testLoginUser, pass: testLoginPass}
	now := time.Unix(1_800_000_000, 0)
	result, err := ExportSelected(context.Background(), Config{
		Policy: policy, UUID: "coleman-uuid", Reader: reader,
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		OutDir: dir, BundleID: "permanent-revoke-dummy", Now: now, ExpiresIn: 0, // 0 = permanent
		Auditor: agentvault.NewAuditor(auditPath),
	})
	if err != nil {
		t.Fatalf("ExportSelected permanent: %v", err)
	}
	if result.ExpiresInSeconds != syncbundle.PermanentSyncMaxExpirySeconds {
		t.Fatalf("expires_in_seconds = %d, want permanent %d", result.ExpiresInSeconds, syncbundle.PermanentSyncMaxExpirySeconds)
	}
	bundleBytes, _ := os.ReadFile(result.BundlePath)
	var bundle syncbundle.Bundle
	if err := json.Unmarshal(bundleBytes, &bundle); err != nil {
		t.Fatal(err)
	}
	if _, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, nil, now.Add(time.Minute), "coleman-uuid", "password"); err != nil {
		t.Fatalf("permanent bundle should open before revoke: %v", err)
	}
	rev1, err := syncbundle.LoadSignedRevocationFile(result.RevocationsPath, issuerPub)
	if err != nil || rev1.Revision != 1 {
		t.Fatalf("export revocations = %+v err=%v, want revision 1", rev1, err)
	}

	// Revoke: no reader exists in RevokeConfig, so no secret can be read.
	revokeResult, err := RevokeSelected(RevokeConfig{
		UUID: "coleman-uuid", BundleID: result.BundleID,
		IssuerPrivateKey: issuerPriv, OutDir: dir, Now: now.Add(2 * time.Minute),
		Auditor: agentvault.NewAuditor(auditPath),
	})
	if err != nil {
		t.Fatalf("RevokeSelected: %v", err)
	}
	if revokeResult.PreviousRevision != 1 || revokeResult.Revision != 2 || revokeResult.RevocationsPath != result.RevocationsPath {
		t.Fatalf("unexpected revoke result: %+v", revokeResult)
	}
	rev2, err := syncbundle.LoadSignedRevocationFile(result.RevocationsPath, issuerPub)
	if err != nil {
		t.Fatalf("signed rev2 invalid: %v", err)
	}
	if len(rev2.Revoked) != 1 || rev2.Revoked[0].ItemUUID != "coleman-uuid" || rev2.Revoked[0].BundleID != result.BundleID {
		t.Fatalf("rev2 entries = %+v", rev2.Revoked)
	}
	if info, err := os.Stat(result.RevocationsPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("revocations mode err=%v info=%v, want 0600", err, info)
	}
	for _, path := range []string{result.RevocationsPath, auditPath} {
		data, _ := os.ReadFile(path)
		for _, secret := range []string{testLoginUser, testLoginPass} {
			if strings.Contains(string(data), secret) {
				t.Fatalf("%s leaked plaintext %q", path, secret)
			}
		}
	}
	if audit, _ := os.ReadFile(auditPath); !strings.Contains(string(audit), `"event":"mac_sync_revoke"`) || !strings.Contains(string(audit), `"revision":2`) {
		t.Fatalf("audit missing mac_sync_revoke metadata: %s", audit)
	}

	// Permanent bundle is now rejected; rollback to rev1 is rejected too.
	tracker := syncbundle.NewRevocationTracker(issuerPub)
	if err := tracker.Apply(rev2); err != nil {
		t.Fatalf("apply rev2: %v", err)
	}
	if _, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, tracker.Current(), now.Add(3*time.Minute), "coleman-uuid", "password"); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked permanent bundle err=%v, want ErrItemRevoked", err)
	}
	if _, err := syncbundle.OpenBundleItem(&bundle, recipient, issuerPub, tracker.Current(), now.Add(50*365*24*time.Hour), "coleman-uuid", "username"); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked permanent username err=%v, want ErrItemRevoked", err)
	}
	if err := tracker.Apply(rev1); !errors.Is(err, syncbundle.ErrRevocationRollback) {
		t.Fatalf("rollback to rev1 err=%v, want ErrRevocationRollback", err)
	}

	// Repeating the revoke bumps the revision but keeps one entry for the UUID.
	again, err := RevokeSelected(RevokeConfig{
		UUID: "coleman-uuid", BundleID: result.BundleID,
		IssuerPrivateKey: issuerPriv, OutDir: dir, Now: now.Add(4 * time.Minute),
	})
	if err != nil {
		t.Fatalf("RevokeSelected again: %v", err)
	}
	rev3, err := syncbundle.LoadSignedRevocationFile(result.RevocationsPath, issuerPub)
	if err != nil {
		t.Fatalf("signed rev3 invalid: %v", err)
	}
	if again.Revision != 3 || len(rev3.Revoked) != 1 {
		t.Fatalf("repeat revoke revision=%d entries=%+v, want rev3 single entry", again.Revision, rev3.Revoked)
	}
}

func TestRevokeSelectedFailsClosedOnBadInputAndTamperedExisting(t *testing.T) {
	_, issuerPriv, issuerPub, _ := exportTestEnv(t)
	dir := t.TempDir()
	if _, err := RevokeSelected(RevokeConfig{IssuerPrivateKey: issuerPriv, OutDir: dir}); !errors.Is(err, ErrRevokeInvalid) {
		t.Fatalf("empty uuid err=%v, want ErrRevokeInvalid", err)
	}
	if _, err := RevokeSelected(RevokeConfig{UUID: "x-uuid", OutDir: dir}); err == nil {
		t.Fatal("missing issuer key accepted")
	}
	// Tampered existing list: revoke must refuse and leave the file untouched.
	existingPath := filepath.Join(dir, "tampered.revocations.json")
	tampered := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 7, IssuedAt: 1_800_000_000}
	if _, otherPriv, err := ed25519.GenerateKey(rand.Reader); err != nil {
		t.Fatal(err)
	} else if err := syncbundle.SignRevocationList(otherPriv, tampered); err != nil {
		t.Fatal(err)
	}
	if err := syncbundle.SaveRevocationFile(existingPath, tampered); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(existingPath)
	if _, err := RevokeSelected(RevokeConfig{
		UUID: "x-uuid", IssuerPrivateKey: issuerPriv,
		ExistingRevocationsPath: existingPath,
		RevocationsOutPath:      filepath.Join(dir, "out.revocations.json"),
	}); err == nil {
		t.Fatal("revoke over tampered existing list accepted")
	}
	after, _ := os.ReadFile(existingPath)
	if string(before) != string(after) {
		t.Fatal("tampered existing revocations file was modified")
	}
	// Sanity: the good key still verifies its own lists only.
	if err := syncbundle.VerifyRevocationList(issuerPub, tampered); !errors.Is(err, syncbundle.ErrRevocationSignature) {
		t.Fatalf("wrong-issuer verify err=%v, want ErrRevocationSignature", err)
	}
}

func TestBuildRevocationListNextRevisionPreservesAndDedupes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	existing := &syncbundle.RevocationList{
		Version: syncbundle.RevocationListVersion, Revision: 5, IssuedAt: now.Unix(),
		Revoked: []syncbundle.Revocation{
			{BundleID: "b1", ItemUUID: "keep-uuid", Field: "password", RevokedAt: now.Unix()},
			{BundleID: "b1", ItemUUID: "drop-uuid", Field: "password", RevokedAt: now.Unix()},
		},
	}
	next := syncbundle.BuildRevocationList(existing, syncbundle.Revocation{
		BundleID: "b1", ItemUUID: "drop-uuid", Field: "password", Reason: "unticked",
	}, now.Add(time.Minute))
	if next.Revision != 6 || len(next.Revoked) != 2 {
		t.Fatalf("next = %+v, want revision 6 with 2 entries", next)
	}
	if got := next.RevokedUUIDs(); len(got) != 2 || got[0] != "drop-uuid" || got[1] != "keep-uuid" {
		t.Fatalf("RevokedUUIDs = %v", got)
	}
	if !next.IsRevokedUUID("b1", "keep-uuid") || next.IsRevokedUUID("b2", "keep-uuid") {
		t.Fatal("IsRevokedUUID bundle scoping wrong")
	}
	// No existing list -> revision 1; uuid-only revoke matches every bundle.
	first := syncbundle.BuildRevocationList(nil, syncbundle.Revocation{ItemUUID: "any-uuid"}, now)
	if first.Revision != 1 || !first.IsRevokedUUID("any-bundle", "any-uuid") || first.IsRevokedUUID("any-bundle", "other") {
		t.Fatalf("first = %+v", first)
	}
}
