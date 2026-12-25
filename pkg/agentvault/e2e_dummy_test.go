package agentvault_test

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
	"github.com/hazcod/enpass-cli/pkg/agentvault/offline"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

// TestDummyEndToEndRaycastPolicyToMacInjectionSyncPhoneApprovalRevoke exercises
// the full dummy flow from a Raycast-shaped agent policy file:
// Mac website-login injection via broker, encrypted Mac-off sync bundle for
// per-item sync_allowed items, phone approval + masked Lightsail command use,
// and signed revocation. All values/keys are dummy test fixtures.
func TestDummyEndToEndRaycastPolicyToMacInjectionSyncPhoneApprovalRevoke(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "agent-vault-policy.json")
	// This is the shape written by Raycast's Allow agent use on Mac / Allow
	// Mac-off sync to Lightsail checkboxes (preserving an existing command item).
	policyJSON := `{
  "version": 1,
  "items": [
    {
      "uuid": "dummy-api",
      "title": "Dummy API",
      "field": "password",
      "env": "DUMMY_API_KEY",
      "allowed_commands": ["python3"],
      "max_timeout_seconds": 30,
      "kind": "command_secret",
      "risk_class": "low_risk",
      "mac_off_allowed": true,
      "sync_allowed": true,
      "max_expiry_seconds": 3600
    },
    {
      "uuid": "dummy-coleman-uuid",
      "title": "Coleman Research (dummy)",
      "kind": "website_login",
      "origin": "http://127.0.0.1:8080",
      "allowed_origins": ["http://127.0.0.1:8080"],
      "mac_only": true,
      "mac_allowed": true,
      "command_execution_allowed": false,
      "sync_allowed": true,
      "mac_off_allowed": true,
      "risk_class": "low_risk",
      "field": "password",
      "username_field": "username",
      "password_field": "password",
      "max_requests_per_hour": 10,
      "timeout_seconds": 30,
      "max_expiry_seconds": 3600
    },
    {
      "uuid": "dummy-mac-only-uuid",
      "title": "Mac-only website login (dummy)",
      "kind": "website_login",
      "origin": "https://mac-only.example",
      "allowed_origins": ["https://mac-only.example"],
      "mac_only": true,
      "mac_allowed": true,
      "command_execution_allowed": false,
      "sync_allowed": false,
      "mac_off_allowed": false,
      "risk_class": "low_risk",
      "field": "password",
      "username_field": "username",
      "password_field": "password",
      "max_requests_per_hour": 10,
      "max_expiry_seconds": 3600
    }
  ]
}`
	if err := os.WriteFile(policyPath, []byte(policyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	agentPolicyJSON, _ := os.ReadFile(policyPath)
	// Same Raycast policy loads into the Mac broker policy.
	items, err := agentvault.LoadPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	if len(items) != 3 {
		t.Fatalf("agent policy items = %d, want 3", len(items))
	}
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "dummy-api", Field: "password", Value: "dummy-e2e-api-secret"},
		{UUID: "dummy-coleman-uuid", Field: "username", Value: "dummy-coleman-user"},
		{UUID: "dummy-coleman-uuid", Field: "password", Value: "dummy-coleman-pass"},
		{UUID: "dummy-mac-only-uuid", Field: "username", Value: "dummy-mac-user"},
		{UUID: "dummy-mac-only-uuid", Field: "password", Value: "dummy-mac-pass"},
	})
	if err != nil {
		t.Fatal(err)
	}

	// --- 1) Mac website-login injection through broker (dummy) ---
	now := time.Unix(1_800_000_000, 0)
	nowFn := func() time.Time { return now }
	auditPath := filepath.Join(dir, "mac-audit.jsonl")
	macApprover := &broker.TokenApprover{
		Inner: &agentvault.StubApprover{Approved: true, AuthMethod: "biometrics"},
		Store: broker.NewTokenStore(),
		TTL:   time.Minute,
	}
	av, err := agentvault.NewAgentVaultForPlatform(items, vault, macApprover, agentvault.NewAuditor(auditPath), "darwin")
	if err != nil {
		t.Fatal(err)
	}
	injector := &weblogin.MockInjector{ExpectOrigin: "http://127.0.0.1:8080"}
	socketPath := filepath.Join(dir, "broker.sock")
	srv, err := broker.NewServer(broker.ServerConfig{
		SocketPath:           socketPath,
		AgentVault:           av,
		Verifier:             broker.AllowAllVerifier{Identity: "e2e-mac-agent"},
		WebsiteLoginInjector: injector,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("broker socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	receipt, err := broker.NewClient(socketPath).RequestWebsiteLogin(context.Background(), agentvault.WebsiteLoginRequest{
		Agent:  "spoofed-should-be-ignored",
		UUID:   "dummy-coleman-uuid",
		Origin: "http://127.0.0.1:8080",
		Reason: "dummy e2e Coleman-ready website login",
	})
	cancel()
	<-served
	if err != nil {
		t.Fatalf("RequestWebsiteLogin: %v", err)
	}
	if !receipt.OK || receipt.Status != "filled" || receipt.FillMode != "username_password" || receipt.ItemUUID != "dummy-coleman-uuid" {
		t.Fatalf("unexpected website-login receipt: %+v", receipt)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 || string(calls[0].Username) != "dummy-coleman-user" || string(calls[0].Password) != "dummy-coleman-pass" {
		t.Fatalf("unexpected dummy injection payload: %+v", calls)
	}
	macAudit, _ := os.ReadFile(auditPath)
	for _, secret := range []string{"dummy-coleman-user", "dummy-coleman-pass", "dummy-e2e-api-secret"} {
		for _, v := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(string(macAudit), v) {
				t.Fatalf("Mac audit leaked secret variant %q: %s", v, macAudit)
			}
		}
	}
	if !strings.Contains(string(macAudit), `"identity":"e2e-mac-agent"`) || strings.Contains(string(macAudit), "spoofed-should-be-ignored") {
		t.Fatalf("Mac audit/caller identity unexpected: %s", macAudit)
	}

	// --- 2) Per-item sync_allowed policy + encrypted bundle (dummy) ---
	exportPolicy, err := syncbundle.LoadExportPolicyFile(policyPath)
	if err != nil {
		t.Fatalf("LoadExportPolicyFile: %v", err)
	}
	if _, ok := exportPolicy.Item("dummy-mac-only-uuid", "password"); ok {
		t.Fatal("sync_allowed=false website-login item loaded into sync export policy")
	}
	if got, ok := exportPolicy.Item("dummy-coleman-uuid", "password"); !ok || got.SyncAllowed == nil || !*got.SyncAllowed {
		t.Fatalf("sync_allowed=true website-login item missing from export policy: %+v", got)
	}
	recipientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(exportPolicy, syncbundle.SealParams{
		ID: "dummy-e2e-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-api", Field: "password", Value: "dummy-e2e-api-secret"},
			{UUID: "dummy-coleman-uuid", Field: "password", Value: "dummy-coleman-pass"},
		},
		RecipientPublicKey: recipientKey.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          now,
		ExpiresAt:          now.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("SealBundleWithPolicy: %v", err)
	}
	manifest, err := syncbundle.BuildManifest(bundle, issuerPub, exportPolicy)
	if err != nil {
		t.Fatalf("BuildManifest: %v", err)
	}
	bundlePath, manifestPath, err := syncbundle.WriteBundleAndManifest(dir, bundle, manifest)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{bundlePath, manifestPath} {
		data, _ := os.ReadFile(path)
		for _, secret := range []string{"dummy-e2e-api-secret", "dummy-coleman-pass", "dummy-coleman-user"} {
			if strings.Contains(string(data), secret) || strings.Contains(string(agentPolicyJSON), secret) {
				t.Fatalf("%s leaked secret %q", path, secret)
			}
		}
		info, _ := os.Stat(path)
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 0600", path, info.Mode().Perm())
		}
	}
	// Website-login item is encrypted in the bundle and can be decrypted by
	// the recipient only when explicitly requested.
	plainLogin, err := syncbundle.OpenBundleItem(bundle, recipientKey, issuerPub, nil, now, "dummy-coleman-uuid", "password")
	if err != nil || plainLogin.Value != "dummy-coleman-pass" {
		t.Fatalf("OpenBundleItem website-login = %+v, %v", plainLogin, err)
	}

	// --- 3) Lightsail offline use + phone approval + revoke ---
	tracker := syncbundle.NewRevocationTracker(issuerPub)
	rev1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: now.Unix()}
	if err := syncbundle.SignRevocationList(issuerPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	phonePub, phonePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	push := &phone.MockPushTransport{}
	relay := phone.NewRelayServer(phonePub, push)
	relay.DeviceID = "dummy-phone"
	relay.Now = nowFn
	relayServer := httptest.NewServer(relay.Handler())
	defer relayServer.Close()
	relayClient := phone.NewRelayClient(relayServer.URL)
	lsAuditPath := filepath.Join(dir, "lightsail-audit.jsonl")
	runner := &offline.Runner{
		Bundle: bundle, RecipientPrivateKey: recipientKey, IssuerPublicKey: issuerPub,
		Policy: exportPolicy, Revocations: tracker, PhonePublicKey: phonePub,
		Relay: relayClient, Auditor: agentvault.NewAuditor(lsAuditPath), Now: nowFn,
		RequestTTL: 20 * time.Second, PollInterval: 5 * time.Millisecond,
	}
	actorCtx, actorCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer actorCancel()
	actorDone := make(chan error, 1)
	go func() {
		seen := 0
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			notes := push.Notifications()
			for seen < len(notes) {
				req, err := relayClient.GetRequest(actorCtx, notes[seen].RequestID)
				seen++
				if err != nil {
					actorDone <- err
					return
				}
				expires := now.Add(15 * time.Second)
				if reqExp := time.Unix(req.ExpiresAt, 0); reqExp.Before(expires) {
					expires = reqExp
				}
				signed, err := phone.SignDecision(phonePriv, phone.SignedDecision{
					RequestID: req.ID, RequestHash: req.RequestHash, Decision: phone.DecisionApprove,
					IssuedAt: now.Unix(), ExpiresAt: expires.Unix(),
				})
				if err != nil {
					actorDone <- err
					return
				}
				if err := relayClient.SubmitDecision(actorCtx, signed); err != nil {
					actorDone <- err
					return
				}
				actorDone <- nil
				return
			}
			select {
			case <-actorCtx.Done():
				actorDone <- actorCtx.Err()
				return
			case <-tick.C:
			}
		}
	}()
	script := `import os, base64, urllib.parse
s = os.environ["DUMMY_API_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
`
	result, err := runner.Run(context.Background(), offline.RunRequest{
		Agent: "dummy-lightsail-agent", UUID: "dummy-api", Field: "password",
		Reason: "dummy e2e Mac-off use", Argv: []string{"python3", "-c", script}, Cwd: "/tmp",
	})
	if err != nil {
		t.Fatalf("offline Runner.Run: %v", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("dummy phone actor: %v", err)
	}
	if result.ExitCode != 0 || strings.Count(result.Stdout, "[REDACTED]") != 3 {
		t.Fatalf("unexpected masked result: %+v", result)
	}
	variants := append([]string{"dummy-e2e-api-secret"}, agentvault.SecretVariants("dummy-e2e-api-secret")...)
	variants = append(variants, base64.StdEncoding.EncodeToString([]byte("dummy-e2e-api-secret")), url.QueryEscape("dummy-e2e-api-secret"))
	for _, v := range variants {
		if strings.Contains(result.Stdout, v) || strings.Contains(result.Stderr, v) {
			t.Fatalf("Lightsail output leaked variant %q", v)
		}
	}
	lsAudit, _ := os.ReadFile(lsAuditPath)
	for _, secret := range []string{"dummy-e2e-api-secret", "dummy-coleman-pass", "dummy-coleman-user"} {
		for _, v := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(string(lsAudit), v) {
				t.Fatalf("Lightsail audit leaked secret variant %q: %s", v, lsAudit)
			}
		}
	}
	for _, want := range []string{`"event":"sync_phone_approval"`, `"approved":true`, `"event":"sync_decrypt"`, `"result":"ok"`, `"event":"sync_run"`} {
		if !strings.Contains(string(lsAudit), want) {
			t.Errorf("Lightsail audit missing %s: %s", want, lsAudit)
		}
	}

	// Rotate/revoke: signed revision 2 revokes the key; runner re-checks and
	// refuses decrypt/run; synced website-login item is also rejected.
	rev2 := &syncbundle.RevocationList{
		Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: now.Add(time.Minute).Unix(),
		Revoked: []syncbundle.Revocation{
			{BundleID: bundle.ID, ItemUUID: "dummy-api", Field: "password", Reason: "rotated dummy key", RevokedAt: now.Unix()},
			{BundleID: bundle.ID, ItemUUID: "dummy-coleman-uuid", Field: "password", Reason: "dummy website-login revoked", RevokedAt: now.Unix()},
		},
	}
	if err := syncbundle.SignRevocationList(issuerPriv, rev2); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev2); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(context.Background(), offline.RunRequest{
		Agent: "dummy-lightsail-agent", UUID: "dummy-api", Field: "password",
		Reason: "revoked should fail", Argv: []string{"python3", "-c", "print('no')"},
	}); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked runner err = %v, want ErrItemRevoked", err)
	}
	if _, err := syncbundle.OpenBundleItem(bundle, recipientKey, issuerPub, tracker.Current(), now, "dummy-coleman-uuid", "password"); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked website-login decrypt err = %v, want ErrItemRevoked", err)
	}
	// Rollback to rev1 is rejected.
	if err := tracker.Apply(rev1); !errors.Is(err, syncbundle.ErrRevocationRollback) {
		t.Fatalf("revocation rollback err = %v, want ErrRevocationRollback", err)
	}
}
