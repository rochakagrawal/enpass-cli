package offline

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

const (
	offlineSecretOne = "dummy-offline-secret/value +x"
	offlineSecretTwo = "dummy-offline-db-token"
)

type offlineTestEnv struct {
	t           *testing.T
	now         time.Time
	nowFn       func() time.Time
	policy      *syncbundle.ExportPolicy
	bundle      *syncbundle.Bundle
	recipient   *ecdh.PrivateKey
	issuerPub   ed25519.PublicKey
	issuerPriv  ed25519.PrivateKey
	phonePub    ed25519.PublicKey
	phonePriv   ed25519.PrivateKey
	push        *phone.MockPushTransport
	relay       *phone.RelayServer
	server      *httptest.Server
	relayClient *phone.RelayClient
	auditPath   string
}

func newOfflineTestEnv(t *testing.T) *offlineTestEnv {
	t.Helper()
	env := &offlineTestEnv{t: t, now: time.Unix(1_800_000_000, 0)}
	env.nowFn = func() time.Time { return env.now }
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	phonePub, phonePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{
		{UUID: "dummy-api", Title: "Dummy API", Field: "password", Env: "DUMMY_API_KEY",
			RiskClass: syncbundle.ExportRiskLow, MacOffAllowed: true,
			AllowedCommands: []string{"python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 3600},
		{UUID: "dummy-db", Title: "Dummy DB", Field: "token", Env: "DUMMY_DB_TOKEN",
			RiskClass: syncbundle.ExportRiskLow, MacOffAllowed: true,
			AllowedCommands: []string{"python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 3600},
	})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "offline-bundle-1",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-api", Field: "password", Value: offlineSecretOne},
			{UUID: "dummy-db", Field: "token", Value: offlineSecretTwo},
		},
		RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          env.now,
		ExpiresAt:          env.now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	env.policy = policy
	env.bundle = bundle
	env.recipient = recipient
	env.issuerPub = issuerPub
	env.issuerPriv = issuerPriv
	env.phonePub = phonePub
	env.phonePriv = phonePriv
	env.push = &phone.MockPushTransport{}
	env.relay = phone.NewRelayServer(phonePub, env.push)
	env.relay.DeviceID = "dummy-phone"
	env.relay.Now = env.nowFn
	env.server = httptest.NewServer(env.relay.Handler())
	t.Cleanup(env.server.Close)
	env.relayClient = phone.NewRelayClient(env.server.URL)
	env.auditPath = filepath.Join(t.TempDir(), "offline-audit.jsonl")
	return env
}

func (e *offlineTestEnv) newRunner(tracker *syncbundle.RevocationTracker) *Runner {
	return &Runner{
		Bundle:              e.bundle,
		RecipientPrivateKey: e.recipient,
		IssuerPublicKey:     e.issuerPub,
		Policy:              e.policy,
		Revocations:         tracker,
		PhonePublicKey:      e.phonePub,
		Relay:               e.relayClient,
		Auditor:             agentvault.NewAuditor(e.auditPath),
		Now:                 e.nowFn,
		RequestTTL:          20 * time.Second,
		PollInterval:        5 * time.Millisecond,
	}
}

type phoneChoice struct {
	decision    string
	onRequest   func(req phone.ApprovalRequest) error
	submitTwice bool
}

func (e *offlineTestEnv) runPhoneActor(ctx context.Context, choice phoneChoice) <-chan error {
	done := make(chan error, 1)
	go func() {
		seen := 0
		wake := time.NewTicker(5 * time.Millisecond)
		defer wake.Stop()
		for {
			notes := e.push.Notifications()
			for seen < len(notes) {
				note := notes[seen]
				seen++
				req, err := e.relayClient.GetRequest(ctx, note.RequestID)
				if err != nil {
					done <- err
					return
				}
				if choice.onRequest != nil {
					if err := choice.onRequest(req); err != nil {
						done <- err
						return
					}
				}
				expires := e.now.Add(15 * time.Second)
				if reqExp := time.Unix(req.ExpiresAt, 0); reqExp.Before(expires) {
					expires = reqExp
				}
				signed, err := phone.SignDecision(e.phonePriv, phone.SignedDecision{
					RequestID:   req.ID,
					RequestHash: req.RequestHash,
					Decision:    choice.decision,
					IssuedAt:    e.now.Unix(),
					ExpiresAt:   expires.Unix(),
				})
				if err != nil {
					done <- err
					return
				}
				if err := e.relayClient.SubmitDecision(ctx, signed); err != nil {
					done <- err
					return
				}
				if choice.submitTwice {
					_ = e.relayClient.SubmitDecision(ctx, signed)
				}
				done <- nil
				return
			}
			select {
			case <-ctx.Done():
				done <- ctx.Err()
				return
			case <-wake.C:
			}
		}
	}()
	return done
}

func TestOfflineRunnerApproveExecutesMasksAndAudits(t *testing.T) {
	env := newOfflineTestEnv(t)
	runner := env.newRunner(nil)
	actorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	actorDone := env.runPhoneActor(actorCtx, phoneChoice{decision: phone.DecisionApprove, onRequest: func(req phone.ApprovalRequest) error {
		if req.UUID != "dummy-api" || req.Field != "password" || req.Env != "DUMMY_API_KEY" ||
			req.Agent != "vm-agent" || req.Reason != "offline dummy run" || len(req.Argv) == 0 || req.Cwd == "" {
			return errors.New("phone request missing context")
		}
		raw, _ := json.Marshal(req)
		for _, secret := range []string{offlineSecretOne, offlineSecretTwo} {
			if strings.Contains(string(raw), secret) {
				return errors.New("phone request leaked secret")
			}
		}
		return nil
	}})
	script := `import os, sys, base64, urllib.parse
s = os.environ["DUMMY_API_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
print(s, file=sys.stderr)
`
	result, err := runner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "offline dummy run",
		Argv: []string{"python3", "-c", script}, Cwd: "/tmp",
	})
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("phone actor: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr=%q", result.ExitCode, result.Stderr)
	}
	variants := append([]string{offlineSecretOne}, agentvault.SecretVariants(offlineSecretOne)...)
	variants = append(variants, base64.StdEncoding.EncodeToString([]byte(offlineSecretOne)), url.QueryEscape(offlineSecretOne))
	for _, v := range variants {
		if strings.Contains(result.Stdout, v) || strings.Contains(result.Stderr, v) {
			t.Fatalf("output leaked secret variant %q: stdout=%q stderr=%q", v, result.Stdout, result.Stderr)
		}
	}
	if strings.Count(result.Stdout, "[REDACTED]") != 3 || strings.Count(result.Stderr, "[REDACTED]") != 1 {
		t.Fatalf("masked output unexpected: stdout=%q stderr=%q", result.Stdout, result.Stderr)
	}
	auditBytes, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	for _, secret := range []string{offlineSecretOne, offlineSecretTwo} {
		for _, variant := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(audit, variant) {
				t.Fatalf("audit leaked secret variant %q: %s", variant, audit)
			}
		}
	}
	for _, want := range []string{
		`"event":"sync_phone_request"`, `"event":"sync_phone_approval"`, `"approved":true`,
		`"event":"sync_decrypt"`, `"result":"ok"`, `"event":"sync_run"`, `"exit_code":0`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}

func TestOfflineRunnerDenyExpiryCommandDeniedTamper(t *testing.T) {
	env := newOfflineTestEnv(t)
	runner := env.newRunner(nil)

	// Command not in allowlist denied before phone push.
	if _, err := runner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "denied command",
		Argv: []string{"/bin/sh", "-c", "echo no"},
	}); !errors.Is(err, ErrCommandDenied) {
		t.Fatalf("command denied err = %v, want ErrCommandDenied", err)
	}
	if len(env.push.Notifications()) != 0 {
		t.Fatal("denied command created phone push")
	}

	// Tampered bundle rejected before phone push.
	tampered := *env.bundle
	tampered.Items = append([]syncbundle.SealedItem(nil), env.bundle.Items...)
	tampered.Items[0].Ciphertext = append([]byte(nil), env.bundle.Items[0].Ciphertext...)
	tampered.Items[0].Ciphertext[0] ^= 0x01
	badRunner := env.newRunner(nil)
	badRunner.Bundle = &tampered
	if _, err := badRunner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "tampered",
		Argv: []string{"python3", "-c", "print('no')"},
	}); !errors.Is(err, syncbundle.ErrInvalidSignature) {
		t.Fatalf("tampered bundle err = %v, want ErrInvalidSignature", err)
	}
	if len(env.push.Notifications()) != 0 {
		t.Fatal("tampered bundle created phone push")
	}

	// Phone deny: no decrypt/run.
	actorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	actorDone := env.runPhoneActor(actorCtx, phoneChoice{decision: phone.DecisionDeny})
	if _, err := runner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "phone deny",
		Argv: []string{"python3", "-c", "print('no')"},
	}); !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("deny err = %v, want ErrApprovalDenied", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("deny actor: %v", err)
	}
	audit, _ := os.ReadFile(env.auditPath)
	if strings.Contains(string(audit), `"event":"sync_decrypt"`) || strings.Contains(string(audit), `"event":"sync_run"`) {
		t.Fatalf("denied request decrypted/ran: %s", audit)
	}

	// Request timeout with no phone decision fails closed.
	timeoutEnv := newOfflineTestEnv(t)
	timeoutRunner := timeoutEnv.newRunner(nil)
	timeoutRunner.RequestTTL = 50 * time.Millisecond
	start := time.Now()
	_, err := timeoutRunner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "phone timeout",
		Argv: []string{"python3", "-c", "print('no')"},
	})
	if err == nil || time.Since(start) > 3*time.Second {
		t.Fatalf("timeout err = %v elapsed=%s, want bounded timeout error", err, time.Since(start))
	}
	timeoutAudit, _ := os.ReadFile(timeoutEnv.auditPath)
	if strings.Contains(string(timeoutAudit), `"event":"sync_run"`) || strings.Contains(string(timeoutAudit), offlineSecretOne) {
		t.Fatalf("timed-out request ran/leaked: %s", timeoutAudit)
	}
}

func TestOfflineRunnerRevocationRecheckAfterApproval(t *testing.T) {
	env := newOfflineTestEnv(t)
	tracker := syncbundle.NewRevocationTracker(env.issuerPub)
	// Signed empty rev1 is installed before the request.
	list1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: env.now.Unix()}
	if err := syncbundle.SignRevocationList(env.issuerPriv, list1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(list1); err != nil {
		t.Fatal(err)
	}
	runner := env.newRunner(tracker)
	actorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	actorDone := env.runPhoneActor(actorCtx, phoneChoice{decision: phone.DecisionApprove, onRequest: func(req phone.ApprovalRequest) error {
		// Revoke the exact item while the phone approval is in flight; runner
		// must re-check revocation immediately before decrypt.
		rev2 := &syncbundle.RevocationList{
			Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: env.now.Unix(),
			Revoked: []syncbundle.Revocation{{BundleID: env.bundle.ID, ItemUUID: "dummy-api", Field: "password", Reason: "rotated"}},
		}
		if err := syncbundle.SignRevocationList(env.issuerPriv, rev2); err != nil {
			return err
		}
		return tracker.Apply(rev2)
	}})
	if _, err := runner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "revoked after approval",
		Argv: []string{"python3", "-c", "print('no')"},
	}); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked err = %v, want ErrItemRevoked", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("phone actor: %v", err)
	}
	audit, _ := os.ReadFile(env.auditPath)
	if strings.Contains(string(audit), `"result":"ok"`) || strings.Contains(string(audit), `"event":"sync_run"`) {
		t.Fatalf("revoked item decrypted/ran: %s", audit)
	}
	if !strings.Contains(string(audit), `"result":"revoked"`) {
		t.Fatalf("audit missing revoked result: %s", audit)
	}
}

func TestOfflineRunnerRotationWrongIssuerRejected(t *testing.T) {
	env := newOfflineTestEnv(t)
	// Simulate issuer-key rotation: pin a new issuer public key; old bundle is
	// rejected before any phone request.
	newPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	runner := env.newRunner(nil)
	runner.IssuerPublicKey = newPub
	if _, err := runner.Run(context.Background(), RunRequest{
		Agent: "vm-agent", UUID: "dummy-api", Field: "password", Reason: "old issuer key",
		Argv: []string{"python3", "-c", "print('no')"},
	}); !errors.Is(err, syncbundle.ErrInvalidSignature) {
		t.Fatalf("old issuer err = %v, want ErrInvalidSignature", err)
	}
	if len(env.push.Notifications()) != 0 {
		t.Fatal("old issuer key created phone push")
	}
}
