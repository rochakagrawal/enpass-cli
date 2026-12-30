package passkey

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
	"github.com/hazcod/enpass-cli/pkg/agentvault/offline"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

const (
	e2eDummyUser = "dummy-cloud-user@example.test"
	e2eDummyPass = "dummy-cloud-pass/value +x"
	e2eOrigin    = "http://127.0.0.1:8080"
)

func boolPtr(v bool) *bool { return &v }

func (e *testEnv) waitPendingRequestID(timeout time.Duration) string {
	e.t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		e.svc.mu.Lock()
		id := ""
		for reqID, st := range e.svc.requests {
			if st.Status == RequestStatusPending && statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, e.now) == RequestStatusPending {
				id = reqID
				break
			}
		}
		e.svc.mu.Unlock()
		if id != "" {
			return id
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.t.Fatal("timed out waiting for pending approval request")
	return ""
}

func TestPasskeyOfflineRunnerDummyEndToEnd(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)

	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-coleman-uuid", Title: "Dummy Coleman (passkey E2E)", Field: "password",
		Kind: "website_login", RiskClass: syncbundle.ExportRiskLow,
		MacAllowed: boolPtr(true), MacOffAllowed: true, SyncAllowed: boolPtr(true),
		CommandExecutionAllowed: boolPtr(false),
		Origin:                  e2eOrigin, AllowedOrigins: []string{e2eOrigin},
		UsernameField: "username", PasswordField: "password",
		MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "dummy-passkey-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-coleman-uuid", Field: "username", Value: e2eDummyUser},
			{UUID: "dummy-coleman-uuid", Field: "password", Value: e2eDummyPass},
		},
		RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          env.now,
		ExpiresAt:          env.now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}
	runnerAudit := filepath.Join(t.TempDir(), "runner-audit.jsonl")
	injector := &weblogin.MockInjector{ExpectOrigin: e2eOrigin}
	relayVerifier := NewRelayVerifier(env.client)
	relayVerifier.Now = env.nowFn
	runner := &offline.Runner{
		Bundle:               bundle,
		RecipientPrivateKey:  recipient,
		IssuerPublicKey:      issuerPub,
		Policy:               policy,
		PhonePublicKey:       nil,
		Relay:                env.client,
		LoginInjector:        injector,
		ApprovalVerification: relayVerifier,
		Auditor:              agentvault.NewAuditor(runnerAudit),
		Now:                  env.nowFn,
		RequestTTL:           60 * time.Second,
		PollInterval:         5 * time.Millisecond,
	}

	type outcome struct {
		res offline.WebsiteLoginRunResult
		err error
	}

	// Approve through the real public WebAuthn API and software passkey.
	done1 := make(chan outcome, 1)
	ctx1, cancel1 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel1()
	go func() {
		res, err := runner.RunWebsiteLogin(ctx1, offline.WebsiteLoginRunRequest{
			Agent: "muse-cloud-agent", UUID: "dummy-coleman-uuid", Origin: e2eOrigin,
			Reason: "dummy passkey Mac-off login fill",
		})
		done1 <- outcome{res: res, err: err}
	}()
	reqID := env.waitPendingRequestID(3 * time.Second)

	env.svc.mu.Lock()
	st := env.svc.requests[reqID]
	rawReq, _ := json.Marshal(st.Request)
	env.svc.mu.Unlock()
	for _, secret := range []string{e2eDummyUser, e2eDummyPass} {
		if strings.Contains(string(rawReq), secret) {
			t.Fatalf("approval request metadata leaked secret %q", secret)
		}
	}
	status, body := env.approveWith(auth, reqID, assertSpec{})
	if status != 200 {
		t.Fatalf("passkey approve status=%d body=%s", status, body)
	}
	out1 := <-done1
	if out1.err != nil {
		t.Fatalf("RunWebsiteLogin approve: %v", out1.err)
	}
	if !out1.res.OK || out1.res.Status != "filled" || out1.res.FillMode != "username_password" {
		t.Fatalf("unexpected receipt: %+v", out1.res)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 || string(calls[0].Username) != e2eDummyUser || string(calls[0].Password) != e2eDummyPass {
		t.Fatalf("unexpected injector calls: %+v", calls)
	}
	runnerAuditData, err := os.ReadFile(runnerAudit)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(runnerAuditData)
	for _, secret := range []string{e2eDummyUser, e2eDummyPass} {
		if strings.Contains(audit, secret) {
			t.Fatalf("runner audit leaked secret %q", secret)
		}
	}
	for _, want := range []string{`"event":"sync_phone_approval"`, `"approved":true`, `"event":"sync_website_login_inject"`, `"result":"ok"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("runner audit missing %s: %s", want, audit)
		}
	}

	// Deny through the public page: runner gets ErrApprovalDenied and does not fill.
	done2 := make(chan outcome, 1)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	go func() {
		res, err := runner.RunWebsiteLogin(ctx2, offline.WebsiteLoginRunRequest{
			Agent: "muse-cloud-agent", UUID: "dummy-coleman-uuid", Origin: e2eOrigin,
			Reason: "dummy passkey deny",
		})
		done2 <- outcome{res: res, err: err}
	}()
	reqID2 := env.waitPendingRequestID(3 * time.Second)
	status, body = env.postPublic("/api/approve/"+reqID2+"/deny", map[string]any{})
	if status != 200 {
		t.Fatalf("deny status=%d body=%s", status, body)
	}
	out2 := <-done2
	if !errors.Is(out2.err, agentvault.ErrApprovalDenied) {
		t.Fatalf("denied runner err=%v, want ErrApprovalDenied", out2.err)
	}
	if len(injector.CallsSnapshot()) != 1 {
		t.Fatal("denied approval reached fill injector")
	}
}
