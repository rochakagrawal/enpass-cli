package passkey

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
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
	approvalURLs := make(chan string, 4)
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
		ApprovalRequested: func(requestID, approvalURL string) error {
			approvalURLs <- approvalURL
			return nil
		},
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
			Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: e2eOrigin,
			Reason: "dummy passkey Mac-off login fill",
		})
		done1 <- outcome{res: res, err: err}
	}()
	reqID := env.waitPendingRequestID(3 * time.Second)
	select {
	case approvalURL := <-approvalURLs:
		if approvalURL != env.origin+"/approve/"+reqID {
			t.Fatalf("approval_url = %q, want %q", approvalURL, env.origin+"/approve/"+reqID)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ApprovalRequested callback did not receive approval URL")
	}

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
	if !out1.res.OK || out1.res.Status != "submitted" || out1.res.FillMode != "username_password" {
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
			Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: e2eOrigin,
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

func TestPasskeyOfflineRunnerDummyCommandAPIKeyEndToEnd(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)

	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	const apiSecret = "dummy-passkey-api-key/value +x"
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-api-key-uuid", Title: "Dummy API Key (passkey command E2E)",
		Kind: agentvault.PolicyKindAPIKey, Field: "password", Env: "DUMMY_API_KEY",
		RiskClass: syncbundle.ExportRiskLow, MacOffAllowed: true, SyncAllowed: boolPtr(true),
		CommandExecutionAllowed: boolPtr(true),
		AllowedCommands:         []string{"python3"}, MaxTimeoutSeconds: 30, MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatalf("api_key policy rejects command item: %v", err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "dummy-passkey-command-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-api-key-uuid", Field: "password", Value: apiSecret},
		},
		RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          env.now,
		ExpiresAt:          env.now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seal api_key bundle: %v", err)
	}
	tracker := syncbundle.NewRevocationTracker(issuerPub)
	rev1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: env.now.Unix()}
	if err := syncbundle.SignRevocationList(issuerPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "runner-command-audit.jsonl")
	relayVerifier := NewRelayVerifier(env.client)
	relayVerifier.Now = env.nowFn
	runner := &offline.Runner{
		Bundle:               bundle,
		RecipientPrivateKey:  recipient,
		IssuerPublicKey:      issuerPub,
		Policy:               policy,
		Revocations:          tracker,
		Relay:                env.client,
		ApprovalVerification: relayVerifier,
		Auditor:              agentvault.NewAuditor(auditPath),
		Now:                  env.nowFn,
		RequestTTL:           60 * time.Second,
		PollInterval:         5 * time.Millisecond,
	}
	script := `import os, base64, urllib.parse
s = os.environ["DUMMY_API_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
`
	type outcome struct {
		res agentvault.RunResult
		err error
	}
	done := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		res, err := runner.Run(ctx, offline.RunRequest{
			Agent: "Muse", UUID: "dummy-api-key-uuid", Field: "password",
			Reason: "dummy passkey Mac-off API key command",
			Argv:   []string{"python3", "-c", script}, Cwd: "/tmp",
		})
		done <- outcome{res: res, err: err}
	}()
	reqID := env.waitPendingRequestID(3 * time.Second)
	env.svc.mu.Lock()
	st := env.svc.requests[reqID]
	req := st.Request
	rawReq, _ := json.Marshal(req)
	env.svc.mu.Unlock()
	if req.Kind != agentvault.PolicyKindAPIKey || req.Agent != "Muse" || req.UUID != "dummy-api-key-uuid" ||
		req.Title != "Dummy API Key (passkey command E2E)" || req.Field != "password" || req.Env != "DUMMY_API_KEY" ||
		req.Reason != "dummy passkey Mac-off API key command" || len(req.Argv) != 3 || req.Argv[0] != "python3" ||
		req.Cwd != "/tmp" || req.ExpiresAt <= env.now.Unix() {
		t.Fatalf("approval request metadata incomplete: %+v", req)
	}
	if strings.Contains(string(rawReq), apiSecret) {
		t.Fatalf("approval request leaked secret: %s", rawReq)
	}
	// Public passkey page shows exact command/env/item/reason/expiry and no secret.
	status, page := env.do("GET", env.public.URL+"/approve/"+reqID, nil, nil)
	if status != 200 {
		t.Fatalf("approval page status=%d", status)
	}
	pageText := string(page)
	for _, want := range []string{
		"Dummy API Key (passkey command E2E)", "DUMMY_API_KEY", "password", "python3",
		"dummy passkey Mac-off API key command", "API key command", "Expires", "Face ID",
	} {
		if !strings.Contains(pageText, want) {
			t.Errorf("approval page missing %q", want)
		}
	}
	if strings.Contains(pageText, apiSecret) {
		t.Fatal("approval page leaked api key value")
	}
	status, body := env.approveWith(auth, reqID, assertSpec{})
	if status != 200 {
		t.Fatalf("passkey approve status=%d body=%s", status, body)
	}
	out := <-done
	if out.err != nil {
		t.Fatalf("Runner.Run approve: %v", out.err)
	}
	if out.res.ExitCode != 0 || strings.Count(out.res.Stdout, "[REDACTED]") != 3 || strings.Contains(out.res.Stdout, apiSecret) {
		t.Fatalf("unexpected masked command result: %+v", out.res)
	}
	variants := append([]string{apiSecret}, agentvault.SecretVariants(apiSecret)...)
	for _, v := range variants {
		if strings.Contains(out.res.Stdout, v) || strings.Contains(out.res.Stderr, v) {
			t.Fatalf("command output leaked secret variant %q", v)
		}
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditData)
	for _, v := range variants {
		if strings.Contains(audit, v) {
			t.Fatalf("runner audit leaked secret variant %q", v)
		}
	}
	for _, want := range []string{
		`"event":"sync_phone_request"`, `"kind":"api_key"`, `"event":"sync_phone_approval"`, `"approved":true`,
		`"event":"sync_decrypt"`, `"event":"sync_run"`, `"exit_code":0`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("runner audit missing %s: %s", want, audit)
		}
	}
	// Replay of the already-decided approval cannot create another run.
	if status, _ := env.do("GET", env.public.URL+"/api/approve/"+reqID+"/options", nil, nil); status != http.StatusConflict {
		t.Fatalf("replayed approval options status=%d want 409", status)
	}
	// Revocation after approval: a new request is rejected before phone push.
	rev2 := &syncbundle.RevocationList{
		Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: env.now.Add(time.Minute).Unix(),
		Revoked: []syncbundle.Revocation{{BundleID: bundle.ID, ItemUUID: "dummy-api-key-uuid", Field: "password", Reason: "dummy rotate"}},
	}
	if err := syncbundle.SignRevocationList(issuerPriv, rev2); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev2); err != nil {
		t.Fatal(err)
	}
	if _, err := runner.Run(context.Background(), offline.RunRequest{
		Agent: "Muse", UUID: "dummy-api-key-uuid", Field: "password", Reason: "revoked",
		Argv: []string{"python3", "-c", "print('no')"}, Cwd: "/tmp",
	}); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked api_key command err=%v, want ErrItemRevoked", err)
	}
	// website_login items stay fill+submit only and are never command-executed.
	loginPolicy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-login-uuid", Title: "Dummy Login", Field: "password", Kind: agentvault.PolicyKindWebsiteLogin,
		RiskClass: syncbundle.ExportRiskLow, MacOffAllowed: true, SyncAllowed: boolPtr(true),
		CommandExecutionAllowed: boolPtr(false),
		Origin:                  e2eOrigin, AllowedOrigins: []string{e2eOrigin},
		UsernameField: "username", PasswordField: "password", MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	loginRunner := *runner
	loginRunner.Policy = loginPolicy
	if _, err := loginRunner.Run(context.Background(), offline.RunRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Field: "password", Reason: "must never execute",
		Argv: []string{"python3", "-c", "print('no')"}, Cwd: "/tmp",
	}); err == nil || !errors.Is(err, syncbundle.ErrNotEligibleForOffline) {
		t.Fatalf("website_login command execution err=%v, want ErrNotEligibleForOffline", err)
	}
}
