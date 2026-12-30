package offline

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

const (
	loginDummyUser = "dummy-cloud-user@example.test"
	loginDummyPass = "dummy-cloud-pass/value +x"
	loginOrigin    = "http://127.0.0.1:8080"
)

type loginTestEnv struct {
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
	injector    *weblogin.MockInjector
}

func newLoginTestEnv(t *testing.T) *loginTestEnv {
	t.Helper()
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	env := &loginTestEnv{t: t, now: time.Unix(1_800_000_000, 0)}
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
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-coleman-uuid", Title: "Coleman Research (dummy)", Field: "password",
		Kind: "website_login", RiskClass: syncbundle.ExportRiskLow,
		MacAllowed: boolPointer(true), MacOffAllowed: true, SyncAllowed: boolPointer(true),
		CommandExecutionAllowed: boolPointer(false),
		Origin:                  loginOrigin, AllowedOrigins: []string{loginOrigin},
		UsernameField: "username", PasswordField: "password",
		MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "dummy-login-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-coleman-uuid", Field: "username", Value: loginDummyUser},
			{UUID: "dummy-coleman-uuid", Field: "password", Value: loginDummyPass},
		},
		RecipientPublicKey: recipient.PublicKey(), IssuerPrivateKey: issuerPriv,
		CreatedAt: env.now, ExpiresAt: env.now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seal gated dummy login bundle: %v", err)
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
	env.auditPath = filepath.Join(t.TempDir(), "offline-login-audit.jsonl")
	env.injector = &weblogin.MockInjector{ExpectOrigin: loginOrigin}
	return env
}

func boolPointer(v bool) *bool { return &v }

func (e *loginTestEnv) newRunner(tracker *syncbundle.RevocationTracker) *Runner {
	return &Runner{
		Bundle: e.bundle, RecipientPrivateKey: e.recipient, IssuerPublicKey: e.issuerPub,
		Policy: e.policy, Revocations: tracker, PhonePublicKey: e.phonePub,
		Relay: e.relayClient, LoginInjector: e.injector,
		Auditor: agentvault.NewAuditor(e.auditPath), Now: e.nowFn,
		RequestTTL: 20 * time.Second, PollInterval: 5 * time.Millisecond,
	}
}

func (e *loginTestEnv) runPhoneActor(ctx context.Context, decision string, onRequest func(phone.ApprovalRequest) error) <-chan error {
	done := make(chan error, 1)
	go func() {
		seen := 0
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			notes := e.push.Notifications()
			for seen < len(notes) {
				req, err := e.relayClient.GetRequest(ctx, notes[seen].RequestID)
				seen++
				if err != nil {
					done <- err
					return
				}
				if onRequest != nil {
					if err := onRequest(req); err != nil {
						done <- err
						return
					}
				}
				expires := e.now.Add(15 * time.Second)
				if reqExp := time.Unix(req.ExpiresAt, 0); reqExp.Before(expires) {
					expires = reqExp
				}
				signed, err := phone.SignDecision(e.phonePriv, phone.SignedDecision{
					RequestID: req.ID, RequestHash: req.RequestHash, Decision: decision,
					IssuedAt: e.now.Unix(), ExpiresAt: expires.Unix(),
				})
				if err != nil {
					done <- err
					return
				}
				if err := e.relayClient.SubmitDecision(ctx, signed); err != nil {
					done <- err
					return
				}
				done <- nil
				return
			}
			select {
			case <-ctx.Done():
				done <- ctx.Err()
				return
			case <-tick.C:
			}
		}
	}()
	return done
}

func assertNoDummySecrets(t *testing.T, data string) {
	t.Helper()
	for _, secret := range []string{loginDummyUser, loginDummyPass} {
		for _, v := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(data, v) {
				t.Fatalf("leaked secret variant %q in %s", v, data)
			}
		}
		if strings.Contains(data, base64.StdEncoding.EncodeToString([]byte(secret))) ||
			strings.Contains(data, url.QueryEscape(secret)) {
			t.Fatalf("leaked encoded secret in %s", data)
		}
	}
}

func TestWebsiteLoginRunnerPhoneApprovalDummyFillMetadataOnly(t *testing.T) {
	env := newLoginTestEnv(t)
	tracker := syncbundle.NewRevocationTracker(env.issuerPub)
	rev1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: env.now.Unix()}
	if err := syncbundle.SignRevocationList(env.issuerPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	runner := env.newRunner(tracker)
	actorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	actorDone := env.runPhoneActor(actorCtx, phone.DecisionApprove, func(req phone.ApprovalRequest) error {
		if req.Kind != "website_login" || req.Origin != loginOrigin || req.UUID != "dummy-coleman-uuid" ||
			req.UsernameField != "username" || req.PasswordField != "password" ||
			req.Action != WebsiteLoginAction || req.Agent != "Muse" || len(req.Argv) != 0 || req.Env != "" {
			return errors.New("phone approval metadata incomplete or command-ish")
		}
		raw, _ := json.Marshal(req)
		for _, s := range []string{loginDummyUser, loginDummyPass} {
			if strings.Contains(string(raw), s) {
				return errors.New("phone request leaked credential")
			}
		}
		return nil
	})
	result, err := runner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "dummy Mac-off login fill",
	})
	if err != nil {
		t.Fatalf("RunWebsiteLogin: %v", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("dummy phone actor: %v", err)
	}
	if !result.OK || result.Status != "submitted" || result.FillMode != "username_password" ||
		result.ItemUUID != "dummy-coleman-uuid" || result.Origin != loginOrigin || result.RequestID == "" {
		t.Fatalf("unexpected receipt: %+v", result)
	}
	calls := env.injector.CallsSnapshot()
	if len(calls) != 1 || string(calls[0].Username) != loginDummyUser || string(calls[0].Password) != loginDummyPass ||
		calls[0].Origin != loginOrigin || !calls[0].FillUsername {
		t.Fatalf("unexpected bridge fill request: %+v", calls)
	}
	resultJSON, _ := json.Marshal(result)
	assertNoDummySecrets(t, string(resultJSON))
	auditBytes, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	assertNoDummySecrets(t, audit)
	for _, want := range []string{
		`"event":"sync_phone_request"`, `"kind":"website_login"`, `"event":"sync_phone_approval"`,
		`"approved":true`, `"event":"sync_login_decrypt"`, `"result":"ok"`,
		`"event":"sync_website_login_inject"`, `"result":"ok"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}

func TestWebsiteLoginRunnerPolicyOriginRevokeDenyAndVerifierFailures(t *testing.T) {
	env := newLoginTestEnv(t)
	runner := env.newRunner(nil)

	// Origin mismatch against policy denied before phone push/decrypt.
	if _, err := runner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: "https://evil.example", Reason: "wrong origin",
	}); !errors.Is(err, agentvault.ErrOriginNotAllowed) {
		t.Fatalf("wrong origin err=%v, want ErrOriginNotAllowed", err)
	}
	if len(env.push.Notifications()) != 0 {
		t.Fatal("wrong origin created phone push")
	}

	// Missing bridge injector fails closed before phone push.
	noBridge := env.newRunner(nil)
	noBridge.LoginInjector = nil
	if _, err := noBridge.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "no bridge",
	}); !errors.Is(err, ErrLoginInjectorUnavailable) {
		t.Fatalf("nil injector err=%v, want ErrLoginInjectorUnavailable", err)
	}
	if len(env.push.Notifications()) != 0 {
		t.Fatal("nil injector created phone push")
	}

	// Denied phone approval: no decrypt/inject.
	denyEnv := newLoginTestEnv(t)
	denyRunner := denyEnv.newRunner(nil)
	actorCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	actorDone := denyEnv.runPhoneActor(actorCtx, phone.DecisionDeny, nil)
	if _, err := denyRunner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "phone deny",
	}); !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("deny err=%v, want ErrApprovalDenied", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatal(err)
	}
	cancel()
	if len(denyEnv.injector.CallsSnapshot()) != 0 {
		t.Fatal("denied phone approval reached bridge injector")
	}

	// Extension origin mismatch returns metadata receipt, no secret.
	mismatchEnv := newLoginTestEnv(t)
	mismatchEnv.injector = &weblogin.MockInjector{ExpectOrigin: "https://different.example"}
	mismatchRunner := mismatchEnv.newRunner(nil)
	mismatchCtx, mismatchCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer mismatchCancel()
	mismatchDone := mismatchEnv.runPhoneActor(mismatchCtx, phone.DecisionApprove, nil)
	receipt, err := mismatchRunner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "extension mismatch",
	})
	if err != nil || receipt.OK || receipt.Status != "origin_mismatch" {
		t.Fatalf("extension mismatch receipt=%+v err=%v", receipt, err)
	}
	if err := <-mismatchDone; err != nil {
		t.Fatal(err)
	}
	audit, _ := os.ReadFile(mismatchEnv.auditPath)
	assertNoDummySecrets(t, string(audit))

	// Revoked after approval: re-check before decrypt blocks injector.
	revEnv := newLoginTestEnv(t)
	tracker := syncbundle.NewRevocationTracker(revEnv.issuerPub)
	rev1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: revEnv.now.Unix()}
	if err := syncbundle.SignRevocationList(revEnv.issuerPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	revRunner := revEnv.newRunner(tracker)
	revCtx, revCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer revCancel()
	revDone := revEnv.runPhoneActor(revCtx, phone.DecisionApprove, func(phone.ApprovalRequest) error {
		rev2 := &syncbundle.RevocationList{
			Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: revEnv.now.Add(time.Minute).Unix(),
			Revoked: []syncbundle.Revocation{{BundleID: revEnv.bundle.ID, ItemUUID: "dummy-coleman-uuid", Field: "password", Reason: "test revoke"}},
		}
		if err := syncbundle.SignRevocationList(revEnv.issuerPriv, rev2); err != nil {
			return err
		}
		return tracker.Apply(rev2)
	})
	if _, err := revRunner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "revoked after approval",
	}); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked err=%v, want ErrItemRevoked", err)
	}
	if err := <-revDone; err != nil {
		t.Fatal(err)
	}
	if len(revEnv.injector.CallsSnapshot()) != 0 {
		t.Fatal("revoked item reached injector")
	}

	// Approval-token verification interface can fail closed (e.g. verifier
	// rejection); no decrypt/inject.
	verErr := errors.New("synthetic approval token rejected")
	verEnv := newLoginTestEnv(t)
	verRunner := verEnv.newRunner(nil)
	verRunner.ApprovalVerification = rejectingVerifier{err: verErr}
	verCtx, verCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer verCancel()
	verDone := verEnv.runPhoneActor(verCtx, phone.DecisionApprove, nil)
	if _, err := verRunner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "verifier reject",
	}); !errors.Is(err, verErr) {
		t.Fatalf("verifier reject err=%v, want synthetic error", err)
	}
	if err := <-verDone; err != nil {
		t.Fatal(err)
	}
	if len(verEnv.injector.CallsSnapshot()) != 0 {
		t.Fatal("verifier-rejected request reached injector")
	}
}

type rejectingVerifier struct{ err error }

func (v rejectingVerifier) VerifyAndConsume(phone.SignedDecision, string) error { return v.err }

func TestWebsiteLoginRunnerFillOnlyFieldFillAndChallenge(t *testing.T) {
	for _, tc := range []struct {
		name       string
		req        WebsiteLoginRunRequest
		wantStatus string
		wantOK     bool
		wantSubmit bool
		wantCall   func(agentvault.WebsiteLoginInjection) error
		wantAction string
	}{
		{
			name: "explicit fill-only",
			req: WebsiteLoginRunRequest{
				Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "fill only",
				Submit: boolPointer(false),
			},
			wantStatus: "filled", wantOK: true, wantSubmit: false,
			wantAction: agentvault.WebsiteLoginActionFor(false, "", ""),
			wantCall: func(c agentvault.WebsiteLoginInjection) error {
				if c.Submit || !c.FillUsername || string(c.Username) != loginDummyUser || string(c.Password) != loginDummyPass {
					return errors.New("fill-only injection payload wrong")
				}
				return nil
			},
		},
		{
			name: "page field fill password",
			req: WebsiteLoginRunRequest{
				Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "field fill",
				Field: "password", TargetField: "new-password",
			},
			wantStatus: "filled", wantOK: true, wantSubmit: false,
			wantAction: agentvault.WebsiteLoginActionFor(false, "password", "new-password"),
			wantCall: func(c agentvault.WebsiteLoginInjection) error {
				if c.Submit || c.FillUsername || len(c.Username) != 0 || string(c.Password) != loginDummyPass ||
					c.FillField != "password" || c.TargetField != "new-password" {
					return errors.New("single-field injection payload wrong")
				}
				return nil
			},
		},
		{
			name: "challenge detected",
			req: WebsiteLoginRunRequest{
				Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: loginOrigin, Reason: "challenge",
			},
			wantStatus: "challenge_detected", wantOK: false, wantSubmit: true,
			wantAction: agentvault.WebsiteLoginActionFor(true, "", ""),
			wantCall: func(c agentvault.WebsiteLoginInjection) error {
				if !c.Submit || !c.FillUsername {
					return errors.New("challenge request should still attempt fill+submit path")
				}
				return nil
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := newLoginTestEnv(t)
			if tc.wantStatus == "challenge_detected" {
				env.injector.FailStatus = "challenge_detected"
			}
			runner := env.newRunner(nil)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			done := env.runPhoneActor(ctx, phone.DecisionApprove, func(req phone.ApprovalRequest) error {
				if req.Agent != "Muse" || req.Action != tc.wantAction ||
					(req.Submit == nil) || *req.Submit != tc.wantSubmit {
					return fmt.Errorf("unexpected phone metadata: action=%q submit=%v", req.Action, req.Submit)
				}
				if tc.req.Field != "" && (req.FillField != tc.req.Field || req.TargetField != tc.req.TargetField) {
					return fmt.Errorf("phone request missing field metadata: %+v", req)
				}
				return nil
			})
			result, err := runner.RunWebsiteLogin(context.Background(), tc.req)
			if err != nil {
				t.Fatalf("RunWebsiteLogin: %v", err)
			}
			if err := <-done; err != nil {
				t.Fatalf("phone actor: %v", err)
			}
			if result.OK != tc.wantOK || result.Status != tc.wantStatus {
				t.Fatalf("receipt = %+v, want ok=%v status=%q", result, tc.wantOK, tc.wantStatus)
			}
			calls := env.injector.CallsSnapshot()
			if len(calls) != 1 {
				t.Fatalf("injection calls = %d, want 1", len(calls))
			}
			if err := tc.wantCall(calls[0]); err != nil {
				t.Fatal(err)
			}
			resultJSON, _ := json.Marshal(result)
			assertNoDummySecrets(t, string(resultJSON))
			audit, _ := os.ReadFile(env.auditPath)
			assertNoDummySecrets(t, string(audit))
		})
	}
}
