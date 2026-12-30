package passkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
)

type testEnv struct {
	t         *testing.T
	now       time.Time
	nowFn     func() time.Time
	rpid      string
	origin    string
	cfg       Config
	svc       *Service
	public    *httptest.Server
	local     *httptest.Server
	client    *Client
	credPath  string
	tokenPath string
	auditPath string
	auth      *softAuthenticator
}

func newTestEnv(t *testing.T, mods ...func(*Config)) *testEnv {
	t.Helper()
	dir := t.TempDir()
	env := &testEnv{
		t:         t,
		now:       time.Unix(1_800_000_000, 0),
		credPath:  filepath.Join(dir, "credential.json"),
		tokenPath: filepath.Join(dir, "enrollment-token.json"),
		auditPath: filepath.Join(dir, "audit.jsonl"),
	}
	env.nowFn = func() time.Time { return env.now }
	if _, err := WriteEnrollmentToken(env.tokenPath, 24*time.Hour, env.now); err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		RPID:           "approve.example.test",
		RPDisplayName:  "Enpass Agent Approve Test",
		RPOrigins:      []string{"https://approve.example.test"},
		CredentialPath: env.credPath,
		TokenPath:      env.tokenPath,
		AuditPath:      env.auditPath,
		LocalToken:     "dummy-local-api-token-0123456789abcdef",
		Now:            env.nowFn,
		RegisterLimit:  10000,
		ApproveLimit:   10000,
	}
	for _, mod := range mods {
		mod(&cfg)
	}
	env.cfg = cfg
	env.rpid = cfg.RPID
	env.origin = cfg.RPOrigins[0]
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	env.svc = svc
	env.public = httptest.NewServer(svc.PublicHandler())
	env.local = httptest.NewServer(svc.LocalHandler())
	t.Cleanup(env.public.Close)
	t.Cleanup(env.local.Close)
	env.client = NewClient(env.local.URL)
	env.client.Now = env.nowFn
	env.client.Token = cfg.LocalToken
	return env
}

func (e *testEnv) do(method, url string, body []byte, headers map[string]string) (int, []byte) {
	e.t.Helper()
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		e.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		e.t.Fatal(err)
	}
	return resp.StatusCode, data
}

func (e *testEnv) postPublic(path string, payload any) (int, []byte) {
	e.t.Helper()
	raw, err := json.Marshal(payload)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.postPublicRaw(path, raw)
}

func (e *testEnv) postPublicRaw(path string, raw []byte) (int, []byte) {
	e.t.Helper()
	return e.do("POST", e.public.URL+path, raw, map[string]string{
		"Content-Type": "application/json",
		"Origin":       e.origin,
	})
}

func (e *testEnv) readToken() string {
	e.t.Helper()
	var file enrollmentTokenFile
	data, err := os.ReadFile(e.tokenPath)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := json.Unmarshal(data, &file); err != nil {
		e.t.Fatal(err)
	}
	return file.Token
}

func (e *testEnv) register(auth *softAuthenticator) {
	e.t.Helper()
	token := e.readToken()
	status, data := e.postPublic("/api/register/begin", map[string]string{"token": token})
	if status != http.StatusOK {
		e.t.Fatalf("register begin status=%d body=%s", status, data)
	}
	var begin struct {
		FlowID    string `json:"flow_id"`
		PublicKey struct {
			Challenge protocol.URLEncodedBase64 `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal(data, &begin); err != nil {
		e.t.Fatalf("decode register begin: %v", err)
	}
	raw := auth.create(e.t, begin.PublicKey.Challenge.String())
	status, data = e.postPublic("/api/register/finish", map[string]any{
		"flow_id":    begin.FlowID,
		"credential": json.RawMessage(raw),
	})
	if status != http.StatusOK {
		e.t.Fatalf("register finish status=%d body=%s", status, data)
	}
}

func newDummyRequest(now time.Time, id string, ttl time.Duration, mutate func(*phone.ApprovalRequest)) (phone.ApprovalRequest, error) {
	req := phone.ApprovalRequest{
		Version:       phone.ProtocolVersion,
		ID:            id,
		Agent:         "Muse",
		UUID:          "dummy-coleman-uuid",
		Title:         "Dummy Coleman <Research>",
		Field:         "password",
		Env:           "",
		Reason:        "dummy Mac-off login fill test",
		Kind:          "website_login",
		Origin:        "https://app.example.test",
		Action:        "Fill username + password and submit the login on the active browser tab",
		UsernameField: "username",
		PasswordField: "password",
		Submit:        boolPtr(true),
		CreatedAt:     now.Unix(),
		ExpiresAt:     now.Add(ttl).Unix(),
	}
	if mutate != nil {
		mutate(&req)
	}
	return phone.SealRequest(req)
}

func (e *testEnv) submitRequest(id string, ttl time.Duration, mutate func(*phone.ApprovalRequest)) (phone.ApprovalRequest, CreateResponse) {
	e.t.Helper()
	req, err := newDummyRequest(e.now, id, ttl, mutate)
	if err != nil {
		e.t.Fatal(err)
	}
	nonceRaw, _ := randomBytes(18)
	payload := CreateRequest{Request: req, Nonce: base64.RawURLEncoding.EncodeToString(nonceRaw)}
	raw, _ := json.Marshal(payload)
	status, data := e.do("POST", e.local.URL+"/v1/requests", raw, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + e.cfg.LocalToken})
	if status != http.StatusAccepted {
		e.t.Fatalf("create request status=%d body=%s", status, data)
	}
	var created CreateResponse
	if err := json.Unmarshal(data, &created); err != nil {
		e.t.Fatal(err)
	}
	return req, created
}

func (e *testEnv) approvalOptions(id string) (int, protocol.PublicKeyCredentialRequestOptions, []byte) {
	e.t.Helper()
	var opts protocol.PublicKeyCredentialRequestOptions
	status, data := e.do("GET", e.public.URL+"/api/approve/"+id+"/options", nil, nil)
	if status == http.StatusOK {
		var resp struct {
			PublicKey protocol.PublicKeyCredentialRequestOptions `json:"publicKey"`
		}
		if err := json.Unmarshal(data, &resp); err != nil {
			e.t.Fatalf("decode assertion options: %v body=%s", err, data)
		}
		opts = resp.PublicKey
	}
	return status, opts, data
}

func (e *testEnv) approveWith(auth *softAuthenticator, id string, spec assertSpec) (int, []byte) {
	e.t.Helper()
	status, opts, data := e.approvalOptions(id)
	if status != http.StatusOK {
		e.t.Fatalf("approval options status=%d body=%s", status, data)
	}
	raw := auth.assert(e.t, opts.Challenge.String(), spec)
	return e.postPublicRaw("/api/approve/"+id+"/assertion", raw)
}

func (e *testEnv) status(id string) RequestStatus {
	e.t.Helper()
	st, err := e.client.GetStatus(context.Background(), id)
	if err != nil {
		e.t.Fatalf("GetStatus: %v", err)
	}
	return st
}

func TestPasskeyRegistrationAndApprovalFlow(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	token := env.readToken()
	env.register(auth)

	// Credential file is 0600 JSON and does not contain the raw token.
	info, err := os.Stat(env.credPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("credential mode = %04o, want 0600", info.Mode().Perm())
	}
	credData, err := os.ReadFile(env.credPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(credData), token) {
		t.Fatal("credential file contains raw enrollment token")
	}
	if _, err := os.Stat(env.tokenPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("enrollment token file still exists after single-use registration: %v", err)
	}

	req, created := env.submitRequest("req-approve-1", 60*time.Second, nil)
	if created.ApprovalURL != env.origin+"/approve/"+req.ID {
		t.Fatalf("approval_url = %q", created.ApprovalURL)
	}
	status, page := env.do("GET", env.public.URL+"/approve/"+req.ID, nil, nil)
	if status != http.StatusOK {
		t.Fatalf("approve page status=%d", status)
	}
	html := string(page)
	for _, want := range []string{
		"Dummy Coleman &lt;Research&gt;",
		req.Origin,
		req.Agent,
		req.Reason,
		req.RequestHash,
		created.Nonce,
		"Approve with Face ID",
		"Deny",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("approve page missing %q", want)
		}
	}
	if strings.Contains(html, "<script>Dummy") || strings.Contains(html, "<Research>") {
		t.Fatal("approve page did not escape metadata")
	}

	status, opts, data := env.approvalOptions(req.ID)
	if status != http.StatusOK {
		t.Fatalf("options status=%d body=%s", status, data)
	}
	if opts.RelyingPartyID != env.rpid || opts.UserVerification != protocol.VerificationRequired {
		t.Fatalf("unexpected options rp/uv: %q %q", opts.RelyingPartyID, opts.UserVerification)
	}
	if len(opts.AllowedCredentials) != 1 || !bytes.Equal(opts.AllowedCredentials[0].CredentialID, auth.credID) {
		t.Fatalf("unexpected allowed credentials: %+v", opts.AllowedCredentials)
	}
	if len(opts.Challenge) != 32 {
		t.Fatalf("challenge length = %d, want 32", len(opts.Challenge))
	}
	rawAssertion := auth.assert(t, opts.Challenge.String(), assertSpec{})
	status, data = env.postPublicRaw("/api/approve/"+req.ID+"/assertion", rawAssertion)
	if status != http.StatusOK {
		t.Fatalf("assertion status=%d body=%s", status, data)
	}
	st := env.status(req.ID)
	if st.Status != RequestStatusApproved || st.RequestHash != req.RequestHash || st.Nonce != created.Nonce || st.DecidedAt == 0 {
		t.Fatalf("unexpected approved status: %+v", st)
	}
	decision, err := env.client.WaitForDecision(context.Background(), req.ID, time.Second, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForDecision: %v", err)
	}
	if decision.Decision != phone.DecisionApprove || decision.RequestHash != req.RequestHash || decision.Nonce != created.Nonce {
		t.Fatalf("unexpected decision: %+v", decision)
	}
	verifier := NewRelayVerifier(env.client)
	verifier.Now = env.nowFn
	if err := verifier.VerifyAndConsume(*decision, req.RequestHash); err != nil {
		t.Fatalf("VerifyAndConsume: %v", err)
	}
	if err := verifier.VerifyAndConsume(*decision, req.RequestHash); !errors.Is(err, phone.ErrReplay) {
		t.Fatalf("VerifyAndConsume replay err=%v, want ErrReplay", err)
	}
	// Same valid assertion replay after approval is rejected.
	status, _ = env.postPublicRaw("/api/approve/"+req.ID+"/assertion", rawAssertion)
	if status != http.StatusConflict {
		t.Fatalf("replayed assertion status=%d, want 409", status)
	}
	// Options after approval are rejected.
	status, _, _ = env.approvalOptions(req.ID)
	if status != http.StatusConflict {
		t.Fatalf("options after approval status=%d, want 409", status)
	}

	auditBytes, err := os.ReadFile(env.auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	for _, want := range []string{
		`"event":"passkey_register"`, `"result":"registered"`,
		`"event":"approval_request_created"`, `"event":"approval_assertion"`, `"result":"approved"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
	if strings.Contains(audit, token) || strings.Contains(audit, base64.RawURLEncoding.EncodeToString(rawAssertion)) {
		t.Fatal("audit contains token or assertion")
	}
}

func TestPasskeyAssertionNegativeCases(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)
	req, _ := env.submitRequest("req-negatives", 60*time.Second, nil)
	_, opts, data := env.approvalOptions(req.ID)
	if data == nil || len(opts.Challenge) == 0 {
		t.Fatal("missing challenge")
	}
	challenge := opts.Challenge.String()
	otherAuth := newSoftAuthenticator(t, env.rpid, env.origin)
	wrongChallenge, _ := randomBytes(32)

	cases := []struct {
		name   string
		spec   assertSpec
		status int
	}{
		{"wrong challenge", assertSpec{challenge: base64.RawURLEncoding.EncodeToString(wrongChallenge)}, http.StatusForbidden},
		{"wrong origin", assertSpec{origin: "https://evil.example"}, http.StatusForbidden},
		{"wrong rp id", assertSpec{rpID: "evil.example"}, http.StatusForbidden},
		{"wrong credential id", assertSpec{credential: otherAuth.credID, key: otherAuth.key}, http.StatusForbidden},
		{"same credential id wrong key", assertSpec{key: otherAuth.key}, http.StatusForbidden},
		{"missing user verification flag", assertSpec{omitUV: true}, http.StatusForbidden},
	}
	count := uint32(1)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := auth.assert(t, challenge, tc.spec)
			status, body := env.postPublicRaw("/api/approve/"+req.ID+"/assertion", raw)
			if status != tc.status {
				t.Fatalf("status=%d want %d body=%s", status, tc.status, body)
			}
			if st := env.status(req.ID); st.Status != RequestStatusPending {
				t.Fatalf("request status after rejected assertion = %q, want pending", st.Status)
			}
		})
	}
	// A valid assertion still succeeds afterwards.
	status, body := env.approveWith(auth, req.ID, assertSpec{signCount: &count})
	if status != http.StatusOK {
		t.Fatalf("valid assertion after failures status=%d body=%s", status, body)
	}
	if st := env.status(req.ID); st.Status != RequestStatusApproved {
		t.Fatalf("status=%q want approved", st.Status)
	}
}

func TestPasskeyDenyAndReplay(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)
	req, _ := env.submitRequest("req-deny", 60*time.Second, nil)
	status, data := env.postPublic("/api/approve/"+req.ID+"/deny", map[string]any{})
	if status != http.StatusOK {
		t.Fatalf("deny status=%d body=%s", status, data)
	}
	st := env.status(req.ID)
	if st.Status != RequestStatusDenied || st.DecidedAt == 0 {
		t.Fatalf("denied status=%+v", st)
	}
	decision, err := env.client.WaitForDecision(context.Background(), req.ID, time.Second, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForDecision denied: %v", err)
	}
	if decision.Decision != phone.DecisionDeny {
		t.Fatalf("decision=%q want deny", decision.Decision)
	}
	// Replay deny and assertion after deny both conflict.
	status, _ = env.postPublic("/api/approve/"+req.ID+"/deny", map[string]any{})
	if status != http.StatusConflict {
		t.Fatalf("replayed deny status=%d want 409", status)
	}
	status, opts, _ := env.approvalOptions(req.ID)
	if status != http.StatusConflict {
		t.Fatalf("options after deny status=%d want 409", status)
	}
	raw := auth.assert(t, opts.Challenge.String(), assertSpec{})
	status, _ = env.postPublicRaw("/api/approve/"+req.ID+"/assertion", raw)
	if status != http.StatusConflict {
		t.Fatalf("assertion after deny status=%d want 409", status)
	}
}

func TestPasskeyExpiryAndRequestTTLBound(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)

	// Expiry >120s is rejected by the relay.
	longReq, err := newDummyRequest(env.now, "req-too-long", 121*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(CreateRequest{Request: longReq, Nonce: strings.Repeat("n", 24)})
	status, data := env.do("POST", env.local.URL+"/v1/requests", raw, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + env.cfg.LocalToken})
	if status != http.StatusBadRequest {
		t.Fatalf("121s request status=%d body=%s, want 400", status, data)
	}
	// Tampered hash rejected.
	badReq, _ := newDummyRequest(env.now, "req-bad-hash", 30*time.Second, nil)
	badReq.RequestHash = strings.Repeat("0", 64)
	raw, _ = json.Marshal(CreateRequest{Request: badReq, Nonce: strings.Repeat("n", 24)})
	status, _ = env.do("POST", env.local.URL+"/v1/requests", raw, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer " + env.cfg.LocalToken})
	if status != http.StatusBadRequest {
		t.Fatalf("bad hash status=%d want 400", status)
	}

	req, _ := env.submitRequest("req-expire", 30*time.Second, nil)
	env.now = env.now.Add(31 * time.Second)
	st := env.status(req.ID)
	if st.Status != RequestStatusExpired || st.ExpiresIn != 0 {
		t.Fatalf("status=%+v want expired", st)
	}
	status, _, _ = env.approvalOptions(req.ID)
	if status != http.StatusGone {
		t.Fatalf("options expired status=%d want 410", status)
	}
	rawAssertion := auth.assert(t, base64.RawURLEncoding.EncodeToString(make([]byte, 32)), assertSpec{})
	status, _ = env.postPublicRaw("/api/approve/"+req.ID+"/assertion", rawAssertion)
	if status != http.StatusGone {
		t.Fatalf("assertion expired status=%d want 410", status)
	}
	if _, err := env.client.WaitForDecision(context.Background(), req.ID, 200*time.Millisecond, 5*time.Millisecond); !errors.Is(err, phone.ErrRequestExpired) {
		t.Fatalf("WaitForDecision expired err=%v want ErrRequestExpired", err)
	}
}

func TestPasskeySignCountRegression(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)

	req1, _ := env.submitRequest("req-sign-1", 60*time.Second, nil)
	status, body := env.approveWith(auth, req1.ID, assertSpec{})
	if status != http.StatusOK {
		t.Fatalf("first approval status=%d body=%s", status, body)
	}
	// Stored counter is now 1.
	req2, _ := env.submitRequest("req-sign-2", 60*time.Second, nil)
	regressed := uint32(1)
	status, body = env.approveWith(auth, req2.ID, assertSpec{signCount: &regressed})
	if status != http.StatusForbidden || !strings.Contains(string(body), ErrSignCountRegression.Error()) {
		t.Fatalf("sign regression status=%d body=%s, want 403 regression", status, body)
	}
	if st := env.status(req2.ID); st.Status != RequestStatusPending {
		t.Fatalf("status after sign regression=%q, want pending", st.Status)
	}
	// Non-regressed counter succeeds.
	advanced := uint32(2)
	status, body = env.approveWith(auth, req2.ID, assertSpec{signCount: &advanced})
	if status != http.StatusOK {
		t.Fatalf("advanced counter status=%d body=%s", status, body)
	}
	if st := env.status(req2.ID); st.Status != RequestStatusApproved {
		t.Fatalf("status=%q want approved", st.Status)
	}
}

func TestPasskeyRegistrationTokenSingleUseAndExpiry(t *testing.T) {
	env := newTestEnv(t)
	oldToken := env.readToken()
	auth1 := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth1)

	// Reusing the old token fails even if an attacker restores the old file.
	env.postPublic("/api/register/begin", map[string]string{"token": oldToken})
	oldFile := enrollmentTokenFile{Version: 1, Token: oldToken, CreatedAt: env.now.Unix(), ExpiresAt: env.now.Add(time.Hour).Unix()}
	if err := atomicWriteJSON(env.tokenPath, oldFile, 0o600); err != nil {
		t.Fatal(err)
	}
	status, _ := env.postPublic("/api/register/begin", map[string]string{"token": oldToken})
	if status != http.StatusForbidden {
		t.Fatalf("old token after restore status=%d want 403", status)
	}

	// New token allows re-registration and replaces the pinned credential.
	if _, err := WriteEnrollmentToken(env.tokenPath, time.Hour, env.now); err != nil {
		t.Fatal(err)
	}
	auth2 := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth2)
	req, _ := env.submitRequest("req-re-register", 60*time.Second, nil)
	status, body := env.approveWith(auth1, req.ID, assertSpec{})
	if status != http.StatusForbidden || !strings.Contains(string(body), ErrWrongCredential.Error()) {
		t.Fatalf("old credential after re-register status=%d body=%s", status, body)
	}
	status, body = env.approveWith(auth2, req.ID, assertSpec{})
	if status != http.StatusOK {
		t.Fatalf("new credential status=%d body=%s", status, body)
	}

	// Expired token is rejected.
	env2 := newTestEnv(t)
	env2.now = env2.now.Add(25 * time.Hour)
	expiredToken := env2.readToken()
	status, _ = env2.postPublic("/api/register/begin", map[string]string{"token": expiredToken})
	if status != http.StatusForbidden {
		t.Fatalf("expired token status=%d want 403", status)
	}
}

func TestPasskeyPublicRequestCreationBlockedAndRateLimit(t *testing.T) {
	env := newTestEnv(t)
	auth := newSoftAuthenticator(t, env.rpid, env.origin)
	env.register(auth)
	req, created := env.submitRequest("req-local-only", 60*time.Second, nil)
	localPayload, _ := json.Marshal(CreateRequest{Request: req, Nonce: strings.Repeat("n", 24)})

	// Public listener has no request-creation or polling endpoints.
	status, _ := env.do("POST", env.public.URL+"/v1/requests", localPayload, map[string]string{"Content-Type": "application/json"})
	if status != http.StatusNotFound {
		t.Fatalf("public POST /v1/requests status=%d want 404", status)
	}
	status, _ = env.do("GET", env.public.URL+"/v1/requests/"+created.RequestID, nil, nil)
	if status != http.StatusNotFound {
		t.Fatalf("public GET /v1/requests status=%d want 404", status)
	}
	// Local handler itself rejects non-loopback peers.
	rec := httptest.NewRecorder()
	direct := httptest.NewRequest("POST", "/v1/requests", bytes.NewReader(localPayload))
	direct.RemoteAddr = "203.0.113.10:5555"
	direct.Header.Set("Content-Type", "application/json")
	env.svc.LocalHandler().ServeHTTP(rec, direct)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("non-loopback local handler status=%d want 403", rec.Code)
	}

	// Rate limiting on registration attempts.
	rl := newTestEnv(t, func(cfg *Config) {
		cfg.RegisterLimit = 2
		cfg.ApproveLimit = 2
	})
	for i := 0; i < 2; i++ {
		status, _ = rl.postPublic("/api/register/begin", map[string]string{"token": "wrong-token"})
		if status != http.StatusForbidden {
			t.Fatalf("attempt %d status=%d want 403", i, status)
		}
	}
	status, _ = rl.postPublic("/api/register/begin", map[string]string{"token": "wrong-token"})
	if status != http.StatusTooManyRequests {
		t.Fatalf("rate-limited register status=%d want 429", status)
	}
	// Approve-attempt limiter also returns 429.
	rlReq, _ := rl.submitRequest("req-rl", 60*time.Second, nil)
	for i := 0; i < 2; i++ {
		status, _, _ = rl.approvalOptions(rlReq.ID)
		if status == http.StatusTooManyRequests {
			t.Fatalf("unexpected early approve rate limit")
		}
	}
	status, _, _ = rl.approvalOptions(rlReq.ID)
	if status != http.StatusTooManyRequests {
		t.Fatalf("rate-limited approve options status=%d want 429", status)
	}
}

func TestLocalAPITokenRequiredAndAgentRestriction(t *testing.T) {
	env := newTestEnv(t)
	env.register(newSoftAuthenticator(t, env.rpid, env.origin))

	req, err := newDummyRequest(env.now, "req-token-check", 30*time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(CreateRequest{Request: req, Nonce: strings.Repeat("n", 24)})
	if status, _ := env.do("POST", env.local.URL+"/v1/requests", raw, map[string]string{"Content-Type": "application/json"}); status != http.StatusUnauthorized {
		t.Fatalf("missing local token status=%d want 401", status)
	}
	if status, _ := env.do("POST", env.local.URL+"/v1/requests", raw, map[string]string{"Content-Type": "application/json", "Authorization": "Bearer wrong-token"}); status != http.StatusUnauthorized {
		t.Fatalf("wrong local token status=%d want 401", status)
	}
	if status, _ := env.do("GET", env.local.URL+"/healthz", nil, nil); status != http.StatusUnauthorized {
		t.Fatalf("local healthz without token status=%d want 401", status)
	}
	if status, _ := env.do("GET", env.local.URL+"/healthz", nil, map[string]string{"Authorization": "Bearer " + env.cfg.LocalToken}); status != http.StatusOK {
		t.Fatalf("local healthz with token status=%d want 200", status)
	}

	// Valid token but unauthorized agent is rejected before storing a request.
	badReq, err := newDummyRequest(env.now, "req-bad-agent", 30*time.Second, func(r *phone.ApprovalRequest) {
		r.Agent = "other-agent"
	})
	if err != nil {
		t.Fatal(err)
	}
	badRaw, _ := json.Marshal(CreateRequest{Request: badReq, Nonce: strings.Repeat("m", 24)})
	status, body := env.do("POST", env.local.URL+"/v1/requests", badRaw, map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer " + env.cfg.LocalToken,
	})
	if status != http.StatusBadRequest {
		t.Fatalf("unauthorized agent status=%d body=%s want 400", status, body)
	}
	// Valid token + Muse/OpenCode works.
	okReq, _ := newDummyRequest(env.now, "req-ok-agent", 30*time.Second, func(r *phone.ApprovalRequest) {
		r.Agent = "OpenCode"
	})
	okRaw, _ := json.Marshal(CreateRequest{Request: okReq, Nonce: strings.Repeat("k", 24)})
	status, body = env.do("POST", env.local.URL+"/v1/requests", okRaw, map[string]string{
		"Content-Type": "application/json", "Authorization": "Bearer " + env.cfg.LocalToken,
	})
	if status != http.StatusAccepted {
		t.Fatalf("authorized agent status=%d body=%s want 202", status, body)
	}
}
