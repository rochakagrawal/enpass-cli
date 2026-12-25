package phone

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type phoneTestEnv struct {
	now    time.Time
	priv   ed25519.PrivateKey
	pub    ed25519.PublicKey
	push   *MockPushTransport
	relay  *RelayServer
	server *httptest.Server
	client *RelayClient
}

func newPhoneTestEnv(t *testing.T) *phoneTestEnv {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	env := &phoneTestEnv{
		now:  time.Unix(1_800_000_000, 0),
		priv: priv,
		pub:  pub,
		push: &MockPushTransport{},
	}
	env.relay = NewRelayServer(pub, env.push)
	env.relay.DeviceID = "dummy-phone-device"
	env.relay.Now = func() time.Time { return env.now }
	env.server = httptest.NewServer(env.relay.Handler())
	t.Cleanup(env.server.Close)
	env.client = NewRelayClient(env.server.URL)
	return env
}

func (e *phoneTestEnv) request(t *testing.T, id string, expiresIn time.Duration) ApprovalRequest {
	t.Helper()
	req := ApprovalRequest{
		Version:   ProtocolVersion,
		ID:        id,
		Agent:     "muse",
		UUID:      "dummy-uuid",
		Title:     "Dummy API",
		Field:     "password",
		Env:       "DUMMY_API_KEY",
		Reason:    "run tests",
		Argv:      []string{"python3", "-c", "print('dummy')"},
		Cwd:       "/tmp",
		CreatedAt: e.now.Unix(),
		ExpiresAt: e.now.Add(expiresIn).Unix(),
	}
	sealed, err := SealRequest(req)
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func (e *phoneTestEnv) sign(t *testing.T, req ApprovalRequest, decision string, issuedAt, expiresAt time.Time) SignedDecision {
	t.Helper()
	signed, err := SignDecision(e.priv, SignedDecision{
		RequestID:   req.ID,
		RequestHash: req.RequestHash,
		Decision:    decision,
		IssuedAt:    issuedAt.Unix(),
		ExpiresAt:   expiresAt.Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

func TestMockRelayApproveFlow(t *testing.T) {
	env := newPhoneTestEnv(t)
	ctx := context.Background()
	req := env.request(t, "req-approve", time.Minute)
	if err := env.client.SubmitRequest(ctx, req); err != nil {
		t.Fatalf("SubmitRequest: %v", err)
	}
	notifications := env.push.Notifications()
	if len(notifications) != 1 || notifications[0].RequestID != req.ID || notifications[0].Agent != "muse" {
		t.Fatalf("unexpected push notifications: %+v", notifications)
	}
	if strings.Contains(notifications[0].Reason, "dummy-") {
		t.Fatalf("push notification unexpectedly contains secret-like value")
	}
	fetched, err := env.client.GetRequest(ctx, req.ID)
	if err != nil {
		t.Fatalf("GetRequest: %v", err)
	}
	if fetched.RequestHash != req.RequestHash || fetched.UUID != req.UUID || len(fetched.Argv) != len(req.Argv) {
		t.Fatalf("GetRequest = %+v, want matching metadata/hash", fetched)
	}

	pendingDecision, pending, err := env.client.GetDecision(ctx, req.ID)
	if err != nil || !pending || pendingDecision != nil {
		t.Fatalf("GetDecision pending = (%+v, %v, %v), want pending", pendingDecision, pending, err)
	}

	decision := env.sign(t, req, DecisionApprove, env.now, env.now.Add(30*time.Second))
	if err := env.client.SubmitDecision(ctx, decision); err != nil {
		t.Fatalf("SubmitDecision: %v", err)
	}
	got, pending, err := env.client.GetDecision(ctx, req.ID)
	if err != nil || pending || got == nil {
		t.Fatalf("GetDecision = (%+v, %v, %v), want decision", got, pending, err)
	}
	if got.Decision != DecisionApprove {
		t.Fatalf("decision = %q, want approve", got.Decision)
	}
	if err := VerifyDecision(env.pub, *got, env.now, req.RequestHash); err != nil {
		t.Fatalf("VerifyDecision: %v", err)
	}
	if got.RequestHash != req.RequestHash {
		t.Fatalf("decision hash mismatch")
	}

	verifier := NewDecisionVerifier(env.pub)
	verifier.Now = env.relay.Now
	if err := verifier.VerifyAndConsume(*got, req.RequestHash); err != nil {
		t.Fatalf("VerifyAndConsume first: %v", err)
	}
	if err := verifier.VerifyAndConsume(*got, req.RequestHash); !errors.Is(err, ErrReplay) {
		t.Fatalf("VerifyAndConsume replay err = %v, want ErrReplay", err)
	}
}

func TestMockRelayDenyFlow(t *testing.T) {
	env := newPhoneTestEnv(t)
	ctx := context.Background()
	req := env.request(t, "req-deny", time.Minute)
	if err := env.client.SubmitRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	decision, err := SignDecision(env.priv, SignedDecision{
		RequestID:   req.ID,
		RequestHash: req.RequestHash,
		Decision:    DecisionDeny,
		IssuedAt:    env.now.Unix(),
		ExpiresAt:   env.now.Add(30 * time.Second).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := env.client.SubmitDecision(ctx, decision); err != nil {
		t.Fatal(err)
	}
	got, err := env.client.WaitForDecision(ctx, req.ID, time.Second, 10*time.Millisecond)
	if err != nil {
		t.Fatalf("WaitForDecision err=%v", err)
	}
	if got.Decision != DecisionDeny {
		t.Fatalf("decision = %q, want deny", got.Decision)
	}
}

func TestMockRelayExpiry(t *testing.T) {
	env := newPhoneTestEnv(t)
	ctx := context.Background()

	expired := env.request(t, "req-expired-at-submit", time.Minute)
	env.now = env.now.Add(2 * time.Minute)
	if err := env.client.SubmitRequest(ctx, expired); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired SubmitRequest err = %v, want expired", err)
	}

	// Request valid at submit, decision arrives after the request expires.
	env.now = time.Unix(1_800_001_000, 0)
	req := env.request(t, "req-expires-before-decision", time.Minute)
	if err := env.client.SubmitRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	env.now = env.now.Add(2 * time.Minute)
	late := env.sign(t, req, DecisionApprove, env.now.Add(-10*time.Second), env.now.Add(30*time.Second))
	if err := env.client.SubmitDecision(ctx, late); err == nil || !strings.Contains(err.Error(), "request expired") {
		t.Fatalf("late SubmitDecision err = %v, want request expired", err)
	}

	// Decision itself expired while the request is still live.
	env.now = time.Unix(1_800_002_000, 0)
	req2 := env.request(t, "req-decision-expired", 10*time.Minute)
	if err := env.client.SubmitRequest(ctx, req2); err != nil {
		t.Fatal(err)
	}
	oldDecision := env.sign(t, req2, DecisionApprove, env.now.Add(-2*time.Minute), env.now.Add(-1*time.Minute))
	if err := env.client.SubmitDecision(ctx, oldDecision); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expired decision err = %v, want expired", err)
	}
	if err := VerifyDecision(env.pub, oldDecision, env.now, req2.RequestHash); !errors.Is(err, ErrDecisionExpired) {
		t.Fatalf("VerifyDecision expired err = %v, want ErrDecisionExpired", err)
	}
}

func TestMockRelayReplayProtection(t *testing.T) {
	env := newPhoneTestEnv(t)
	ctx := context.Background()
	req := env.request(t, "req-replay", time.Minute)
	if err := env.client.SubmitRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	decision := env.sign(t, req, DecisionApprove, env.now, env.now.Add(30*time.Second))
	if err := env.client.SubmitDecision(ctx, decision); err != nil {
		t.Fatal(err)
	}
	if err := env.client.SubmitDecision(ctx, decision); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("replayed SubmitDecision err = %v, want replay", err)
	}

	// Same nonce on a different request is also rejected.
	req2 := env.request(t, "req-replay-2", time.Minute)
	if err := env.client.SubmitRequest(ctx, req2); err != nil {
		t.Fatal(err)
	}
	nonceReuse := env.sign(t, req2, DecisionApprove, env.now, env.now.Add(30*time.Second))
	nonceReuse.Nonce = decision.Nonce
	// Re-sign after swapping the nonce so signature is valid; server must still
	// reject the reused nonce.
	signedNonceReuse, err := SignDecision(env.priv, nonceReuse)
	if err != nil {
		t.Fatal(err)
	}
	// SignDecision keeps an existing nonce.
	if err := env.client.SubmitDecision(ctx, signedNonceReuse); err == nil || !strings.Contains(err.Error(), "replay") {
		t.Fatalf("reused nonce SubmitDecision err = %v, want replay", err)
	}
}

func TestMockRelayWrongHashAndBadSignature(t *testing.T) {
	env := newPhoneTestEnv(t)
	ctx := context.Background()
	req := env.request(t, "req-wrong-hash", time.Minute)
	if err := env.client.SubmitRequest(ctx, req); err != nil {
		t.Fatal(err)
	}
	wrongHash := env.sign(t, req, DecisionApprove, env.now, env.now.Add(30*time.Second))
	wrongHash.RequestHash = strings.Repeat("0", 64)
	wrongHash, err := SignDecision(env.priv, wrongHash)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyDecision(env.pub, wrongHash, env.now, req.RequestHash); !errors.Is(err, ErrWrongHash) {
		t.Fatalf("VerifyDecision wrong hash err = %v, want ErrWrongHash", err)
	}
	if err := env.client.SubmitDecision(ctx, wrongHash); err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("wrong hash SubmitDecision err = %v, want hash mismatch", err)
	}

	badSig := env.sign(t, req, DecisionApprove, env.now, env.now.Add(30*time.Second))
	badSig.Signature[0] ^= 0xff
	if err := env.client.SubmitDecision(ctx, badSig); err == nil || !strings.Contains(err.Error(), "signature invalid") {
		t.Fatalf("bad signature SubmitDecision err = %v, want signature invalid", err)
	}
	if err := VerifyDecision(env.pub, badSig, env.now, req.RequestHash); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("VerifyDecision bad sig err = %v, want ErrInvalidSignature", err)
	}
}
