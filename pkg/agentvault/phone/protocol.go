// Package phone implements a mock phone-approval relay protocol: Ed25519
// signed decisions, expiry, replay protection, request-hash binding, and a
// push transport interface (mock only; no APNs credentials or accounts).
package phone

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const (
	ProtocolVersion = 1

	DecisionApprove = "approve"
	DecisionDeny    = "deny"

	AllowedClockSkewSeconds = 60
)

var (
	ErrUnsupportedVersion = errors.New("unsupported phone approval protocol version")
	ErrInvalidRequest     = errors.New("invalid phone approval request")
	ErrRequestExpired     = errors.New("phone approval request expired")
	ErrWrongHash          = errors.New("phone approval request hash mismatch")
	ErrInvalidSignature   = errors.New("phone approval signature invalid")
	ErrInvalidDecision    = errors.New("invalid phone approval decision")
	ErrDecisionExpired    = errors.New("phone approval decision expired")
	ErrReplay             = errors.New("phone approval replay detected")
	ErrNotFound           = errors.New("phone approval request not found")
)

// ApprovalRequest is sent to a phone via the mock relay. RequestHash binds the
// signed decision to the exact agent/item/field/reason/argv/cwd/expiry.
type ApprovalRequest struct {
	Version     int      `json:"version"`
	ID          string   `json:"id"`
	Agent       string   `json:"agent"`
	UUID        string   `json:"uuid"`
	Title       string   `json:"title,omitempty"`
	Field       string   `json:"field"`
	Env         string   `json:"env"`
	Reason      string   `json:"reason"`
	Argv        []string `json:"argv"`
	Cwd         string   `json:"cwd,omitempty"`
	CreatedAt   int64    `json:"created_at"`
	ExpiresAt   int64    `json:"expires_at"`
	RequestHash string   `json:"request_hash"`

	// Website-login approval metadata (Kind == "website_login"). No value or
	// username is ever present in a phone approval request/notification.
	Kind          string `json:"kind,omitempty"`
	Origin        string `json:"origin,omitempty"`
	Action        string `json:"action,omitempty"`
	UsernameField string `json:"username_field,omitempty"`
	PasswordField string `json:"password_field,omitempty"`
	Submit        *bool  `json:"submit,omitempty"`
	FillField     string `json:"fill_field,omitempty"`
	TargetField   string `json:"target_field,omitempty"`
}

// ComputeRequestHash hashes the canonical JSON of the request excluding
// RequestHash itself. encoding/json emits struct fields in declaration order.
func ComputeRequestHash(req ApprovalRequest) (string, error) {
	req.RequestHash = ""
	data, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), nil
}

// SealRequest sets defaults and computes RequestHash. Callers must still pass
// the request through Validate on the server side.
func SealRequest(req ApprovalRequest) (ApprovalRequest, error) {
	if req.Version == 0 {
		req.Version = ProtocolVersion
	}
	hash, err := ComputeRequestHash(req)
	if err != nil {
		return req, err
	}
	req.RequestHash = hash
	return req, nil
}

// Validate checks version, required fields, expiry and hash self-consistency.
func (r ApprovalRequest) Validate(now time.Time) error {
	if r.Version != ProtocolVersion {
		return ErrUnsupportedVersion
	}
	agent, err := agentvault.NormalizeAgent(r.Agent)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidRequest, err)
	}
	if agent != strings.TrimSpace(r.Agent) {
		return fmt.Errorf("%w: agent must be named exactly Muse or OpenCode", ErrInvalidRequest)
	}
	if r.Kind == "website_login" {
		if r.ID == "" || r.Agent == "" || r.UUID == "" || r.Title == "" || r.Field == "" || r.Reason == "" ||
			r.Origin == "" || r.Action == "" || r.UsernameField == "" || r.PasswordField == "" {
			return fmt.Errorf("%w: missing website-login approval field", ErrInvalidRequest)
		}
		if r.FillField != "" && r.FillField != r.UsernameField && r.FillField != r.PasswordField {
			return fmt.Errorf("%w: invalid website-login fill field", ErrInvalidRequest)
		}
	} else if r.ID == "" || r.Agent == "" || r.UUID == "" || r.Field == "" || r.Env == "" || r.Reason == "" || len(r.Argv) == 0 {
		return fmt.Errorf("%w: missing required field", ErrInvalidRequest)
	}
	if r.ExpiresAt <= now.Unix() {
		return ErrRequestExpired
	}
	if r.CreatedAt > r.ExpiresAt {
		return fmt.Errorf("%w: created_at after expires_at", ErrInvalidRequest)
	}
	hash, err := ComputeRequestHash(r)
	if err != nil {
		return err
	}
	if r.RequestHash == "" || hash != r.RequestHash {
		return ErrWrongHash
	}
	return nil
}

// SignedDecision is the phone's Ed25519-signed approve/deny answer.
type SignedDecision struct {
	Version     int    `json:"version"`
	RequestID   string `json:"request_id"`
	RequestHash string `json:"request_hash"`
	Decision    string `json:"decision"`
	IssuedAt    int64  `json:"issued_at"`
	ExpiresAt   int64  `json:"expires_at"`
	Nonce       string `json:"nonce"`
	Signature   []byte `json:"signature"`
}

func decisionPayload(d SignedDecision) ([]byte, error) {
	d.Signature = nil
	return json.Marshal(d)
}

// SignDecision signs d with the phone's Ed25519 private key. If Nonce is empty
// a random 16-byte nonce is generated.
func SignDecision(priv ed25519.PrivateKey, d SignedDecision) (SignedDecision, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return d, errors.New("invalid ed25519 private key")
	}
	if d.Version == 0 {
		d.Version = ProtocolVersion
	}
	if d.Nonce == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return d, err
		}
		d.Nonce = hex.EncodeToString(raw)
	}
	payload, err := decisionPayload(d)
	if err != nil {
		return d, err
	}
	d.Signature = ed25519.Sign(priv, payload)
	return d, nil
}

// VerifyDecision verifies signature, request-hash binding, expiry and fields.
func VerifyDecision(pub ed25519.PublicKey, d SignedDecision, now time.Time, expectedRequestHash string) error {
	if d.Version != ProtocolVersion {
		return ErrUnsupportedVersion
	}
	if d.RequestID == "" || d.Nonce == "" {
		return fmt.Errorf("%w: missing request_id or nonce", ErrInvalidDecision)
	}
	if d.Decision != DecisionApprove && d.Decision != DecisionDeny {
		return fmt.Errorf("%w: unknown decision %q", ErrInvalidDecision, d.Decision)
	}
	if d.ExpiresAt < d.IssuedAt || d.ExpiresAt <= now.Unix() {
		return ErrDecisionExpired
	}
	if d.IssuedAt > now.Unix()+AllowedClockSkewSeconds {
		return fmt.Errorf("%w: issued_at in the future", ErrInvalidDecision)
	}
	if len(pub) != ed25519.PublicKeySize || len(d.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	payload, err := decisionPayload(d)
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, payload, d.Signature) {
		return ErrInvalidSignature
	}
	if expectedRequestHash == "" || d.RequestHash != expectedRequestHash {
		return ErrWrongHash
	}
	return nil
}

// DecisionVerifier verifies a decision and remembers consumed nonces to block
// replays on the client/broker side as well as at the relay.
type DecisionVerifier struct {
	PublicKey ed25519.PublicKey
	Now       func() time.Time
	mu        sync.Mutex
	seen      map[string]struct{}
}

func NewDecisionVerifier(pub ed25519.PublicKey) *DecisionVerifier {
	return &DecisionVerifier{PublicKey: pub, Now: time.Now, seen: make(map[string]struct{})}
}

func (v *DecisionVerifier) VerifyAndConsume(d SignedDecision, expectedRequestHash string) error {
	nowFn := v.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	if err := VerifyDecision(v.PublicKey, d, nowFn(), expectedRequestHash); err != nil {
		return err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = make(map[string]struct{})
	}
	if _, exists := v.seen[d.Nonce]; exists {
		return ErrReplay
	}
	v.seen[d.Nonce] = struct{}{}
	return nil
}

// PushTransport abstracts phone push delivery. No real APNs implementation is
// included in this phase.
type PushTransport interface {
	Send(ctx context.Context, deviceID string, notification Notification) error
}

// Notification is the minimal push payload; it never contains a secret.
type Notification struct {
	RequestID string `json:"request_id"`
	Agent     string `json:"agent"`
	UUID      string `json:"uuid"`
	Field     string `json:"field"`
	Reason    string `json:"reason"`
	ExpiresAt int64  `json:"expires_at"`
	Kind      string `json:"kind,omitempty"`
	Origin    string `json:"origin,omitempty"`
	Action    string `json:"action,omitempty"`
}

// MockPushTransport records notifications in memory for tests.
type MockPushTransport struct {
	mu       sync.Mutex
	DeviceID string
	Sent     []Notification
}

func (m *MockPushTransport) Send(_ context.Context, deviceID string, n Notification) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.DeviceID = deviceID
	m.Sent = append(m.Sent, n)
	return nil
}

func (m *MockPushTransport) Notifications() []Notification {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Notification(nil), m.Sent...)
}
