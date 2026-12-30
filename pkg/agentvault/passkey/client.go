package passkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
)

// Client talks to the relay's localhost-only runner API. It implements the
// same SubmitRequest / WaitForDecision surface as phone.RelayClient so the
// offline runner can use either transport without changing its Ed25519 path.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	Now        func() time.Time
	Token      string

	mu          sync.Mutex
	approvalURL map[string]string
}

func NewClient(baseURL string) *Client {
	return &Client{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
		Now:        time.Now,
	}
}

func (c *Client) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *Client) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func relayErrorFromResponse(resp *http.Response) error {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body)
	if body.Error != "" {
		if strings.Contains(body.Error, "expired") {
			return fmt.Errorf("%w: %s", phone.ErrRequestExpired, body.Error)
		}
		return errors.New(body.Error)
	}
	return errors.New("approval relay returned " + strings.TrimSpace(resp.Status))
}

func (c *Client) postJSON(ctx context.Context, path string, payload any) ([]byte, error) {
	data, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, relayErrorFromResponse(resp)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// SubmitRequest creates an approval request through the localhost API. The
// runner supplies the metadata and request hash; this client adds a fresh
// random nonce that the relay binds into the WebAuthn challenge.
func (c *Client) SubmitRequest(ctx context.Context, req phone.ApprovalRequest) error {
	nonceRaw, err := randomBytes(24)
	if err != nil {
		return err
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceRaw)
	body, err := c.postJSON(ctx, "/v1/requests", CreateRequest{Request: req, Nonce: nonce})
	if err != nil {
		return err
	}
	var created CreateResponse
	if json.Unmarshal(body, &created) == nil && created.ApprovalURL != "" {
		id := created.RequestID
		if id == "" {
			id = req.ID
		}
		c.mu.Lock()
		if c.approvalURL == nil {
			c.approvalURL = make(map[string]string)
		}
		c.approvalURL[id] = created.ApprovalURL
		if req.ID != "" {
			c.approvalURL[req.ID] = created.ApprovalURL
		}
		c.mu.Unlock()
	}
	return nil
}

// ApprovalURLFor returns the public approval URL created for a local request
// ID, or "" if unknown. The URL is metadata only (no secret).
func (c *Client) ApprovalURLFor(requestID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.approvalURL[requestID]
}

// GetStatus polls one approval request state from the localhost API.
func (c *Client) GetStatus(ctx context.Context, requestID string) (RequestStatus, error) {
	var status RequestStatus
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/requests/"+url.PathEscape(requestID), nil)
	if err != nil {
		return status, err
	}
	if c.Token != "" {
		httpReq.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return status, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return status, fmt.Errorf("%w: %s", phone.ErrNotFound, "approval request not found")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return status, relayErrorFromResponse(resp)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&status); err != nil {
		return status, fmt.Errorf("decode approval status: %w", err)
	}
	return status, nil
}

// WaitForDecision polls until the request is approved, denied, expired,
// cancelled or the timeout elapses.
func (c *Client) WaitForDecision(ctx context.Context, requestID string, timeout, interval time.Duration) (*phone.SignedDecision, error) {
	if interval <= 0 {
		interval = 50 * time.Millisecond
	}
	waitCtx := ctx
	var cancel context.CancelFunc
	if timeout > 0 {
		waitCtx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	for {
		status, err := c.GetStatus(waitCtx, requestID)
		if err != nil {
			return nil, err
		}
		decision := &phone.SignedDecision{
			Version:     phone.ProtocolVersion,
			RequestID:   status.RequestID,
			RequestHash: status.RequestHash,
			IssuedAt:    status.DecidedAt,
			ExpiresAt:   status.ExpiresAt,
			Nonce:       status.Nonce,
		}
		if decision.IssuedAt == 0 {
			decision.IssuedAt = c.now().Unix()
		}
		switch status.Status {
		case RequestStatusApproved:
			decision.Decision = phone.DecisionApprove
			return decision, nil
		case RequestStatusDenied:
			decision.Decision = phone.DecisionDeny
			return decision, nil
		case RequestStatusExpired:
			return nil, phone.ErrRequestExpired
		}
		select {
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		case <-time.After(interval):
		}
	}
}

// RelayVerifier is the offline.Runner ApprovalVerifier for passkey approvals.
// It checks the local relay's authoritative request state (approved/denied,
// request hash, nonce, expiry) and consumes the decision once to block local
// replay. The mock Ed25519 DecisionVerifier remains unchanged for tests.
type RelayVerifier struct {
	Client *Client
	Now    func() time.Time

	mu   sync.Mutex
	seen map[string]struct{}
}

func NewRelayVerifier(client *Client) *RelayVerifier {
	return &RelayVerifier{Client: client, Now: time.Now, seen: make(map[string]struct{})}
}

func (v *RelayVerifier) now() time.Time {
	if v != nil && v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

func (v *RelayVerifier) VerifyAndConsume(decision phone.SignedDecision, expectedRequestHash string) error {
	if v == nil || v.Client == nil {
		return phone.ErrInvalidDecision
	}
	if decision.Version != phone.ProtocolVersion || decision.RequestID == "" || decision.Nonce == "" ||
		(decision.Decision != phone.DecisionApprove && decision.Decision != phone.DecisionDeny) {
		return phone.ErrInvalidDecision
	}
	if expectedRequestHash == "" || decision.RequestHash != expectedRequestHash {
		return phone.ErrWrongHash
	}
	now := v.now()
	if decision.ExpiresAt <= now.Unix() {
		return phone.ErrDecisionExpired
	}
	if decision.IssuedAt > now.Unix()+phone.AllowedClockSkewSeconds {
		return phone.ErrInvalidDecision
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	status, err := v.Client.GetStatus(ctx, decision.RequestID)
	if err != nil {
		return err
	}
	if status.RequestID != decision.RequestID || status.RequestHash != expectedRequestHash ||
		status.Nonce != decision.Nonce {
		return phone.ErrInvalidDecision
	}
	expectedStatus := RequestStatusApproved
	if decision.Decision == phone.DecisionDeny {
		expectedStatus = RequestStatusDenied
	}
	if status.Status != expectedStatus {
		return phone.ErrInvalidDecision
	}
	if decision.ExpiresAt > status.ExpiresAt {
		return phone.ErrInvalidDecision
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.seen == nil {
		v.seen = make(map[string]struct{})
	}
	key := decision.RequestID + ":" + decision.Nonce
	if _, exists := v.seen[key]; exists {
		return phone.ErrReplay
	}
	v.seen[key] = struct{}{}
	return nil
}
