package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RelayClient is the mock network client used by a requesting agent or a mock
// phone to talk to RelayServer over HTTP (loopback/httptest only in tests).
type RelayClient struct {
	BaseURL    string
	HTTPClient *http.Client
}

func NewRelayClient(baseURL string) *RelayClient {
	return &RelayClient{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		HTTPClient: &http.Client{Timeout: 10 * time.Second},
	}
}

func (c *RelayClient) httpClient() *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (c *RelayClient) postJSON(ctx context.Context, path string, payload any, out any) error {
	data, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ErrorFromResponse(resp)
	}
	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// SubmitRequest publishes an approval request to the mock relay.
func (c *RelayClient) SubmitRequest(ctx context.Context, req ApprovalRequest) error {
	return c.postJSON(ctx, "/v1/requests", req, nil)
}

// GetRequest fetches full approval-request metadata (never a secret) for the
// phone UI after a metadata-only push notification.
func (c *RelayClient) GetRequest(ctx context.Context, requestID string) (ApprovalRequest, error) {
	var req ApprovalRequest
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/requests/"+requestID, nil)
	if err != nil {
		return req, err
	}
	resp, err := c.httpClient().Do(httpReq)
	if err != nil {
		return req, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return req, ErrorFromResponse(resp)
	}
	if err := json.NewDecoder(resp.Body).Decode(&req); err != nil {
		return req, fmt.Errorf("decode approval request: %w", err)
	}
	return req, nil
}

// SubmitDecision sends the phone's signed decision to the mock relay.
func (c *RelayClient) SubmitDecision(ctx context.Context, decision SignedDecision) error {
	return c.postJSON(ctx, "/v1/decisions", decision, nil)
}

// GetDecision polls the relay once. pending is true while no decision exists.
func (c *RelayClient) GetDecision(ctx context.Context, requestID string) (decision *SignedDecision, pending bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+"/v1/requests/"+requestID+"/decision", nil)
	if err != nil {
		return nil, false, err
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusAccepted:
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil, true, nil
	case http.StatusOK:
		var d SignedDecision
		if err := json.NewDecoder(resp.Body).Decode(&d); err != nil {
			return nil, false, fmt.Errorf("decode decision: %w", err)
		}
		return &d, false, nil
	default:
		return nil, false, ErrorFromResponse(resp)
	}
}

// WaitForDecision polls until a decision arrives, ctx ends, or timeout elapses.
func (c *RelayClient) WaitForDecision(ctx context.Context, requestID string, timeout, interval time.Duration) (*SignedDecision, error) {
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
		decision, pending, err := c.GetDecision(waitCtx, requestID)
		if err != nil {
			return nil, err
		}
		if !pending {
			return decision, nil
		}
		select {
		case <-waitCtx.Done():
			return nil, waitCtx.Err()
		case <-time.After(interval):
		}
	}
}
