package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const (
	ProtocolVersion = 1

	MethodListOptedItems      = "list_opted_items"
	MethodRunWithSecret       = "run_with_secret"
	MethodRequestWebsiteLogin = "request_website_login"
)

// Request is one broker RPC over the Unix socket (JSON lines).
type Request struct {
	Version int             `json:"version"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is one broker RPC reply.
type Response struct {
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// Client talks to the broker over its Unix-domain socket. It never holds a
// vault key or secret and only exposes list_opted_items + run_with_secret.
type Client struct {
	SocketPath  string
	DialTimeout time.Duration
}

func NewClient(socketPath string) *Client {
	return &Client{SocketPath: socketPath, DialTimeout: 5 * time.Second}
}

func (c *Client) call(ctx context.Context, method string, params any, out any) error {
	if c.SocketPath == "" {
		return errors.New("broker socket path is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var rawParams json.RawMessage
	if params != nil {
		data, err := json.Marshal(params)
		if err != nil {
			return err
		}
		rawParams = data
	}
	req := Request{Version: ProtocolVersion, Method: method, Params: rawParams}
	line, err := json.Marshal(req)
	if err != nil {
		return err
	}

	dialTimeout := c.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 5 * time.Second
	}
	dialer := net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "unix", c.SocketPath)
	if err != nil {
		return fmt.Errorf("connect to broker: %w", err)
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(append(line, '\n')); err != nil {
		// The broker may reject a caller immediately (for example on a failed
		// code-signature check) and close before this write lands. If it already
		// wrote a denial response, surface that instead of only the broken pipe.
		var resp Response
		if decodeErr := json.NewDecoder(conn).Decode(&resp); decodeErr == nil && !resp.OK {
			if resp.Error == "" {
				resp.Error = "broker request failed"
			}
			return errors.New(resp.Error)
		}
		return fmt.Errorf("send broker request: %w", err)
	}
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		return fmt.Errorf("read broker response: %w", err)
	}
	if !resp.OK {
		if resp.Error == "" {
			resp.Error = "broker request failed"
		}
		return errors.New(resp.Error)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			return fmt.Errorf("decode broker result: %w", err)
		}
	}
	return nil
}

// RequestWebsiteLogin asks the broker to fill an approved login item into one
// exact browser origin. The request has no secret field; the result is a
// metadata-only receipt.
func (c *Client) RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (agentvault.WebsiteLoginReceipt, error) {
	var receipt agentvault.WebsiteLoginReceipt
	if err := c.call(ctx, MethodRequestWebsiteLogin, req, &receipt); err != nil {
		return receipt, err
	}
	return receipt, nil
}

// ListOptedItems returns metadata for opted-in items, never secret values.
func (c *Client) ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error) {
	var result struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := c.call(ctx, MethodListOptedItems, nil, &result); err != nil {
		return nil, err
	}
	return result.Items, nil
}

// RunWithSecret asks the broker to approve and run an allowlisted command.
func (c *Client) RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error) {
	var result agentvault.RunResult
	if err := c.call(ctx, MethodRunWithSecret, req, &result); err != nil {
		return result, err
	}
	return result, nil
}
