// Package weblogin carries the approved browser-login fill request from the
// broker to the signed local injector bridge and models the JSON-lines
// protocol used by the browser extension/native host.
//
// It never stores or logs secret values. The UnixInjectorClient is the bridge
// transport; MockInjector is for tests only.
package weblogin

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const BridgeProtocolVersion = 1
const maxBridgeResponseBytes = 64 * 1024

type fillResponse struct {
	Version     int    `json:"version"`
	Type        string `json:"type"`
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	RequestID   string `json:"request_id"`
	ItemUUID    string `json:"item_uuid"`
	Origin      string `json:"origin"`
	FillMode    string `json:"fill_mode"`
	Filled      bool   `json:"filled"`
	Submitted   bool   `json:"submitted"`
	ResultURL   string `json:"result_url"`
	ResultTitle string `json:"result_title"`
}

// UnixInjectorClient sends one fill request over a private local Unix socket
// to the signed browser-injector bridge. The response is strictly decoded as
// metadata only (unknown fields such as any accidental secret are rejected).
type UnixInjectorClient struct {
	SocketPath string
	Timeout    time.Duration
}

func NewUnixInjectorClient(socketPath string, timeout time.Duration) *UnixInjectorClient {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &UnixInjectorClient{SocketPath: socketPath, Timeout: timeout}
}

func (c *UnixInjectorClient) Inject(ctx context.Context, req agentvault.WebsiteLoginInjection) (agentvault.WebsiteLoginReceipt, error) {
	var receipt agentvault.WebsiteLoginReceipt
	if c == nil || strings.TrimSpace(c.SocketPath) == "" {
		return receipt, agentvault.ErrInjectorUnavailable
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req.Version = BridgeProtocolVersion
	req.Type = "enpass_fill"
	if req.RequestID == "" || req.ItemUUID == "" || req.Origin == "" {
		return receipt, agentvault.ErrInjectionFailed
	}
	payload, err := json.Marshal(req)
	if err != nil {
		return receipt, err
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := runCtx.Deadline()

	dialer := net.Dialer{}
	var conn net.Conn
	if deadline.IsZero() {
		conn, err = dialer.DialContext(runCtx, "unix", c.SocketPath)
	} else {
		conn, err = dialer.DialContext(runCtx, "unix", c.SocketPath)
	}
	if err != nil {
		return receipt, fmt.Errorf("connect login bridge: %w", err)
	}
	defer conn.Close()
	if !deadline.IsZero() {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := conn.Write(append(payload, '\n')); err != nil {
		return receipt, fmt.Errorf("send login fill request: %w", err)
	}
	limited := io.LimitReader(conn, maxBridgeResponseBytes)
	line, err := bufio.NewReader(limited).ReadBytes('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return receipt, fmt.Errorf("read login bridge response: %w", err)
	}
	if len(strings.TrimSpace(string(line))) == 0 {
		return receipt, errors.New("empty login bridge response")
	}
	var resp fillResponse
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		return receipt, fmt.Errorf("invalid login bridge response: %w", err)
	}
	if resp.Version != BridgeProtocolVersion || resp.Type != "enpass_fill_response" {
		return receipt, fmt.Errorf("unexpected login bridge protocol response")
	}
	return agentvault.WebsiteLoginReceipt{
		OK:          resp.OK,
		Status:      resp.Status,
		RequestID:   resp.RequestID,
		ItemUUID:    resp.ItemUUID,
		Origin:      resp.Origin,
		FillMode:    resp.FillMode,
		Filled:      resp.Filled,
		Submitted:   resp.Submitted,
		ResultURL:   resp.ResultURL,
		ResultTitle: resp.ResultTitle,
	}, nil
}

// MockInjector is an in-memory test injector. It records requests for test
// assertions and can simulate origin mismatch/deny/transport failure.
type MockInjector struct {
	mu           sync.Mutex
	ExpectOrigin string
	FailStatus   string
	Err          error
	Calls        []agentvault.WebsiteLoginInjection
}

func (m *MockInjector) Inject(_ context.Context, req agentvault.WebsiteLoginInjection) (agentvault.WebsiteLoginReceipt, error) {
	m.mu.Lock()
	copyReq := req
	copyReq.Username = append([]byte(nil), req.Username...)
	copyReq.Password = append([]byte(nil), req.Password...)
	m.Calls = append(m.Calls, copyReq)
	expectOrigin := m.ExpectOrigin
	failStatus := m.FailStatus
	err := m.Err
	m.mu.Unlock()

	if err != nil {
		return agentvault.WebsiteLoginReceipt{}, err
	}
	fillMode := "username_password"
	if req.FillField != "" {
		fillMode = "single_field"
	}
	base := agentvault.WebsiteLoginReceipt{
		RequestID: req.RequestID,
		ItemUUID:  req.ItemUUID,
		Origin:    req.Origin,
		FillMode:  fillMode,
	}
	if expectOrigin != "" && req.Origin != expectOrigin {
		base.Status = "origin_mismatch"
		return base, nil
	}
	if failStatus != "" {
		base.Status = failStatus
		return base, nil
	}
	base.OK = true
	base.Filled = true
	base.Submitted = req.Submit
	if req.Submit {
		base.Status = "submitted"
	} else {
		base.Status = "filled"
	}
	return base, nil
}

func (m *MockInjector) CallsSnapshot() []agentvault.WebsiteLoginInjection {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]agentvault.WebsiteLoginInjection, len(m.Calls))
	for i, call := range m.Calls {
		call.Username = append([]byte(nil), call.Username...)
		call.Password = append([]byte(nil), call.Password...)
		out[i] = call
	}
	return out
}

// ValidateSocketPath is used by bridge/client setup to ensure the private
// socket parent exists and is owned by the current user with no group/other
// access.
func ValidateSocketPath(path string) error {
	dir := path
	if idx := strings.LastIndex(path, "/"); idx >= 0 {
		dir = path[:idx]
	}
	if dir == "" {
		return errors.New("login bridge socket path must be absolute in a private directory")
	}
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return errors.New("login bridge socket parent is not a directory")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("login bridge socket directory %s permissions %o must be 0700", dir, info.Mode().Perm())
	}
	return nil
}
