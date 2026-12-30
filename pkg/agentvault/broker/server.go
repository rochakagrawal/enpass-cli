package broker

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

// ServerConfig configures the Unix-socket broker skeleton.
type ServerConfig struct {
	SocketPath           string
	AgentVault           *agentvault.AgentVault
	Verifier             Verifier
	RequestTimeout       time.Duration
	WebsiteLoginInjector agentvault.WebsiteLoginInjector
}

// Server serves the narrow JSON-lines broker protocol on a Unix socket. The
// MCP shim only forwards requests; this process holds the policy/vault/approval
// gate (dummy vault in phase 2).
type Server struct {
	cfg ServerConfig
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.SocketPath == "" {
		return nil, errors.New("broker socket path is required")
	}
	if cfg.AgentVault == nil {
		return nil, errors.New("agent vault is required")
	}
	if cfg.Verifier == nil {
		cfg.Verifier = DenyAllVerifier{}
	}
	if cfg.RequestTimeout <= 0 {
		cfg.RequestTimeout = 10 * time.Minute
	}
	return &Server{cfg: cfg}, nil
}

// Serve listens on the configured Unix socket and blocks until ctx is done.
func (s *Server) Serve(ctx context.Context) error {
	path := s.cfg.SocketPath
	if err := prepareSocketPath(path); err != nil {
		return err
	}
	addr := &net.UnixAddr{Name: path, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", path, err)
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(path)
	}()
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("chmod broker socket: %w", err)
	}
	return s.ServeListener(ctx, ln)
}

// ServeListener serves on an existing Unix listener (useful for tests).
func (s *Server) ServeListener(ctx context.Context, ln *net.UnixListener) error {
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-done:
		}
	}()
	defer close(done)

	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				wg.Wait()
				return nil
			}
			return fmt.Errorf("accept broker connection: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.handleConn(ctx, conn)
		}()
	}
}

func prepareSocketPath(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path %s", path)
	}
	// Refuse to steal a live broker socket; remove only a stale one.
	conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("broker socket %s is already in use", path)
	}
	return os.Remove(path)
}

func (s *Server) handleConn(serverCtx context.Context, conn *net.UnixConn) {
	defer conn.Close()

	peer, err := peerFromConn(conn)
	if err != nil {
		_ = s.recordAudit(map[string]any{"event": "caller_denied", "error": "peer credential lookup failed"})
		_ = writeResponse(conn, Response{Error: "caller credential lookup failed"})
		return
	}
	caller, err := s.cfg.Verifier.Verify(serverCtx, peer)
	if err != nil {
		_ = s.recordAudit(map[string]any{
			"event": "caller_denied",
			"pid":   peer.PID,
			"uid":   peer.UID,
			"error": err.Error(),
		})
		_ = writeResponse(conn, Response{Error: "caller verification failed: " + err.Error()})
		return
	}
	_ = s.recordAudit(map[string]any{
		"event":              "caller_allowed",
		"pid":                caller.PID,
		"uid":                caller.UID,
		"identity":           caller.Identity,
		"signature_verified": caller.SignatureVerified,
	})

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for scanner.Scan() {
		if len(scanner.Bytes()) == 0 {
			continue
		}
		resp := s.handleLine(serverCtx, caller, scanner.Bytes())
		if err := writeResponse(conn, resp); err != nil {
			return
		}
	}
}

func (s *Server) handleLine(serverCtx context.Context, caller Caller, line []byte) Response {
	var req Request
	if err := json.Unmarshal(line, &req); err != nil {
		return Response{Error: "parse error"}
	}
	if req.Version != ProtocolVersion {
		return Response{Error: fmt.Sprintf("unsupported protocol version %d", req.Version)}
	}
	result, err := s.dispatch(serverCtx, caller, req)
	if err != nil {
		return Response{Error: err.Error()}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return Response{Error: "encode result: " + err.Error()}
	}
	return Response{OK: true, Result: data}
}

func (s *Server) dispatch(serverCtx context.Context, caller Caller, req Request) (any, error) {
	switch req.Method {
	case MethodListOptedItems:
		// Live policy: a Raycast tick/untick in ~/.agent-vault-policy.json is
		// reloaded here (hash check) so the next list reflects it without a
		// broker restart. A failed reload fails closed with an error.
		items, err := s.cfg.AgentVault.ListOptedItemsWithRefresh()
		if err != nil {
			_ = s.recordAudit(map[string]any{"event": "policy_reload_failed", "path": "list_opted_items", "caller": caller.Identity, "error": err.Error()})
			return nil, err
		}
		return map[string]any{"items": items}, nil
	case MethodRequestWebsiteLogin:
		var loginReq agentvault.WebsiteLoginRequest
		if len(req.Params) == 0 {
			return nil, errors.New("missing params")
		}
		if err := json.Unmarshal(req.Params, &loginReq); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		agent, err := ResolveCredentialAgent(caller, loginReq.Agent)
		if err != nil {
			_ = s.recordAudit(map[string]any{"event": "agent_denied", "path": "website_login", "caller": caller.Identity, "error": err.Error()})
			return nil, err
		}
		loginReq.Agent = agent
		return s.cfg.AgentVault.RequestWebsiteLogin(serverCtx, loginReq, s.cfg.WebsiteLoginInjector)
	case MethodRunWithSecret:
		var runReq agentvault.RunRequest
		if len(req.Params) == 0 {
			return nil, errors.New("missing params")
		}
		if err := json.Unmarshal(req.Params, &runReq); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		// Agent identity is Muse/OpenCode from the signed MCP entry point;
		// arbitrary client-supplied caller labels are never trusted.
		agent, err := ResolveCredentialAgent(caller, runReq.Agent)
		if err != nil {
			_ = s.recordAudit(map[string]any{"event": "agent_denied", "path": "run_with_secret", "caller": caller.Identity, "error": err.Error()})
			return nil, err
		}
		runReq.Agent = agent
		ctx, cancel := context.WithTimeout(serverCtx, s.cfg.RequestTimeout)
		defer cancel()
		result, err := s.cfg.AgentVault.RunWithSecret(ctx, runReq)
		if err != nil {
			return nil, err
		}
		return result, nil
	default:
		return nil, fmt.Errorf("unknown method: %s", req.Method)
	}
}

func (s *Server) recordAudit(event map[string]any) error {
	if s.cfg.AgentVault == nil {
		return nil
	}
	return s.cfg.AgentVault.RecordAudit(event)
}

func writeResponse(conn net.Conn, resp Response) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = conn.Write(append(data, '\n'))
	return err
}
