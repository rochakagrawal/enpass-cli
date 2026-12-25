// Command enpass-agent-mcp is the stdio MCP shim for the agent vault. It
// exposes only list_opted_items and run_with_secret and forwards requests to
// the broker Unix socket; it holds no vault key or secret.
//
// A local dummy backend is available only with the explicit
// -in-process-dummy flag for tests; it fails closed because native approval is
// not available in-process.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
)

const defaultAuditPath = "/tmp/agent-vault-audit.jsonl"

// Backend is implemented by the broker client and the in-process dummy test
// adapter. It deliberately has no get_secret/list-all-values method.
type Backend interface {
	ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error)
	RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error)
	RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (agentvault.WebsiteLoginReceipt, error)
}

type localBackend struct {
	av *agentvault.AgentVault
}

func (b localBackend) ListOptedItems(ctx context.Context) ([]agentvault.ItemSummary, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return b.av.ListOptedItems(), nil
}

func (b localBackend) RunWithSecret(ctx context.Context, req agentvault.RunRequest) (agentvault.RunResult, error) {
	return b.av.RunWithSecret(ctx, req)
}

func (b localBackend) RequestWebsiteLogin(ctx context.Context, req agentvault.WebsiteLoginRequest) (agentvault.WebsiteLoginReceipt, error) {
	return b.av.RequestWebsiteLogin(ctx, req, nil)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func defaultBrokerSocket() string {
	if v := os.Getenv("ENPASS_AGENT_BROKER_SOCKET"); v != "" {
		return v
	}
	return "/tmp/enpass-agent-broker.sock"
}

func main() {
	brokerSocket := flag.String("broker-socket", defaultBrokerSocket(), "broker Unix socket path")
	inProcessDummy := flag.Bool("in-process-dummy", false, "TEST/DUMMY ONLY: bypass broker with local dummy vault (fails closed on approval)")
	dummyVaultPath := flag.String("dummy-vault", "", "with -in-process-dummy: optional dummy vault JSON file")
	auditPath := flag.String("audit", defaultAuditPath, "with -in-process-dummy: audit JSONL path")
	flag.Parse()

	if bad := agentvault.ForbiddenUnlockEnv(os.Environ()); len(bad) > 0 {
		log.Fatalf("enpass-agent-mcp: agent mode refuses MASTERPW/ENP_PIN* in environment: %v", bad)
	}

	var backend Backend
	if *inProcessDummy {
		var (
			vault *agentvault.DummyVault
			err   error
		)
		if *dummyVaultPath != "" {
			vault, err = agentvault.LoadDummyVaultFile(*dummyVaultPath)
		} else {
			vault, err = agentvault.NewDummyVault(agentvault.DefaultDummyEntries())
		}
		if err != nil {
			log.Fatalf("enpass-agent-mcp: dummy vault: %v", err)
		}
		av, err := agentvault.NewAgentVault(
			agentvault.DefaultDummyPolicy(),
			vault,
			agentvault.UnavailableApprover{},
			*auditPath,
		)
		if err != nil {
			log.Fatalf("enpass-agent-mcp: %v", err)
		}
		backend = localBackend{av: av}
	} else {
		backend = broker.NewClient(*brokerSocket)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveMCP(ctx, os.Stdin, os.Stdout, backend); err != nil {
		log.Fatalf("enpass-agent-mcp: %v", err)
	}
}

func serveMCP(ctx context.Context, r io.Reader, w io.Writer, backend Backend) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1<<20)
	encoder := json.NewEncoder(w)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req rpcRequest
		if err := json.Unmarshal(line, &req); err != nil {
			if err := encoder.Encode(rpcResponse{
				JSONRPC: "2.0",
				ID:      json.RawMessage("null"),
				Error:   &rpcError{Code: -32700, Message: "parse error"},
			}); err != nil {
				return err
			}
			continue
		}
		if len(req.ID) == 0 {
			req.ID = json.RawMessage("null")
		}
		resp := handleRPC(ctx, backend, req)
		if err := encoder.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleRPC(ctx context.Context, backend Backend, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	result, err := dispatch(ctx, backend, req)
	if err != nil {
		resp.Error = &rpcError{Code: -32000, Message: err.Error()}
		return resp
	}
	resp.Result = result
	return resp
}

func dispatch(ctx context.Context, backend Backend, req rpcRequest) (any, error) {
	switch req.Method {
	case "tools/list":
		return map[string]any{
			"tools": []map[string]any{
				{
					"name":        "list_opted_items",
					"description": "List items explicitly opted in to the agent vault. Returns metadata only, never values.",
					"inputSchema": map[string]any{
						"type":       "object",
						"properties": map[string]any{},
					},
				},
				{
					"name":        "run_with_secret",
					"description": "Ask the broker to run an allowlisted command with an approved opted-in secret injected into its environment. Output is masked and audited.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"uuid":    map[string]any{"type": "string"},
							"reason":  map[string]any{"type": "string"},
							"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"cwd":     map[string]any{"type": "string"},
							"timeout": map[string]any{"type": "integer", "minimum": 1},
						},
						"required": []string{"uuid", "reason", "argv"},
					},
				},
				{
					"name":        "request_website_login",
					"description": "Ask the Mac broker to fill an opted-in website login into an exact approved origin after wide-window Touch ID approval. Returns metadata-only status; never a password or username.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"uuid":   map[string]any{"type": "string"},
							"origin": map[string]any{"type": "string"},
							"reason": map[string]any{"type": "string"},
						},
						"required": []string{"uuid", "origin", "reason"},
					},
				},
			},
		}, nil
	case "tools/call":
		var params callParams
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return nil, fmt.Errorf("invalid params: %w", err)
		}
		switch params.Name {
		case "list_opted_items":
			items, err := backend.ListOptedItems(ctx)
			if err != nil {
				return nil, err
			}
			return map[string]any{"items": items}, nil
		case "run_with_secret":
			var args agentvault.RunRequest
			if len(params.Arguments) == 0 {
				return nil, fmt.Errorf("missing arguments")
			}
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				return nil, fmt.Errorf("invalid arguments: %w", err)
			}
			result, err := backend.RunWithSecret(ctx, args)
			if err != nil {
				return nil, err
			}
			return result, nil
		case "request_website_login":
			var args agentvault.WebsiteLoginRequest
			if len(params.Arguments) == 0 {
				return nil, fmt.Errorf("missing arguments")
			}
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				return nil, fmt.Errorf("invalid arguments: %w", err)
			}
			// The agent field is always supplied by the broker's verified peer.
			args.Agent = ""
			result, err := backend.RequestWebsiteLogin(ctx, args)
			if err != nil {
				return nil, err
			}
			return result, nil
		default:
			return nil, fmt.Errorf("unknown tool: %s", params.Name)
		}
	default:
		return nil, fmt.Errorf("unknown method: %s", req.Method)
	}
}
