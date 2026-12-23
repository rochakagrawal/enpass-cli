// Command enpass-agent-mcp is the stdio MCP shim for the first agent-vault
// slice. It exposes only list_opted_items and run_with_secret and is backed by
// a dummy vault with fake values only.
//
// It does not open a real Enpass vault, read MASTERPW/ENP_PIN, or hold a vault
// key. Native approval is not implemented yet, so the shim uses
// UnavailableApprover and fails closed on run_with_secret until the signed
// macOS broker with its Touch ID approval sheet exists.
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
)

const defaultAuditPath = "/tmp/agent-vault-audit.jsonl"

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

func main() {
	dummyVaultPath := flag.String("dummy-vault", "", "optional JSON file of fake dummy vault entries (values must start with dummy-)")
	auditPath := flag.String("audit", defaultAuditPath, "hash-chained audit JSONL path")
	flag.Parse()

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

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := serveMCP(ctx, os.Stdin, os.Stdout, av); err != nil {
		log.Fatalf("enpass-agent-mcp: %v", err)
	}
}

func serveMCP(ctx context.Context, r io.Reader, w io.Writer, av *agentvault.AgentVault) error {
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
		resp := handleRPC(ctx, av, req)
		if err := encoder.Encode(resp); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func handleRPC(ctx context.Context, av *agentvault.AgentVault, req rpcRequest) rpcResponse {
	resp := rpcResponse{JSONRPC: "2.0", ID: req.ID}
	result, err := dispatch(ctx, av, req)
	if err != nil {
		resp.Error = &rpcError{Code: -32000, Message: err.Error()}
		return resp
	}
	resp.Result = result
	return resp
}

func dispatch(ctx context.Context, av *agentvault.AgentVault, req rpcRequest) (any, error) {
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
					"description": "Run an allowlisted command with an approved opted-in secret injected into its environment. Output is masked and audited.",
					"inputSchema": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"uuid":    map[string]any{"type": "string"},
							"reason":  map[string]any{"type": "string"},
							"argv":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
							"timeout": map[string]any{"type": "integer", "minimum": 1},
						},
						"required": []string{"uuid", "reason", "argv"},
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
			return map[string]any{"items": av.ListOptedItems()}, nil
		case "run_with_secret":
			var args agentvault.RunRequest
			if len(params.Arguments) == 0 {
				return nil, fmt.Errorf("missing arguments")
			}
			if err := json.Unmarshal(params.Arguments, &args); err != nil {
				return nil, fmt.Errorf("invalid arguments: %w", err)
			}
			result, err := av.RunWithSecret(ctx, args)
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
