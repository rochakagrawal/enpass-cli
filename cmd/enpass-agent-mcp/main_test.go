package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

const shimSecret = "dummy-shim-secret/value +x"

func newShimAgentVault(t *testing.T, approver agentvault.Approver) (*agentvault.AgentVault, string) {
	t.Helper()
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "dummy-uuid", Field: "password", Value: shimSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	av, err := agentvault.NewAgentVault(agentvault.DefaultDummyPolicy(), vault, approver, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	return av, auditPath
}

func rpcLine(t *testing.T, id int, method string, params any) string {
	t.Helper()
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
	if params != nil {
		req["params"] = params
	}
	data, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

type parsedResponse struct {
	ID     json.RawMessage `json:"id"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Message string `json:"message"`
	} `json:"error"`
}

func runShim(t *testing.T, backend Backend, input string) []parsedResponse {
	t.Helper()
	var out bytes.Buffer
	if err := serveMCP(context.Background(), strings.NewReader(input), &out, backend, agentvault.AgentOpenCode); err != nil {
		t.Fatalf("serveMCP: %v", err)
	}
	var responses []parsedResponse
	dec := json.NewDecoder(&out)
	for dec.More() {
		var resp parsedResponse
		if err := dec.Decode(&resp); err != nil {
			t.Fatalf("decode response: %v; raw=%s", err, out.String())
		}
		responses = append(responses, resp)
	}
	return responses
}

func TestShimExposesOnlyTwoToolsAndRunsWithMasking(t *testing.T) {
	approver := &agentvault.StubApprover{Approved: true}
	av, auditPath := newShimAgentVault(t, approver)

	script := `import os, base64, urllib.parse
s = os.environ["DUMMY_API_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
`
	input := rpcLine(t, 1, "tools/list", map[string]any{}) +
		rpcLine(t, 2, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 3, "tools/call", map[string]any{
			"name": "run_with_secret",
			"arguments": map[string]any{
				"uuid":   "dummy-uuid",
				"agent":  "mcp-test",
				"reason": "shim smoke test",
				"argv":   []string{"python3", "-c", script},
			},
		}) +
		rpcLine(t, 4, "tools/call", map[string]any{"name": "get_secret", "arguments": map[string]any{"uuid": "dummy-uuid"}})

	responses := runShim(t, localBackend{av: av}, input)
	if len(responses) != 4 {
		t.Fatalf("responses = %d, want 4", len(responses))
	}

	var toolsResult struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(responses[0].Result, &toolsResult); err != nil {
		t.Fatalf("tools/list result: %v", err)
	}
	var names []string
	for _, tool := range toolsResult.Tools {
		names = append(names, tool.Name)
	}
	if strings.Join(names, ",") != "list_opted_items,run_with_secret,request_website_login" {
		t.Fatalf("tools = %v, want list_opted_items, run_with_secret, request_website_login", names)
	}

	var listResult struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := json.Unmarshal(responses[1].Result, &listResult); err != nil {
		t.Fatalf("list result: %v", err)
	}
	if len(listResult.Items) != 1 || listResult.Items[0].UUID != "dummy-uuid" || listResult.Items[0].Env != "DUMMY_API_KEY" {
		t.Fatalf("unexpected list result: %+v", listResult.Items)
	}
	if strings.Contains(string(responses[1].Result), shimSecret) {
		t.Fatalf("list result leaked secret")
	}

	if responses[2].Error != nil {
		t.Fatalf("run_with_secret error: %s", responses[2].Error.Message)
	}
	var runResult agentvault.RunResult
	if err := json.Unmarshal(responses[2].Result, &runResult); err != nil {
		t.Fatalf("run result: %v", err)
	}
	if runResult.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr=%q", runResult.ExitCode, runResult.Stderr)
	}
	if strings.Contains(runResult.Stdout, shimSecret) ||
		strings.Contains(runResult.Stdout, base64.StdEncoding.EncodeToString([]byte(shimSecret))) ||
		strings.Contains(runResult.Stdout, url.QueryEscape(shimSecret)) {
		t.Fatalf("run output leaked secret: %q", runResult.Stdout)
	}
	if strings.Count(runResult.Stdout, "[REDACTED]") != 3 {
		t.Fatalf("stdout = %q, want 3 redactions", runResult.Stdout)
	}

	if responses[3].Error == nil || !strings.Contains(responses[3].Error.Message, "unknown tool") {
		t.Fatalf("get_secret should be rejected, got %+v", responses[3])
	}

	audit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(audit), shimSecret) || strings.Contains(string(audit), base64.StdEncoding.EncodeToString([]byte(shimSecret))) {
		t.Fatalf("audit leaked secret: %s", audit)
	}
}

func TestShimFailsClosedWithoutNativeApproval(t *testing.T) {
	av, auditPath := newShimAgentVault(t, agentvault.UnavailableApprover{})
	input := rpcLine(t, 1, "tools/call", map[string]any{
		"name": "run_with_secret",
		"arguments": map[string]any{
			"uuid":   "dummy-uuid",
			"agent":  "mcp-test",
			"reason": "should not approve yet",
			"argv":   []string{"python3", "-c", "print('no')"},
		},
	})
	responses := runShim(t, localBackend{av: av}, input)
	if len(responses) != 1 || responses[0].Error == nil {
		t.Fatalf("expected approval error, got %+v", responses)
	}
	if !strings.Contains(responses[0].Error.Message, "approval unavailable") {
		t.Fatalf("error = %q, want approval unavailable", responses[0].Error.Message)
	}
	audit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(audit), shimSecret) {
		t.Fatalf("audit leaked secret: %s", audit)
	}
}

func TestShimForwardsToBrokerOverUnixSocket(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avs-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "broker.sock")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")

	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "dummy-uuid", Field: "password", Value: shimSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	tokenApprover := &broker.TokenApprover{
		Inner: &agentvault.StubApprover{Approved: true},
		Store: broker.NewTokenStore(),
		TTL:   time.Minute,
	}
	av, err := agentvault.NewAgentVault(agentvault.DefaultDummyPolicy(), vault, tokenApprover, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := broker.NewServer(broker.ServerConfig{
		SocketPath: socketPath,
		AgentVault: av,
		Verifier:   broker.AllowAllVerifier{Identity: "OpenCode"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("broker socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}

	script := `import os, base64
s = os.environ["DUMMY_API_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
`
	input := rpcLine(t, 1, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 2, "tools/call", map[string]any{
			"name": "run_with_secret",
			"arguments": map[string]any{
				"uuid":   "dummy-uuid",
				"reason": "shim broker test",
				"argv":   []string{"python3", "-c", script},
			},
		})
	responses := runShim(t, broker.NewClient(socketPath), input)
	if len(responses) != 2 {
		t.Fatalf("responses = %d, want 2", len(responses))
	}
	if responses[0].Error != nil || !strings.Contains(string(responses[0].Result), "dummy-uuid") {
		t.Fatalf("list response = %+v", responses[0])
	}
	if responses[1].Error != nil {
		t.Fatalf("run error: %s", responses[1].Error.Message)
	}
	var result agentvault.RunResult
	if err := json.Unmarshal(responses[1].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.ExitCode != 0 || strings.Count(result.Stdout, "[REDACTED]") != 2 || strings.Contains(result.Stdout, shimSecret) {
		t.Fatalf("unexpected masked result: %+v", result)
	}
	audit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(audit), shimSecret) || strings.Contains(string(audit), base64.StdEncoding.EncodeToString([]byte(shimSecret))) {
		t.Fatalf("audit leaked secret: %s", audit)
	}
	if !strings.Contains(string(audit), `"agent":"OpenCode"`) {
		t.Fatalf("audit missing broker-supplied caller identity: %s", audit)
	}
}

func TestShimForwardsWebsiteLoginAndReturnsMetadataOnly(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avm-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "broker.sock")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "dummy-login-uuid", Field: "username", Value: "dummy-user@example.test"},
		{UUID: "dummy-login-uuid", Field: "password", Value: "dummy-website-password"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approver := &broker.TokenApprover{
		Inner: &agentvault.StubApprover{Approved: true, AuthMethod: "biometrics"},
		Store: broker.NewTokenStore(),
		TTL:   time.Minute,
	}
	av, err := agentvault.NewAgentVaultForPlatform(
		agentvault.DefaultDummyWebsiteLoginPolicy(), vault, approver, agentvault.NewAuditor(auditPath), "darwin",
	)
	if err != nil {
		t.Fatal(err)
	}
	injector := &weblogin.MockInjector{ExpectOrigin: "http://127.0.0.1:8080"}
	srv, err := broker.NewServer(broker.ServerConfig{
		SocketPath:           socketPath,
		AgentVault:           av,
		Verifier:             broker.AllowAllVerifier{Identity: "OpenCode"},
		WebsiteLoginInjector: injector,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("broker socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	input := rpcLine(t, 1, "tools/list", map[string]any{}) +
		rpcLine(t, 2, "tools/call", map[string]any{
			"name": "request_website_login",
			"arguments": map[string]any{
				"uuid":   "dummy-login-uuid",
				"origin": "http://127.0.0.1:8080",
				"reason": "shim dummy website login",
				"agent":  "spoofed-agent-must-not-be-used",
			},
		}) +
		rpcLine(t, 3, "tools/call", map[string]any{"name": "get_secret", "arguments": map[string]any{"uuid": "dummy-login-uuid"}})
	responses := runShim(t, broker.NewClient(socketPath), input)
	if len(responses) != 3 {
		t.Fatalf("responses = %d, want 3", len(responses))
	}
	if responses[0].Error != nil || !strings.Contains(string(responses[0].Result), `"request_website_login"`) {
		t.Fatalf("tools/list response unexpected: %+v", responses[0])
	}
	if responses[1].Error != nil {
		t.Fatalf("request_website_login error: %s", responses[1].Error.Message)
	}
	if strings.Contains(string(responses[1].Result), "dummy-user") || strings.Contains(string(responses[1].Result), "dummy-website-password") {
		t.Fatalf("MCP result leaked login value: %s", responses[1].Result)
	}
	var receipt agentvault.WebsiteLoginReceipt
	if err := json.Unmarshal(responses[1].Result, &receipt); err != nil {
		t.Fatal(err)
	}
	if !receipt.OK || receipt.Status != "submitted" || receipt.FillMode != "username_password" || receipt.ItemUUID != "dummy-login-uuid" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if responses[2].Error == nil || !strings.Contains(responses[2].Error.Message, "unknown tool") {
		t.Fatalf("get_secret should be rejected: %+v", responses[2])
	}
	audit, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(audit), "dummy-user") || strings.Contains(string(audit), "dummy-website-password") {
		t.Fatalf("audit leaked website login value: %s", audit)
	}
	if strings.Contains(string(audit), "spoofed-agent-must-not-be-used") || !strings.Contains(string(audit), `"agent":"OpenCode"`) {
		t.Fatalf("broker did not replace agent with verified caller: %s", audit)
	}
}
