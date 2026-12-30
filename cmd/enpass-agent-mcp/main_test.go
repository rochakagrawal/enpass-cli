package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/broker"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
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
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

type mcpCallResult struct {
	Content []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	} `json:"content"`
	StructuredContent json.RawMessage          `json:"structuredContent"`
	IsError           bool                     `json:"isError"`
	Items             []agentvault.ItemSummary `json:"items"`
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
	responses := runShim(t, brokerBackend{socketPath: socketPath}, input)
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
	responses := runShim(t, brokerBackend{socketPath: socketPath}, input)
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

func writeDummyRemoteVaultSyncDir(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	policy := `{
  "version": 1,
  "items": [
    {
      "uuid": "dummy-remote-uuid",
      "title": "Dummy Remote Login",
      "kind": "website_login",
      "origin": "https://remote.example",
      "allowed_origins": ["https://remote.example"],
      "mac_only": true,
      "mac_allowed": true,
      "mac_off_allowed": true,
      "sync_allowed": true,
      "command_execution_allowed": false,
      "risk_class": "low_risk",
      "field": "password",
      "username_field": "username",
      "password_field": "password",
      "max_requests_per_hour": 10,
      "max_expiry_seconds": 3153600000
    },
    {
      "uuid": "dummy-mac-only-uuid",
      "title": "Dummy Mac Only",
      "kind": "website_login",
      "origin": "https://mac-only.example",
      "allowed_origins": ["https://mac-only.example"],
      "mac_only": true,
      "mac_allowed": true,
      "mac_off_allowed": false,
      "sync_allowed": false,
      "command_execution_allowed": false,
      "risk_class": "low_risk",
      "field": "password",
      "username_field": "username",
      "password_field": "password",
      "max_expiry_seconds": 3153600000
    }
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, "policy.json"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	const bundleID = "dummy-remote-bundle"
	manifest := `{
  "version": 1,
  "bundle_id": "` + bundleID + `",
  "created_at": 1800000000,
  "expires_at": 4953600000,
  "issuer_public_key_fingerprint": "sha256:dummy-issuer",
  "recipient_public_key_fingerprint": "sha256:dummy-recipient",
  "items": [
    {"uuid": "dummy-remote-uuid", "title": "Dummy Remote Login", "field": "username", "env": "", "allowed_commands": null, "timeout_seconds": 120},
    {"uuid": "dummy-remote-uuid", "title": "Dummy Remote Login", "field": "password", "env": "", "allowed_commands": null, "timeout_seconds": 120}
  ]
}`
	if err := os.WriteFile(filepath.Join(dir, bundleID+".manifest.json"), []byte(manifest), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		bundleID + ".avb",
		bundleID + ".revocations.json",
		"issuer-public-key.hex",
		"recipient.x25519.hex",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("dummy-file\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\n" +
		"set -eu\n" +
		"base=\"$(dirname \"$0\")\"\n" +
		": > \"$base/runner-args.txt\"\n" +
		"for a in \"$@\"; do printf '%s\\n' \"$a\" >> \"$base/runner-args.txt\"; done\n" +
		"urlfile=\"\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"-approval-url-file\" ]; then urlfile=\"$a\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"cat > \"$base/runner-request.json\"\n" +
		"if [ -z \"$urlfile\" ]; then echo 'missing -approval-url-file' >&2; exit 2; fi\n" +
		"printf '{\"request_id\":\"dummy-approval-1\",\"approval_url\":\"https://approve.getquantumready.app/approve/dummy-approval-1\"}\\n' > \"$urlfile\"\n"
	runnerPath := filepath.Join(dir, "fake-sync-runner.sh")
	if err := os.WriteFile(runnerPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, runnerPath
}

func TestShimAutoRoutesToMacBrokerWhenSocketReachable(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avauto-")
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
	srv, err := broker.NewServer(broker.ServerConfig{
		SocketPath:           socketPath,
		AgentVault:           av,
		Verifier:             broker.AllowAllVerifier{Identity: "OpenCode"},
		WebsiteLoginInjector: &weblogin.MockInjector{ExpectOrigin: "http://127.0.0.1:8080"},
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

	// Even though a Remote Vault sync dir exists, the reachable Mac broker wins.
	syncDir, runnerPath := writeDummyRemoteVaultSyncDir(t)
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket:      socketPath,
		SyncDir:           syncDir,
		SyncRunner:        runnerPath,
		PasskeyRelayURL:   "http://127.0.0.1:8792",
		LoginBridgeSocket: filepath.Join(syncDir, "login-bridge.sock"),
		ApprovalURLWait:   2 * time.Second,
	}}
	input := rpcLine(t, 1, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 2, "tools/call", map[string]any{
			"name": "request_website_login",
			"arguments": map[string]any{
				"uuid":   "dummy-login-uuid",
				"origin": "http://127.0.0.1:8080",
				"reason": "auto route to Mac broker",
			},
		})
	responses := runShim(t, backend, input)
	if len(responses) != 2 {
		t.Fatalf("responses = %d, want 2", len(responses))
	}
	if responses[0].Error != nil {
		t.Fatalf("list error: %s", responses[0].Error.Message)
	}
	var listResult struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := json.Unmarshal(responses[0].Result, &listResult); err != nil {
		t.Fatal(err)
	}
	if len(listResult.Items) != 1 || listResult.Items[0].UUID != "dummy-login-uuid" {
		t.Fatalf("expected broker metadata, got %+v", listResult.Items)
	}
	if strings.Contains(string(responses[0].Result), "dummy-remote-uuid") {
		t.Fatalf("list unexpectedly used Remote Vault fallback while broker reachable: %s", responses[0].Result)
	}
	if responses[1].Error != nil {
		t.Fatalf("website-login error: %s", responses[1].Error.Message)
	}
	var result WebsiteLoginResult
	if err := json.Unmarshal(responses[1].Result, &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK || result.Status != "submitted" || result.ApprovalURL != "" {
		t.Fatalf("expected broker Touch ID login receipt, got %+v", result)
	}
}

func TestShimAutoRoutesToLightsailRemoteVaultWhenBrokerUnavailable(t *testing.T) {
	syncDir, runnerPath := writeDummyRemoteVaultSyncDir(t)
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket:      filepath.Join(syncDir, "no-broker.sock"),
		SyncDir:           syncDir,
		SyncRunner:        runnerPath,
		PasskeyRelayURL:   "http://127.0.0.1:8792",
		LoginBridgeSocket: filepath.Join(syncDir, "login-bridge.sock"),
		ApprovalURLWait:   2 * time.Second,
	}}
	input := rpcLine(t, 1, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 2, "tools/call", map[string]any{
			"name": "request_website_login",
			"arguments": map[string]any{
				"uuid":   "dummy-remote-uuid",
				"origin": "https://remote.example",
				"reason": "auto route to Lightsail Face ID",
				"agent":  "spoofed-agent-must-not-be-used",
			},
		}) +
		rpcLine(t, 3, "tools/call", map[string]any{
			"name": "run_with_secret",
			"arguments": map[string]any{
				"uuid":   "dummy-remote-uuid",
				"reason": "not supported without Mac broker",
				"argv":   []string{"python3", "-c", "print('no')"},
			},
		})
	responses := runShim(t, backend, input)
	if len(responses) != 3 {
		t.Fatalf("responses = %d, want 3", len(responses))
	}
	if responses[0].Error != nil {
		t.Fatalf("list error: %s", responses[0].Error.Message)
	}
	var listResult struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := json.Unmarshal(responses[0].Result, &listResult); err != nil {
		t.Fatal(err)
	}
	if len(listResult.Items) != 1 || listResult.Items[0].UUID != "dummy-remote-uuid" ||
		listResult.Items[0].Title != "Dummy Remote Login" || listResult.Items[0].Kind != "website_login" ||
		listResult.Items[0].Field != "password" || len(listResult.Items[0].AllowedOrigins) != 1 ||
		listResult.Items[0].AllowedOrigins[0] != "https://remote.example" {
		t.Fatalf("unexpected Remote Vault metadata: %+v", listResult.Items)
	}
	if strings.Contains(string(responses[0].Result), "dummy-mac-only-uuid") {
		t.Fatalf("non-sync item leaked into metadata: %s", responses[0].Result)
	}
	if responses[1].Error != nil {
		t.Fatalf("website-login error: %s", responses[1].Error.Message)
	}
	if strings.Contains(string(responses[1].Result), "dummy-user") || strings.Contains(string(responses[1].Result), "dummy-website-password") {
		t.Fatalf("website-login result leaked a value: %s", responses[1].Result)
	}
	var result WebsiteLoginResult
	if err := json.Unmarshal(responses[1].Result, &result); err != nil {
		t.Fatal(err)
	}
	if result.Status != "pending_approval" ||
		result.ApprovalURL != "https://approve.getquantumready.app/approve/dummy-approval-1" ||
		result.RequestID != "dummy-approval-1" || result.ItemUUID != "dummy-remote-uuid" ||
		result.Origin != "https://remote.example" {
		t.Fatalf("unexpected pending approval result: %+v", result)
	}
	requestData, err := os.ReadFile(filepath.Join(syncDir, "runner-request.json"))
	if err != nil {
		t.Fatal(err)
	}
	var runnerReq agentvault.WebsiteLoginRequest
	if err := json.Unmarshal(requestData, &runnerReq); err != nil {
		t.Fatal(err)
	}
	if runnerReq.Agent != agentvault.AgentOpenCode || strings.Contains(string(requestData), "spoofed-agent-must-not-be-used") {
		t.Fatalf("sync runner request agent not canonical: %s", requestData)
	}
	if runnerReq.UUID != "dummy-remote-uuid" || runnerReq.Origin != "https://remote.example" || runnerReq.Reason != "auto route to Lightsail Face ID" {
		t.Fatalf("sync runner request metadata unexpected: %+v", runnerReq)
	}
	argsData, err := os.ReadFile(filepath.Join(syncDir, "runner-args.txt"))
	if err != nil {
		t.Fatal(err)
	}
	args := string(argsData)
	for _, want := range []string{
		"-mode\nwebsite-login\n",
		"-passkey-relay-url\nhttp://127.0.0.1:8792\n",
		"-login-bridge-socket\n" + filepath.Join(syncDir, "login-bridge.sock") + "\n",
		"-bundle\n" + filepath.Join(syncDir, "dummy-remote-bundle.avb") + "\n",
		"-policy\n" + filepath.Join(syncDir, "policy.json") + "\n",
	} {
		if !strings.Contains(args, want) {
			t.Errorf("sync runner args missing %q: %s", want, args)
		}
	}
	if responses[2].Error == nil || !strings.Contains(responses[2].Error.Message, "requires the Mac broker") {
		t.Fatalf("run_with_secret should require Mac broker in Remote Vault fallback, got %+v", responses[2])
	}
}

// TestListSyncMetadataExcludesRevoked proves a signed revocation in the sync
// dir hides the item from Mac-off list_opted_items (dummy values only; the
// revocations file written by writeDummyRemoteVaultSyncDir is replaced with a
// real signed list for the dummy remote UUID).
func TestListSyncMetadataExcludesRevoked(t *testing.T) {
	syncDir, _ := writeDummyRemoteVaultSyncDir(t)
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	revocations := &syncbundle.RevocationList{
		Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: 1_800_000_000,
		Revoked: []syncbundle.Revocation{{ItemUUID: "dummy-remote-uuid", Reason: "removed in Raycast (dummy test)"}},
	}
	if err := syncbundle.SignRevocationList(issuerPriv, revocations); err != nil {
		t.Fatal(err)
	}
	if err := syncbundle.SaveRevocationFile(filepath.Join(syncDir, "dummy-remote-bundle.revocations.json"), revocations); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(syncDir, "issuer-public-key.hex"), []byte(hex.EncodeToString(issuerPub)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	items, err := listSyncMetadata(syncDir)
	if err != nil {
		t.Fatalf("listSyncMetadata: %v", err)
	}
	if len(items) != 0 {
		t.Fatalf("revoked item still listed: %+v", items)
	}

	// Same through the MCP auto-routing backend (broker unreachable).
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket: filepath.Join(syncDir, "no-broker.sock"),
		SyncDir:      syncDir,
	}}
	got, err := backend.ListOptedItems(context.Background())
	if err != nil {
		t.Fatalf("autoBackend list: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("autoBackend still lists revoked item: %+v", got)
	}
	if _, err := findSyncManifestForItem(syncDir, "dummy-remote-uuid"); err == nil {
		t.Fatal("revoked item still resolves a sync manifest for login")
	}

	// After the apply script deletes bundle+manifest (policy.json remains),
	// listing still succeeds and is empty rather than an infrastructure error.
	if err := os.Remove(filepath.Join(syncDir, "dummy-remote-bundle.manifest.json")); err != nil {
		t.Fatal(err)
	}
	got, err = backend.ListOptedItems(context.Background())
	if err != nil || len(got) != 0 {
		t.Fatalf("post-deletion list err=%v items=%+v, want empty", err, got)
	}
}

func TestShimAutoRouteFailsClosedWithoutBrokerOrRemoteVault(t *testing.T) {
	emptyDir := t.TempDir()
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket: filepath.Join(emptyDir, "missing.sock"),
		SyncDir:      emptyDir,
		SyncRunner:   filepath.Join(emptyDir, "missing-runner"),
	}}
	input := rpcLine(t, 1, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}})
	responses := runShim(t, backend, input)
	if len(responses) != 1 || responses[0].Error == nil || !strings.Contains(responses[0].Error.Message, "Remote Vault sync dir") {
		t.Fatalf("expected fail-closed routing error, got %+v", responses)
	}
}

func notificationLine(method string, params any) string {
	req := map[string]any{"jsonrpc": "2.0", "method": method}
	if params != nil {
		req["params"] = params
	}
	data, _ := json.Marshal(req)
	return string(data) + "\n"
}

func assertMCPToolsListSchemas(t *testing.T, raw json.RawMessage) {
	t.Helper()
	var result struct {
		Tools []struct {
			Name        string `json:"name"`
			Description string `json:"description"`
			InputSchema struct {
				Type       string                     `json:"type"`
				Properties map[string]json.RawMessage `json:"properties"`
				Required   []string                   `json:"required"`
			} `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		t.Fatalf("tools/list result: %v", err)
	}
	if len(result.Tools) != 3 {
		t.Fatalf("tools/list returned %d tools, want 3", len(result.Tools))
	}
	wantOrder := []string{"list_opted_items", "run_with_secret", "request_website_login"}
	for i, want := range wantOrder {
		tool := result.Tools[i]
		if tool.Name != want {
			t.Fatalf("tool[%d] = %q, want %q", i, tool.Name, want)
		}
		if tool.InputSchema.Type != "object" {
			t.Fatalf("%s inputSchema.type = %q, want object", want, tool.InputSchema.Type)
		}
		if tool.Description == "" {
			t.Fatalf("%s missing description", want)
		}
	}
	listTool := result.Tools[0]
	if len(listTool.InputSchema.Required) != 0 {
		t.Fatalf("list_opted_items required = %v, want none", listTool.InputSchema.Required)
	}
	runTool := result.Tools[1]
	for _, prop := range []string{"uuid", "reason", "argv", "cwd", "timeout"} {
		if _, ok := runTool.InputSchema.Properties[prop]; !ok {
			t.Fatalf("run_with_secret schema missing property %q", prop)
		}
	}
	if strings.Join(runTool.InputSchema.Required, ",") != "uuid,reason,argv" {
		t.Fatalf("run_with_secret required = %v", runTool.InputSchema.Required)
	}
	loginTool := result.Tools[2]
	for _, prop := range []string{"uuid", "origin", "reason", "submit", "field", "target_field"} {
		if _, ok := loginTool.InputSchema.Properties[prop]; !ok {
			t.Fatalf("request_website_login schema missing property %q", prop)
		}
	}
	if strings.Join(loginTool.InputSchema.Required, ",") != "uuid,origin,reason" {
		t.Fatalf("request_website_login required = %v", loginTool.InputSchema.Required)
	}
}

func TestMCPHandshakeInitializeToolsListAndCall(t *testing.T) {
	av, _ := newShimAgentVault(t, &agentvault.StubApprover{Approved: true})
	input := rpcLine(t, 1, "initialize", map[string]any{
		"protocolVersion": "2025-03-26",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "handshake-test", "version": "0"},
	}) +
		notificationLine("notifications/initialized", nil) +
		rpcLine(t, 2, "ping", map[string]any{}) +
		rpcLine(t, 3, "tools/list", map[string]any{}) +
		rpcLine(t, 4, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 5, "tools/call", map[string]any{"name": "get_secret", "arguments": map[string]any{"uuid": "dummy-uuid"}}) +
		rpcLine(t, 6, "bogus/method", map[string]any{})
	responses := runShim(t, localBackend{av: av}, input)
	// notifications/initialized must not produce a response: 6 requests with
	// ids produce exactly 6 responses, in id order.
	if len(responses) != 6 {
		t.Fatalf("responses = %d, want 6 (initialized notification must be silent); raw ids=%v", len(responses), responses)
	}
	for i, resp := range responses {
		if string(resp.ID) != fmt.Sprint(i+1) {
			t.Fatalf("response[%d].id = %s, want %d", i, resp.ID, i+1)
		}
	}

	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
		Capabilities    struct {
			Tools json.RawMessage `json:"tools"`
		} `json:"capabilities"`
		ServerInfo struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"serverInfo"`
	}
	if responses[0].Error != nil {
		t.Fatalf("initialize error: %+v", responses[0].Error)
	}
	if err := json.Unmarshal(responses[0].Result, &initResult); err != nil {
		t.Fatalf("initialize result: %v", err)
	}
	if initResult.ProtocolVersion != "2025-03-26" {
		t.Fatalf("protocolVersion = %q, want echoed 2025-03-26", initResult.ProtocolVersion)
	}
	if len(initResult.Capabilities.Tools) == 0 {
		t.Fatalf("initialize missing capabilities.tools")
	}
	if initResult.ServerInfo.Name != "enpass-agent-mcp" || initResult.ServerInfo.Version == "" {
		t.Fatalf("serverInfo = %+v", initResult.ServerInfo)
	}

	if responses[1].Error != nil || strings.TrimSpace(string(responses[1].Result)) != "{}" {
		t.Fatalf("ping = %+v result=%s, want {}", responses[1].Error, responses[1].Result)
	}

	assertMCPToolsListSchemas(t, responses[2].Result)

	if responses[3].Error != nil {
		t.Fatalf("tools/call list_opted_items error: %s", responses[3].Error.Message)
	}
	var call mcpCallResult
	if err := json.Unmarshal(responses[3].Result, &call); err != nil {
		t.Fatalf("tools/call result: %v", err)
	}
	if call.IsError {
		t.Fatalf("list_opted_items isError = true, want false")
	}
	if len(call.Content) != 1 || call.Content[0].Type != "text" {
		t.Fatalf("content = %+v, want one text block", call.Content)
	}
	var textPayload struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := json.Unmarshal([]byte(call.Content[0].Text), &textPayload); err != nil {
		t.Fatalf("content text is not JSON: %v text=%q", err, call.Content[0].Text)
	}
	var structured struct {
		Items []agentvault.ItemSummary `json:"items"`
	}
	if err := json.Unmarshal(call.StructuredContent, &structured); err != nil {
		t.Fatalf("structuredContent: %v", err)
	}
	// Legacy direct fields remain at the top level for compatibility.
	for _, items := range [][]agentvault.ItemSummary{textPayload.Items, structured.Items, call.Items} {
		if len(items) != 1 || items[0].UUID != "dummy-uuid" || items[0].Env != "DUMMY_API_KEY" {
			t.Fatalf("unexpected items: %+v", items)
		}
	}
	if strings.Contains(string(responses[3].Result), shimSecret) {
		t.Fatalf("list_opted_items result leaked secret")
	}

	// After initialize, tool failures are CallToolResult isError, not JSON-RPC errors.
	if responses[4].Error != nil {
		t.Fatalf("unknown tool in MCP mode should be isError result, got rpc error %+v", responses[4].Error)
	}
	var failCall mcpCallResult
	if err := json.Unmarshal(responses[4].Result, &failCall); err != nil {
		t.Fatalf("failed tools/call result: %v", err)
	}
	if !failCall.IsError || len(failCall.Content) != 1 || failCall.Content[0].Type != "text" ||
		!strings.Contains(failCall.Content[0].Text, "unknown tool") {
		t.Fatalf("expected isError text with unknown tool, got %+v", failCall)
	}

	if responses[5].Error == nil || responses[5].Error.Code != -32601 ||
		!strings.Contains(responses[5].Error.Message, "unknown method") {
		t.Fatalf("unknown method should be -32601 error, got %+v", responses[5])
	}
}

func TestMCPHandshakeWithLightsailFallbackFixture(t *testing.T) {
	syncDir, runnerPath := writeDummyRemoteVaultSyncDir(t)
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket:      filepath.Join(syncDir, "no-broker.sock"),
		SyncDir:           syncDir,
		SyncRunner:        runnerPath,
		PasskeyRelayURL:   "http://127.0.0.1:8792",
		LoginBridgeSocket: filepath.Join(syncDir, "login-bridge.sock"),
		ApprovalURLWait:   2 * time.Second,
	}}
	input := rpcLine(t, 1, "initialize", map[string]any{
		"protocolVersion": "2024-11-05",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "handshake-test", "version": "0"},
	}) +
		notificationLine("notifications/initialized", map[string]any{}) +
		rpcLine(t, 2, "tools/list", map[string]any{}) +
		rpcLine(t, 3, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}}) +
		rpcLine(t, 4, "tools/call", map[string]any{
			"name": "request_website_login",
			"arguments": map[string]any{
				"uuid":   "dummy-remote-uuid",
				"origin": "https://remote.example",
				"reason": "handshake lightsail fallback test",
			},
		})
	responses := runShim(t, backend, input)
	if len(responses) != 4 {
		t.Fatalf("responses = %d, want 4", len(responses))
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(responses[0].Result, &initResult); err != nil || initResult.ProtocolVersion != "2024-11-05" {
		t.Fatalf("initialize protocolVersion = %+v err=%v", initResult, err)
	}
	assertMCPToolsListSchemas(t, responses[1].Result)

	var call mcpCallResult
	if err := json.Unmarshal(responses[2].Result, &call); err != nil {
		t.Fatalf("list result: %v", err)
	}
	if call.IsError || len(call.StructuredContent) == 0 || len(call.Items) != 1 ||
		call.Items[0].UUID != "dummy-remote-uuid" || call.Items[0].Kind != "website_login" {
		t.Fatalf("expected Lightsail fallback metadata, got %+v", call)
	}

	// approval_url pending result is preserved inside both MCP content and
	// structuredContent (and legacy top-level fields).
	var loginCall struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent WebsiteLoginResult `json:"structuredContent"`
		IsError           bool               `json:"isError"`
		ApprovalURL       string             `json:"approval_url"`
		Status            string             `json:"status"`
	}
	if err := json.Unmarshal(responses[3].Result, &loginCall); err != nil {
		t.Fatalf("website login result: %v", err)
	}
	if loginCall.IsError || loginCall.Status != "pending_approval" ||
		loginCall.ApprovalURL != "https://approve.getquantumready.app/approve/dummy-approval-1" ||
		loginCall.StructuredContent.ApprovalURL != loginCall.ApprovalURL ||
		loginCall.StructuredContent.Status != "pending_approval" ||
		len(loginCall.Content) != 1 || !strings.Contains(loginCall.Content[0].Text, "pending_approval") {
		t.Fatalf("expected pending approval_url result, got %+v", loginCall)
	}
}

func TestMCPInitializeNegotiatesUnsupportedVersionAndNotificationsAreSilent(t *testing.T) {
	av, _ := newShimAgentVault(t, &agentvault.StubApprover{Approved: true})
	input := rpcLine(t, 1, "initialize", map[string]any{
		"protocolVersion": "1999-01-01",
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "handshake-test", "version": "0"},
	})
	responses := runShim(t, localBackend{av: av}, input)
	if len(responses) != 1 {
		t.Fatalf("responses = %d, want 1", len(responses))
	}
	var initResult struct {
		ProtocolVersion string `json:"protocolVersion"`
	}
	if err := json.Unmarshal(responses[0].Result, &initResult); err != nil {
		t.Fatalf("initialize result: %v", err)
	}
	if initResult.ProtocolVersion != "2025-06-18" {
		t.Fatalf("unsupported version negotiated to %q, want latest 2025-06-18", initResult.ProtocolVersion)
	}

	silent := notificationLine("notifications/initialized", nil) +
		notificationLine("notifications/cancelled", map[string]any{"requestId": 1})
	responses = runShim(t, localBackend{av: av}, silent)
	if len(responses) != 0 {
		t.Fatalf("notifications produced %d responses, want 0", len(responses))
	}
}

// rewriteSyncPolicyForTest mutates the dummy sync dir policy.json the way a
// synced Raycast tick/untick would (metadata only, via the sync script).
func rewriteSyncPolicyForTest(t *testing.T, syncDir string, mutate func(items []map[string]any) []map[string]any, tombstones []any) {
	t.Helper()
	path := filepath.Join(syncDir, "policy.json")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var items []map[string]any
	for _, raw := range doc["items"].([]any) {
		items = append(items, raw.(map[string]any))
	}
	doc["items"] = mutate(items)
	if tombstones != nil {
		doc["revoked_remote_vault_items"] = tombstones
	} else {
		delete(doc, "revoked_remote_vault_items")
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func syncListUUIDs(t *testing.T, backend Backend) []string {
	t.Helper()
	items, err := backend.ListOptedItems(context.Background())
	if err != nil {
		t.Fatalf("ListOptedItems: %v", err)
	}
	uuids := make([]string, 0, len(items))
	for _, item := range items {
		uuids = append(uuids, item.UUID)
	}
	return uuids
}

// TestLightsailListReflectsSyncedPolicyTickUntick proves the Lightsail route:
// rewriting the synced policy.json (what the Mac sync script copies on a
// Raycast tick/untick) changes the next list_opted_items through the same
// backend instance, with the bundle/manifest untouched. Untick
// (sync_allowed=false + remote_vault_revoked, or a tombstone alone) hides the
// item and blocks manifest resolution for login; re-tick shows it again.
func TestLightsailListReflectsSyncedPolicyTickUntick(t *testing.T) {
	syncDir, runnerPath := writeDummyRemoteVaultSyncDir(t)
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket:      filepath.Join(syncDir, "no-broker.sock"),
		SyncDir:           syncDir,
		SyncRunner:        runnerPath,
		PasskeyRelayURL:   "http://127.0.0.1:8792",
		LoginBridgeSocket: filepath.Join(syncDir, "login-bridge.sock"),
		ApprovalURLWait:   2 * time.Second,
	}}
	if got := syncListUUIDs(t, backend); strings.Join(got, ",") != "dummy-remote-uuid" {
		t.Fatalf("ticked list = %v, want [dummy-remote-uuid]", got)
	}
	if _, err := findSyncManifestForItem(syncDir, "dummy-remote-uuid"); err != nil {
		t.Fatalf("ticked item should resolve a manifest: %v", err)
	}

	// Untick synced from the Mac: flags off + revoked marker.
	rewriteSyncPolicyForTest(t, syncDir, func(items []map[string]any) []map[string]any {
		for _, item := range items {
			if item["uuid"] == "dummy-remote-uuid" {
				item["sync_allowed"] = false
				item["mac_off_allowed"] = false
				item["remote_vault_revoked"] = true
			}
		}
		return items
	}, nil)
	if got := syncListUUIDs(t, backend); len(got) != 0 {
		t.Fatalf("unticked list = %v, want []", got)
	}
	if _, err := findSyncManifestForItem(syncDir, "dummy-remote-uuid"); err == nil {
		t.Fatal("unticked item still resolves a sync manifest for login")
	}

	// Tombstone alone (deleted live item, stale ticked entry left behind)
	// must also hide it.
	rewriteSyncPolicyForTest(t, syncDir, func(items []map[string]any) []map[string]any {
		for _, item := range items {
			if item["uuid"] == "dummy-remote-uuid" {
				item["sync_allowed"] = true
				item["mac_off_allowed"] = true
				delete(item, "remote_vault_revoked")
			}
		}
		return items
	}, []any{map[string]any{"uuid": "dummy-remote-uuid", "revoked_at": "2026-12-30T00:00:00Z", "revocation_export_pending": true}})
	if got := syncListUUIDs(t, backend); len(got) != 0 {
		t.Fatalf("tombstoned list = %v, want []", got)
	}

	// Re-tick clean: listed again (bundle/manifest were never touched).
	rewriteSyncPolicyForTest(t, syncDir, func(items []map[string]any) []map[string]any {
		return items
	}, nil)
	if got := syncListUUIDs(t, backend); strings.Join(got, ",") != "dummy-remote-uuid" {
		t.Fatalf("re-ticked list = %v, want [dummy-remote-uuid]", got)
	}
}

// TestMCPAutoRouteMacBrokerReflectsLivePolicyTickUntick proves the Mac route
// through MCP list_opted_items: the broker stays running while its bound
// policy file changes, and the next MCP list follows the file.
func TestMCPAutoRouteMacBrokerReflectsLivePolicyTickUntick(t *testing.T) {
	dir := t.TempDir()
	policyPath := filepath.Join(dir, "agent-vault-policy.json")
	itemU1 := `{"uuid":"u1","title":"Dummy One","field":"password","env":"DUMMY_KEY","allowed_commands":["python3"]}`
	itemU2 := `{"uuid":"dummy-remote-uuid","title":"Dummy Two","field":"password","env":"DUMMY_KEY2","allowed_commands":["python3"]}`
	writePolicy := func(items string) {
		t.Helper()
		if err := os.WriteFile(policyPath, []byte(`{"version":1,"items":[`+items+`]}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writePolicy(itemU1)
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "u1", Field: "password", Value: shimSecret},
		{UUID: "dummy-remote-uuid", Field: "password", Value: "dummy-shim-two-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	initial, err := agentvault.LoadPolicyFileAllowEmpty(policyPath)
	if err != nil {
		t.Fatal(err)
	}
	av, err := agentvault.NewAgentVault(initial, vault, &agentvault.StubApprover{Approved: true}, filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if err := av.BindPolicyFile(policyPath); err != nil {
		t.Fatalf("BindPolicyFile: %v", err)
	}
	socketPath := filepath.Join(dir, "broker.sock")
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
	backend := autoBackend{cfg: mcpConfig{
		BrokerSocket: socketPath,
		SyncDir:      filepath.Join(dir, "no-sync-dir"),
	}}
	listViaMCP := func() []agentvault.ItemSummary {
		t.Helper()
		input := rpcLine(t, 1, "tools/call", map[string]any{"name": "list_opted_items", "arguments": map[string]any{}})
		responses := runShim(t, backend, input)
		if len(responses) != 1 || responses[0].Error != nil {
			t.Fatalf("MCP list responses = %+v", responses)
		}
		var call mcpCallResult
		if err := json.Unmarshal(responses[0].Result, &call); err != nil {
			t.Fatal(err)
		}
		return call.Items
	}
	uuids := func(items []agentvault.ItemSummary) []string {
		out := []string{}
		for _, item := range items {
			out = append(out, item.UUID)
		}
		return out
	}
	if got := uuids(listViaMCP()); strings.Join(got, ",") != "u1" {
		t.Fatalf("initial MCP list = %v, want [u1]", got)
	}
	writePolicy(itemU1 + "," + itemU2)
	if got := uuids(listViaMCP()); strings.Join(got, ",") != "u1,dummy-remote-uuid" {
		t.Fatalf("after tick MCP list = %v, want [u1 dummy-remote-uuid]", got)
	}
	writePolicy(itemU2)
	if got := uuids(listViaMCP()); strings.Join(got, ",") != "dummy-remote-uuid" {
		t.Fatalf("after untick MCP list = %v, want [dummy-remote-uuid]", got)
	}
}
