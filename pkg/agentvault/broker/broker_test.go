package broker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

const brokerTestSecret = "dummy-broker-s3cr3t/value +x"

func TestTokenStoreSingleUseBindingAndExpiry(t *testing.T) {
	store := NewTokenStore()
	now := time.Unix(1000, 0)
	store.SetClock(func() time.Time { return now })

	token, err := store.Issue("binding-a", 30*time.Second)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if err := store.Consume(token, "binding-b"); !errors.Is(err, ErrTokenMismatch) {
		t.Fatalf("wrong binding err = %v, want ErrTokenMismatch", err)
	}
	if err := store.Consume(token, "binding-a"); err != nil {
		t.Fatalf("first Consume: %v", err)
	}
	if err := store.Consume(token, "binding-a"); !errors.Is(err, ErrTokenUsed) {
		t.Fatalf("reuse err = %v, want ErrTokenUsed", err)
	}

	expiring, err := store.Issue("binding-expire", 10*time.Second)
	if err != nil {
		t.Fatalf("Issue expiring: %v", err)
	}
	now = now.Add(11 * time.Second)
	if err := store.Consume(expiring, "binding-expire"); !errors.Is(err, ErrTokenExpired) {
		t.Fatalf("expired err = %v, want ErrTokenExpired", err)
	}
	if err := store.Consume("unknown-token", "binding"); !errors.Is(err, ErrTokenInvalid) {
		t.Fatalf("unknown err = %v, want ErrTokenInvalid", err)
	}
}

func TestApprovalRequestHashBinding(t *testing.T) {
	base := agentvault.ApprovalRequest{
		Agent:          "agent-a",
		Cwd:            "/tmp/project",
		UUID:           "u1",
		Title:          "Dummy",
		Field:          "password",
		Env:            "DUMMY_KEY",
		Reason:         "test",
		Argv:           []string{"python3", "-c", "print('hi')"},
		TimeoutSeconds: 120,
	}
	h1 := HashApprovalRequest(base)
	if h1 != HashApprovalRequest(base) {
		t.Fatal("hash not deterministic")
	}
	mutations := []func(*agentvault.ApprovalRequest){
		func(r *agentvault.ApprovalRequest) { r.Agent = "agent-b" },
		func(r *agentvault.ApprovalRequest) { r.Cwd = "/tmp/other" },
		func(r *agentvault.ApprovalRequest) { r.UUID = "u2" },
		func(r *agentvault.ApprovalRequest) { r.Field = "username" },
		func(r *agentvault.ApprovalRequest) { r.Env = "OTHER_KEY" },
		func(r *agentvault.ApprovalRequest) { r.Reason = "different" },
		func(r *agentvault.ApprovalRequest) { r.Argv = []string{"python3", "-c", "print('bye')"} },
		func(r *agentvault.ApprovalRequest) { r.TimeoutSeconds = 60 },
	}
	for i, mutate := range mutations {
		changed := base
		changed.Argv = append([]string(nil), base.Argv...)
		mutate(&changed)
		if HashApprovalRequest(changed) == h1 {
			t.Errorf("mutation %d did not change request hash", i)
		}
	}
}

func TestTokenApproverIssuesSingleUseToken(t *testing.T) {
	stub := &agentvault.StubApprover{Approved: true}
	store := NewTokenStore()
	approver := &TokenApprover{Inner: stub, Store: store, TTL: time.Minute}
	req := agentvault.ApprovalRequest{UUID: "u1", Field: "password", Env: "DUMMY_KEY", Reason: "x", Argv: []string{"python3"}, TimeoutSeconds: 120}
	ok, err := approver.Approve(context.Background(), req)
	if err != nil || !ok {
		t.Fatalf("Approve = %v, %v", ok, err)
	}
	if len(stub.Requests) != 1 {
		t.Fatalf("inner approver calls = %d, want 1", len(stub.Requests))
	}

	denyApprover := &TokenApprover{Inner: &agentvault.StubApprover{Approved: false}, Store: store}
	ok, err = denyApprover.Approve(context.Background(), req)
	if err != nil || ok {
		t.Fatalf("denied Approve = %v, %v; want false, nil", ok, err)
	}
}

func TestPolicyVerifierChecksUIDPIDAndSignature(t *testing.T) {
	checker := StaticSignatureChecker{Identities: map[int]string{
		101: "codesign:com.example.muse",
	}}
	verifier := &PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{501: true},
		AllowedPIDs:       map[int]bool{101: true},
		AllowedIdentities: map[string]bool{"codesign:com.example.muse": true},
		RequireSignature:  true,
		Signatures:        checker,
	}
	caller, err := verifier.Verify(context.Background(), Peer{PID: 101, UID: 501})
	if err != nil {
		t.Fatalf("Verify allowed: %v", err)
	}
	if caller.Identity != "codesign:com.example.muse" || !caller.SignatureVerified {
		t.Fatalf("unexpected caller: %+v", caller)
	}
	if _, err := verifier.Verify(context.Background(), Peer{PID: 101, UID: 502}); !errors.Is(err, ErrCallerUIDNotAllowed) {
		t.Fatalf("wrong uid err = %v, want ErrCallerUIDNotAllowed", err)
	}
	if _, err := verifier.Verify(context.Background(), Peer{PID: 102, UID: 501}); !errors.Is(err, ErrCallerPIDNotAllowed) {
		t.Fatalf("wrong pid err = %v, want ErrCallerPIDNotAllowed", err)
	}

	badIdentity := &PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{501: true},
		RequireSignature:  true,
		Signatures:        StaticSignatureChecker{Identities: map[int]string{101: "codesign:com.evil.agent"}},
		AllowedIdentities: map[string]bool{"codesign:com.example.muse": true},
	}
	if _, err := badIdentity.Verify(context.Background(), Peer{PID: 101, UID: 501}); !errors.Is(err, ErrCallerSignature) {
		t.Fatalf("wrong identity err = %v, want ErrCallerSignature", err)
	}

	noChecker := &PolicyVerifier{
		AllowedUIDs:      map[uint32]bool{501: true},
		RequireSignature: true,
	}
	if _, err := noChecker.Verify(context.Background(), Peer{PID: 101, UID: 501}); !errors.Is(err, ErrSignatureNotVerified) {
		t.Fatalf("nil checker err = %v, want ErrSignatureNotVerified", err)
	}
	emptyIdentities := &PolicyVerifier{
		AllowedUIDs:      map[uint32]bool{501: true},
		RequireSignature: true,
		Signatures:       checker,
	}
	if _, err := emptyIdentities.Verify(context.Background(), Peer{PID: 101, UID: 501}); !errors.Is(err, ErrCallerSignature) || !strings.Contains(err.Error(), "no allowed caller identities") {
		t.Fatalf("empty identity allowlist err = %v, want ErrCallerSignature fail-closed", err)
	}
	if _, err := (&PolicyVerifier{}).Verify(context.Background(), Peer{PID: 101, UID: 501}); !errors.Is(err, ErrCallerUIDNotAllowed) {
		t.Fatalf("empty allowlist err = %v, want ErrCallerUIDNotAllowed", err)
	}
	if _, err := (DenyAllVerifier{}).Verify(context.Background(), Peer{PID: 101, UID: 501}); !errors.Is(err, ErrCallerUIDNotAllowed) {
		t.Fatalf("deny all err = %v", err)
	}

	labeled := &PolicyVerifier{
		AllowedUIDs:      map[uint32]bool{501: true},
		LocalCallerLabel: "OpenCode on Rochak's Mac",
	}
	labeledCaller, err := labeled.Verify(context.Background(), Peer{PID: 321, UID: 501})
	if err != nil {
		t.Fatalf("labeled verify: %v", err)
	}
	if !strings.Contains(labeledCaller.Identity, "OpenCode on Rochak's Mac") || !strings.Contains(labeledCaller.Identity, "uid=501") || !strings.Contains(labeledCaller.Identity, "unverified") || labeledCaller.SignatureVerified {
		t.Fatalf("unexpected labeled caller: %+v", labeledCaller)
	}
}

func startTestBroker(t *testing.T, approver agentvault.Approver, verifier Verifier) (*Client, string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "avb-")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "broker.sock")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "u1", Field: "password", Value: brokerTestSecret},
	})
	if err != nil {
		t.Fatal(err)
	}
	policy := []agentvault.PolicyItem{{
		UUID:            "u1",
		Title:           "Dummy API",
		Field:           "password",
		Env:             "DUMMY_KEY",
		AllowedCommands: []string{"python3"},
	}}
	av, err := agentvault.NewAgentVault(policy, vault, approver, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := NewServer(ServerConfig{SocketPath: socketPath, AgentVault: av, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			cancel()
			t.Fatal("broker socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop := func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("broker did not stop")
		}
		_ = os.RemoveAll(dir)
	}
	t.Cleanup(stop)
	return NewClient(socketPath), auditPath, stop
}

func TestBrokerEndToEndListRunMaskingAndAudit(t *testing.T) {
	stub := &agentvault.StubApprover{Approved: true}
	approver := &TokenApprover{Inner: stub, Store: NewTokenStore(), TTL: time.Minute}
	client, auditPath, _ := startTestBroker(t, approver, AllowAllVerifier{Identity: "test-agent"})
	ctx := context.Background()

	items, err := client.ListOptedItems(ctx)
	if err != nil {
		t.Fatalf("ListOptedItems: %v", err)
	}
	if len(items) != 1 || items[0].UUID != "u1" || items[0].Env != "DUMMY_KEY" {
		t.Fatalf("unexpected items: %+v", items)
	}

	script := `import os, sys, base64, urllib.parse
s = os.environ["DUMMY_KEY"]
print(s)
print(base64.b64encode(s.encode()).decode())
print(urllib.parse.quote(s, safe=""))
print(s, file=sys.stderr)
`
	result, err := client.RunWithSecret(ctx, agentvault.RunRequest{
		UUID:   "u1",
		Reason: "broker e2e smoke",
		Argv:   []string{"python3", "-c", script},
		Cwd:    "/tmp",
	})
	if err != nil {
		t.Fatalf("RunWithSecret: %v", err)
	}
	if result.ExitCode != 0 {
		t.Fatalf("exit code = %d, stderr=%q", result.ExitCode, result.Stderr)
	}
	variants := []string{
		brokerTestSecret,
		base64.StdEncoding.EncodeToString([]byte(brokerTestSecret)),
		url.QueryEscape(brokerTestSecret),
		(&url.URL{Path: brokerTestSecret}).EscapedPath(),
	}
	for _, v := range variants {
		if strings.Contains(result.Stdout, v) || strings.Contains(result.Stderr, v) {
			t.Fatalf("output leaked variant %q: stdout=%q stderr=%q", v, result.Stdout, result.Stderr)
		}
	}
	if strings.Count(result.Stdout, "[REDACTED]") != 3 {
		t.Fatalf("stdout redactions = %d, want 3; stdout=%q", strings.Count(result.Stdout, "[REDACTED]"), result.Stdout)
	}
	if strings.Count(result.Stderr, "[REDACTED]") != 1 {
		t.Fatalf("stderr redactions = %d, want 1; stderr=%q", strings.Count(result.Stderr, "[REDACTED]"), result.Stderr)
	}
	if len(stub.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(stub.Requests))
	}
	if stub.Requests[0].Agent != "test-agent" || stub.Requests[0].Cwd != "/tmp" {
		t.Fatalf("approval request missing verified agent/cwd: %+v", stub.Requests[0])
	}

	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	for _, v := range variants {
		if strings.Contains(audit, v) {
			t.Fatalf("audit leaked secret variant %q: %s", v, audit)
		}
	}
	if strings.Contains(audit, "[REDACTED]") {
		t.Fatalf("audit contains command output: %s", audit)
	}
	for _, want := range []string{`"event":"caller_allowed"`, `"event":"approval"`, `"event":"run"`, `"agent":"test-agent"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}

func TestBrokerRealPeerCredentials(t *testing.T) {
	auditPathTemp := t.TempDir()
	dir, err := os.MkdirTemp("/tmp", "avb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "broker.sock")
	auditPath := filepath.Join(auditPathTemp, "audit.jsonl")
	vault, err := agentvault.NewDummyVault(agentvault.DefaultDummyEntries())
	if err != nil {
		t.Fatal(err)
	}
	av, err := agentvault.NewAgentVault(agentvault.DefaultDummyPolicy(), vault, &TokenApprover{Inner: &agentvault.StubApprover{Approved: true}, Store: NewTokenStore(), TTL: time.Minute}, auditPath)
	if err != nil {
		t.Fatal(err)
	}
	verifier := &PolicyVerifier{
		AllowedUIDs: map[uint32]bool{uint32(os.Getuid()): true},
		AllowedPIDs: map[int]bool{os.Getpid(): true},
	}
	srv, err := NewServer(ServerConfig{SocketPath: socketPath, AgentVault: av, Verifier: verifier})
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
			t.Fatal("socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	client := NewClient(socketPath)
	if _, err := client.ListOptedItems(context.Background()); err != nil {
		t.Fatalf("ListOptedItems with real peer creds: %v", err)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"pid":`+strconv.Itoa(os.Getpid())) {
		t.Fatalf("audit missing real peer pid: %s", auditBytes)
	}
}

func TestBrokerDeniesCallerAndDoesNotLeakSecret(t *testing.T) {
	client, auditPath, _ := startTestBroker(t, &TokenApprover{Inner: &agentvault.StubApprover{Approved: true}}, DenyAllVerifier{})
	_, err := client.ListOptedItems(context.Background())
	if err == nil || !strings.Contains(err.Error(), "caller verification failed") {
		t.Fatalf("ListOptedItems err = %v, want caller verification failure", err)
	}
	_, err = client.RunWithSecret(context.Background(), agentvault.RunRequest{
		UUID:   "u1",
		Reason: "denied caller",
		Argv:   []string{"python3", "-c", "print('no')"},
	})
	if err == nil {
		t.Fatal("RunWithSecret succeeded for denied caller")
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(auditBytes), `"event":"caller_denied"`) {
		t.Fatalf("audit missing caller_denied: %s", auditBytes)
	}
	if strings.Contains(string(auditBytes), brokerTestSecret) {
		t.Fatalf("audit leaked secret: %s", auditBytes)
	}
}

func TestBrokerRejectsUnknownMethodAndVersion(t *testing.T) {
	client, _, _ := startTestBroker(t, &TokenApprover{Inner: &agentvault.StubApprover{Approved: true}}, AllowAllVerifier{})
	if err := client.call(context.Background(), "get_secret", map[string]any{"uuid": "u1"}, nil); err == nil || !strings.Contains(err.Error(), "unknown method") {
		t.Fatalf("get_secret err = %v, want unknown method", err)
	}

	dir, err := os.MkdirTemp("/tmp", "avb-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "badversion.sock")
	vault, _ := agentvault.NewDummyVault(agentvault.DefaultDummyEntries())
	av, _ := agentvault.NewAgentVault(agentvault.DefaultDummyPolicy(), vault, &agentvault.StubApprover{Approved: true}, filepath.Join(t.TempDir(), "a.jsonl"))
	srv, _ := NewServer(ServerConfig{SocketPath: socketPath, AgentVault: av, Verifier: AllowAllVerifier{}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(socketPath); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
	conn, err := net.Dial("unix", socketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = conn.Write([]byte(`{"version":99,"method":"list_opted_items"}` + "\n"))
	var resp Response
	if err := json.NewDecoder(conn).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if resp.OK || !strings.Contains(resp.Error, "unsupported protocol version") {
		t.Fatalf("response = %+v, want unsupported protocol version error", resp)
	}
}

func TestBrokerWebsiteLoginEndToEndMetadataOnly(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "avw-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socketPath := filepath.Join(dir, "broker.sock")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	vault, err := agentvault.NewDummyVault([]agentvault.DummyEntry{
		{UUID: "dummy-login-uuid", Field: "username", Value: "dummy-user@example.test"},
		{UUID: "dummy-login-uuid", Field: "password", Value: "dummy-web-login-pass"},
	})
	if err != nil {
		t.Fatal(err)
	}
	approver := &TokenApprover{
		Inner: &agentvault.StubApprover{Approved: true, AuthMethod: "biometrics"},
		Store: NewTokenStore(),
		TTL:   time.Minute,
	}
	av, err := agentvault.NewAgentVaultForPlatform(
		agentvault.DefaultDummyWebsiteLoginPolicy(),
		vault,
		approver,
		agentvault.NewAuditor(auditPath),
		"darwin",
	)
	if err != nil {
		t.Fatal(err)
	}
	injector := &weblogin.MockInjector{ExpectOrigin: "http://127.0.0.1:8080"}
	srv, err := NewServer(ServerConfig{
		SocketPath:           socketPath,
		AgentVault:           av,
		Verifier:             AllowAllVerifier{Identity: "verified-mac-caller"},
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
	client := NewClient(socketPath)
	receipt, err := client.RequestWebsiteLogin(context.Background(), agentvault.WebsiteLoginRequest{
		Agent:  "spoofed-agent-must-be-ignored",
		UUID:   "dummy-login-uuid",
		Origin: "http://127.0.0.1:8080",
		Reason: "dummy website login broker test",
	})
	if err != nil {
		t.Fatalf("RequestWebsiteLogin: %v", err)
	}
	if !receipt.OK || receipt.Status != "filled" || receipt.FillMode != "username_password" || receipt.ItemUUID != "dummy-login-uuid" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	receiptJSON, _ := json.Marshal(receipt)
	if strings.Contains(string(receiptJSON), "dummy-user") || strings.Contains(string(receiptJSON), "dummy-web-login-pass") {
		t.Fatalf("receipt leaked secret: %s", receiptJSON)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 || string(calls[0].Username) != "dummy-user@example.test" || string(calls[0].Password) != "dummy-web-login-pass" {
		t.Fatalf("unexpected injector calls: %+v", calls)
	}
	auditBytes, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditBytes)
	for _, secret := range []string{"dummy-user@example.test", "dummy-web-login-pass"} {
		for _, variant := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(audit, variant) {
				t.Fatalf("audit leaked secret variant %q: %s", variant, audit)
			}
		}
	}
	for _, want := range []string{
		`"event":"caller_allowed"`, `"identity":"verified-mac-caller"`,
		`"event":"website_login_request"`, `"event":"website_login_approval"`,
		`"event":"website_login_inject"`, `"agent":"verified-mac-caller"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
	if strings.Contains(audit, "spoofed-agent-must-be-ignored") {
		t.Fatalf("broker used client-supplied agent: %s", audit)
	}

	// Website-login items cannot run commands through the same broker.
	if _, err := client.RunWithSecret(context.Background(), agentvault.RunRequest{
		UUID: "dummy-login-uuid", Reason: "wrong path", Argv: []string{"python3", "-c", "print('no')"},
	}); err == nil || !strings.Contains(err.Error(), "website_login") {
		t.Fatalf("RunWithSecret website-login err = %v, want kind rejection", err)
	}
}
