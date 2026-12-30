package offline

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

type pageState struct {
	Origin         string `json:"origin"`
	Path           string `json:"path"`
	Title          string `json:"title"`
	UsernameLen    int    `json:"usernameLen"`
	PasswordLen    int    `json:"passwordLen"`
	UsernameFilled bool   `json:"usernameFilled"`
	PasswordFilled bool   `json:"passwordFilled"`
	Submitted      bool   `json:"submitted"`
	SubmitCount    int    `json:"submitCount"`
}

// TestChromiumExtensionFillE2E is the real-browser Lightsail proof. It is
// gated so normal `go test ./...` stays hermetic; run via
// scripts/run-lightsail-login-e2e.sh which builds the native host, creates a
// temp Chromium profile/XDG config, loads the pinned extension under xvfb and
// runs:
//
//	ENPASS_AGENT_CHROMIUM_E2E=1 ENPASS_E2E_CHROMIUM=... \
//	ENPASS_E2E_BRIDGE_BIN=... go test ./pkg/agentvault/offline -run TestChromiumExtensionFillE2E -v
//
// All values are dummy-* fixtures; page state logs lengths/booleans only.
func TestChromiumExtensionFillE2E(t *testing.T) {
	if os.Getenv("ENPASS_AGENT_CHROMIUM_E2E") != "1" {
		t.Skip("set ENPASS_AGENT_CHROMIUM_E2E=1 (use scripts/run-lightsail-login-e2e.sh)")
	}
	chromium := os.Getenv("ENPASS_E2E_CHROMIUM")
	bridgeBin := os.Getenv("ENPASS_E2E_BRIDGE_BIN")
	if chromium == "" || bridgeBin == "" {
		t.Fatal("ENPASS_E2E_CHROMIUM and ENPASS_E2E_BRIDGE_BIN are required")
	}
	if _, err := os.Stat(chromium); err != nil {
		t.Fatalf("chromium binary: %v", err)
	}
	if _, err := os.Stat(bridgeBin); err != nil {
		t.Fatalf("bridge binary: %v", err)
	}
	// Run in gated real-sync mode with dummy-* values to exercise the same
	// website-login code path Coleman will use without using any real secret.
	t.Setenv(syncbundle.EnableRealSyncEnv, "1")

	stateCh := make(chan pageState, 16)
	redirectedCh := make(chan struct{}, 1)
	var stateMu sync.Mutex
	var states []pageState
	var redirectOnce sync.Once
	htmlPage := `<!doctype html>
<html><head><meta charset="utf-8"><title>Dummy Agent Login Page</title></head>
<body>
<h1>Dummy local login (no real site)</h1>
<form id="login-form" action="#" method="post">
  <label>Username <input id="u" type="email" name="username" autocomplete="username"></label>
  <label>Password <input id="p" type="password" name="password" autocomplete="current-password"></label>
  <button type="submit" id="signin">Sign in</button>
</form>
<script>
var submitCount = 0;
var submitted = false;
function postState() {
  var u = document.getElementById('u');
  var p = document.getElementById('p');
  fetch('/state', { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ origin: location.origin, path: location.pathname,
      title: document.title, usernameLen: u.value.length, passwordLen: p.value.length,
      usernameFilled: u.value.length > 0, passwordFilled: p.value.length > 0,
      submitted: submitted, submitCount: submitCount }) });
}
postState();
document.getElementById('u').addEventListener('input', postState);
document.getElementById('p').addEventListener('input', postState);
document.getElementById('p').addEventListener('change', postState);
document.getElementById('login-form').addEventListener('submit', function (ev) {
  ev.preventDefault();
  submitCount++;
  submitted = true;
  document.title = 'Dummy Signed In';
  history.pushState({}, '', '/signed-in');
  postState();
  if (submitCount === 1) {
    setTimeout(function () { location.href = 'http://localhost:' + location.port + '/redirected'; }, 1500);
  }
});
</script></body></html>`
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, htmlPage)
		case "/state":
			var st pageState
			_ = json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&st)
			stateMu.Lock()
			states = append(states, st)
			stateMu.Unlock()
			stateCh <- st
			w.WriteHeader(http.StatusNoContent)
		case "/redirected":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><title>Moved origin</title>origin changed")
			redirectOnce.Do(func() { redirectedCh <- struct{}{} })
		default:
			http.NotFound(w, r)
		}
	})
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: handler}
	go func() { _ = server.Serve(ln) }()
	defer server.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	origin := fmt.Sprintf("http://127.0.0.1:%d", port)
	pageURL := origin + "/login"

	repoRoot, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	extDir := filepath.Join(repoRoot, "browser-extension", "enpass-agent-login")
	const pinnedExtID = "fcnbojnioladklnhnmdfjpahlflbfnbg"

	// Create gated dummy bundle, write it 0600 and read it back as imported.
	dir := t.TempDir()
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-coleman-uuid", Title: "Coleman Research (dummy E2E)", Field: "password",
		Kind: "website_login", RiskClass: syncbundle.ExportRiskLow,
		MacAllowed: boolPointer(true), MacOffAllowed: true, SyncAllowed: boolPointer(true),
		CommandExecutionAllowed: boolPointer(false),
		Origin:                  origin, AllowedOrigins: []string{origin},
		UsernameField: "username", PasswordField: "password", MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	recipientKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	phonePub, phonePriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "dummy-chromium-e2e-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-coleman-uuid", Field: "username", Value: loginDummyUser},
			{UUID: "dummy-coleman-uuid", Field: "password", Value: loginDummyPass},
		},
		RecipientPublicKey: recipientKey.PublicKey(), IssuerPrivateKey: issuerPriv,
		CreatedAt: now, ExpiresAt: now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seal gated dummy bundle: %v", err)
	}
	bundlePath := filepath.Join(dir, "dummy-chromium-e2e.avb")
	bundleJSON, _ := json.Marshal(bundle)
	if err := os.WriteFile(bundlePath, bundleJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	var importedBundle syncbundle.Bundle
	importedBytes, err := os.ReadFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(importedBytes, &importedBundle); err != nil {
		t.Fatal(err)
	}

	// Chromium looks for user-level native messaging manifests under the
	// custom --user-data-dir's NativeMessagingHosts directory; also populate
	// XDG config paths for default-profile install parity.
	xdgConfig := filepath.Join(dir, "xdg-config")
	profileDir := filepath.Join(dir, "chromium-profile")
	hostDirs := []string{
		filepath.Join(profileDir, "NativeMessagingHosts"),
		filepath.Join(xdgConfig, "chromium", "NativeMessagingHosts"),
		filepath.Join(xdgConfig, "google-chrome", "NativeMessagingHosts"),
	}
	hostManifest := map[string]any{
		"name":            "app.getquantumready.enpass_login_bridge",
		"description":     "dummy e2e native host",
		"path":            bridgeBin,
		"type":            "stdio",
		"allowed_origins": []string{"chrome-extension://" + pinnedExtID + "/"},
	}
	hmBytes, _ := json.Marshal(hostManifest)
	for _, hostDir := range hostDirs {
		if err := os.MkdirAll(hostDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(hostDir, "app.getquantumready.enpass_login_bridge.json"), hmBytes, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bridgeSocket := filepath.Join(dir, "login-bridge.sock")

	// Phone approval relay with dummy phone key (real Ed25519 verify).
	push := &phone.MockPushTransport{}
	relay := phone.NewRelayServer(phonePub, push)
	relay.DeviceID = "dummy-phone"
	nowFn := func() time.Time { return now }
	relay.Now = nowFn
	relayServer := httptest.NewServer(relay.Handler())
	defer relayServer.Close()
	relayClient := phone.NewRelayClient(relayServer.URL)

	// Launch real Chromium under xvfb; extension connects native host -> bridge
	// creates the private socket that the runner sends one fill request over.
	chromeLog := filepath.Join(dir, "chromium.stderr.log")
	logFile, err := os.Create(chromeLog)
	if err != nil {
		t.Fatal(err)
	}
	defer logFile.Close()
	chromeArgs := []string{
		"--no-sandbox",
		"--disable-gpu",
		"--disable-dev-shm-usage",
		"--no-first-run",
		"--no-default-browser-check",
		"--user-data-dir=" + profileDir,
		"--disable-extensions-except=" + extDir,
		"--load-extension=" + extDir,
		"--window-size=1024,768",
		pageURL,
	}
	cmd := exec.Command(chromium, chromeArgs...)
	cmd.Env = append(os.Environ(),
		"XDG_CONFIG_HOME="+xdgConfig,
		"ENPASS_AGENT_LOGIN_BRIDGE_SOCKET="+bridgeSocket,
	)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start chromium: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		_, _ = cmd.Process.Wait()
		time.Sleep(200 * time.Millisecond)
		_ = os.Remove(bridgeSocket)
	})
	waitDeadline := time.Now().Add(40 * time.Second)
	for {
		if _, err := os.Stat(bridgeSocket); err == nil {
			break
		}
		if time.Now().After(waitDeadline) {
			stderr, _ := os.ReadFile(chromeLog)
			t.Fatalf("bridge socket did not appear (extension/native host not connected); chromium log tail: %.2000s", string(stderr))
		}
		time.Sleep(100 * time.Millisecond)
	}
	info, err := os.Stat(bridgeSocket)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("bridge socket mode=%v err=%v, want 0600", info.Mode().Perm(), err)
	}

	// Wait for local page initial state (page loaded).
	select {
	case st := <-stateCh:
		if st.Origin != origin || st.Path != "/login" || st.UsernameFilled || st.PasswordFilled {
			t.Fatalf("unexpected initial page state: %+v", st)
		}
	case <-time.After(30 * time.Second):
		stderr, _ := os.ReadFile(chromeLog)
		t.Fatalf("page did not load; chromium log tail: %.1500s", string(stderr))
	}

	tracker := syncbundle.NewRevocationTracker(issuerPub)
	rev1 := &syncbundle.RevocationList{Version: syncbundle.RevocationListVersion, Revision: 1, IssuedAt: now.Unix()}
	if err := syncbundle.SignRevocationList(issuerPriv, rev1); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev1); err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(dir, "offline-login-audit.jsonl")
	runner := &Runner{
		Bundle: &importedBundle, RecipientPrivateKey: recipientKey, IssuerPublicKey: issuerPub,
		Policy: policy, Revocations: tracker, PhonePublicKey: phonePub,
		Relay: relayClient, LoginInjector: weblogin.NewUnixInjectorClient(bridgeSocket, 30*time.Second),
		Auditor: agentvault.NewAuditor(auditPath), Now: nowFn,
		RequestTTL: 20 * time.Second, PollInterval: 5 * time.Millisecond,
	}

	phoneActor := func(decision string) <-chan error {
		done := make(chan error, 1)
		go func() {
			seen := len(push.Notifications())
			tick := time.NewTicker(5 * time.Millisecond)
			defer tick.Stop()
			for {
				notes := push.Notifications()
				for seen < len(notes) {
					req, err := relayClient.GetRequest(context.Background(), notes[seen].RequestID)
					seen++
					if err != nil {
						done <- err
						return
					}
					if req.Kind != "website_login" || req.Origin != origin || req.Action == "" ||
						req.UsernameField != "username" || req.PasswordField != "password" {
						done <- errors.New("phone request metadata incomplete")
						return
					}
					expires := now.Add(15 * time.Second)
					if reqExp := time.Unix(req.ExpiresAt, 0); reqExp.Before(expires) {
						expires = reqExp
					}
					signed, err := phone.SignDecision(phonePriv, phone.SignedDecision{
						RequestID: req.ID, RequestHash: req.RequestHash, Decision: decision,
						IssuedAt: now.Unix(), ExpiresAt: expires.Unix(),
					})
					if err != nil {
						done <- err
						return
					}
					if err := relayClient.SubmitDecision(context.Background(), signed); err != nil {
						done <- err
						return
					}
					done <- nil
					return
				}
				select {
				case <-time.After(5 * time.Millisecond):
				case <-tick.C:
				}
			}
		}()
		return done
	}

	// 1) Approved fill: extension fills page; page reports lengths/booleans only.
	actorDone := phoneActor(phone.DecisionApprove)
	receipt, err := runner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: origin, Reason: "dummy Chromium E2E fill",
	})
	if err != nil {
		t.Fatalf("RunWebsiteLogin fill: %v", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("phone actor: %v", err)
	}
	if !receipt.OK || receipt.Status != "submitted" || receipt.FillMode != "username_password" || !receipt.Filled || !receipt.Submitted {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if receipt.ResultURL == "" || strings.Contains(receipt.ResultURL, "?") || strings.Contains(receipt.ResultURL, "#") {
		t.Fatalf("receipt result_url missing or leaked query/fragment: %q", receipt.ResultURL)
	}
	gotFilled := false
	gotSubmitted := false
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && !gotSubmitted {
		select {
		case st := <-stateCh:
			if st.Origin != origin {
				t.Fatalf("page origin mismatch: %q", st.Origin)
			}
			if st.UsernameFilled && st.PasswordFilled &&
				st.UsernameLen == len(loginDummyUser) && st.PasswordLen == len(loginDummyPass) {
				gotFilled = true
			}
			if st.Submitted && st.SubmitCount == 1 && st.Path == "/signed-in" {
				gotSubmitted = true
				t.Logf("page metadata fill+submit observed: origin=%s path=%s title=%q usernameLen=%d passwordLen=%d usernameFilled=%v passwordFilled=%v submitted=%v submitCount=%d",
					st.Origin, st.Path, st.Title, st.UsernameLen, st.PasswordLen, st.UsernameFilled, st.PasswordFilled, st.Submitted, st.SubmitCount)
			}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if !gotFilled || !gotSubmitted {
		t.Fatalf("extension did not fill+submit dummy login form (filled=%v submitted=%v)", gotFilled, gotSubmitted)
	}
	// 2) Page redirects to localhost (different origin); extension must report
	// origin_mismatch and not fill.
	select {
	case <-redirectedCh:
	case <-time.After(10 * time.Second):
		t.Fatal("page did not redirect to second origin")
	}
	// Let any in-flight input/change metadata posts from the first page settle.
	time.Sleep(800 * time.Millisecond)
	stateMu.Lock()
	stateCountAfterFill := len(states)
	stateMu.Unlock()
	actorDone = phoneActor(phone.DecisionApprove)
	receipt2, err := runner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: origin, Reason: "dummy Chromium E2E origin mismatch",
	})
	if err != nil {
		t.Fatalf("RunWebsiteLogin origin mismatch call: %v", err)
	}
	if err := <-actorDone; err != nil {
		t.Fatalf("phone actor 2: %v", err)
	}
	if receipt2.OK || receipt2.Status != "origin_mismatch" {
		t.Fatalf("origin mismatch receipt = %+v, want origin_mismatch", receipt2)
	}
	stateMu.Lock()
	if len(states) != stateCountAfterFill {
		t.Fatalf("page state changed after origin mismatch: %d -> %d", stateCountAfterFill, len(states))
	}
	stateMu.Unlock()

	// 3) Revoke item; runner rejects before phone push or bridge fill.
	rev2 := &syncbundle.RevocationList{
		Version: syncbundle.RevocationListVersion, Revision: 2, IssuedAt: now.Add(time.Minute).Unix(),
		Revoked: []syncbundle.Revocation{
			{BundleID: importedBundle.ID, ItemUUID: "dummy-coleman-uuid", Field: "username", Reason: "dummy revoke"},
			{BundleID: importedBundle.ID, ItemUUID: "dummy-coleman-uuid", Field: "password", Reason: "dummy revoke"},
		},
	}
	if err := syncbundle.SignRevocationList(issuerPriv, rev2); err != nil {
		t.Fatal(err)
	}
	if err := tracker.Apply(rev2); err != nil {
		t.Fatal(err)
	}
	pushCountBefore := len(push.Notifications())
	if _, err := runner.RunWebsiteLogin(context.Background(), WebsiteLoginRunRequest{
		Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: origin, Reason: "dummy Chromium E2E revoked",
	}); !errors.Is(err, syncbundle.ErrItemRevoked) {
		t.Fatalf("revoked err=%v, want ErrItemRevoked", err)
	}
	if len(push.Notifications()) != pushCountBefore {
		t.Fatal("revoked request created phone push")
	}
	if err := tracker.Apply(rev1); !errors.Is(err, syncbundle.ErrRevocationRollback) {
		t.Fatalf("rollback err=%v, want ErrRevocationRollback", err)
	}

	auditBytes, _ := os.ReadFile(auditPath)
	audit := string(auditBytes)
	for _, secret := range []string{loginDummyUser, loginDummyPass} {
		for _, variant := range append([]string{secret}, agentvault.SecretVariants(secret)...) {
			if strings.Contains(audit, variant) {
				t.Fatalf("audit leaked dummy secret variant %q", variant)
			}
		}
	}
	for _, receiptJSON := range []string{string(mustJSON(t, receipt)), string(mustJSON(t, receipt2))} {
		for _, secret := range []string{loginDummyUser, loginDummyPass} {
			if strings.Contains(receiptJSON, secret) || strings.Contains(receiptJSON, base64.StdEncoding.EncodeToString([]byte(secret))) {
				t.Fatal("receipt leaked dummy credential value")
			}
		}
	}
	t.Logf("Chromium E2E passed: extension=%s native-host-socket=0600 fill+submit=metadata-only origin_mismatch=rejected revoke=rejected", pinnedExtID)
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
