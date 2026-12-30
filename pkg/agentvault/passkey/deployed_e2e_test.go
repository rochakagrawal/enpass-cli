package passkey

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/offline"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

// TestDeployedPasskeyDummyE2E is the post-registration real-approval dummy
// test. It is skipped unless ENPASS_PASSKEY_DEPLOYED_E2E=1. It submits a
// dummy-only website_login request through the deployed relay localhost API,
// writes the public approval URL to ENPASS_PASSKEY_E2E_URL_FILE (default
// /tmp/opencode/passkey-e2e-approval-url.txt), and waits for Rochak's iPhone
// passkey approval on https://approve.getquantumready.app.
func TestDeployedPasskeyDummyE2E(t *testing.T) {
	if os.Getenv("ENPASS_PASSKEY_DEPLOYED_E2E") != "1" {
		t.Skip("set ENPASS_PASSKEY_DEPLOYED_E2E=1 to run against the deployed relay and a registered iPhone passkey")
	}
	relayURL := os.Getenv("ENPASS_PASSKEY_RELAY_URL")
	if relayURL == "" {
		relayURL = "http://127.0.0.1:8792"
	}
	approvalOrigin := os.Getenv("ENPASS_PASSKEY_APPROVAL_ORIGIN")
	if approvalOrigin == "" {
		approvalOrigin = DefaultOrigin
	}
	urlFile := os.Getenv("ENPASS_PASSKEY_E2E_URL_FILE")
	if urlFile == "" {
		urlFile = "/tmp/opencode/passkey-e2e-approval-url.txt"
	}

	t.Setenv(syncbundle.EnableRealSyncEnv, "1")
	now := time.Now()
	recipient, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	issuerPub, issuerPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := syncbundle.NewExportPolicy([]syncbundle.ExportPolicyItem{{
		UUID: "dummy-coleman-uuid", Title: "Dummy Coleman (deployed passkey E2E)", Field: "password",
		Kind: "website_login", RiskClass: syncbundle.ExportRiskLow,
		MacAllowed: boolPtr(true), MacOffAllowed: true, SyncAllowed: boolPtr(true),
		CommandExecutionAllowed: boolPtr(false),
		Origin:                  e2eOrigin, AllowedOrigins: []string{e2eOrigin},
		UsernameField: "username", PasswordField: "password",
		MaxExpirySeconds: 3600,
	}})
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := syncbundle.SealBundleWithPolicy(policy, syncbundle.SealParams{
		ID: "dummy-deployed-passkey-bundle",
		Items: []syncbundle.PlainItem{
			{UUID: "dummy-coleman-uuid", Field: "username", Value: e2eDummyUser},
			{UUID: "dummy-coleman-uuid", Field: "password", Value: e2eDummyPass},
		},
		RecipientPublicKey: recipient.PublicKey(),
		IssuerPrivateKey:   issuerPriv,
		CreatedAt:          now,
		ExpiresAt:          now.Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatal(err)
	}

	auditPath := filepath.Join(t.TempDir(), "runner-audit.jsonl")
	injector := &weblogin.MockInjector{ExpectOrigin: e2eOrigin}
	client := NewClient(relayURL)
	if token := strings.TrimSpace(os.Getenv("ENPASS_PASSKEY_LOCAL_TOKEN")); token != "" {
		client.Token = token
	} else if token, err := LoadLocalToken("/home/ubuntu/.agent-vault-approve/local-api-token"); err == nil {
		client.Token = token
	} else {
		t.Fatal("local relay API token required: set ENPASS_PASSKEY_LOCAL_TOKEN or provide /home/ubuntu/.agent-vault-approve/local-api-token")
	}
	verifier := NewRelayVerifier(client)
	runner := &offline.Runner{
		Bundle:               bundle,
		RecipientPrivateKey:  recipient,
		IssuerPublicKey:      issuerPub,
		Policy:               policy,
		Relay:                client,
		ApprovalVerification: verifier,
		LoginInjector:        injector,
		Auditor:              agentvault.NewAuditor(auditPath),
		RequestTTL:           60 * time.Second,
		PollInterval:         200 * time.Millisecond,
	}
	type outcome struct {
		res offline.WebsiteLoginRunResult
		err error
	}
	done := make(chan outcome, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 85*time.Second)
	defer cancel()
	go func() {
		res, err := runner.RunWebsiteLogin(ctx, offline.WebsiteLoginRunRequest{
			Agent: "Muse", UUID: "dummy-coleman-uuid", Origin: e2eOrigin,
			Reason: "dummy deployed passkey approval test",
		})
		done <- outcome{res: res, err: err}
	}()

	var requestID string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && requestID == "" {
		data, err := os.ReadFile(auditPath)
		if err == nil {
			for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
				var ev map[string]any
				if json.Unmarshal([]byte(line), &ev) != nil {
					continue
				}
				if ev["event"] == "sync_phone_request" {
					if id, ok := ev["request_id"].(string); ok && id != "" {
						requestID = id
						break
					}
				}
			}
		}
		if requestID == "" {
			time.Sleep(50 * time.Millisecond)
		}
	}
	if requestID == "" {
		t.Fatal("runner did not create an approval request on the deployed relay")
	}
	approvalURL := strings.TrimRight(approvalOrigin, "/") + "/approve/" + requestID
	if err := os.MkdirAll(filepath.Dir(urlFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(urlFile, []byte(approvalURL+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.Remove(urlFile)
	fmt.Printf("OPEN ON IPHONE (approve with Face ID): %s\n", approvalURL)
	fmt.Printf("Approval URL also written to %s; expires in <=60s.\n", urlFile)

	out := <-done
	if out.err != nil {
		t.Fatalf("deployed passkey approval failed: %v", out.err)
	}
	if !out.res.OK || out.res.Status != "submitted" || out.res.FillMode != "username_password" {
		t.Fatalf("unexpected receipt: %+v", out.res)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 || string(calls[0].Username) != e2eDummyUser || string(calls[0].Password) != e2eDummyPass {
		t.Fatalf("unexpected fill calls: %+v", calls)
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditData)
	for _, secret := range []string{e2eDummyUser, e2eDummyPass} {
		if strings.Contains(audit, secret) {
			t.Fatalf("audit leaked dummy secret %q", secret)
		}
	}
	for _, want := range []string{`"event":"sync_phone_approval"`, `"approved":true`, `"event":"sync_website_login_inject"`, `"result":"ok"`} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}
