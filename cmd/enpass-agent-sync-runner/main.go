// Command enpass-agent-sync-runner is the Mac-off / Lightsail runner skeleton.
// It verifies a signed encrypted low-risk sync bundle, obtains phone approval
// through the phone relay protocol, decrypts only the requested item and
// executes one allowlisted command with masked output and metadata-only audit.
//
// With -mode apply-revocation it only verifies a signed revocation list and
// advances the persisted revocation-state (used by
// scripts/apply-remote-vault-revocation.sh when an item is unticked in
// Raycast on the Mac): no bundle, policy, recipient key, phone approval or
// secret is needed, and nothing is decrypted.
//
// Root on the server can read the recipient private key and decrypt bundle
// items without phone approval; only low-risk, individually rotatable keys
// belong in a sync bundle. No deployment or real bundle is created here.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/offline"
	"github.com/hazcod/enpass-cli/pkg/agentvault/passkey"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

func readKeyFile(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("key file %s is not valid hex", path)
	}
	return decoded, nil
}

func defaultLocalTokenFile() string {
	if v := strings.TrimSpace(os.Getenv("ENPASS_AGENT_LOCAL_TOKEN_FILE")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".agent-vault-approve", "local-api-token")
}

func main() {
	bundlePath := flag.String("bundle", "", "sealed sync bundle JSON file")
	policyPath := flag.String("policy", "", "explicit low-risk offline export policy JSON file")
	revocationsPath := flag.String("revocations", "", "signed revocation list JSON file")
	revocationState := flag.String("revocation-state", "", "last accepted signed revocation revision/hash state file (rollback protection)")
	issuerPubPath := flag.String("issuer-public-key", "", "pinned Mac issuer Ed25519 public key hex file")
	recipientPrivPath := flag.String("recipient-private-key", "", "server recipient X25519 private key hex file (0600, root-readable)")
	phonePubPath := flag.String("phone-public-key", "", "pinned phone Ed25519 public key hex file (mock/Ed25519 mode; not needed with -passkey-relay-url)")
	relayURL := flag.String("relay-url", "", "mock/Ed25519 phone approval relay base URL")
	passkeyRelayURL := flag.String("passkey-relay-url", "", "passkey approval relay localhost URL (e.g. http://127.0.0.1:8792); uses WebAuthn passkey approval instead of Ed25519 mock relay")
	localTokenFile := flag.String("local-token-file", defaultLocalTokenFile(), "0600 localhost relay/caller bearer token file (passkey mode; ENPASS_AGENT_CALLER_TOKEN must match)")
	auditPath := flag.String("audit", "/tmp/agent-vault-sync-audit.jsonl", "hash-chained metadata-only audit JSONL path")
	requestPath := flag.String("request", "", "optional run request JSON file (default stdin)")
	mode := flag.String("mode", "command", "consumer mode: command (allowlisted masked command), website-login (Mac-off browser login fill) or apply-revocation (verify signed revocations and advance revocation-state only)")
	loginBridgeSocket := flag.String("login-bridge-socket", "", "with -mode website-login: local enpass-agent-bridge Unix socket (0600)")
	approvalURLFile := flag.String("approval-url-file", "", "optional 0600 JSON file to receive {request_id, approval_url} once the passkey relay creates the approval request")
	flag.Parse()

	// apply-revocation: advance revocation-state from a signed list and stop.
	// No bundle/policy/recipient/phone material is touched (no secret path).
	if strings.TrimSpace(*mode) == "apply-revocation" {
		if *revocationsPath == "" || *revocationState == "" || *issuerPubPath == "" {
			log.Fatal("enpass-agent-sync-runner: -mode apply-revocation requires -revocations, -revocation-state and -issuer-public-key")
		}
		issuerPub, err := readKeyFile(*issuerPubPath)
		if err != nil || len(issuerPub) != ed25519.PublicKeySize {
			log.Fatal("enpass-agent-sync-runner: invalid issuer public key")
		}
		tracker, err := syncbundle.NewFileRevocationTracker(issuerPub, *revocationState)
		if err != nil {
			log.Fatalf("enpass-agent-sync-runner: revocation state: %v", err)
		}
		revocations, err := syncbundle.LoadSignedRevocationFile(*revocationsPath, issuerPub)
		if err != nil {
			log.Fatalf("enpass-agent-sync-runner: signed revocations: %v", err)
		}
		if err := tracker.Apply(revocations); err != nil {
			log.Fatalf("enpass-agent-sync-runner: revocation apply: %v", err)
		}
		_ = agentvault.NewAuditor(*auditPath).Append(map[string]any{
			"event":            "revocation_apply",
			"mode":             "apply-revocation",
			"revision":         revocations.Revision,
			"revoked_count":    len(revocations.Revoked),
			"revoked_uuids":    revocations.RevokedUUIDs(),
			"revocations":      filepath.Base(*revocationsPath),
			"revocation_state": filepath.Base(*revocationState),
		})
		type revokedEntry struct {
			BundleID string `json:"bundle_id,omitempty"`
			ItemUUID string `json:"item_uuid,omitempty"`
			Field    string `json:"field,omitempty"`
			Reason   string `json:"reason,omitempty"`
		}
		entries := make([]revokedEntry, 0, len(revocations.Revoked))
		for _, rev := range revocations.Revoked {
			entries = append(entries, revokedEntry{BundleID: rev.BundleID, ItemUUID: rev.ItemUUID, Field: rev.Field, Reason: rev.Reason})
		}
		out, _ := json.Marshal(map[string]any{
			"ok": true, "mode": "apply-revocation", "revision": revocations.Revision,
			"revoked_uuids": revocations.RevokedUUIDs(), "revoked": entries,
			"revocation_state": *revocationState,
		})
		os.Stdout.Write(append(out, '\n'))
		return
	}

	passkeyMode := strings.TrimSpace(*passkeyRelayURL) != ""
	if *bundlePath == "" || *policyPath == "" || *revocationsPath == "" || *revocationState == "" ||
		*issuerPubPath == "" || *recipientPrivPath == "" {
		log.Fatal("enpass-agent-sync-runner: bundle, policy, signed revocations, revocation-state, issuer-public-key and recipient-private-key are required")
	}
	if !passkeyMode && (*phonePubPath == "" || *relayURL == "") {
		log.Fatal("enpass-agent-sync-runner: provide -passkey-relay-url or both -phone-public-key and -relay-url")
	}
	bundleData, err := os.ReadFile(*bundlePath)
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: read bundle: %v", err)
	}
	var bundle syncbundle.Bundle
	if err := json.Unmarshal(bundleData, &bundle); err != nil {
		log.Fatalf("enpass-agent-sync-runner: parse bundle: %v", err)
	}
	policy, err := syncbundle.LoadExportPolicyFile(*policyPath)
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: policy: %v", err)
	}
	issuerPub, err := readKeyFile(*issuerPubPath)
	if err != nil || len(issuerPub) != ed25519.PublicKeySize {
		log.Fatal("enpass-agent-sync-runner: invalid issuer public key")
	}
	recipientRaw, err := readKeyFile(*recipientPrivPath)
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: recipient private key: %v", err)
	}
	recipientPriv, err := ecdh.X25519().NewPrivateKey(recipientRaw)
	if err != nil {
		log.Fatal("enpass-agent-sync-runner: invalid recipient private key")
	}
	var phonePub ed25519.PublicKey
	if !passkeyMode {
		key, err := readKeyFile(*phonePubPath)
		if err != nil || len(key) != ed25519.PublicKeySize {
			log.Fatal("enpass-agent-sync-runner: invalid phone public key")
		}
		phonePub = ed25519.PublicKey(key)
	}
	tracker, err := syncbundle.NewFileRevocationTracker(issuerPub, *revocationState)
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: revocation state: %v", err)
	}
	revocations, err := syncbundle.LoadSignedRevocationFile(*revocationsPath, issuerPub)
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: signed revocations: %v", err)
	}
	if err := tracker.Apply(revocations); err != nil {
		log.Fatalf("enpass-agent-sync-runner: revocation apply: %v", err)
	}
	var requestData []byte
	if *requestPath != "" {
		requestData, err = os.ReadFile(*requestPath)
	} else {
		requestData, err = os.ReadFile("/dev/stdin")
	}
	if err != nil {
		log.Fatalf("enpass-agent-sync-runner: read request: %v", err)
	}
	runner := &offline.Runner{
		Bundle:              &bundle,
		RecipientPrivateKey: recipientPriv,
		IssuerPublicKey:     ed25519.PublicKey(issuerPub),
		Policy:              policy,
		Revocations:         tracker,
		Auditor:             agentvault.NewAuditor(*auditPath),
	}
	if passkeyMode {
		localToken, err := passkey.LoadLocalToken(*localTokenFile)
		if err != nil {
			log.Fatalf("enpass-agent-sync-runner: local API token: %v", err)
		}
		callerToken := strings.TrimSpace(os.Getenv("ENPASS_AGENT_CALLER_TOKEN"))
		if len(callerToken) == 0 || subtle.ConstantTimeCompare([]byte(callerToken), []byte(localToken)) != 1 {
			log.Fatal("enpass-agent-sync-runner: local caller token required in ENPASS_AGENT_CALLER_TOKEN (only local Muse/OpenCode runner processes; token file 0600)")
		}
		passkeyClient := passkey.NewClient(*passkeyRelayURL)
		passkeyClient.Token = localToken
		runner.Relay = passkeyClient
		runner.ApprovalVerification = passkey.NewRelayVerifier(passkeyClient)
	} else {
		runner.PhonePublicKey = phonePub
		runner.Relay = phone.NewRelayClient(*relayURL)
	}
	if path := strings.TrimSpace(*approvalURLFile); path != "" {
		runner.ApprovalRequested = func(requestID, approvalURL string) error {
			data, err := json.Marshal(map[string]string{
				"request_id":   requestID,
				"approval_url": approvalURL,
			})
			if err != nil {
				return err
			}
			if dir := filepath.Dir(path); dir != "." {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					return err
				}
			}
			if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
				return err
			}
			return os.Chmod(path, 0o600)
		}
	}
	switch *mode {
	case "command":
		var req offline.RunRequest
		if err := json.Unmarshal(requestData, &req); err != nil {
			log.Fatalf("enpass-agent-sync-runner: parse request: %v", err)
		}
		result, err := runner.Run(context.Background(), req)
		if err != nil {
			log.Fatalf("enpass-agent-sync-runner: %v", err)
		}
		out, _ := json.Marshal(result)
		os.Stdout.Write(append(out, '\n'))
	case "website-login":
		if *loginBridgeSocket == "" {
			log.Fatal("enpass-agent-sync-runner: -mode website-login requires -login-bridge-socket")
		}
		runner.LoginInjector = weblogin.NewUnixInjectorClient(*loginBridgeSocket, 30*time.Second)
		var req offline.WebsiteLoginRunRequest
		if err := json.Unmarshal(requestData, &req); err != nil {
			log.Fatalf("enpass-agent-sync-runner: parse website-login request: %v", err)
		}
		result, err := runner.RunWebsiteLogin(context.Background(), req)
		if err != nil {
			log.Fatalf("enpass-agent-sync-runner: %v", err)
		}
		out, _ := json.Marshal(result)
		os.Stdout.Write(append(out, '\n'))
	default:
		log.Fatalf("enpass-agent-sync-runner: unknown -mode %q (use command or website-login)", *mode)
	}
}
