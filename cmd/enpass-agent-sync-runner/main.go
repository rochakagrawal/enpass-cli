// Command enpass-agent-sync-runner is the Mac-off / Lightsail runner skeleton.
// It verifies a signed encrypted low-risk sync bundle, obtains phone approval
// through the phone relay protocol, decrypts only the requested item and
// executes one allowlisted command with masked output and metadata-only audit.
//
// Root on the server can read the recipient private key and decrypt bundle
// items without phone approval; only low-risk, individually rotatable keys
// belong in a sync bundle. No deployment or real bundle is created here.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/offline"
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

func main() {
	bundlePath := flag.String("bundle", "", "sealed sync bundle JSON file")
	policyPath := flag.String("policy", "", "explicit low-risk offline export policy JSON file")
	revocationsPath := flag.String("revocations", "", "signed revocation list JSON file")
	revocationState := flag.String("revocation-state", "", "last accepted signed revocation revision/hash state file (rollback protection)")
	issuerPubPath := flag.String("issuer-public-key", "", "pinned Mac issuer Ed25519 public key hex file")
	recipientPrivPath := flag.String("recipient-private-key", "", "server recipient X25519 private key hex file (0600, root-readable)")
	phonePubPath := flag.String("phone-public-key", "", "pinned phone Ed25519 public key hex file")
	relayURL := flag.String("relay-url", "", "phone approval relay base URL (mock/loopback until real deployment is approved)")
	auditPath := flag.String("audit", "/tmp/agent-vault-sync-audit.jsonl", "hash-chained metadata-only audit JSONL path")
	requestPath := flag.String("request", "", "optional run request JSON file (default stdin)")
	mode := flag.String("mode", "command", "consumer mode: command (allowlisted masked command) or website-login (Mac-off browser login fill)")
	loginBridgeSocket := flag.String("login-bridge-socket", "", "with -mode website-login: local enpass-agent-bridge Unix socket (0600)")
	flag.Parse()

	if *bundlePath == "" || *policyPath == "" || *revocationsPath == "" || *revocationState == "" ||
		*issuerPubPath == "" || *recipientPrivPath == "" || *phonePubPath == "" || *relayURL == "" {
		log.Fatal("enpass-agent-sync-runner: bundle, policy, signed revocations, revocation-state, issuer/recipient/phone keys and relay-url are required")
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
	phonePub, err := readKeyFile(*phonePubPath)
	if err != nil || len(phonePub) != ed25519.PublicKeySize {
		log.Fatal("enpass-agent-sync-runner: invalid phone public key")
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
		PhonePublicKey:      ed25519.PublicKey(phonePub),
		Relay:               phone.NewRelayClient(*relayURL),
		Auditor:             agentvault.NewAuditor(*auditPath),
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
