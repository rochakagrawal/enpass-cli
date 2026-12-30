// Command enpass-agent-sync-export is the Mac-side real sync exporter. Run
// only in Rochak's Terminal with ENPASS_AGENT_ENABLE_REAL_SYNC=1. It loads the
// Raycast agent policy, validates the one explicit website_login UUID (fill+
// submit path) or api_key UUID+field (command path) selected with -uuid,
// performs the existing Touch ID biometric vault unlock, reads only the
// selected fields in memory, seals an encrypted bundle (permanent/100y by
// default; -expiry 0 = permanent; revocation is the off-switch) with signed
// revocation revision 1, and writes 0600 files + metadata-only audit/receipt.
// No secret is printed or placed in argv/logs.
package main

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/hazcod/enpass-cli/pkg/agentvault/enpassadapter"
	"github.com/hazcod/enpass-cli/pkg/agentvault/macexport"
	"github.com/hazcod/enpass-cli/pkg/agentvault/syncbundle"
)

func expandHome(p string) string {
	p = strings.TrimSpace(p)
	if p == "~" {
		home, _ := os.UserHomeDir()
		return home
	}
	if strings.HasPrefix(p, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, p[2:])
	}
	return p
}

func readHexFile(path string) ([]byte, error) {
	data, err := os.ReadFile(expandHome(path))
	if err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(data)))
	if err != nil {
		return nil, fmt.Errorf("invalid hex key file %s", path)
	}
	return decoded, nil
}

func writeHexFile(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(hex.EncodeToString(data)+"\n"), mode)
}

func loadOrCreateIssuerKey(privPath, pubPath string) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	privPath = expandHome(privPath)
	pubPath = expandHome(pubPath)
	var priv ed25519.PrivateKey
	if raw, err := readHexFile(privPath); err == nil {
		if len(raw) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("issuer private key %s must be %d hex bytes", privPath, ed25519.PrivateKeySize)
		}
		priv = ed25519.PrivateKey(raw)
	} else if os.IsNotExist(err) {
		_, generated, genErr := ed25519.GenerateKey(rand.Reader)
		if genErr != nil {
			return nil, nil, genErr
		}
		priv = generated
		if err := writeHexFile(privPath, []byte(priv), 0o600); err != nil {
			return nil, nil, err
		}
		if err := os.Chmod(privPath, 0o600); err != nil {
			return nil, nil, err
		}
	} else {
		return nil, nil, err
	}
	pub := priv.Public().(ed25519.PublicKey)
	if existing, err := readHexFile(pubPath); err == nil {
		if len(existing) != ed25519.PublicKeySize || string(existing) != string(pub) {
			return nil, nil, fmt.Errorf("issuer public key %s does not match issuer private key", pubPath)
		}
	} else if os.IsNotExist(err) {
		if err := writeHexFile(pubPath, []byte(pub), 0o644); err != nil {
			return nil, nil, err
		}
	} else {
		return nil, nil, err
	}
	return priv, pub, nil
}

func main() {
	policyPath := flag.String("policy", "~/.agent-vault-policy.json", "Raycast agent policy JSON (sync_allowed website_login metadata only)")
	uuid := flag.String("uuid", "", "exact opted-in item UUID to export (website_login or api_key)")
	kind := flag.String("kind", "website-login", "item path to export: website-login (fill+submit only) or api-key (command/API key)")
	field := flag.String("field", "password", "api_key item field to export with -kind api-key")
	vaultPath := flag.String("vault-path", "", "Enpass vault directory for Touch ID biometric unlock")
	recipientPubPath := flag.String("recipient-public-key", "", "Lightsail X25519 recipient public key hex file")
	issuerKeyPath := flag.String("issuer-key", "~/.agent-vault/sync-issuer.ed25519.hex", "Mac issuer Ed25519 private key hex file (0600; generated if missing)")
	issuerPubPath := flag.String("issuer-public-key", "~/.agent-vault/sync-issuer.pub.hex", "Mac issuer Ed25519 public key hex output (0644)")
	outDir := flag.String("out-dir", "~/.agent-vault/mac-sync-export", "local 0700 output directory for encrypted bundle/manifest/revocations/audit")
	bundleID := flag.String("bundle-id", "", "optional bundle id (default random)")
	expiry := flag.Duration("expiry", syncbundle.PermanentSyncLifetime, "bundle lifetime (default permanent 100y; 0 = permanent; max 100y)")
	flag.Parse()

	if !syncbundle.RealSyncEnabled() {
		log.Fatalf("enpass-agent-sync-export: refused: set %s=1 explicitly for real website-login sync", syncbundle.EnableRealSyncEnv)
	}
	if *uuid == "" || *vaultPath == "" || *recipientPubPath == "" {
		log.Fatal("enpass-agent-sync-export: -uuid, -vault-path and -recipient-public-key are required")
	}
	policy, err := syncbundle.LoadExportPolicyFile(expandHome(*policyPath))
	if err != nil {
		log.Fatalf("enpass-agent-sync-export: policy: %v", err)
	}
	var selectedUUID string
	switch strings.TrimSpace(*kind) {
	case "website-login":
		item, err := macexport.ValidateSelection(policy, *uuid)
		if err != nil {
			log.Fatalf("enpass-agent-sync-export: selection: %v", err)
		}
		selectedUUID = item.UUID
	case "api-key":
		fieldName := strings.TrimSpace(*field)
		if fieldName == "" {
			log.Fatal("enpass-agent-sync-export: -kind api-key requires -field")
		}
		item, err := macexport.ValidateAPIKeySelection(policy, *uuid, fieldName)
		if err != nil {
			log.Fatalf("enpass-agent-sync-export: selection: %v", err)
		}
		selectedUUID = item.UUID
	default:
		log.Fatalf("enpass-agent-sync-export: unknown -kind %q (use website-login or api-key)", *kind)
	}
	recipientRaw, err := readHexFile(*recipientPubPath)
	if err != nil || len(recipientRaw) != 32 {
		log.Fatal("enpass-agent-sync-export: invalid recipient X25519 public key file")
	}
	recipientPub, err := ecdh.X25519().NewPublicKey(recipientRaw)
	if err != nil {
		log.Fatalf("enpass-agent-sync-export: recipient public key: %v", err)
	}
	issuerPriv, issuerPub, err := loadOrCreateIssuerKey(*issuerKeyPath, *issuerPubPath)
	if err != nil {
		log.Fatalf("enpass-agent-sync-export: issuer key: %v", err)
	}
	dir := expandHome(*outDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("enpass-agent-sync-export: output dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		log.Fatalf("enpass-agent-sync-export: chmod output dir: %v", err)
	}
	auditPath := filepath.Join(dir, "export-audit.jsonl")
	ctx := context.Background()
	source, err := enpassadapter.OpenBiometricVaultForExport(ctx, expandHome(*vaultPath))
	if err != nil {
		log.Fatalf("enpass-agent-sync-export: Touch ID vault unlock: %v", err)
	}
	defer source.Close()
	var result macexport.Result
	if strings.TrimSpace(*kind) == "api-key" {
		result, err = macexport.ExportSelectedAPIKey(ctx, macexport.Config{
			Policy: policy, UUID: selectedUUID, Field: strings.TrimSpace(*field), Reader: source,
			RecipientPublicKey: recipientPub, IssuerPrivateKey: issuerPriv,
			OutDir: dir, BundleID: *bundleID, Now: time.Now(), ExpiresIn: *expiry,
			Auditor: agentvault.NewAuditor(auditPath),
		})
	} else {
		result, err = macexport.ExportSelected(ctx, macexport.Config{
			Policy: policy, UUID: selectedUUID, Reader: source,
			RecipientPublicKey: recipientPub, IssuerPrivateKey: issuerPriv,
			OutDir: dir, BundleID: *bundleID, Now: time.Now(), ExpiresIn: *expiry,
			Auditor: agentvault.NewAuditor(auditPath),
		})
	}
	if err != nil {
		log.Fatalf("enpass-agent-sync-export: export: %v", err)
	}
	// Copy public issuer key alongside export artifacts for transfer.
	issuerPubCopy := filepath.Join(dir, "issuer-public-key.hex")
	if err := writeHexFile(issuerPubCopy, []byte(issuerPub), 0o644); err != nil {
		log.Fatalf("enpass-agent-sync-export: write issuer public copy: %v", err)
	}
	receipt := map[string]any{
		"export":                 result,
		"issuer_public_key_path": issuerPubCopy,
		"audit_path":             auditPath,
		"real_mode":              true,
		"warning":                "Root on Lightsail can decrypt this bundle without phone approval; transfer only over approved SSH to a 0600 file.",
	}
	out, _ := json.MarshalIndent(receipt, "", "  ")
	fmt.Println(string(out))
}
