// Command enpass-agent-sync-keygen generates explicitly approved sync key
// material as hex files: X25519 recipient keypair for Lightsail, or Ed25519
// issuer/phone keypairs. Private keys are written 0600 and are never printed.
package main

import (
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
)

func writeHex(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(hex.EncodeToString(data)+"\n"), mode)
}

func main() {
	keyType := flag.String("type", "", "key type: x25519 (server recipient) or ed25519 (issuer/phone)")
	privOut := flag.String("private-out", "", "private key hex output path (mode 0600)")
	pubOut := flag.String("public-out", "", "public key hex output path (mode 0644)")
	force := flag.Bool("force", false, "overwrite existing key files")
	flag.Parse()
	if *keyType != "x25519" && *keyType != "ed25519" {
		log.Fatal("enpass-agent-sync-keygen: -type must be x25519 or ed25519")
	}
	if *privOut == "" || *pubOut == "" {
		log.Fatal("enpass-agent-sync-keygen: -private-out and -public-out are required")
	}
	for _, p := range []string{*privOut, *pubOut} {
		if _, err := os.Stat(p); err == nil && !*force {
			log.Fatalf("enpass-agent-sync-keygen: refusing to overwrite existing %s (use -force)", p)
		}
	}
	var privBytes, pubBytes []byte
	var err error
	switch *keyType {
	case "x25519":
		var key *ecdh.PrivateKey
		key, err = ecdh.X25519().GenerateKey(rand.Reader)
		if err == nil {
			privBytes = key.Bytes()
			pubBytes = key.PublicKey().Bytes()
		}
	case "ed25519":
		var pub ed25519.PublicKey
		var priv ed25519.PrivateKey
		pub, priv, err = ed25519.GenerateKey(rand.Reader)
		if err == nil {
			privBytes = []byte(priv)
			pubBytes = []byte(pub)
		}
	}
	if err != nil {
		log.Fatalf("enpass-agent-sync-keygen: generate: %v", err)
	}
	if err := writeHex(*privOut, privBytes, 0o600); err != nil {
		log.Fatalf("enpass-agent-sync-keygen: write private key: %v", err)
	}
	if err := os.Chmod(*privOut, 0o600); err != nil {
		log.Fatalf("enpass-agent-sync-keygen: chmod private key: %v", err)
	}
	if err := writeHex(*pubOut, pubBytes, 0o644); err != nil {
		log.Fatalf("enpass-agent-sync-keygen: write public key: %v", err)
	}
	out, _ := json.Marshal(map[string]any{
		"type": *keyType, "private_path": *privOut, "public_path": *pubOut,
		"public_bytes": len(pubBytes), "private_mode": "0600",
	})
	fmt.Println(string(out))
}
