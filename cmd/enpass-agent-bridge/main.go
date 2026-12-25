// Command enpass-agent-bridge is the local native-messaging host that connects
// the signed browser extension to the agent-vault broker over a private 0600
// Unix socket. It handles fill requests only and never logs or stores secrets.
//
// The extension connects to this process using Chrome native messaging; the
// broker connects to -socket (default ~/.agent-vault/login-bridge.sock).
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

func defaultBridgeSocket() string {
	if v := os.Getenv("ENPASS_AGENT_LOGIN_BRIDGE_SOCKET"); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".agent-vault", "login-bridge.sock")
}

func main() {
	socketPath := flag.String("socket", defaultBridgeSocket(), "private Unix socket for broker fill requests")
	flag.Parse()
	if *socketPath == "" {
		log.Fatal("enpass-agent-bridge: socket path is required")
	}
	dir := filepath.Dir(*socketPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		log.Fatalf("enpass-agent-bridge: create socket dir: %v", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		log.Fatalf("enpass-agent-bridge: secure socket dir: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	bridge := weblogin.NewNativeBridge(*socketPath, os.Stdin, os.Stdout)
	if err := bridge.Serve(ctx); err != nil {
		log.Fatalf("enpass-agent-bridge: %v", err)
	}
}
