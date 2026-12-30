// Command enpass-agent-approve-relay is the WebAuthn passkey approval relay
// for Enpass agent-vault Mac-off runs.
//
// It serves two loopback-only listeners:
//   - public UI listener (default 127.0.0.1:8791), reverse-proxied by Caddy at
//     approve.getquantumready.app; it serves only /register, /approve/{id},
//     static assets and the browser WebAuthn APIs.
//   - runner localhost listener (default 127.0.0.1:8792), never proxied; it
//     serves POST /v1/requests and GET /v1/requests/{id}.
//
// The relay stores ephemeral approval metadata and one pinned public passkey
// credential in 0600 JSON. It never stores a secret, enrollment token in the
// credential file, assertion, or signature. Tokens and assertions are never
// logged. Root on the server can still call the localhost runner API and
// bypass approval; the server root-decrypt risk in docs/agent-vault-mac-off-sync.md
// is unchanged.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault/passkey"
)

func requireLoopbackAddr(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if host == "localhost" {
		ips, err := net.LookupIP(host)
		if err != nil || len(ips) == 0 {
			return errors.New("cannot resolve localhost")
		}
		for _, ip := range ips {
			if !ip.IsLoopback() {
				return fmt.Errorf("address %s is not loopback", addr)
			}
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("address %s must bind a loopback address (127.0.0.1/::1)", addr)
	}
	return nil
}

func main() {
	listenAddr := flag.String("listen", "127.0.0.1:8791", "public UI loopback listen address (reverse-proxied by Caddy)")
	localAddr := flag.String("local-listen", "127.0.0.1:8792", "runner-only loopback listen address (never proxy publicly)")
	rpid := flag.String("rpid", passkey.DefaultRPID, "WebAuthn relying party ID")
	origin := flag.String("origin", passkey.DefaultOrigin, "WebAuthn allowed origin (https://approve.getquantumready.app)")
	credentialFile := flag.String("credential-file", "", "0600 JSON file storing the single pinned passkey credential")
	tokenFile := flag.String("token-file", "", "0600 one-time enrollment token JSON file")
	auditFile := flag.String("audit-file", "", "metadata-only hash-chained audit JSONL file")
	localTokenFile := flag.String("local-token-file", "", "0600 localhost runner API bearer token file (default: local-api-token next to credential file; created if absent)")
	initToken := flag.Bool("init-enrollment-token", false, "generate a new one-time enrollment token file and exit")
	tokenTTL := flag.Duration("enrollment-token-ttl", 24*time.Hour, "lifetime for a newly generated enrollment token")
	flag.Parse()

	if *credentialFile == "" || *tokenFile == "" || *auditFile == "" {
		log.Fatal("enpass-agent-approve-relay: -credential-file, -token-file and -audit-file are required")
	}

	if *initToken {
		expiresAt, err := passkey.WriteEnrollmentToken(*tokenFile, *tokenTTL, time.Now())
		if err != nil {
			log.Fatalf("enpass-agent-approve-relay: write enrollment token file: %v", err)
		}
		// Intentionally never print the token itself.
		log.Printf("enrollment token file ready: %s (mode 0600; expires %s UTC; single use)",
			*tokenFile, time.Unix(expiresAt, 0).UTC().Format(time.RFC3339))
		return
	}

	if err := requireLoopbackAddr(*listenAddr); err != nil {
		log.Fatalf("enpass-agent-approve-relay: invalid -listen: %v", err)
	}
	if err := requireLoopbackAddr(*localAddr); err != nil {
		log.Fatalf("enpass-agent-approve-relay: invalid -local-listen: %v", err)
	}
	if *listenAddr == *localAddr {
		log.Fatal("enpass-agent-approve-relay: -listen and -local-listen must be different addresses")
	}
	localTokenPath := *localTokenFile
	if localTokenPath == "" {
		localTokenPath = filepath.Join(filepath.Dir(*credentialFile), "local-api-token")
	}
	localToken, err := passkey.LoadOrCreateLocalToken(localTokenPath)
	if err != nil {
		log.Fatalf("enpass-agent-approve-relay: local API token: %v", err)
	}

	service, err := passkey.NewService(passkey.Config{
		RPID:           *rpid,
		RPDisplayName:  "Enpass Agent Approve",
		RPOrigins:      []string{*origin},
		CredentialPath: *credentialFile,
		TokenPath:      *tokenFile,
		AuditPath:      *auditFile,
		LocalToken:     localToken,
	})
	if err != nil {
		log.Fatalf("enpass-agent-approve-relay: init: %v", err)
	}

	publicListener, err := net.Listen("tcp", *listenAddr)
	if err != nil {
		log.Fatalf("enpass-agent-approve-relay: listen public %s: %v", *listenAddr, err)
	}
	localListener, err := net.Listen("tcp", *localAddr)
	if err != nil {
		_ = publicListener.Close()
		log.Fatalf("enpass-agent-approve-relay: listen local %s: %v", *localAddr, err)
	}

	publicServer := &http.Server{
		Handler:           service.PublicHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	localServer := &http.Server{
		Handler:           service.LocalHandler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Printf("enpass-agent-approve-relay: public UI on %s (RPID %s, origin %s)", *listenAddr, *rpid, *origin)
		if err := publicServer.Serve(publicListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()
	go func() {
		log.Printf("enpass-agent-approve-relay: runner localhost API on %s (not proxied)", *localAddr)
		if err := localServer.Serve(localListener); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	select {
	case sig := <-sigCh:
		log.Printf("enpass-agent-approve-relay: received %s, shutting down", sig)
	case err := <-errCh:
		log.Printf("enpass-agent-approve-relay: server error: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = publicServer.Shutdown(ctx)
	_ = localServer.Shutdown(ctx)
}
