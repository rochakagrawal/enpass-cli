package weblogin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

func privateSocketDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestNativeFramesRoundTripAndLimits(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte(`{"hello":"world"}`)
	if err := WriteNativeFrame(&buf, payload); err != nil {
		t.Fatal(err)
	}
	got, err := ReadNativeFrame(&buf, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(payload) {
		t.Fatalf("frame payload = %q, want %q", got, payload)
	}
	if err := WriteNativeFrame(&buf, make([]byte, maxNativeFrameBytes+1)); err == nil {
		t.Fatal("oversized frame accepted")
	}
	_, err = ReadNativeFrame(strings.NewReader("\xff\xff\xff\x7f"), 1024)
	if err == nil {
		t.Fatal("oversized frame length accepted")
	}
}

func TestUnixBridgeEndToEndDummyFill(t *testing.T) {
	dir := privateSocketDir(t)
	socketPath := filepath.Join(dir, "login-bridge.sock")
	extToHostR, extToHostW := io.Pipe()
	hostToExtR, hostToExtW := io.Pipe()
	defer extToHostW.Close()
	defer hostToExtR.Close()

	bridge := NewNativeBridge(socketPath, extToHostR, hostToExtW)
	bridge.Timeout = 3 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bridgeDone := make(chan error, 1)
	go func() { bridgeDone <- bridge.Serve(ctx) }()
	waitForSocket(t, socketPath)

	extDone := make(chan error, 1)
	go func() {
		frame, err := ReadNativeFrame(hostToExtR, maxNativeFrameBytes)
		if err != nil {
			extDone <- err
			return
		}
		var msg struct {
			Version       int    `json:"version"`
			Type          string `json:"type"`
			RequestID     string `json:"request_id"`
			ItemUUID      string `json:"item_uuid"`
			Origin        string `json:"origin"`
			UsernameField string `json:"username_field"`
			PasswordField string `json:"password_field"`
			FillUsername  bool   `json:"fill_username"`
			Username      []byte `json:"username"`
			Password      []byte `json:"password"`
		}
		if err := json.Unmarshal(frame, &msg); err != nil {
			extDone <- err
			return
		}
		if msg.Version != 1 || msg.Type != "enpass_fill" || msg.RequestID != "dummy-req-1" ||
			msg.Origin != "http://127.0.0.1:8080" || msg.UsernameField != "username" ||
			msg.PasswordField != "password" || !msg.FillUsername ||
			string(msg.Username) != "dummy-user" || string(msg.Password) != "dummy-pass" {
			extDone <- errors.New("unexpected fill request payload sent to extension")
			return
		}
		resp, _ := json.Marshal(map[string]any{
			"version": 1, "type": "enpass_fill_response", "ok": true, "status": "filled", "request_id": "dummy-req-1",
		})
		if err := WriteNativeFrame(extToHostW, resp); err != nil {
			extDone <- err
			return
		}
		extDone <- nil
	}()

	client := NewUnixInjectorClient(socketPath, 3*time.Second)
	req := agentvault.WebsiteLoginInjection{
		Version: 1, Type: "enpass_fill", RequestID: "dummy-req-1", ItemUUID: "dummy-login-uuid",
		Origin: "http://127.0.0.1:8080", UsernameField: "username", PasswordField: "password",
		FillUsername: true, Username: []byte("dummy-user"), Password: []byte("dummy-pass"),
	}
	receipt, err := client.Inject(context.Background(), req)
	if err != nil {
		t.Fatalf("Inject: %v", err)
	}
	if !receipt.OK || receipt.Status != "filled" || receipt.FillMode != "username_password" ||
		receipt.RequestID != "dummy-req-1" || receipt.ItemUUID != "dummy-login-uuid" ||
		receipt.Origin != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	receiptJSON, _ := json.Marshal(receipt)
	for _, secret := range []string{"dummy-user", "dummy-pass"} {
		if strings.Contains(string(receiptJSON), secret) {
			t.Fatalf("receipt leaked %q: %s", secret, receiptJSON)
		}
	}
	if err := <-extDone; err != nil {
		t.Fatalf("fake extension: %v", err)
	}
	cancel()
	select {
	case err := <-bridgeDone:
		if err != nil {
			t.Fatalf("bridge Serve: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("bridge did not stop")
	}
}

func TestBridgeRejectsUnknownExtensionFieldAndStatusMetadata(t *testing.T) {
	dir := privateSocketDir(t)
	socketPath := filepath.Join(dir, "login-bridge.sock")
	extToHostR, extToHostW := io.Pipe()
	hostToExtR, hostToExtW := io.Pipe()
	defer extToHostW.Close()
	defer hostToExtR.Close()

	bridge := NewNativeBridge(socketPath, extToHostR, hostToExtW)
	bridge.Timeout = 2 * time.Second
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = bridge.Serve(ctx) }()
	waitForSocket(t, socketPath)

	go func() {
		frame, err := ReadNativeFrame(hostToExtR, maxNativeFrameBytes)
		if err != nil {
			return
		}
		var msg struct {
			RequestID string `json:"request_id"`
		}
		_ = json.Unmarshal(frame, &msg)
		// Malicious/buggy extension tries to echo a secret field.
		resp, _ := json.Marshal(map[string]any{
			"version": 1, "type": "enpass_fill_response", "ok": true, "status": "filled",
			"request_id": msg.RequestID, "password": "dummy-should-never-return",
		})
		_ = WriteNativeFrame(extToHostW, resp)
	}()

	client := NewUnixInjectorClient(socketPath, 2*time.Second)
	receipt, err := client.Inject(context.Background(), agentvault.WebsiteLoginInjection{
		RequestID: "dummy-req-bad", ItemUUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080",
		UsernameField: "username", PasswordField: "password", FillUsername: true,
		Username: []byte("dummy-user"), Password: []byte("dummy-pass"),
	})
	if err != nil {
		// A strict client rejecting a response with unexpected fields is also fine.
		if strings.Contains(err.Error(), "dummy-should-never-return") {
			t.Fatalf("error leaked extension extra value: %v", err)
		}
		return
	}
	if receipt.OK || receipt.Status == "filled" {
		t.Fatalf("unknown extension field accepted as success: %+v", receipt)
	}
	rj, _ := json.Marshal(receipt)
	if strings.Contains(string(rj), "dummy-should-never-return") || strings.Contains(string(rj), "dummy-pass") {
		t.Fatalf("receipt leaked extension value: %s", rj)
	}
}

func TestClientRejectsUnknownFieldInBridgeResponse(t *testing.T) {
	dir := privateSocketDir(t)
	socketPath := filepath.Join(dir, "fake.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.AcceptUnix()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte(`{"version":1,"type":"enpass_fill_response","ok":true,"status":"filled","request_id":"r","item_uuid":"u","origin":"o","fill_mode":"username_password","password":"dummy-leak"}` + "\n"))
	}()
	client := NewUnixInjectorClient(socketPath, time.Second)
	_, err = client.Inject(context.Background(), agentvault.WebsiteLoginInjection{
		RequestID: "r", ItemUUID: "u", Origin: "http://127.0.0.1:8080", PasswordField: "password",
		Password: []byte("dummy-pass"),
	})
	if err == nil {
		t.Fatal("client accepted response with unknown secret-like field")
	}
	if strings.Contains(err.Error(), "dummy-leak") {
		t.Fatalf("error leaked response value: %v", err)
	}
}

func TestMockInjectorAndSocketDirValidation(t *testing.T) {
	mock := &MockInjector{ExpectOrigin: "https://example.com"}
	receipt, err := mock.Inject(context.Background(), agentvault.WebsiteLoginInjection{
		RequestID: "r", ItemUUID: "u", Origin: "https://example.com", FillUsername: true,
	})
	if err != nil || !receipt.OK || receipt.Status != "filled" {
		t.Fatalf("mock fill = %+v, %v", receipt, err)
	}
	receipt, err = mock.Inject(context.Background(), agentvault.WebsiteLoginInjection{
		RequestID: "r2", ItemUUID: "u", Origin: "https://other.example",
	})
	if err != nil || receipt.OK || receipt.Status != "origin_mismatch" {
		t.Fatalf("mock mismatch = %+v, %v", receipt, err)
	}
	openDir := t.TempDir()
	if err := os.Chmod(openDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := ValidateSocketPath(filepath.Join(openDir, "x.sock")); err == nil {
		t.Fatal("world-readable socket dir accepted")
	}
}

func waitForSocket(t *testing.T, path string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("bridge socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
