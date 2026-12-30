package weblogin

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

const (
	maxNativeFrameBytes   = 1 << 20
	maxBridgeRequestBytes = 256 * 1024
)

type nativeResponse struct {
	Version     int    `json:"version"`
	Type        string `json:"type"`
	OK          bool   `json:"ok"`
	Status      string `json:"status"`
	RequestID   string `json:"request_id"`
	Filled      bool   `json:"filled"`
	Submitted   bool   `json:"submitted"`
	ResultURL   string `json:"result_url"`
	ResultTitle string `json:"result_title"`
	FillMode    string `json:"fill_mode"`
}

// ReadNativeFrame reads one Chromium native-messaging frame (4-byte
// little-endian length followed by UTF-8 JSON).
func ReadNativeFrame(r io.Reader, maxBytes int) ([]byte, error) {
	if maxBytes <= 0 || maxBytes > maxNativeFrameBytes {
		maxBytes = maxNativeFrameBytes
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.LittleEndian.Uint32(hdr[:]))
	if n <= 0 || n > maxBytes {
		return nil, fmt.Errorf("invalid native message length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// WriteNativeFrame writes one Chromium native-messaging frame.
func WriteNativeFrame(w io.Writer, payload []byte) error {
	if len(payload) == 0 || len(payload) > maxNativeFrameBytes {
		return fmt.Errorf("invalid native message payload length %d", len(payload))
	}
	var hdr [4]byte
	binary.LittleEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(payload)
	return err
}

// NativeBridge is the signed native-messaging host side. It connects the
// browser extension (stdin/stdout native-messaging frames) to the broker via a
// private 0600 Unix socket. Only metadata responses are accepted from the
// extension; any unknown field (for example an accidental secret) is rejected.
type NativeBridge struct {
	SocketPath string
	In         io.Reader
	Out        io.Writer
	Timeout    time.Duration

	callMu      sync.Mutex
	respCh      chan nativeResponse
	readErr     chan error
	inputClosed chan struct{}
	readerOnce  sync.Once
}

func NewNativeBridge(socketPath string, in io.Reader, out io.Writer) *NativeBridge {
	return &NativeBridge{
		SocketPath:  socketPath,
		In:          in,
		Out:         out,
		Timeout:     30 * time.Second,
		respCh:      make(chan nativeResponse),
		readErr:     make(chan error, 1),
		inputClosed: make(chan struct{}),
	}
}

func (b *NativeBridge) startReader() {
	b.readerOnce.Do(func() {
		go func() {
			for {
				frame, err := ReadNativeFrame(b.In, maxNativeFrameBytes)
				if err != nil {
					b.readErr <- err
					close(b.respCh)
					close(b.inputClosed)
					return
				}
				var resp nativeResponse
				dec := json.NewDecoder(strings.NewReader(string(frame)))
				dec.DisallowUnknownFields()
				if err := dec.Decode(&resp); err != nil {
					b.readErr <- fmt.Errorf("invalid extension response: %w", err)
					close(b.respCh)
					close(b.inputClosed)
					return
				}
				if resp.Version != BridgeProtocolVersion || resp.Type != "enpass_fill_response" || resp.RequestID == "" {
					b.readErr <- errors.New("extension response protocol mismatch")
					close(b.respCh)
					close(b.inputClosed)
					return
				}
				select {
				case b.respCh <- resp:
				case <-b.inputClosed:
					return
				}
			}
		}()
	})
}

func (b *NativeBridge) callExtension(ctx context.Context, payload []byte, requestID string) (nativeResponse, error) {
	b.callMu.Lock()
	defer b.callMu.Unlock()
	if err := WriteNativeFrame(b.Out, payload); err != nil {
		return nativeResponse{}, err
	}
	timeout := b.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		select {
		case resp, ok := <-b.respCh:
			if !ok {
				return nativeResponse{}, errors.New("extension native host disconnected")
			}
			if resp.RequestID != requestID {
				continue
			}
			return resp, nil
		case <-b.inputClosed:
			select {
			case err := <-b.readErr:
				return nativeResponse{}, err
			default:
				return nativeResponse{}, errors.New("extension native host disconnected")
			}
		case <-timer.C:
			return nativeResponse{}, errors.New("extension response timed out")
		case <-ctx.Done():
			return nativeResponse{}, ctx.Err()
		}
	}
}

// Serve listens on the private Unix socket and bridges fill requests to the
// browser native-messaging channel until ctx is cancelled or the browser
// disconnects.
func (b *NativeBridge) Serve(ctx context.Context) error {
	if b == nil || b.In == nil || b.Out == nil {
		return errors.New("native bridge stdio is required")
	}
	if err := ValidateSocketPath(b.SocketPath); err != nil {
		return err
	}
	if err := removeStaleBridgeSocket(b.SocketPath); err != nil {
		return err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: b.SocketPath, Net: "unix"})
	if err != nil {
		return err
	}
	defer func() {
		_ = ln.Close()
		_ = os.Remove(b.SocketPath)
	}()
	if err := os.Chmod(b.SocketPath, 0o600); err != nil {
		return err
	}
	b.startReader()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-b.inputClosed:
			_ = ln.Close()
		case <-done:
		}
	}()
	defer close(done)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		b.handleConn(ctx, conn)
		_ = conn.Close()
	}
}

func (b *NativeBridge) handleConn(ctx context.Context, conn *net.UnixConn) {
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	reader := bufio.NewReader(io.LimitReader(conn, maxBridgeRequestBytes))
	line, err := reader.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		_ = writeBridgeResponse(conn, fillResponse{Type: "enpass_fill_response", Status: "error"})
		return
	}
	var req agentvault.WebsiteLoginInjection
	dec := json.NewDecoder(strings.NewReader(string(line)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		_ = writeBridgeResponse(conn, fillResponse{Type: "enpass_fill_response", Status: "error"})
		return
	}
	defer agentvault.ZeroBytes(req.Username)
	defer agentvault.ZeroBytes(req.Password)
	fillMode := "username_password"
	needsPassword := true
	needsUsername := req.FillUsername || len(req.Username) > 0
	if req.FillField != "" {
		fillMode = "single_field"
		if req.FillField == req.UsernameField {
			needsPassword = false
			needsUsername = true
		} else if req.FillField == req.PasswordField {
			needsPassword = true
			needsUsername = false
		} else {
			_ = writeBridgeResponse(conn, fillResponse{Version: BridgeProtocolVersion, Type: "enpass_fill_response", Status: "error", RequestID: req.RequestID})
			return
		}
	}
	if req.Version != BridgeProtocolVersion || req.Type != "enpass_fill" || req.RequestID == "" || req.ItemUUID == "" || req.Origin == "" || req.PasswordField == "" || req.UsernameField == "" ||
		(needsPassword && len(req.Password) == 0) || (needsUsername && len(req.Username) == 0) {
		_ = writeBridgeResponse(conn, fillResponse{Version: BridgeProtocolVersion, Type: "enpass_fill_response", Status: "error", RequestID: req.RequestID})
		return
	}
	nativeReq, err := json.Marshal(req)
	if err != nil {
		_ = writeBridgeResponse(conn, fillResponse{Version: BridgeProtocolVersion, Type: "enpass_fill_response", Status: "error", RequestID: req.RequestID})
		return
	}
	defer func() {
		for i := range nativeReq {
			nativeReq[i] = 0
		}
	}()
	nativeResp, err := b.callExtension(ctx, nativeReq, req.RequestID)
	resp := fillResponse{
		Version:   BridgeProtocolVersion,
		Type:      "enpass_fill_response",
		RequestID: req.RequestID,
		ItemUUID:  req.ItemUUID,
		Origin:    req.Origin,
		FillMode:  fillMode,
	}
	if err != nil {
		resp.Status = "unavailable"
		_ = writeBridgeResponse(conn, resp)
		return
	}
	resp.OK = nativeResp.OK
	resp.Status = nativeResp.Status
	resp.Filled = nativeResp.Filled
	resp.Submitted = nativeResp.Submitted
	resp.ResultURL = agentvault.SanitizeResultURL(nativeResp.ResultURL)
	resp.ResultTitle = agentvault.SanitizeResultTitle(nativeResp.ResultTitle)
	if resp.OK && resp.Status == "" {
		if req.Submit {
			resp.Status = "submitted"
		} else {
			resp.Status = "filled"
		}
	}
	if !resp.OK && resp.Status == "" {
		resp.Status = "error"
	}
	_ = writeBridgeResponse(conn, resp)
}

func writeBridgeResponse(w io.Writer, resp fillResponse) error {
	data, err := json.Marshal(resp)
	if err != nil {
		return err
	}
	_, err = w.Write(append(data, '\n'))
	return err
}

func removeStaleBridgeSocket(path string) error {
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("refusing to remove non-socket path %s", path)
	}
	conn, dialErr := net.DialTimeout("unix", path, 200*time.Millisecond)
	if dialErr == nil {
		_ = conn.Close()
		return fmt.Errorf("login bridge socket %s is already in use", path)
	}
	return os.Remove(path)
}
