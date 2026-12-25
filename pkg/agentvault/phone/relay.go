package phone

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"crypto/ed25519"
)

// RelayServer is the mock relay. It validates signed decisions against a
// pinned device Ed25519 public key, enforces expiry and request-hash binding,
// and rejects replayed nonces/decisions. It is transport-agnostic and can be
// served on loopback or httptest; it never stores secrets.
type RelayServer struct {
	DevicePublicKey ed25519.PublicKey
	DeviceID        string
	Push            PushTransport
	Now             func() time.Time

	mu         sync.Mutex
	requests   map[string]*pendingRequest
	seenNonces map[string]struct{}
}

type pendingRequest struct {
	Request  ApprovalRequest
	Decision *SignedDecision
}

func NewRelayServer(devicePublicKey ed25519.PublicKey, push PushTransport) *RelayServer {
	return &RelayServer{
		DevicePublicKey: append(ed25519.PublicKey(nil), devicePublicKey...),
		Push:            push,
		Now:             time.Now,
		requests:        make(map[string]*pendingRequest),
		seenNonces:      make(map[string]struct{}),
	}
}

func (s *RelayServer) now() time.Time {
	if s.Now == nil {
		return time.Now()
	}
	return s.Now()
}

func (s *RelayServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", s.handleSubmitRequest)
	mux.HandleFunc("GET /v1/requests/{id}", s.handleGetRequest)
	mux.HandleFunc("POST /v1/decisions", s.handleSubmitDecision)
	mux.HandleFunc("GET /v1/requests/{id}/decision", s.handleGetDecision)
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func decodeJSON(r *http.Request, out any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	if err := dec.Decode(out); err != nil {
		return err
	}
	return nil
}

func (s *RelayServer) handleSubmitRequest(w http.ResponseWriter, r *http.Request) {
	var req ApprovalRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	now := s.now()
	if err := req.Validate(now); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	s.mu.Lock()
	if _, exists := s.requests[req.ID]; exists {
		s.mu.Unlock()
		writeError(w, http.StatusConflict, errors.New("duplicate request id"))
		return
	}
	s.requests[req.ID] = &pendingRequest{Request: req}
	s.mu.Unlock()

	if s.Push != nil {
		notification := Notification{
			RequestID: req.ID,
			Agent:     req.Agent,
			UUID:      req.UUID,
			Field:     req.Field,
			Reason:    req.Reason,
			ExpiresAt: req.ExpiresAt,
			Kind:      req.Kind,
			Origin:    req.Origin,
			Action:    req.Action,
		}
		if err := s.Push.Send(r.Context(), s.DeviceID, notification); err != nil {
			s.mu.Lock()
			delete(s.requests, req.ID)
			s.mu.Unlock()
			writeError(w, http.StatusBadGateway, err)
			return
		}
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending", "request_hash": req.RequestHash})
}

func (s *RelayServer) handleSubmitDecision(w http.ResponseWriter, r *http.Request) {
	var decision SignedDecision
	if err := decodeJSON(r, &decision); err != nil {
		writeError(w, http.StatusBadRequest, err)
		return
	}
	now := s.now()

	s.mu.Lock()
	defer s.mu.Unlock()

	pending, ok := s.requests[decision.RequestID]
	if !ok {
		writeError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	if pending.Decision != nil {
		writeError(w, http.StatusConflict, ErrReplay)
		return
	}
	if pending.Request.ExpiresAt <= now.Unix() {
		writeError(w, http.StatusGone, ErrRequestExpired)
		return
	}
	if err := VerifyDecision(s.DevicePublicKey, decision, now, pending.Request.RequestHash); err != nil {
		status := http.StatusForbidden
		switch {
		case errors.Is(err, ErrUnsupportedVersion), errors.Is(err, ErrInvalidDecision):
			status = http.StatusBadRequest
		case errors.Is(err, ErrInvalidSignature):
			status = http.StatusUnauthorized
		case errors.Is(err, ErrDecisionExpired), errors.Is(err, ErrRequestExpired):
			status = http.StatusForbidden
		}
		writeError(w, status, err)
		return
	}
	if decision.ExpiresAt > pending.Request.ExpiresAt {
		writeError(w, http.StatusBadRequest, errors.New("decision expires after request"))
		return
	}
	if _, seen := s.seenNonces[decision.Nonce]; seen {
		writeError(w, http.StatusConflict, ErrReplay)
		return
	}
	s.seenNonces[decision.Nonce] = struct{}{}
	copyDecision := decision
	pending.Decision = &copyDecision
	writeJSON(w, http.StatusOK, map[string]any{"status": "recorded"})
}

func (s *RelayServer) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.requests[id]
	if !ok {
		writeError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	if pending.Request.ExpiresAt <= s.now().Unix() {
		writeError(w, http.StatusGone, ErrRequestExpired)
		return
	}
	writeJSON(w, http.StatusOK, pending.Request)
}

func (s *RelayServer) handleGetDecision(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	pending, ok := s.requests[id]
	if !ok {
		writeError(w, http.StatusNotFound, ErrNotFound)
		return
	}
	if pending.Decision != nil {
		writeJSON(w, http.StatusOK, pending.Decision)
		return
	}
	if pending.Request.ExpiresAt <= s.now().Unix() {
		writeError(w, http.StatusGone, ErrRequestExpired)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"status": "pending"})
}

// ErrorFromResponse extracts a relay error from a non-2xx HTTP response.
func ErrorFromResponse(resp *http.Response) error {
	var body struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&body)
	if body.Error != "" {
		return errors.New(body.Error)
	}
	return errors.New("relay returned " + strings.TrimSpace(resp.Status))
}
