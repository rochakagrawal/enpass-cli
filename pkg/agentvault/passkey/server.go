package passkey

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
)

const (
	maxPublicBodyBytes   = 64 << 10
	maxLocalBodyBytes    = 64 << 10
	maxEnrollmentToken   = 256
	regFlowLifetime      = 5 * time.Minute
	loginTimeout         = 60 * time.Second
	registrationTimeout  = 60 * time.Second
	defaultRegisterLimit = 60
	defaultApproveLimit  = 120
	defaultRateWindow    = time.Minute
	maxStoredRequestsAge = 5 * time.Minute
)

var approverUserID = sha256.Sum256([]byte("enpass-agent-approver-v1"))

// Config configures the passkey approval relay.
type Config struct {
	RPID            string
	RPDisplayName   string
	RPOrigins       []string
	CredentialPath  string
	TokenPath       string
	AuditPath       string
	LocalToken      string
	Now             func() time.Time
	RegisterLimit   int
	RegisterRateWin time.Duration
	ApproveLimit    int
	ApproveRateWin  time.Duration
}

type approverUser struct {
	id    []byte
	creds []webauthn.Credential
}

func (u *approverUser) WebAuthnID() []byte                         { return u.id }
func (u *approverUser) WebAuthnName() string                       { return "rochak" }
func (u *approverUser) WebAuthnDisplayName() string                { return "Enpass Agent Approver" }
func (u *approverUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

type registrationFlow struct {
	Session   webauthn.SessionData
	TokenHash string
	ExpiresAt time.Time
}

type approvalState struct {
	Request      phone.ApprovalRequest
	Nonce        string
	Challenge    []byte
	Status       string
	DecidedAt    int64
	CredentialID []byte
	Session      *webauthn.SessionData
}

type Service struct {
	cfg     Config
	wa      *webauthn.WebAuthn
	auditor *agentvault.Auditor
	nowFn   func() time.Time

	mu       sync.Mutex
	cred     *storedCredential
	requests map[string]*approvalState
	regFlows map[string]*registrationFlow
	rate     *rateLimiter

	templates *template.Template
}

// NewService validates config, creates the WebAuthn relying party and loads
// any existing pinned credential.
func NewService(cfg Config) (*Service, error) {
	if cfg.RPID == "" || len(cfg.RPOrigins) == 0 || cfg.CredentialPath == "" || cfg.TokenPath == "" {
		return nil, ErrInvalidConfig
	}
	if cfg.RPDisplayName == "" {
		cfg.RPDisplayName = "Enpass Agent Approve"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.RegisterLimit <= 0 {
		cfg.RegisterLimit = defaultRegisterLimit
	}
	if cfg.ApproveLimit <= 0 {
		cfg.ApproveLimit = defaultApproveLimit
	}
	if cfg.RegisterRateWin <= 0 {
		cfg.RegisterRateWin = defaultRateWindow
	}
	if cfg.ApproveRateWin <= 0 {
		cfg.ApproveRateWin = defaultRateWindow
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:                  cfg.RPID,
		RPDisplayName:         cfg.RPDisplayName,
		RPOrigins:             append([]string(nil), cfg.RPOrigins...),
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: loginTimeout, TimeoutUVD: loginTimeout},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: registrationTimeout, TimeoutUVD: registrationTimeout},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidConfig, err)
	}
	s := &Service{
		cfg:      cfg,
		wa:       wa,
		nowFn:    cfg.Now,
		requests: make(map[string]*approvalState),
		regFlows: make(map[string]*registrationFlow),
		rate:     newRateLimiter(cfg.Now),
	}
	if cfg.AuditPath != "" {
		s.auditor = agentvault.NewAuditor(cfg.AuditPath)
	}
	if cred, err := loadStoredCredential(cfg.CredentialPath); err == nil {
		s.cred = cred
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load credential: %w", err)
	}
	tmpl, err := parseTemplates()
	if err != nil {
		return nil, err
	}
	s.templates = tmpl
	return s, nil
}

func (s *Service) now() time.Time {
	if s.nowFn == nil {
		return time.Now()
	}
	return s.nowFn()
}

func (s *Service) audit(event map[string]any) {
	if s == nil || s.auditor == nil {
		return
	}
	_ = s.auditor.Append(event)
}

func (s *Service) hasCredential() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cred != nil
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeAPIError(w http.ResponseWriter, status int, err error) {
	writeJSON(w, status, map[string]any{"error": err.Error()})
}

func (s *Service) originAllowed(origin string) bool {
	origin = strings.TrimRight(strings.TrimSpace(origin), "/")
	if origin == "" {
		return false
	}
	for _, allowed := range s.cfg.RPOrigins {
		if strings.EqualFold(origin, strings.TrimRight(strings.TrimSpace(allowed), "/")) {
			return true
		}
	}
	return false
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(host)
	if ip != nil && ip.IsLoopback() {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if first != "" {
				return first
			}
		}
	}
	return host
}

func (s *Service) rateAllow(kind, ip string, limit int, window time.Duration) bool {
	return s.rate.allow(kind+":"+ip, limit, window)
}

func (s *Service) withPublicPOST(w http.ResponseWriter, r *http.Request, kind string, next func(http.ResponseWriter, *http.Request)) {
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		writeAPIError(w, http.StatusForbidden, errors.New("cross-site request rejected"))
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && !s.originAllowed(origin) {
		writeAPIError(w, http.StatusForbidden, errors.New("origin rejected"))
		return
	}
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeAPIError(w, http.StatusUnsupportedMediaType, errors.New("application/json required"))
		return
	}
	limit := s.cfg.ApproveLimit
	window := s.cfg.ApproveRateWin
	if kind == "register" {
		limit = s.cfg.RegisterLimit
		window = s.cfg.RegisterRateWin
	}
	if !s.rateAllow(kind, clientIP(r), limit, window) {
		s.audit(map[string]any{"event": "rate_limited", "kind": kind})
		writeAPIError(w, http.StatusTooManyRequests, ErrRateLimited)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxPublicBodyBytes)
	next(w, r)
}

func requireLoopback(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			host = r.RemoteAddr
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			writeAPIError(w, http.StatusForbidden, ErrPublicRequestForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxLocalBodyBytes)
		next.ServeHTTP(w, r)
	})
}

// PublicHandler serves only browser/UI routes. Request creation and polling
// routes are deliberately absent, so even Caddy cannot reach them through
// this listener.
func (s *Service) PublicHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.handleHome)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	mux.HandleFunc("GET /register", s.handleRegisterPage)
	mux.HandleFunc("POST /api/register/begin", func(w http.ResponseWriter, r *http.Request) {
		s.withPublicPOST(w, r, "register", s.handleRegisterBegin)
	})
	mux.HandleFunc("POST /api/register/finish", func(w http.ResponseWriter, r *http.Request) {
		s.withPublicPOST(w, r, "register", s.handleRegisterFinish)
	})
	mux.HandleFunc("GET /approve/{id}", s.handleApprovePage)
	mux.HandleFunc("GET /api/approve/{id}/options", s.handleApproveOptions)
	mux.HandleFunc("POST /api/approve/{id}/assertion", func(w http.ResponseWriter, r *http.Request) {
		s.withPublicPOST(w, r, "approve", s.handleApproveAssertion)
	})
	mux.HandleFunc("POST /api/approve/{id}/deny", func(w http.ResponseWriter, r *http.Request) {
		s.withPublicPOST(w, r, "approve", s.handleApproveDeny)
	})
	mux.HandleFunc("GET /static/app.js", s.handleAppJS)
	mux.HandleFunc("GET /static/style.css", s.handleStyleCSS)
	return mux
}

func (s *Service) requireLocalToken(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.cfg.LocalToken == "" || !localTokenMatches(s.cfg.LocalToken, r.Header.Get("Authorization")) {
			s.audit(map[string]any{"event": "local_api_denied", "result": "token_required"})
			writeAPIError(w, http.StatusUnauthorized, errors.New("local caller token required"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// LocalHandler serves the runner-only request creation and polling API. It is
// bound to a separate loopback-only listener and requires the local bearer
// token in addition to the loopback peer check, accepting only configured
// local Muse/OpenCode runner processes (same-UID limits documented).
func (s *Service) LocalHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/requests", s.handleCreateRequest)
	mux.HandleFunc("GET /v1/requests/{id}", s.handleGetRequest)
	mux.HandleFunc("GET /healthz", s.handleHealth)
	return requireLoopback(s.requireLocalToken(mux))
}

func (s *Service) handleHome(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, "home", "Enpass Agent Approve", template.HTML(`
<main class="card">
  <h1>Enpass Agent Approve</h1>
  <p>This service approves agent-vault Mac-off runs with an iPhone passkey and Face ID.</p>
  <p><a href="/register">Register a passkey</a></p>
  <p class="muted">No app. No token stored on the phone. Approval requests expire quickly.</p>
</main>`))
}

func (s *Service) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "ok",
		"service":    "enpass-agent-approve-relay",
		"registered": s.hasCredential(),
	})
}

func (s *Service) renderPage(w http.ResponseWriter, page, title string, body template.HTML) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templates.ExecuteTemplate(w, "layout", map[string]any{
		"Page":  page,
		"Title": title,
		"Body":  body,
	}); err != nil {
		http.Error(w, "page error", http.StatusInternalServerError)
	}
}

func (s *Service) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	s.renderPage(w, "register", "Register passkey", template.HTML(`
<main class="card">
  <h1>Register passkey</h1>
  <p>Enter the one-time enrollment token from the server operator.</p>
  <form id="register-form" class="stack">
    <label for="token">Enrollment token</label>
    <input id="token" name="token" type="password" autocomplete="off" autocapitalize="none" spellcheck="false" required>
    <button type="submit" id="register-btn">Register passkey with Face ID</button>
  </form>
  <p id="message" class="message" role="status"></p>
  <p class="muted">The token is single-use and expires. It is sent only to this service and is never logged.</p>
</main>`))
}

func (s *Service) validateTokenLocked(token string) (enrollmentTokenFile, error) {
	if token == "" || len(token) > maxEnrollmentToken {
		return enrollmentTokenFile{}, ErrTokenInvalid
	}
	file, err := readEnrollmentToken(s.cfg.TokenPath)
	if err != nil {
		return enrollmentTokenFile{}, ErrTokenInvalid
	}
	now := s.now()
	if file.ExpiresAt <= now.Unix() {
		return enrollmentTokenFile{}, ErrTokenInvalid
	}
	if file.Token != token {
		return enrollmentTokenFile{}, ErrTokenInvalid
	}
	hash := hashToken(token)
	if s.cred != nil && s.cred.EnrollmentTokenHash == hash {
		return enrollmentTokenFile{}, ErrTokenInvalid
	}
	return file, nil
}

func (s *Service) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeAPIError(w, http.StatusBadRequest, errors.New("invalid request body"))
		return
	}
	token := strings.TrimSpace(body.Token)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.validateTokenLocked(token); err != nil {
		s.audit(map[string]any{"event": "passkey_register", "result": "token_rejected"})
		writeAPIError(w, http.StatusForbidden, ErrTokenInvalid)
		return
	}
	user := &approverUser{id: approverUserID[:]}
	creation, session, err := s.wa.BeginRegistration(
		user,
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementPreferred),
		webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
			ResidentKey:        protocol.ResidentKeyRequirementPreferred,
			RequireResidentKey: protocol.ResidentKeyNotRequired(),
			UserVerification:   protocol.VerificationRequired,
		}),
		webauthn.WithConveyancePreference(protocol.PreferNoAttestation),
	)
	if err != nil {
		s.audit(map[string]any{"event": "passkey_register", "result": "begin_error"})
		writeAPIError(w, http.StatusInternalServerError, errors.New("registration unavailable"))
		return
	}
	flowRaw, err := randomBytes(24)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, errors.New("registration unavailable"))
		return
	}
	flowID := base64.RawURLEncoding.EncodeToString(flowRaw)
	s.regFlows[flowID] = &registrationFlow{
		Session:   *session,
		TokenHash: hashToken(token),
		ExpiresAt: s.now().Add(regFlowLifetime),
	}
	s.audit(map[string]any{"event": "passkey_register", "result": "begin"})
	writeJSON(w, http.StatusOK, map[string]any{
		"flow_id":   flowID,
		"publicKey": creation.Response,
	})
}

func (s *Service) cleanupRegistrationFlowsLocked() {
	now := s.now()
	for id, flow := range s.regFlows {
		if now.After(flow.ExpiresAt) {
			delete(s.regFlows, id)
		}
	}
}

func (s *Service) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	var body struct {
		FlowID     string          `json:"flow_id"`
		Credential json.RawMessage `json:"credential"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Credential) == 0 {
		writeAPIError(w, http.StatusBadRequest, errors.New("invalid request body"))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupRegistrationFlowsLocked()
	flow, ok := s.regFlows[body.FlowID]
	if !ok {
		s.audit(map[string]any{"event": "passkey_register", "result": "flow_not_found"})
		writeAPIError(w, http.StatusForbidden, ErrVerificationFailed)
		return
	}
	// Re-read the token file and ensure this exact token is still valid and
	// unused; then re-verify the flow was created for that token.
	tokenFile, err := readEnrollmentToken(s.cfg.TokenPath)
	if err != nil || tokenFile.ExpiresAt <= s.now().Unix() ||
		hashToken(tokenFile.Token) != flow.TokenHash ||
		(s.cred != nil && s.cred.EnrollmentTokenHash == flow.TokenHash) {
		delete(s.regFlows, body.FlowID)
		s.audit(map[string]any{"event": "passkey_register", "result": "token_rejected"})
		writeAPIError(w, http.StatusForbidden, ErrTokenInvalid)
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(body.Credential)
	if err != nil {
		s.audit(map[string]any{"event": "passkey_register", "result": "parse_failed"})
		writeAPIError(w, http.StatusForbidden, ErrVerificationFailed)
		return
	}
	user := &approverUser{id: approverUserID[:]}
	credential, err := s.wa.CreateCredential(user, flow.Session, parsed)
	if err != nil {
		s.audit(map[string]any{"event": "passkey_register", "result": "verify_failed"})
		writeAPIError(w, http.StatusForbidden, ErrVerificationFailed)
		return
	}
	if credential.AttestationType != "none" || credential.AttestationFormat != "none" {
		s.audit(map[string]any{"event": "passkey_register", "result": "attestation_rejected"})
		writeAPIError(w, http.StatusForbidden, ErrAttestationNotNone)
		return
	}
	stored := &storedCredential{
		Version:             1,
		Credential:          *credential,
		EnrollmentTokenHash: flow.TokenHash,
		RegisteredAt:        s.now().Unix(),
	}
	if err := saveStoredCredential(s.cfg.CredentialPath, stored); err != nil {
		s.audit(map[string]any{"event": "passkey_register", "result": "store_error"})
		writeAPIError(w, http.StatusInternalServerError, errors.New("could not save credential"))
		return
	}
	s.cred = stored
	// Consume token: remove the file and drop all flows for this token. The
	// stored token hash also blocks reuse if an old token file is restored.
	for id, f := range s.regFlows {
		if f.TokenHash == flow.TokenHash {
			delete(s.regFlows, id)
		}
	}
	_ = os.Remove(s.cfg.TokenPath)
	s.audit(map[string]any{
		"event":         "passkey_register",
		"result":        "registered",
		"credential_id": base64.RawURLEncoding.EncodeToString(credential.ID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": "registered"})
}

func (s *Service) cleanupRequestsLocked() {
	now := s.now()
	for id, st := range s.requests {
		if now.Unix() > st.Request.ExpiresAt+int64(maxStoredRequestsAge/time.Second) {
			delete(s.requests, id)
		}
	}
}

func (s *Service) statusLocked(st *approvalState, now time.Time) RequestStatus {
	expiresIn := int(st.Request.ExpiresAt - now.Unix())
	if expiresIn < 0 {
		expiresIn = 0
	}
	return RequestStatus{
		RequestID:   st.Request.ID,
		RequestHash: st.Request.RequestHash,
		Nonce:       st.Nonce,
		Status:      statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now),
		CreatedAt:   st.Request.CreatedAt,
		ExpiresAt:   st.Request.ExpiresAt,
		DecidedAt:   st.DecidedAt,
		ExpiresIn:   expiresIn,
	}
}

func makeBoundChallenge(requestHash, nonce string, expiresAt int64) ([]byte, error) {
	salt, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte("enpass-agent-approve-challenge-v1\x00"))
	h.Write([]byte(requestHash))
	h.Write([]byte{0})
	h.Write([]byte(nonce))
	h.Write([]byte{0})
	var ts [8]byte
	binary.BigEndian.PutUint64(ts[:], uint64(expiresAt))
	h.Write(ts[:])
	h.Write(salt)
	return h.Sum(nil), nil
}

func (s *Service) createRequest(payload CreateRequest) (CreateResponse, error) {
	var response CreateResponse
	req := payload.Request
	now := s.now()
	if err := req.Validate(now); err != nil {
		return response, fmt.Errorf("%w: %v", ErrRequestInvalid, err)
	}
	if req.ExpiresAt-now.Unix() > MaxRequestTTLSeconds {
		return response, fmt.Errorf("%w: expiry exceeds %d seconds", ErrRequestInvalid, MaxRequestTTLSeconds)
	}
	nonce := strings.TrimSpace(payload.Nonce)
	if len(nonce) < 16 || len(nonce) > 256 {
		return response, fmt.Errorf("%w: nonce must be 16-256 characters", ErrRequestInvalid)
	}
	challenge, err := makeBoundChallenge(req.RequestHash, nonce, req.ExpiresAt)
	if err != nil {
		return response, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cleanupRequestsLocked()
	if _, exists := s.requests[req.ID]; exists {
		return response, ErrRequestDuplicate
	}
	s.requests[req.ID] = &approvalState{
		Request:   req,
		Nonce:     nonce,
		Challenge: challenge,
		Status:    RequestStatusPending,
	}
	origin := strings.TrimRight(s.cfg.RPOrigins[0], "/")
	s.audit(map[string]any{
		"event":        "approval_request_created",
		"request_id":   req.ID,
		"request_hash": req.RequestHash,
		"nonce":        nonce,
		"kind":         req.Kind,
		"agent":        req.Agent,
		"uuid":         req.UUID,
		"title":        req.Title,
		"origin":       req.Origin,
		"expires_at":   req.ExpiresAt,
	})
	response = CreateResponse{
		RequestID:   req.ID,
		RequestHash: req.RequestHash,
		Nonce:       nonce,
		ExpiresAt:   req.ExpiresAt,
		ApprovalURL: origin + "/approve/" + req.ID,
	}
	return response, nil
}

func (s *Service) handleCreateRequest(w http.ResponseWriter, r *http.Request) {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeAPIError(w, http.StatusUnsupportedMediaType, errors.New("application/json required"))
		return
	}
	var payload CreateRequest
	if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
		writeAPIError(w, http.StatusBadRequest, ErrRequestInvalid)
		return
	}
	response, err := s.createRequest(payload)
	if err != nil {
		switch {
		case errors.Is(err, ErrRequestDuplicate):
			writeAPIError(w, http.StatusConflict, ErrRequestDuplicate)
		default:
			writeAPIError(w, http.StatusBadRequest, err)
		}
		return
	}
	writeJSON(w, http.StatusAccepted, response)
}

func (s *Service) handleGetRequest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.requests[id]
	if !ok {
		writeAPIError(w, http.StatusNotFound, ErrRequestNotFound)
		return
	}
	writeJSON(w, http.StatusOK, s.statusLocked(st, s.now()))
}

func (s *Service) handleApproveOptions(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !s.rateAllow("approve-options", clientIP(r), s.cfg.ApproveLimit, s.cfg.ApproveRateWin) {
		s.audit(map[string]any{"event": "rate_limited", "kind": "approve", "request_id": id})
		writeAPIError(w, http.StatusTooManyRequests, ErrRateLimited)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.requests[id]
	if !ok {
		writeAPIError(w, http.StatusNotFound, ErrRequestNotFound)
		return
	}
	now := s.now()
	if statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now) != RequestStatusPending {
		status := statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now)
		if status == RequestStatusExpired {
			writeAPIError(w, http.StatusGone, ErrRequestExpired)
		} else {
			writeAPIError(w, http.StatusConflict, ErrRequestAlreadyDecided)
		}
		return
	}
	if s.cred == nil {
		writeAPIError(w, http.StatusConflict, ErrNoCredential)
		return
	}
	user := &approverUser{id: approverUserID[:], creds: []webauthn.Credential{s.cred.Credential}}
	assertion, session, err := s.wa.BeginLogin(
		user,
		webauthn.WithChallenge(st.Challenge),
		webauthn.WithAllowedCredentials([]protocol.CredentialDescriptor{s.cred.Credential.Descriptor()}),
		webauthn.WithUserVerification(protocol.VerificationRequired),
	)
	if err != nil {
		s.audit(map[string]any{"event": "approval_options", "result": "error", "request_id": id})
		writeAPIError(w, http.StatusInternalServerError, errors.New("passkey options unavailable"))
		return
	}
	st.Session = session
	writeJSON(w, http.StatusOK, map[string]any{"publicKey": assertion.Response})
}

func (s *Service) handleApproveAssertion(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, errors.New("invalid assertion body"))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.requests[id]
	if !ok {
		writeAPIError(w, http.StatusNotFound, ErrRequestNotFound)
		return
	}
	now := s.now()
	status := statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now)
	if status == RequestStatusApproved || status == RequestStatusDenied {
		s.audit(map[string]any{"event": "approval_assertion", "result": "already_decided", "request_id": id})
		writeAPIError(w, http.StatusConflict, ErrReplay)
		return
	}
	if status == RequestStatusExpired {
		s.audit(map[string]any{"event": "approval_assertion", "result": "expired", "request_id": id})
		writeAPIError(w, http.StatusGone, ErrRequestExpired)
		return
	}
	if s.cred == nil {
		writeAPIError(w, http.StatusConflict, ErrNoCredential)
		return
	}
	if st.Session == nil {
		writeAPIError(w, http.StatusBadRequest, ErrVerificationFailed)
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(body)
	if err != nil {
		s.audit(map[string]any{"event": "approval_assertion", "result": "parse_failed", "request_id": id})
		writeAPIError(w, http.StatusForbidden, ErrVerificationFailed)
		return
	}
	// Pin the exact credential id before doing signature verification.
	if !bytesEqual(parsed.RawID, s.cred.Credential.ID) {
		s.audit(map[string]any{"event": "approval_assertion", "result": "wrong_credential", "request_id": id})
		writeAPIError(w, http.StatusForbidden, ErrWrongCredential)
		return
	}
	user := &approverUser{id: approverUserID[:], creds: []webauthn.Credential{s.cred.Credential}}
	updatedCred, err := s.wa.ValidateLogin(user, *st.Session, parsed)
	if err != nil {
		s.audit(map[string]any{"event": "approval_assertion", "result": "verify_failed", "request_id": id})
		writeAPIError(w, http.StatusForbidden, ErrVerificationFailed)
		return
	}
	if updatedCred.Authenticator.CloneWarning {
		s.audit(map[string]any{"event": "approval_assertion", "result": "sign_count_regression", "request_id": id})
		writeAPIError(w, http.StatusForbidden, ErrSignCountRegression)
		return
	}
	// Persist the updated sign count/flags before marking the request approved.
	nextStored := *s.cred
	nextStored.Credential = *updatedCred
	if err := saveStoredCredential(s.cfg.CredentialPath, &nextStored); err != nil {
		s.audit(map[string]any{"event": "approval_assertion", "result": "store_error", "request_id": id})
		writeAPIError(w, http.StatusInternalServerError, errors.New("could not update credential"))
		return
	}
	s.cred = &nextStored
	st.Status = RequestStatusApproved
	st.DecidedAt = now.Unix()
	st.CredentialID = append([]byte(nil), updatedCred.ID...)
	s.audit(map[string]any{
		"event":         "approval_assertion",
		"result":        "approved",
		"request_id":    id,
		"request_hash":  st.Request.RequestHash,
		"agent":         st.Request.Agent,
		"uuid":          st.Request.UUID,
		"origin":        st.Request.Origin,
		"credential_id": base64.RawURLEncoding.EncodeToString(updatedCred.ID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": RequestStatusApproved})
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := range a {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

func (s *Service) handleApproveDeny(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var discard struct{}
	if err := json.NewDecoder(r.Body).Decode(&discard); err != nil && !errors.Is(err, io.EOF) {
		writeAPIError(w, http.StatusBadRequest, errors.New("invalid request body"))
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.requests[id]
	if !ok {
		writeAPIError(w, http.StatusNotFound, ErrRequestNotFound)
		return
	}
	now := s.now()
	status := statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now)
	if status == RequestStatusApproved || status == RequestStatusDenied {
		writeAPIError(w, http.StatusConflict, ErrRequestAlreadyDecided)
		return
	}
	if status == RequestStatusExpired {
		writeAPIError(w, http.StatusGone, ErrRequestExpired)
		return
	}
	st.Status = RequestStatusDenied
	st.DecidedAt = now.Unix()
	s.audit(map[string]any{
		"event":        "approval_denied",
		"request_id":   id,
		"request_hash": st.Request.RequestHash,
		"agent":        st.Request.Agent,
		"uuid":         st.Request.UUID,
		"origin":       st.Request.Origin,
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": RequestStatusDenied})
}

// HandleApprovePageData binds the approval page to metadata without exposing
// any secret or assertion. Kept simple so html/template escapes every field.
func (s *Service) handleApprovePage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.mu.Lock()
	st, ok := s.requests[id]
	if !ok {
		s.mu.Unlock()
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_ = s.templates.ExecuteTemplate(w, "layout", map[string]any{
			"Page": "approve", "Title": "Request not found",
			"Body": template.HTML(`<main class="card"><h1>Request not found</h1><p>This approval request is unknown or has expired.</p></main>`),
		})
		return
	}
	data := buildApprovePageData(st, s.now(), s.cred != nil)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templates.ExecuteTemplate(w, "layout", data); err != nil {
		http.Error(w, "page error", http.StatusInternalServerError)
	}
}
