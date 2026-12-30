package passkey

import (
	"bytes"
	_ "embed"
	"html/template"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault/phone"
)

//go:embed web/app.js
var appJS string

//go:embed web/style.css
var styleCSS string

type rateLimiter struct {
	mu   sync.Mutex
	now  func() time.Time
	hits map[string][]time.Time
}

func newRateLimiter(now func() time.Time) *rateLimiter {
	if now == nil {
		now = time.Now
	}
	return &rateLimiter{now: now, hits: make(map[string][]time.Time)}
}

func (l *rateLimiter) allow(key string, limit int, window time.Duration) bool {
	if limit <= 0 || window <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cutoff := now.Add(-window)
	entries := l.hits[key]
	kept := entries[:0]
	for _, t := range entries {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= limit {
		l.hits[key] = kept
		return false
	}
	kept = append(kept, now)
	l.hits[key] = kept
	if len(l.hits) > 4096 {
		for k, v := range l.hits {
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(l.hits, k)
			}
		}
	}
	return true
}

func parseTemplates() (*template.Template, error) {
	const base = `{{define "layout"}}<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="robots" content="noindex,nofollow,noarchive">
<title>{{.Title}}</title>
<link rel="stylesheet" href="/static/style.css">
<script src="/static/app.js" defer></script>
</head>
<body data-page="{{.Page}}">
{{.Body}}
</body>
</html>{{end}}
{{define "approve"}}<main class="card approve" data-request-id="{{.ID}}" data-status="{{.Status}}" data-expires-at="{{.ExpiresAt}}">
  <p class="eyebrow">Enpass agent approval</p>
  <h1>{{.Request.Title}}</h1>
  <p class="status-line" id="status-line">Status: <strong id="status-text">{{.Status}}</strong>{{if eq .Status "pending"}} · expires in <strong id="countdown">--</strong>{{end}}</p>
  {{if eq .Status "approved"}}
    <p class="notice ok">Approved. You can close this page.</p>
  {{else if eq .Status "denied"}}
    <p class="notice deny">Denied. The runner will not continue.</p>
  {{else if eq .Status "expired"}}
    <p class="notice deny">This approval request has expired. No action was taken.</p>
  {{end}}

  <section class="meta">
    <div class="row"><span class="label">Item</span><span class="value" id="item-title">{{.Request.Title}}</span></div>
    {{if eq .Request.Kind "website_login"}}
    <div class="row"><span class="label">Origin</span><span class="value mono" id="origin">{{.Request.Origin}}</span></div>
    <div class="row"><span class="label">Action</span><span class="value" id="action">{{.Request.Action}}</span></div>
    <div class="row"><span class="label">Fields</span><span class="value mono">{{if .Request.FillField}}{{.Request.FillField}}{{if .Request.TargetField}} → page field {{.Request.TargetField}}{{end}}{{else}}{{.Request.UsernameField}} + {{.Request.PasswordField}}{{end}}</span></div>
    {{if .Request.Submit}}
    <p class="notice" id="login-submit-notice">Approving will log in for you: it fills the login and submits the login form on the approved site.</p>
    {{else}}
    <p class="notice" id="login-fill-notice">Approving only fills the login fields; it does not submit the login form.</p>
    {{end}}
    {{else}}
    <div class="row"><span class="label">Kind</span><span class="value" id="kind">API key command (api_key)</span></div>
    <div class="row"><span class="label">Item ID</span><span class="value mono">{{.Request.UUID}}</span></div>
    <div class="row"><span class="label">Field</span><span class="value mono">{{.Request.Field}} → {{.Request.Env}}</span></div>
    <div class="row"><span class="label">Command</span><span class="value mono break">{{.ArgvDisplay}}</span></div>
    {{if .Request.Cwd}}<div class="row"><span class="label">Directory</span><span class="value mono">{{.Request.Cwd}}</span></div>{{end}}
    <p class="notice">Approving runs this exact allowlisted command with the API key injected as the named environment variable. Output is masked. This is not a website login.</p>
    {{end}}
    <div class="row"><span class="label">Agent</span><span class="value" id="agent">{{.Request.Agent}}</span></div>
    <div class="row"><span class="label">Reason</span><span class="value" id="reason">{{.Request.Reason}}</span></div>
    <div class="row"><span class="label">Expires</span><span class="value mono" id="expires-at">{{.ExpiresText}}</span></div>
    <div class="row"><span class="label">Request hash</span><span class="value mono break" id="request-hash">{{.Request.RequestHash}}</span></div>
    <div class="row"><span class="label">Nonce</span><span class="value mono break" id="nonce">{{.Nonce}}</span></div>
  </section>

  {{if and (eq .Status "pending") .Registered}}
  <div class="actions">
    <button type="button" id="approve-btn" class="primary">Approve with Face ID</button>
    <button type="button" id="deny-btn" class="secondary">Deny</button>
  </div>
  <p class="muted">Approve signs a WebAuthn assertion bound to this request hash, nonce and expiry using your registered passkey. Deny records a denial without biometrics.</p>
  {{else if and (eq .Status "pending") (not .Registered)}}
  <p class="notice deny">No passkey is registered yet. Ask the operator for the one-time registration link first.</p>
  {{end}}
  <p id="message" class="message" role="status"></p>
</main>{{end}}`
	return template.New("page").Parse(base)
}

type approveView struct {
	Page        string
	Title       string
	Body        template.HTML
	ID          string
	Status      string
	Registered  bool
	Request     phone.ApprovalRequest
	ArgvDisplay string
	ExpiresAt   int64
	ExpiresText string
	Nonce       string
}

func buildApprovePageData(st *approvalState, now time.Time, registered bool) map[string]any {
	status := statusOf(st.Status, st.DecidedAt, st.Request.ExpiresAt, now)
	view := approveView{
		ID:          st.Request.ID,
		Status:      status,
		Registered:  registered,
		Request:     st.Request,
		ArgvDisplay: strings.Join(st.Request.Argv, " "),
		ExpiresAt:   st.Request.ExpiresAt,
		ExpiresText: time.Unix(st.Request.ExpiresAt, 0).UTC().Format(time.RFC3339),
		Nonce:       st.Nonce,
	}
	// Render the approval body through html/template so every metadata field
	// is escaped, then embed that trusted rendered HTML in the page layout.
	var body bytes.Buffer
	tmpl, _ := parseTemplates()
	if err := tmpl.ExecuteTemplate(&body, "approve", view); err != nil {
		body.Reset()
	}
	return map[string]any{
		"Page":  "approve",
		"Title": st.Request.Title + " — Enpass Agent Approve",
		"Body":  template.HTML(body.String()),
	}
}

func (s *Service) handleAppJS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(appJS))
}

func (s *Service) handleStyleCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(styleCSS))
}
