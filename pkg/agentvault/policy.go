package agentvault

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const DefaultTimeoutSeconds = 120
const DefaultMaxWebsiteLoginRequestsPerHour = 10

const (
	// PolicyKindAPIKey is the canonical command/API-key kind (Airlabs path):
	// one opted-in item field injected as a named env var into one allowlisted
	// command after approval. PolicyKindCommandSecret is the legacy alias.
	PolicyKindAPIKey        = "api_key"
	PolicyKindCommandSecret = "command_secret"
	PolicyKindWebsiteLogin  = "website_login"
)

var (
	ErrNotOptedIn                = errors.New("item is not opted in")
	ErrAgentRequired             = errors.New("agent identity required")
	ErrReasonRequired            = errors.New("reason required")
	ErrCwdUnavailable            = errors.New("working directory unavailable")
	ErrCommandNotAllowed         = errors.New("command not allowed for this item")
	ErrInvalidTimeout            = errors.New("invalid timeout")
	ErrApprovalRequestIncomplete = errors.New("approval request incomplete")
	ErrApprovalDenied            = errors.New("user denied approval")
	ErrApprovalUnavailable       = errors.New("approval unavailable")
	ErrCommandTimeout            = errors.New("command timed out")
	ErrInvalidPolicy             = errors.New("invalid policy item")
	ErrWrongPolicyKind           = errors.New("policy item kind cannot be used on this path")
	ErrMacOnly                   = errors.New("website-login items are Mac-only")
	ErrOriginNotAllowed          = errors.New("website origin not allowed for this item")
	ErrWebsiteLoginRateLimited   = errors.New("website-login rate limit exceeded")
	ErrInjectorUnavailable       = errors.New("website-login injector unavailable")
	ErrInjectionFailed           = errors.New("website-login injection failed")
	ErrBiometricRequired         = errors.New("biometric approval required")
	ErrMasterOrFullVaultDenied   = errors.New("master password or full vault cannot be exported")
)

// PolicyItem is one explicit opt-in grant. Command-secret items (the default
// kind) allow one item field to be injected into an allowlisted command.
// website_login items are Mac-only and allow only filling username/password
// into an approved browser origin after a single Touch ID approval.
type PolicyItem struct {
	UUID              string   `json:"uuid"`
	Title             string   `json:"title"`
	Field             string   `json:"field,omitempty"`
	Env               string   `json:"env,omitempty"`
	AllowedCommands   []string `json:"allowed_commands,omitempty"`
	MaxTimeoutSeconds int      `json:"max_timeout_seconds,omitempty"`

	Kind string `json:"kind,omitempty"`
	// Website-login policy fields. Command execution is always false;
	// sync_allowed defaults false and may be true only when mac_off_allowed=true
	// and command_execution_allowed is explicitly false (Raycast's second
	// checkbox after Mac access).
	MacOnly                 bool     `json:"mac_only,omitempty"`
	MacAllowed              *bool    `json:"mac_allowed,omitempty"`
	MacOffAllowed           bool     `json:"mac_off_allowed,omitempty"`
	CommandExecutionAllowed *bool    `json:"command_execution_allowed,omitempty"`
	SyncAllowed             *bool    `json:"sync_allowed,omitempty"`
	Origin                  string   `json:"origin,omitempty"`
	AllowedOrigins          []string `json:"allowed_origins,omitempty"`
	UsernameField           string   `json:"username_field,omitempty"`
	PasswordField           string   `json:"password_field,omitempty"`
	MaxRequestsPerHour      int      `json:"max_requests_per_hour,omitempty"`
	// RemoteVaultRevoked is written by Raycast when Remote Vault is unticked
	// for an item retained for Mac use. It never grants Mac use by itself;
	// it forces sync_allowed off (revocation is the Remote Vault off-switch).
	RemoteVaultRevoked bool `json:"remote_vault_revoked,omitempty"`
}

// ItemSummary is the only metadata exposed to an agent.
type ItemSummary struct {
	UUID           string   `json:"uuid"`
	Title          string   `json:"title"`
	Field          string   `json:"field"`
	Env            string   `json:"env"`
	Kind           string   `json:"kind,omitempty"`
	AllowedOrigins []string `json:"allowed_origins,omitempty"`
	UsernameField  string   `json:"username_field,omitempty"`
	SyncAllowed    bool     `json:"sync_allowed,omitempty"`
}

type compiledItem struct {
	item             PolicyItem
	kind             string
	patterns         []*regexp.Regexp
	timeout          time.Duration
	allowedOrigins   map[string]bool
	usernameField    string
	passwordField    string
	maxRequestsPerHr int
	syncAllowed      bool
}

// Policy is an immutable, default-deny opt-in policy.
type Policy struct {
	items map[string]compiledItem
	order []string
}

var envNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func isProtectedEnvName(name string) bool {
	upper := strings.ToUpper(strings.TrimSpace(name))
	return upper == "MASTERPW" || strings.HasPrefix(upper, "ENP_PIN")
}

func validateEnvName(name string) error {
	if !envNamePattern.MatchString(name) || isProtectedEnvName(name) {
		return fmt.Errorf("%w: %q", ErrInvalidEnv, name)
	}
	return nil
}

var ErrInvalidEnv = errors.New("invalid environment variable name")

// NormalizeOrigin validates an exact scheme://host[:port] origin. No path,
// query, fragment, userinfo or wildcard is accepted. HTTPS is required except
// for explicit loopback HTTP origins used by local dummy test pages.
func NormalizeOrigin(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.Contains(raw, "*") {
		return "", fmt.Errorf("%w: origin %q", ErrInvalidPolicy, raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("%w: origin %q", ErrInvalidPolicy, raw)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return "", fmt.Errorf("%w: origin %q must use https", ErrInvalidPolicy, raw)
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.RawFragment != "" {
		return "", fmt.Errorf("%w: origin %q must not contain a path/query/fragment", ErrInvalidPolicy, raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" || strings.Contains(host, "*") || strings.ContainsAny(host, "/\\@") {
		return "", fmt.Errorf("%w: origin %q has invalid host", ErrInvalidPolicy, raw)
	}
	port := u.Port()
	if scheme == "http" {
		if !isLoopbackHost(host) {
			return "", fmt.Errorf("%w: origin %q uses http on a non-loopback host", ErrInvalidPolicy, raw)
		}
		if port == "80" {
			port = ""
		}
	} else if port == "443" {
		port = ""
	}
	if port != "" {
		for _, r := range port {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("%w: origin %q has invalid port", ErrInvalidPolicy, raw)
			}
		}
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return "", fmt.Errorf("%w: origin %q has invalid port", ErrInvalidPolicy, raw)
		}
	}
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}
	return scheme + "://" + hostPort, nil
}

func isLoopbackHost(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// NewPolicy validates and compiles an opt-in policy.
func NewPolicy(items []PolicyItem) (*Policy, error) {
	p := &Policy{items: make(map[string]compiledItem, len(items))}
	for _, item := range items {
		if item.UUID == "" {
			return nil, fmt.Errorf("%w: uuid is required", ErrInvalidPolicy)
		}
		if strings.TrimSpace(item.Title) == "" {
			return nil, fmt.Errorf("%w: policy item %q title is required", ErrInvalidPolicy, item.UUID)
		}
		item.Title = strings.TrimSpace(item.Title)
		if _, exists := p.items[item.UUID]; exists {
			return nil, fmt.Errorf("%w: duplicate policy item %q", ErrInvalidPolicy, item.UUID)
		}
		kind := strings.TrimSpace(item.Kind)
		if kind == "" || kind == PolicyKindCommandSecret {
			kind = PolicyKindAPIKey
		}
		switch kind {
		case PolicyKindAPIKey:
			compiled, err := compileCommandPolicyItem(item)
			if err != nil {
				return nil, err
			}
			p.items[item.UUID] = compiled
		case PolicyKindWebsiteLogin:
			compiled, err := compileWebsiteLoginPolicyItem(item)
			if err != nil {
				return nil, err
			}
			p.items[item.UUID] = compiled
		default:
			return nil, fmt.Errorf("%w: policy item %q has unknown kind %q", ErrInvalidPolicy, item.UUID, kind)
		}
		p.order = append(p.order, item.UUID)
	}
	return p, nil
}

func compileCommandPolicyItem(item PolicyItem) (compiledItem, error) {
	if item.MacOnly || item.Origin != "" || len(item.AllowedOrigins) > 0 || item.UsernameField != "" || item.PasswordField != "" {
		return compiledItem{}, fmt.Errorf("%w: policy item %q sets website-login fields on an api_key item", ErrInvalidPolicy, item.UUID)
	}
	if item.Field == "" {
		return compiledItem{}, fmt.Errorf("%w: policy item %q field is required", ErrInvalidPolicy, item.UUID)
	}
	if err := validateEnvName(item.Env); err != nil {
		return compiledItem{}, fmt.Errorf("%w: policy item %q: %v", ErrInvalidPolicy, item.UUID, err)
	}
	if len(item.AllowedCommands) == 0 {
		return compiledItem{}, fmt.Errorf("%w: policy item %q allowed commands are required", ErrInvalidPolicy, item.UUID)
	}
	if item.MaxTimeoutSeconds < 0 {
		return compiledItem{}, fmt.Errorf("%w: policy item %q has negative timeout", ErrInvalidPolicy, item.UUID)
	}
	patterns := make([]*regexp.Regexp, 0, len(item.AllowedCommands))
	for _, pattern := range item.AllowedCommands {
		re, err := regexp.Compile("^(?:" + pattern + ")$")
		if err != nil {
			return compiledItem{}, fmt.Errorf("%w: policy item %q invalid command pattern %q: %v", ErrInvalidPolicy, item.UUID, pattern, err)
		}
		patterns = append(patterns, re)
	}
	timeoutSeconds := item.MaxTimeoutSeconds
	if timeoutSeconds == 0 {
		timeoutSeconds = DefaultTimeoutSeconds
	}
	item.Kind = PolicyKindAPIKey
	item.AllowedCommands = append([]string(nil), item.AllowedCommands...)
	return compiledItem{
		item:     item,
		kind:     PolicyKindAPIKey,
		patterns: patterns,
		timeout:  time.Duration(timeoutSeconds) * time.Second,
	}, nil
}

func compileWebsiteLoginPolicyItem(item PolicyItem) (compiledItem, error) {
	if !item.MacOnly {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login requires mac_only=true", ErrInvalidPolicy, item.UUID)
	}
	if item.CommandExecutionAllowed != nil && *item.CommandExecutionAllowed {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login requires command_execution_allowed=false", ErrInvalidPolicy, item.UUID)
	}
	if item.MacAllowed != nil && !*item.MacAllowed {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login has mac_allowed=false", ErrInvalidPolicy, item.UUID)
	}
	// sync_allowed defaults to false; Rochak decides per item whether this
	// website-login item may be included in a Mac-off sync bundle. Enabling it
	// requires both mac_off_allowed=true and explicit command_execution_allowed
	// = false; anything else fails closed.
	syncAllowed := item.SyncAllowed != nil && *item.SyncAllowed
	if item.RemoteVaultRevoked {
		// Raycast untick of Remote Vault: revoked always means sync off,
		// even if a stale sync_allowed/mac_off_allowed pair remains.
		syncAllowed = false
		item.SyncAllowed = &syncAllowed
		item.MacOffAllowed = false
	}
	if syncAllowed {
		if !item.MacOffAllowed {
			return compiledItem{}, fmt.Errorf("%w: policy item %q website_login sync_allowed=true requires mac_off_allowed=true", ErrInvalidPolicy, item.UUID)
		}
		if item.CommandExecutionAllowed == nil || *item.CommandExecutionAllowed {
			return compiledItem{}, fmt.Errorf("%w: policy item %q website_login sync_allowed=true requires explicit command_execution_allowed=false", ErrInvalidPolicy, item.UUID)
		}
	}
	if len(item.AllowedCommands) > 0 || strings.TrimSpace(item.Env) != "" {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login cannot set env/allowed_commands", ErrInvalidPolicy, item.UUID)
	}
	usernameField := strings.TrimSpace(item.UsernameField)
	passwordField := strings.TrimSpace(item.PasswordField)
	if usernameField == "" || passwordField == "" {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login requires username_field and password_field", ErrInvalidPolicy, item.UUID)
	}
	if usernameField == passwordField || isProtectedEnvName(usernameField) || isProtectedEnvName(passwordField) {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login fields are invalid", ErrInvalidPolicy, item.UUID)
	}
	if item.Field != "" && item.Field != passwordField {
		return compiledItem{}, fmt.Errorf("%w: policy item %q field must be empty or match password_field", ErrInvalidPolicy, item.UUID)
	}
	rawOrigins := make([]string, 0, len(item.AllowedOrigins)+1)
	if strings.TrimSpace(item.Origin) != "" {
		rawOrigins = append(rawOrigins, item.Origin)
	}
	rawOrigins = append(rawOrigins, item.AllowedOrigins...)
	if len(rawOrigins) == 0 {
		return compiledItem{}, fmt.Errorf("%w: policy item %q website_login requires origin or allowed_origins", ErrInvalidPolicy, item.UUID)
	}
	origins := make(map[string]bool, len(rawOrigins))
	normalized := make([]string, 0, len(rawOrigins))
	for _, raw := range rawOrigins {
		origin, err := NormalizeOrigin(raw)
		if err != nil {
			return compiledItem{}, fmt.Errorf("%w: policy item %q: %v", ErrInvalidPolicy, item.UUID, err)
		}
		if origins[origin] {
			continue
		}
		origins[origin] = true
		normalized = append(normalized, origin)
	}
	maxPerHour := item.MaxRequestsPerHour
	if maxPerHour < 0 {
		return compiledItem{}, fmt.Errorf("%w: policy item %q has negative max_requests_per_hour", ErrInvalidPolicy, item.UUID)
	}
	if maxPerHour == 0 {
		maxPerHour = DefaultMaxWebsiteLoginRequestsPerHour
	}
	item.Kind = PolicyKindWebsiteLogin
	item.Field = passwordField
	item.Env = ""
	item.AllowedCommands = nil
	item.AllowedOrigins = normalized
	if strings.TrimSpace(item.Origin) == "" && len(normalized) > 0 {
		item.Origin = normalized[0]
	}
	item.UsernameField = usernameField
	item.PasswordField = passwordField
	item.MaxRequestsPerHour = maxPerHour
	if item.SyncAllowed == nil {
		syncAllowed = false
	}
	item.SyncAllowed = &syncAllowed
	return compiledItem{
		item:             item,
		kind:             PolicyKindWebsiteLogin,
		allowedOrigins:   origins,
		usernameField:    usernameField,
		passwordField:    passwordField,
		maxRequestsPerHr: maxPerHour,
		syncAllowed:      syncAllowed,
	}, nil
}

// List returns metadata for opted-in items only. It never returns values.
func (p *Policy) List() []ItemSummary {
	out := make([]ItemSummary, 0, len(p.order))
	for _, uuid := range p.order {
		compiled := p.items[uuid]
		item := compiled.item
		summary := ItemSummary{
			UUID:  item.UUID,
			Title: item.Title,
			Field: item.Field,
			Env:   item.Env,
			Kind:  compiled.kind,
		}
		if compiled.kind == PolicyKindWebsiteLogin {
			summary.AllowedOrigins = append([]string(nil), item.AllowedOrigins...)
			summary.UsernameField = compiled.usernameField
			summary.SyncAllowed = compiled.syncAllowed
		}
		out = append(out, summary)
	}
	return out
}

func (p *Policy) lookup(uuid string) (compiledItem, bool) {
	item, ok := p.items[uuid]
	return item, ok
}

func (c compiledItem) commandAllowed(program string) bool {
	if c.kind != PolicyKindAPIKey || program == "" {
		return false
	}
	for _, re := range c.patterns {
		if re.MatchString(program) {
			return true
		}
	}
	return false
}

// DefaultDummyPolicy returns a single fake item for the dummy MCP shim.
func DefaultDummyPolicy() []PolicyItem {
	return []PolicyItem{
		{
			UUID:            "dummy-uuid",
			Title:           "Dummy API",
			Field:           "password",
			Env:             "DUMMY_API_KEY",
			AllowedCommands: []string{"/bin/sh", "python3"},
		},
	}
}

// DefaultDummyWebsiteLoginPolicy returns a dummy-only website-login policy for
// local tests. It is never part of the default broker policy.
func DefaultDummyWebsiteLoginPolicy() []PolicyItem {
	return []PolicyItem{
		{
			UUID:               "dummy-login-uuid",
			Title:              "Dummy Website Login",
			Kind:               PolicyKindWebsiteLogin,
			MacOnly:            true,
			AllowedOrigins:     []string{"http://127.0.0.1:8080"},
			UsernameField:      "username",
			PasswordField:      "password",
			MaxRequestsPerHour: 10,
		},
	}
}

// LoadPolicyFile reads an opt-in policy JSON file of the form
// {"items":[{"uuid":"...","title":"...","field":"...","env":"...",
// "allowed_commands":["python3"]}]}. website_login items use kind, mac_only,
// allowed_origins, username_field and password_field instead.
func LoadPolicyFile(path string) ([]PolicyItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicyBytes(data, false)
}

// LoadPolicyFileAllowEmpty is LoadPolicyFile for the live-reload broker path:
// unticking every item in Raycast leaves {"items":[]} (plus any revocation
// tombstones), which must list as empty rather than fail.
func LoadPolicyFileAllowEmpty(path string) ([]PolicyItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParsePolicyBytes(data, true)
}

// ParsePolicyBytes parses policy file bytes. Extra top-level Raycast fields
// (version, revoked_remote_vault_items, ...) and per-item metadata
// (risk_class, max_expiry_seconds, ...) are ignored by the typed struct.
func ParsePolicyBytes(data []byte, allowEmpty bool) ([]PolicyItem, error) {
	var doc struct {
		Items []PolicyItem `json:"items"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse policy file: %w", err)
	}
	if len(doc.Items) == 0 && !allowEmpty {
		return nil, errors.New("policy file has no items")
	}
	if doc.Items == nil {
		doc.Items = []PolicyItem{}
	}
	return doc.Items, nil
}
