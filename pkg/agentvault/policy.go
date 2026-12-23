package agentvault

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"
)

const DefaultTimeoutSeconds = 120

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
)

// PolicyItem is one explicit opt-in grant for a single item field.
type PolicyItem struct {
	UUID              string   `json:"uuid"`
	Title             string   `json:"title"`
	Field             string   `json:"field"`
	Env               string   `json:"env"`
	AllowedCommands   []string `json:"allowed_commands"`
	MaxTimeoutSeconds int      `json:"max_timeout_seconds,omitempty"`
}

// ItemSummary is the only metadata exposed to an agent.
type ItemSummary struct {
	UUID  string `json:"uuid"`
	Title string `json:"title"`
	Field string `json:"field"`
	Env   string `json:"env"`
}

type compiledItem struct {
	item     PolicyItem
	patterns []*regexp.Regexp
	timeout  time.Duration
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

// NewPolicy validates and compiles an opt-in policy.
func NewPolicy(items []PolicyItem) (*Policy, error) {
	p := &Policy{items: make(map[string]compiledItem, len(items))}
	for _, item := range items {
		if item.UUID == "" {
			return nil, errors.New("policy item uuid is required")
		}
		if strings.TrimSpace(item.Title) == "" {
			return nil, fmt.Errorf("policy item %q: title is required", item.UUID)
		}
		item.Title = strings.TrimSpace(item.Title)
		if _, exists := p.items[item.UUID]; exists {
			return nil, fmt.Errorf("duplicate policy item %q", item.UUID)
		}
		if item.Field == "" {
			return nil, fmt.Errorf("policy item %q: field is required", item.UUID)
		}
		if err := validateEnvName(item.Env); err != nil {
			return nil, fmt.Errorf("policy item %q: %w", item.UUID, err)
		}
		if len(item.AllowedCommands) == 0 {
			return nil, fmt.Errorf("policy item %q: allowed commands are required", item.UUID)
		}
		if item.MaxTimeoutSeconds < 0 {
			return nil, fmt.Errorf("policy item %q: negative timeout", item.UUID)
		}
		patterns := make([]*regexp.Regexp, 0, len(item.AllowedCommands))
		for _, pattern := range item.AllowedCommands {
			re, err := regexp.Compile("^(?:" + pattern + ")$")
			if err != nil {
				return nil, fmt.Errorf("policy item %q: invalid command pattern %q: %w", item.UUID, pattern, err)
			}
			patterns = append(patterns, re)
		}
		timeoutSeconds := item.MaxTimeoutSeconds
		if timeoutSeconds == 0 {
			timeoutSeconds = DefaultTimeoutSeconds
		}
		item.AllowedCommands = append([]string(nil), item.AllowedCommands...)
		p.items[item.UUID] = compiledItem{
			item:     item,
			patterns: patterns,
			timeout:  time.Duration(timeoutSeconds) * time.Second,
		}
		p.order = append(p.order, item.UUID)
	}
	return p, nil
}

// List returns metadata for opted-in items only. It never returns values.
func (p *Policy) List() []ItemSummary {
	out := make([]ItemSummary, 0, len(p.order))
	for _, uuid := range p.order {
		item := p.items[uuid].item
		out = append(out, ItemSummary{
			UUID:  item.UUID,
			Title: item.Title,
			Field: item.Field,
			Env:   item.Env,
		})
	}
	return out
}

func (p *Policy) lookup(uuid string) (compiledItem, bool) {
	item, ok := p.items[uuid]
	return item, ok
}

func (c compiledItem) commandAllowed(program string) bool {
	if program == "" {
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

// LoadPolicyFile reads an opt-in policy JSON file of the form
// {"items":[{"uuid":"...","title":"...","field":"...","env":"...",
// "allowed_commands":["python3"]}]}.
func LoadPolicyFile(path string) ([]PolicyItem, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Items []PolicyItem `json:"items"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse policy file: %w", err)
	}
	if len(doc.Items) == 0 {
		return nil, errors.New("policy file has no items")
	}
	return doc.Items, nil
}
