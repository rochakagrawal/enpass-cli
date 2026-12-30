package agentvault_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	. "github.com/hazcod/enpass-cli/pkg/agentvault"
	"github.com/hazcod/enpass-cli/pkg/agentvault/weblogin"
)

func newWebsiteLoginTestVault(t *testing.T, approver Approver, platform string) (*AgentVault, *DummyVault, string) {
	t.Helper()
	vault, err := NewDummyVault([]DummyEntry{
		{UUID: "dummy-login-uuid", Field: "username", Value: "dummy-user@example.test"},
		{UUID: "dummy-login-uuid", Field: "password", Value: "dummy-C0leman-p@ss/value +x"},
	})
	if err != nil {
		t.Fatal(err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	av, err := NewAgentVaultForPlatform(DefaultDummyWebsiteLoginPolicy(), vault, approver, NewAuditor(auditPath), platform)
	if err != nil {
		t.Fatal(err)
	}
	return av, vault, auditPath
}

func TestWebsiteLoginPolicyValidation(t *testing.T) {
	base := PolicyItem{
		UUID:           "login-1",
		Title:          "Example website login",
		Kind:           PolicyKindWebsiteLogin,
		MacOnly:        true,
		AllowedOrigins: []string{"https://example.com"},
		UsernameField:  "username",
		PasswordField:  "password",
	}
	if _, err := NewPolicy([]PolicyItem{base}); err != nil {
		t.Fatalf("valid website login policy rejected: %v", err)
	}
	badCases := []struct {
		name string
		mod  func(*PolicyItem)
	}{
		{"not mac only", func(p *PolicyItem) { p.MacOnly = false }},
		{"command allowed", func(p *PolicyItem) { v := true; p.CommandExecutionAllowed = &v }},
		{"command config", func(p *PolicyItem) { p.AllowedCommands = []string{"python3"} }},
		{"env config", func(p *PolicyItem) { p.Env = "DUMMY_KEY" }},
		{"no origins", func(p *PolicyItem) { p.AllowedOrigins = nil }},
		{"wildcard origin", func(p *PolicyItem) { p.AllowedOrigins = []string{"https://*.example.com"} }},
		{"origin path", func(p *PolicyItem) { p.AllowedOrigins = []string{"https://example.com/login"} }},
		{"plain http public", func(p *PolicyItem) { p.AllowedOrigins = []string{"http://example.com"} }},
		{"invalid origin scheme", func(p *PolicyItem) { p.AllowedOrigins = []string{"ftp://example.com"} }},
		{"missing username field", func(p *PolicyItem) { p.UsernameField = "" }},
		{"same fields", func(p *PolicyItem) { p.PasswordField = p.UsernameField }},
		{"protected field", func(p *PolicyItem) { p.PasswordField = "MASTERPW" }},
		{"mismatched field", func(p *PolicyItem) { p.Field = "other" }},
		{"unknown kind", func(p *PolicyItem) { p.Kind = "login" }},
		{"negative rate", func(p *PolicyItem) { p.MaxRequestsPerHour = -1 }},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			item := base
			item.AllowedOrigins = append([]string(nil), base.AllowedOrigins...)
			tc.mod(&item)
			if _, err := NewPolicy([]PolicyItem{item}); !errors.Is(err, ErrInvalidPolicy) {
				t.Fatalf("err = %v, want ErrInvalidPolicy", err)
			}
		})
	}
	// sync_allowed defaults false and can be enabled per item only with
	// mac_off_allowed=true and explicit command_execution_allowed=false;
	// duplicate origin+allowed_origins (as written by Raycast) is accepted
	// and deduped.
	syncTrue := true
	cmdFalse := false
	macTrue := true
	withSync := base
	withSync.Origin = "https://example.com/"
	withSync.AllowedOrigins = []string{"https://example.com", "https://EXAMPLE.com:443/"}
	withSync.SyncAllowed = &syncTrue
	withSync.MacOffAllowed = true
	withSync.CommandExecutionAllowed = &cmdFalse
	withSync.MacAllowed = &macTrue
	policy, err := NewPolicy([]PolicyItem{withSync})
	if err != nil {
		t.Fatalf("website login with valid sync_allowed/origin rejected: %v", err)
	}
	list := policy.List()
	if len(list) != 1 || !list[0].SyncAllowed || len(list[0].AllowedOrigins) != 1 || list[0].AllowedOrigins[0] != "https://example.com" {
		t.Fatalf("unexpected website-login summary: %+v", list)
	}
	// Fail closed when enabling sync without the required flags.
	for name, mod := range map[string]func(*PolicyItem){
		"sync without mac_off_allowed":                    func(p *PolicyItem) { p.MacOffAllowed = false },
		"sync without explicit command_execution_allowed": func(p *PolicyItem) { p.CommandExecutionAllowed = nil },
		"sync with command_execution_allowed=true":        func(p *PolicyItem) { t := true; p.CommandExecutionAllowed = &t },
		"sync with mac_allowed=false":                     func(p *PolicyItem) { f := false; p.MacAllowed = &f },
	} {
		bad := withSync
		mod(&bad)
		if _, err := NewPolicy([]PolicyItem{bad}); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("%s: err=%v, want ErrInvalidPolicy", name, err)
		}
	}
	// Full Raycast/Coleman-shaped policy JSON loads with sync enabled.
	policyJSON := `{"items":[{"uuid":"bd9f6176-7648-4023-880c-2409cc8ed416","title":"Coleman Research","kind":"website_login","origin":"https://experts.coleman.colemanerm.com","allowed_origins":["https://experts.coleman.colemanerm.com"],"mac_only":true,"mac_allowed":true,"mac_off_allowed":true,"command_execution_allowed":false,"sync_allowed":true,"risk_class":"low_risk","field":"password","username_field":"username","password_field":"password","max_requests_per_hour":10,"max_expiry_seconds":3600}]}`
	path := filepath.Join(t.TempDir(), "agent-policy.json")
	if err := os.WriteFile(path, []byte(policyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	loadedItems, err := LoadPolicyFile(path)
	if err != nil {
		t.Fatalf("LoadPolicyFile: %v", err)
	}
	loadedPolicy, err := NewPolicy(loadedItems)
	if err != nil {
		t.Fatalf("Coleman-shaped policy rejected: %v", err)
	}
	if got := loadedPolicy.List(); len(got) != 1 || !got[0].SyncAllowed || got[0].UUID != "bd9f6176-7648-4023-880c-2409cc8ed416" {
		t.Fatalf("unexpected loaded Coleman policy summary: %+v", got)
	}
	defaultPolicy, err := NewPolicy([]PolicyItem{base})
	if err != nil {
		t.Fatal(err)
	}
	if defaultPolicy.List()[0].SyncAllowed {
		t.Fatal("website_login sync_allowed defaulted true, want false")
	}
	originOnly := base
	originOnly.AllowedOrigins = nil
	originOnly.Origin = "https://example.com"
	if _, err := NewPolicy([]PolicyItem{originOnly}); err != nil {
		t.Fatalf("origin-only website_login rejected: %v", err)
	}
	// Loopback HTTP is allowed only for explicit local dummy test pages.
	if got, err := NormalizeOrigin("HTTP://LOCALHOST:8080/"); err != nil || got != "http://localhost:8080" {
		t.Fatalf("NormalizeOrigin loopback = %q, %v", got, err)
	}
	for _, bad := range []string{"https://example.com/a", "javascript:alert(1)", "file:///tmp/x", "http://example.com:80", "https://user@example.com"} {
		if _, err := NormalizeOrigin(bad); err == nil {
			t.Errorf("NormalizeOrigin(%q) accepted, want rejection", bad)
		}
	}
}

func TestWebsiteLoginRequestSuccessAndAuditNoSecret(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, auditPath := newWebsiteLoginTestVault(t, approver, "darwin")
	injector := &weblogin.MockInjector{ExpectOrigin: "http://127.0.0.1:8080"}
	origin, _ := NormalizeOrigin("HTTP://127.0.0.1:8080/")
	receipt, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent:  "OpenCode",
		UUID:   "dummy-login-uuid",
		Origin: origin,
		Reason: "sign in to dummy local test page",
	}, injector)
	if err != nil {
		t.Fatalf("RequestWebsiteLogin: %v", err)
	}
	if !receipt.OK || receipt.Status != "submitted" || receipt.FillMode != "username_password" ||
		receipt.ItemUUID != "dummy-login-uuid" || receipt.Origin != "http://127.0.0.1:8080" || receipt.RequestID == "" {
		t.Fatalf("unexpected receipt: %+v", receipt)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	ar := approver.Requests[0]
	if ar.Kind != PolicyKindWebsiteLogin || ar.SiteOrigin != "http://127.0.0.1:8080" || ar.UsernameField != "username" ||
		ar.PasswordField != "password" || ar.Action != WebsiteLoginAction || ar.RequestID != receipt.RequestID ||
		ar.Agent != "OpenCode" || ar.Reason != "sign in to dummy local test page" {
		t.Fatalf("approval request missing website-login context: %+v", ar)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 {
		t.Fatalf("inject calls = %d, want 1", len(calls))
	}
	call := calls[0]
	if string(call.Username) != "dummy-user@example.test" || string(call.Password) != "dummy-C0leman-p@ss/value +x" ||
		call.RequestID != receipt.RequestID || !call.FillUsername || call.Origin != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected injection payload: %+v", call)
	}
	// Agent-visible JSON must contain only receipt metadata.
	receiptJSON, _ := json.Marshal(receipt)
	for _, secret := range []string{"dummy-user@example.test", "dummy-C0leman-p@ss/value +x"} {
		for _, variant := range append([]string{secret}, SecretVariants(secret)...) {
			if strings.Contains(string(receiptJSON), variant) {
				t.Fatalf("receipt leaked secret variant %q: %s", variant, receiptJSON)
			}
			if strings.Contains(string(approver.Requests[0].Reason), variant) {
				t.Fatalf("approval leaked secret variant %q", variant)
			}
		}
	}
	auditData, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatal(err)
	}
	audit := string(auditData)
	for _, secret := range []string{"dummy-user@example.test", "dummy-C0leman-p@ss/value +x"} {
		variants := append([]string{secret}, SecretVariants(secret)...)
		variants = append(variants,
			base64.StdEncoding.EncodeToString([]byte(secret)),
			url.QueryEscape(secret),
			(&url.URL{Path: secret}).EscapedPath(),
		)
		for _, variant := range variants {
			if strings.Contains(audit, variant) {
				t.Fatalf("audit leaked secret variant %q: %s", variant, audit)
			}
		}
	}
	for _, want := range []string{
		`"event":"website_login_request"`, `"result":"pending_approval"`,
		`"event":"website_login_approval"`, `"auth_method":"biometrics"`,
		`"event":"website_login_inject"`, `"result":"ok"`,
	} {
		if !strings.Contains(audit, want) {
			t.Errorf("audit missing %s: %s", want, audit)
		}
	}
}

func TestWebsiteLoginApprovalRequestJSONMatchesSwiftContract(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, _ := newWebsiteLoginTestVault(t, approver, "darwin")
	if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid",
		Origin: "http://127.0.0.1:8080", Reason: "sign in to dummy local test page",
	}, &weblogin.MockInjector{}); err != nil {
		t.Fatalf("RequestWebsiteLogin: %v", err)
	}
	if len(approver.Requests) != 1 {
		t.Fatalf("approval requests = %d, want 1", len(approver.Requests))
	}
	raw, err := json.Marshal(approver.Requests[0])
	if err != nil {
		t.Fatalf("marshal website-login approval request: %v", err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode marshaled approval request: %v", err)
	}
	for _, name := range []string{"agent", "cwd", "uuid", "title", "field", "env", "reason", "argv", "timeout_seconds"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("approval JSON missing required Swift field %q: %s", name, raw)
		}
	}
	if got := string(fields["argv"]); got != "[]" {
		t.Fatalf("approval JSON argv = %s, want [] (Swift decode fails on null): %s", got, raw)
	}
	if strings.Contains(string(raw), `"argv":null`) {
		t.Fatalf("approval JSON marshaled nil argv as null: %s", raw)
	}
}

func TestWebsiteLoginDeniesOriginMisconfigMacOffRateLimitAndAuth(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, auditPath := newWebsiteLoginTestVault(t, approver, "darwin")
	injector := &weblogin.MockInjector{}
	// Origin not in allowed list: denied before approval.
	if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "https://evil.example", Reason: "wrong site",
	}, injector); !errors.Is(err, ErrOriginNotAllowed) {
		t.Fatalf("origin err = %v, want ErrOriginNotAllowed", err)
	}
	if len(approver.Requests) != 0 || len(injector.CallsSnapshot()) != 0 {
		t.Fatalf("disallowed origin reached approval/injection")
	}

	// Mac-only guard on non-darwin platform.
	linuxAV, _, _ := newWebsiteLoginTestVault(t, &StubApprover{Approved: true, AuthMethod: "biometrics"}, "linux")
	if _, err := linuxAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "mac unavailable",
	}, injector); !errors.Is(err, ErrMacOnly) {
		t.Fatalf("linux err = %v, want ErrMacOnly", err)
	}

	// Missing injector fails closed before approval.
	noInjectorAV, _, _ := newWebsiteLoginTestVault(t, &StubApprover{Approved: true, AuthMethod: "biometrics"}, "darwin")
	if _, err := noInjectorAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "no bridge",
	}, nil); !errors.Is(err, ErrInjectorUnavailable) {
		t.Fatalf("nil injector err = %v, want ErrInjectorUnavailable", err)
	}

	// Denied approval never reads vault or injects.
	deniedAV, _, _ := newWebsiteLoginTestVault(t, &StubApprover{Approved: false}, "darwin")
	deniedInjector := &weblogin.MockInjector{}
	if _, err := deniedAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "deny me",
	}, deniedInjector); !errors.Is(err, ErrApprovalDenied) {
		t.Fatalf("denied err = %v, want ErrApprovalDenied", err)
	}
	if len(deniedInjector.CallsSnapshot()) != 0 {
		t.Fatal("denied request reached injector")
	}

	// Approved without biometrics attestation fails closed.
	noBioAV, _, _ := newWebsiteLoginTestVault(t, &StubApprover{Approved: true}, "darwin")
	noBioInjector := &weblogin.MockInjector{}
	if _, err := noBioAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "no biometrics",
	}, noBioInjector); !errors.Is(err, ErrBiometricRequired) {
		t.Fatalf("no-biometric err = %v, want ErrBiometricRequired", err)
	}
	if len(noBioInjector.CallsSnapshot()) != 0 {
		t.Fatal("unattested approval reached injector")
	}

	// Extension origin_mismatch returns metadata receipt, no secret/error detail.
	mismatchInjector := &weblogin.MockInjector{ExpectOrigin: "https://other.example"}
	receipt, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "extension mismatch",
	}, mismatchInjector)
	if err != nil || receipt.OK || receipt.Status != "origin_mismatch" {
		t.Fatalf("mismatch receipt = %+v, err=%v; want origin_mismatch", receipt, err)
	}

	// Rate limit: policy default 10/hour; consume remaining, then reject.
	for i := 0; i < 9; i++ {
		if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
			Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "limit",
		}, &weblogin.MockInjector{}); err != nil {
			t.Fatalf("request %d under limit: %v", i, err)
		}
	}
	if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "over limit",
	}, &weblogin.MockInjector{}); !errors.Is(err, ErrWebsiteLoginRateLimited) {
		t.Fatalf("over limit err = %v, want ErrWebsiteLoginRateLimited", err)
	}
	auditData, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(auditData), `"result":"origin_not_allowed"`) || !strings.Contains(string(auditData), `"result":"rate_limited"`) {
		t.Fatalf("audit missing denial events: %s", auditData)
	}
}

func TestWebsiteLoginCrossPathDenials(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, _ := newWebsiteLoginTestVault(t, approver, "darwin")
	// A website_login item cannot be used by run_with_secret.
	_, err := av.RunWithSecret(context.Background(), RunRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Reason: "should reject", Argv: []string{"python3", "-c", "print('no')"},
	})
	if !errors.Is(err, ErrWrongPolicyKind) {
		t.Fatalf("RunWithSecret website_login err = %v, want ErrWrongPolicyKind", err)
	}
	if len(approver.Requests) != 0 {
		t.Fatal("RunWithSecret prompted for website-login item")
	}

	// A command_secret item cannot be used by request_website_login.
	cmdVault, err := NewDummyVault(DefaultDummyEntries())
	if err != nil {
		t.Fatal(err)
	}
	cmdAV, err := NewAgentVaultForPlatform(DefaultDummyPolicy(), cmdVault, approver, NewAuditor(filepath.Join(t.TempDir(), "audit.jsonl")), "darwin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cmdAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-uuid", Origin: "http://127.0.0.1:8080", Reason: "wrong kind",
	}, &weblogin.MockInjector{}); !errors.Is(err, ErrWrongPolicyKind) {
		t.Fatalf("RequestWebsiteLogin command item err = %v, want ErrWrongPolicyKind", err)
	}
}

type badReceiptInjector struct{}

func (badReceiptInjector) Inject(_ context.Context, req WebsiteLoginInjection) (WebsiteLoginReceipt, error) {
	return WebsiteLoginReceipt{OK: true, Status: "filled", RequestID: req.RequestID, ItemUUID: req.ItemUUID, Origin: "https://evil.example", FillMode: "username_password"}, nil
}

func TestWebsiteLoginRejectsMismatchedReceipt(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, auditPath := newWebsiteLoginTestVault(t, approver, "darwin")
	if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: "http://127.0.0.1:8080", Reason: "bad bridge receipt",
	}, badReceiptInjector{}); !errors.Is(err, ErrInjectionFailed) {
		t.Fatalf("bad receipt err = %v, want ErrInjectionFailed", err)
	}
	audit, _ := os.ReadFile(auditPath)
	if !strings.Contains(string(audit), `"result":"receipt_mismatch"`) {
		t.Fatalf("audit missing receipt_mismatch: %s", audit)
	}
}

type metadataReceiptInjector struct {
	inner weblogin.MockInjector
}

func (m *metadataReceiptInjector) Inject(ctx context.Context, req WebsiteLoginInjection) (WebsiteLoginReceipt, error) {
	receipt, err := m.inner.Inject(ctx, req)
	receipt.ResultURL = "https://example.com/signed-in?token=page-secret#frag"
	receipt.ResultTitle = "  Dummy   Signed\nIn  "
	return receipt, err
}

func TestWebsiteLoginSubmitDefaultFillOnlyFieldFillAndChallenge(t *testing.T) {
	approver := &StubApprover{Approved: true, AuthMethod: "biometrics"}
	av, _, auditPath := newWebsiteLoginTestVault(t, approver, "darwin")
	origin := "http://127.0.0.1:8080"

	// Default website_login submit=true.
	injector := &weblogin.MockInjector{ExpectOrigin: origin}
	receipt, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid", Origin: origin, Reason: "default submit",
	}, injector)
	if err != nil || !receipt.OK || receipt.Status != "submitted" || !receipt.Filled || !receipt.Submitted || receipt.FillMode != "username_password" {
		t.Fatalf("default submit receipt = %+v err=%v", receipt, err)
	}
	calls := injector.CallsSnapshot()
	if len(calls) != 1 || !calls[0].Submit || calls[0].FillField != "" || calls[0].TargetField != "" {
		t.Fatalf("default submit injection = %+v", calls)
	}
	if len(approver.Requests) != 1 || approver.Requests[0].Action != WebsiteLoginActionFor(true, "", "") ||
		approver.Requests[0].Submit == nil || !*approver.Requests[0].Submit {
		t.Fatalf("default submit approval = %+v", approver.Requests)
	}
	if !strings.Contains(approver.Requests[0].Action, "submit the login") {
		t.Fatalf("approval action does not state it will log in: %q", approver.Requests[0].Action)
	}

	// Explicit fill-only.
	fillOnly := false
	injector2 := &weblogin.MockInjector{ExpectOrigin: origin}
	receipt, err = av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: origin, Reason: "fill only", Submit: &fillOnly,
	}, injector2)
	if err != nil || !receipt.OK || receipt.Status != "filled" || !receipt.Filled || receipt.Submitted {
		t.Fatalf("fill-only receipt = %+v err=%v", receipt, err)
	}
	calls = injector2.CallsSnapshot()
	if len(calls) != 1 || calls[0].Submit {
		t.Fatalf("fill-only injection = %+v", calls)
	}
	if approver.Requests[1].Action != WebsiteLoginActionFor(false, "", "") || approver.Requests[1].Submit == nil || *approver.Requests[1].Submit {
		t.Fatalf("fill-only approval = %+v", approver.Requests[1])
	}

	// Page-field fill defaults to no submit, approval shows field + target.
	injector3 := &weblogin.MockInjector{ExpectOrigin: origin}
	receipt, err = av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid", Origin: origin, Reason: "field fill",
		Field: "password", TargetField: "new-password",
	}, injector3)
	if err != nil || !receipt.OK || receipt.Status != "filled" || receipt.FillMode != "single_field" || receipt.Field != "password" ||
		!receipt.Filled || receipt.Submitted {
		t.Fatalf("field-fill receipt = %+v err=%v", receipt, err)
	}
	calls = injector3.CallsSnapshot()
	if len(calls) != 1 || calls[0].FillField != "password" || calls[0].TargetField != "new-password" || calls[0].Submit || calls[0].FillUsername {
		t.Fatalf("field-fill injection = %+v", calls)
	}
	if !strings.Contains(approver.Requests[2].Action, "Fill password (page field new-password)") || approver.Requests[2].FillField != "password" {
		t.Fatalf("field-fill approval = %+v", approver.Requests[2])
	}

	// Field explicitly approved to submit.
	submitTrue := true
	injector4 := &weblogin.MockInjector{ExpectOrigin: origin}
	receipt, err = av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid", Origin: origin, Reason: "field fill + submit",
		Field: "username", Submit: &submitTrue,
	}, injector4)
	if err != nil || !receipt.OK || receipt.Status != "submitted" || !receipt.Submitted || receipt.FillMode != "single_field" {
		t.Fatalf("field-fill submit receipt = %+v err=%v", receipt, err)
	}
	calls = injector4.CallsSnapshot()
	if len(calls) != 1 || calls[0].FillField != "username" || !calls[0].Submit || len(calls[0].Password) != 0 {
		t.Fatalf("field-fill submit injection = %+v", calls)
	}

	// Disallowed field rejected before approval.
	if _, err := av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid", Origin: origin, Reason: "bad field", Field: "other",
	}, &weblogin.MockInjector{}); !errors.Is(err, ErrWebsiteLoginFieldNotAllowed) {
		t.Fatalf("bad field err = %v, want ErrWebsiteLoginFieldNotAllowed", err)
	}

	// Captcha/MFA challenge status reported and no submit success.
	challenge := &weblogin.MockInjector{ExpectOrigin: origin, FailStatus: "challenge_detected"}
	receipt, err = av.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "Muse", UUID: "dummy-login-uuid", Origin: origin, Reason: "challenge",
	}, challenge)
	if err != nil || receipt.OK || receipt.Status != "challenge_detected" || receipt.Submitted {
		t.Fatalf("challenge receipt = %+v err=%v", receipt, err)
	}

	// Result URL query/fragment stripped; title normalized; no secret in audit.
	metaAV, _, metaAuditPath := newWebsiteLoginTestVault(t, approver, "darwin")
	metaInjector := &metadataReceiptInjector{inner: weblogin.MockInjector{ExpectOrigin: origin}}
	receipt, err = metaAV.RequestWebsiteLogin(context.Background(), WebsiteLoginRequest{
		Agent: "OpenCode", UUID: "dummy-login-uuid", Origin: origin, Reason: "result metadata",
	}, metaInjector)
	if err != nil || receipt.ResultURL != "https://example.com/signed-in" || receipt.ResultTitle != "Dummy Signed In" {
		t.Fatalf("result metadata receipt = %+v err=%v", receipt, err)
	}
	metaAudit, _ := os.ReadFile(metaAuditPath)
	if strings.Contains(string(metaAudit), "page-secret") || strings.Contains(string(metaAudit), "token=page-secret") {
		t.Fatalf("audit leaked result query secret: %s", metaAudit)
	}
	for _, want := range []string{`"submitted":true`, `"filled":true`, `"result_url":"https://example.com/signed-in"`, `"result_title":"Dummy Signed In"`} {
		if !strings.Contains(string(metaAudit), want) {
			t.Errorf("audit missing %s: %s", want, metaAudit)
		}
	}
	_ = auditPath
}
