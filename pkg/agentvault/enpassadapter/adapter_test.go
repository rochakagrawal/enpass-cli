package enpassadapter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
)

func clearAgentEnvForTest(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"MASTERPW", "ENP_PIN", "ENP_PIN_PEPPER", "ENP_PIN_ITER_COUNT",
		EnableEnv,
	} {
		old, existed := os.LookupEnv(name)
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
		if existed {
			t.Cleanup(func() { _ = os.Setenv(name, old) })
		} else {
			t.Cleanup(func() { _ = os.Unsetenv(name) })
		}
	}
}

type fakeCredentialProvider struct {
	password []byte
	err      error
	called   int
}

func (f *fakeCredentialProvider) MasterPassword(context.Context) ([]byte, error) {
	f.called++
	if f.err != nil {
		return nil, f.err
	}
	copyPassword := append([]byte(nil), f.password...)
	f.password = copyPassword
	return copyPassword, nil
}

type fakeReader struct {
	value  string
	closed bool
}

func (f *fakeReader) GetField(_ context.Context, uuid, field string) (string, error) {
	if uuid == "u1" && field == "password" {
		return f.value, nil
	}
	return "", errors.New("not found")
}

func (f *fakeReader) Close() error {
	f.closed = true
	return nil
}

func TestOpenGatedDisabledByDefault(t *testing.T) {
	clearAgentEnvForTest(t)
	approver := &agentvault.StubApprover{Approved: true}
	creds := &fakeCredentialProvider{password: []byte("dummy-master-password")}
	openerCalls := 0
	deps := GateDeps{
		Approver:    approver,
		Credentials: creds,
		Opener: func(context.Context, Config, []byte) (FieldReader, error) {
			openerCalls++
			return &fakeReader{value: "dummy-value"}, nil
		},
	}
	cfg := Config{VaultPath: "/tmp/dummy-vault", ExplicitOptIn: true}

	if _, err := OpenGated(context.Background(), cfg, deps); !errors.Is(err, ErrRealVaultDisabled) {
		t.Fatalf("disabled by env err = %v, want ErrRealVaultDisabled", err)
	}
	t.Setenv(EnableEnv, "1")
	cfg.ExplicitOptIn = false
	if _, err := OpenGated(context.Background(), cfg, deps); !errors.Is(err, ErrRealVaultDisabled) {
		t.Fatalf("disabled by config err = %v, want ErrRealVaultDisabled", err)
	}
	if openerCalls != 0 || len(approver.Requests) != 0 || creds.called != 0 {
		t.Fatalf("disabled gate touched opener/approver/credentials: opener=%d approvals=%d creds=%d", openerCalls, len(approver.Requests), creds.called)
	}
}

func TestOpenGatedForbidsUnlockEnvironment(t *testing.T) {
	for _, name := range []string{"MASTERPW", "ENP_PIN", "ENP_PIN_PEPPER"} {
		t.Run(name, func(t *testing.T) {
			clearAgentEnvForTest(t)
			t.Setenv(EnableEnv, "1")
			t.Setenv(name, "forbidden-value")
			approver := &agentvault.StubApprover{Approved: true}
			creds := &fakeCredentialProvider{password: []byte("dummy-master-password")}
			openerCalls := 0
			_, err := OpenGated(context.Background(), Config{
				VaultPath:     "/tmp/dummy-vault",
				ExplicitOptIn: true,
			}, GateDeps{
				Approver:    approver,
				Credentials: creds,
				Opener: func(context.Context, Config, []byte) (FieldReader, error) {
					openerCalls++
					return &fakeReader{value: "dummy-value"}, nil
				},
			})
			if !errors.Is(err, ErrForbiddenUnlockEnv) {
				t.Fatalf("err = %v, want ErrForbiddenUnlockEnv", err)
			}
			if openerCalls != 0 || len(approver.Requests) != 0 || creds.called != 0 {
				t.Fatalf("forbidden env still reached approval/open: opener=%d approvals=%d creds=%d", openerCalls, len(approver.Requests), creds.called)
			}
		})
	}
}

func TestOpenGatedRequiresApproval(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditor := agentvault.NewAuditor(auditPath)
	denied := &agentvault.StubApprover{Approved: false}
	creds := &fakeCredentialProvider{password: []byte("dummy-master-password")}
	openerCalls := 0
	_, err := OpenGated(context.Background(), Config{
		VaultPath:     "/tmp/dummy-vault",
		ExplicitOptIn: true,
	}, GateDeps{
		Approver:    denied,
		Credentials: creds,
		Auditor:     auditor,
		Opener: func(context.Context, Config, []byte) (FieldReader, error) {
			openerCalls++
			return &fakeReader{value: "dummy-value"}, nil
		},
	})
	if !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("denied err = %v, want ErrApprovalDenied", err)
	}
	if openerCalls != 0 || creds.called != 0 {
		t.Fatalf("denied gate touched credentials/opener")
	}
	if len(denied.Requests) != 1 || denied.Requests[0].UUID != "real-vault-adapter" {
		t.Fatalf("unexpected gate approval request: %+v", denied.Requests)
	}
	audit := readTestFile(t, auditPath)
	if !strings.Contains(audit, `"event":"real_vault_gate"`) || !strings.Contains(audit, `"approved":false`) {
		t.Fatalf("gate denial not audited: %s", audit)
	}
	if strings.Contains(audit, "dummy-master-password") {
		t.Fatalf("audit leaked credential: %s", audit)
	}
}

func TestOpenGatedApprovedUsesFakeOpenerAndWipesPassword(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	approver := &agentvault.StubApprover{Approved: true}
	creds := &fakeCredentialProvider{password: []byte("dummy-master-password")}
	reader := &fakeReader{value: "dummy-field-value"}
	var gotPath string
	var gotPassword string
	openerCalls := 0
	source, err := OpenGated(context.Background(), Config{
		VaultPath:      "/tmp/dummy-vault",
		ExplicitOptIn:  true,
		ApprovalReason: "dummy test",
	}, GateDeps{
		Approver:    approver,
		Credentials: creds,
		Auditor:     agentvault.NewAuditor(auditPath),
		Opener: func(_ context.Context, cfg Config, password []byte) (FieldReader, error) {
			openerCalls++
			gotPath = cfg.VaultPath
			gotPassword = string(password)
			return reader, nil
		},
	})
	if err != nil {
		t.Fatalf("OpenGated: %v", err)
	}
	if openerCalls != 1 || gotPath != "/tmp/dummy-vault" {
		t.Fatalf("opener calls=%d path=%q", openerCalls, gotPath)
	}
	if gotPassword != "dummy-master-password" {
		t.Fatalf("opener got unexpected password copy")
	}
	// OpenGated wipes the slice returned by Credentials after opening.
	for i, b := range creds.password {
		if b != 0 {
			t.Fatalf("credential byte %d not wiped", i)
		}
	}
	got, err := source.GetField(context.Background(), "u1", "password")
	if err != nil || got != "dummy-field-value" {
		t.Fatalf("GetField = %q, %v", got, err)
	}
	got, err = source.Get("u1", "password")
	if err != nil || got != "dummy-field-value" {
		t.Fatalf("Get = %q, %v", got, err)
	}
	if err := source.Close(); err != nil || !reader.closed {
		t.Fatalf("Close err=%v closed=%v", err, reader.closed)
	}

	audit := readTestFile(t, auditPath)
	if !strings.Contains(audit, `"approved":true`) || strings.Contains(audit, "dummy-master-password") || strings.Contains(audit, "dummy-field-value") {
		t.Fatalf("unexpected gate audit: %s", audit)
	}
}

func TestOpenGatedCredentialErrorDoesNotOpen(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	creds := &fakeCredentialProvider{err: errors.New("no tty")}
	openerCalls := 0
	_, err := OpenGated(context.Background(), Config{
		VaultPath:     "/tmp/dummy-vault",
		ExplicitOptIn: true,
	}, GateDeps{
		Approver:    &agentvault.StubApprover{Approved: true},
		Credentials: creds,
		Opener: func(context.Context, Config, []byte) (FieldReader, error) {
			openerCalls++
			return &fakeReader{value: "dummy-value"}, nil
		},
	})
	if err == nil || openerCalls != 0 {
		t.Fatalf("credential failure err=%v openerCalls=%d, want error and no open", err, openerCalls)
	}
}

func TestLegacyReaderRejectsUnsupportedFieldBeforeVaultAccess(t *testing.T) {
	reader := &legacyReader{}
	_, err := reader.GetField(context.Background(), "uuid", "username")
	if !errors.Is(err, ErrUnsupportedField) {
		t.Fatalf("err = %v, want ErrUnsupportedField", err)
	}
}

func TestOpenGatedBiometricFailsClosedBeforeTouchID(t *testing.T) {
	clearAgentEnvForTest(t)
	approver := &agentvault.StubApprover{Approved: true}
	cfg := Config{VaultPath: "/tmp/dummy-vault", ExplicitOptIn: true}

	if _, err := OpenGatedBiometric(context.Background(), cfg, approver, nil); !errors.Is(err, ErrRealVaultDisabled) {
		t.Fatalf("disabled biometric err = %v, want ErrRealVaultDisabled", err)
	}

	t.Setenv(EnableEnv, "1")
	t.Setenv("MASTERPW", "forbidden-value")
	if _, err := OpenGatedBiometric(context.Background(), cfg, approver, nil); !errors.Is(err, ErrForbiddenUnlockEnv) {
		t.Fatalf("forbidden env biometric err = %v, want ErrForbiddenUnlockEnv", err)
	}
}

func TestOpenGatedBiometricDeniedDoesNotTouchVault(t *testing.T) {
	clearAgentEnvForTest(t)
	t.Setenv(EnableEnv, "1")
	denied := &agentvault.StubApprover{Approved: false}
	_, err := OpenGatedBiometric(context.Background(), Config{
		VaultPath:     "/tmp/dummy-vault",
		ExplicitOptIn: true,
	}, denied, nil)
	if !errors.Is(err, agentvault.ErrApprovalDenied) {
		t.Fatalf("denied biometric err = %v, want ErrApprovalDenied", err)
	}
	if len(denied.Requests) != 1 || denied.Requests[0].UUID != "real-vault-adapter" {
		t.Fatalf("unexpected gate approval requests: %+v", denied.Requests)
	}
}

func readTestFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}
