package agentvault

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writePythonHelper(t *testing.T, body string) string {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skipf("python3 not found: %v", err)
	}
	path := filepath.Join(t.TempDir(), "fake-helper.py")
	if err := os.WriteFile(path, []byte("#!"+python+"\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestHelperApproverStripsUnlockEnvAndSendsRequest(t *testing.T) {
	captured := filepath.Join(t.TempDir(), "request.json")
	script := writePythonHelper(t, `
import json, os, sys
data = sys.stdin.read()
with open(`+pyQuote(captured)+`, "w") as f:
    f.write(data)
if os.environ.get("MASTERPW") or os.environ.get("ENP_PIN"):
    print(json.dumps({"approved": False, "reason": "unlock env leaked"}))
else:
    print(json.dumps({"approved": True}))
`)
	t.Setenv("MASTERPW", "must-not-reach-helper")
	t.Setenv("ENP_PIN", "1234")

	approver := HelperApprover{Path: script, Timeout: 60 * time.Second}
	req := ApprovalRequest{
		Agent:          "muse",
		Cwd:            "/tmp/project",
		UUID:           "u1",
		Title:          "Dummy API",
		Field:          "password",
		Env:            "DUMMY_KEY",
		Reason:         "test helper",
		Argv:           []string{"python3", "-c", "print(1)"},
		TimeoutSeconds: 120,
	}
	approved, err := approver.Approve(context.Background(), req)
	if err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if !approved {
		t.Fatal("helper returned not approved; unlock env may have leaked")
	}
	data, err := os.ReadFile(captured)
	if err != nil {
		t.Fatal(err)
	}
	var gotReq ApprovalRequest
	if err := json.Unmarshal(data, &gotReq); err != nil {
		t.Fatalf("decode captured request: %v; raw=%s", err, data)
	}
	if gotReq.Agent != "muse" || gotReq.Cwd != "/tmp/project" || gotReq.UUID != "u1" ||
		gotReq.Title != "Dummy API" || gotReq.Field != "password" || gotReq.Env != "DUMMY_KEY" ||
		gotReq.Reason != "test helper" || gotReq.TimeoutSeconds != 120 {
		t.Fatalf("unexpected captured request: %+v", gotReq)
	}
	if strings.Join(gotReq.Argv, "\x00") != strings.Join(req.Argv, "\x00") {
		t.Fatalf("captured argv = %v, want %v", gotReq.Argv, req.Argv)
	}
}

func pyQuote(s string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(s, `\`, `\\`), `"`, `\"`) + `"`
}

func TestHelperApproverDenyAndErrors(t *testing.T) {
	deny := writePythonHelper(t, `import sys; sys.stdin.read(); print('{"approved":false}')`)
	approved, err := HelperApprover{Path: deny, Timeout: 60 * time.Second}.Approve(context.Background(), ApprovalRequest{})
	if err != nil || approved {
		t.Fatalf("deny Approve = %v, %v; want false, nil", approved, err)
	}

	bad := writePythonHelper(t, `import sys; sys.stdin.read(); print('not-json')`)
	if _, err := (HelperApprover{Path: bad, Timeout: 60 * time.Second}).Approve(context.Background(), ApprovalRequest{}); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("bad output err = %v, want ErrApprovalUnavailable", err)
	}

	if _, err := (HelperApprover{Path: filepath.Join(t.TempDir(), "missing"), Timeout: 60 * time.Second}).Approve(context.Background(), ApprovalRequest{}); !errors.Is(err, ErrApprovalUnavailable) {
		t.Fatalf("missing helper err = %v, want ErrApprovalUnavailable", err)
	}
}
