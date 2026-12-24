//go:build darwin && cgo

package broker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestSecCodeHelperProcess is not a real test: it is the copied, ad-hoc signed
// helper process used by TestSecCodeSignatureCheckerRealProcess.
func TestSecCodeHelperProcess(t *testing.T) {
	if os.Getenv("AV_SECCODE_HELPER") != "1" {
		return
	}
	time.Sleep(30 * time.Second)
}

func makeAdHocSignedTestCopy(t *testing.T, identifier string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Fatalf("read test executable: %v", err)
	}
	copyPath := filepath.Join(t.TempDir(), "signed-helper")
	if err := os.WriteFile(copyPath, data, 0o700); err != nil {
		t.Fatalf("write helper copy: %v", err)
	}
	cmd := exec.Command("/usr/bin/codesign", "--force", "--sign", "-", "--identifier", identifier, copyPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("codesign ad-hoc helper: %v: %s", err, out)
	}
	return copyPath
}

func TestSecCodeSignatureCheckerRealProcess(t *testing.T) {
	const identifier = "com.example.agentvault.secCodeTest"
	helperPath := makeAdHocSignedTestCopy(t, identifier)
	cmd := exec.Command(helperPath, "-test.run=^TestSecCodeHelperProcess$")
	cmd.Env = append(os.Environ(), "AV_SECCODE_HELPER=1")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	// Give the helper a moment to exec; SecCodeCopyGuestWithAttributes reads
	// the live process image.
	deadline := time.Now().Add(3 * time.Second)
	requirement := `identifier "` + identifier + `"`
	checker := SecCodeSignatureChecker{Requirement: requirement}
	var (
		identity string
		ok       bool
		err      error
	)
	for {
		identity, ok, err = checker.VerifyPID(cmd.Process.Pid)
		if err == nil && ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("ad-hoc helper never verified: identity=%q ok=%v err=%v", identity, ok, err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ok || identity != "codesign:"+identifier {
		t.Fatalf("VerifyPID identity=%q ok=%v err=%v, want codesign:%s", identity, ok, err, identifier)
	}

	// The default production requirement is anchored to an Apple Developer ID
	// certificate, so the ad-hoc helper must be rejected (fail closed).
	if identity, ok, err := (SecCodeSignatureChecker{}).VerifyPID(cmd.Process.Pid); ok || err == nil {
		t.Fatalf("default Developer ID requirement accepted ad-hoc helper: identity=%q ok=%v err=%v", identity, ok, err)
	}
	// Invalid PID and malformed requirement fail closed.
	if _, ok, err := checker.VerifyPID(0); ok || err == nil {
		t.Fatalf("invalid pid accepted: ok=%v err=%v", ok, err)
	}
	badRequirement := SecCodeSignatureChecker{Requirement: `this is not ( a valid requirement`}
	if _, ok, err := badRequirement.VerifyPID(cmd.Process.Pid); ok || err == nil {
		t.Fatalf("malformed requirement accepted: ok=%v err=%v", ok, err)
	}

	// End-to-end through PolicyVerifier: real SecCode checker + exact identity
	// allowlist accepts only the signed helper identity.
	allowed := &PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{uint32(os.Getuid()): true},
		AllowedIdentities: map[string]bool{"codesign:" + identifier: true},
		RequireSignature:  true,
		Signatures:        checker,
	}
	caller, err := allowed.Verify(context.Background(), Peer{PID: cmd.Process.Pid, UID: uint32(os.Getuid())})
	if err != nil {
		t.Fatalf("PolicyVerifier with real SecCode checker: %v", err)
	}
	if caller.Identity != "codesign:"+identifier || !caller.SignatureVerified {
		t.Fatalf("unexpected verified caller: %+v", caller)
	}

	wrongIdentity := &PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{uint32(os.Getuid()): true},
		AllowedIdentities: map[string]bool{"codesign:com.example.someoneElse": true},
		RequireSignature:  true,
		Signatures:        checker,
	}
	if _, err := wrongIdentity.Verify(context.Background(), Peer{PID: cmd.Process.Pid, UID: uint32(os.Getuid())}); !errors.Is(err, ErrCallerSignature) || !strings.Contains(err.Error(), identifier) {
		t.Fatalf("wrong identity err = %v, want ErrCallerSignature naming verified identity", err)
	}

	emptyAllowlist := &PolicyVerifier{
		AllowedUIDs:      map[uint32]bool{uint32(os.Getuid()): true},
		RequireSignature: true,
		Signatures:       checker,
	}
	if _, err := emptyAllowlist.Verify(context.Background(), Peer{PID: cmd.Process.Pid, UID: uint32(os.Getuid())}); !errors.Is(err, ErrCallerSignature) {
		t.Fatalf("empty identity allowlist err = %v, want ErrCallerSignature", err)
	}

	// Production wiring must return the real checker, never a stub that
	// accepts callers.
	platform := NewPlatformSignatureChecker()
	if _, isStatic := platform.(StaticSignatureChecker); isStatic {
		t.Fatal("NewPlatformSignatureChecker returned StaticSignatureChecker")
	}
	if _, ok, err := platform.VerifyPID(cmd.Process.Pid); ok || err == nil {
		t.Fatalf("platform default checker accepted ad-hoc helper: ok=%v err=%v", ok, err)
	}
}
