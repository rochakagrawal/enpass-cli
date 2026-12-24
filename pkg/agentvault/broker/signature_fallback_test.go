//go:build !darwin || !cgo

package broker

import (
	"context"
	"errors"
	"testing"
)

func TestPlatformSignatureCheckerFailsClosedWithoutSecCode(t *testing.T) {
	checker := NewPlatformSignatureChecker()
	if _, isUnsupported := checker.(UnsupportedSignatureChecker); !isUnsupported {
		t.Fatalf("NewPlatformSignatureChecker() = %T, want UnsupportedSignatureChecker", checker)
	}
	identity, ok, err := checker.VerifyPID(1)
	if ok || !errors.Is(err, ErrSignatureNotVerified) || identity != "" {
		t.Fatalf("VerifyPID = (%q, %v, %v), want (\"\", false, ErrSignatureNotVerified)", identity, ok, err)
	}
	verifier := &PolicyVerifier{
		AllowedUIDs:       map[uint32]bool{0: true},
		AllowedIdentities: map[string]bool{"codesign:any": true},
		RequireSignature:  true,
		Signatures:        checker,
	}
	if _, err := verifier.Verify(context.Background(), Peer{PID: 1, UID: 0}); !errors.Is(err, ErrCallerSignature) {
		t.Fatalf("PolicyVerifier.Verify err = %v, want ErrCallerSignature", err)
	}
}
