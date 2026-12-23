package broker

import (
	"context"
	"errors"
	"fmt"
	"strings"
)

// Peer is the kernel-reported identity of a local Unix-socket caller.
type Peer struct {
	PID int
	UID uint32
	GID uint32
}

// Caller is the verified identity passed to the executor/audit. Identity is an
// opaque label such as a code-signing identifier or a dummy test identity.
type Caller struct {
	PID               int
	UID               uint32
	Identity          string
	SignatureVerified bool
}

// Verifier decides whether a local peer may talk to the broker.
type Verifier interface {
	Verify(ctx context.Context, peer Peer) (Caller, error)
}

var (
	ErrCallerUIDNotAllowed  = errors.New("caller uid not allowed")
	ErrCallerPIDNotAllowed  = errors.New("caller pid not allowed")
	ErrCallerSignature      = errors.New("caller code signature rejected")
	ErrSignatureNotVerified = errors.New("caller code signature verification not implemented")
)

// SignatureChecker checks the code signature of a process. The real macOS
// SecCode implementation is a later slice; tests and the explicitly labelled
// dummy flag use StaticSignatureChecker.
type SignatureChecker interface {
	VerifyPID(pid int) (identity string, ok bool, err error)
}

// UnimplementedSignatureChecker fails closed until the real macOS
// SecCodeCopyGuestWithAttributes/SecCodeCheckValidity checker exists.
type UnimplementedSignatureChecker struct{}

func (UnimplementedSignatureChecker) VerifyPID(int) (string, bool, error) {
	return "", false, ErrSignatureNotVerified
}

// StaticSignatureChecker is a test/dummy stub mapping PIDs to identities.
type StaticSignatureChecker struct {
	Identities map[int]string
}

func (s StaticSignatureChecker) VerifyPID(pid int) (string, bool, error) {
	identity, ok := s.Identities[pid]
	return identity, ok, nil
}

// PolicyVerifier enforces UID, optional PID, and code-signature identity
// allowlists. Empty allowlists deny by default.
type PolicyVerifier struct {
	AllowedUIDs       map[uint32]bool
	AllowedPIDs       map[int]bool
	AllowedIdentities map[string]bool
	RequireSignature  bool
	Signatures        SignatureChecker
	// LocalCallerLabel is display metadata for explicitly unverified local
	// callers (RequireSignature=false). It is never treated as a verified
	// code-signing identity.
	LocalCallerLabel string
}

func (v *PolicyVerifier) Verify(_ context.Context, peer Peer) (Caller, error) {
	if !v.AllowedUIDs[peer.UID] {
		return Caller{}, fmt.Errorf("%w: uid=%d", ErrCallerUIDNotAllowed, peer.UID)
	}
	if len(v.AllowedPIDs) > 0 && !v.AllowedPIDs[peer.PID] {
		return Caller{}, fmt.Errorf("%w: pid=%d", ErrCallerPIDNotAllowed, peer.PID)
	}
	caller := Caller{PID: peer.PID, UID: peer.UID}
	if v.RequireSignature {
		if v.Signatures == nil {
			return Caller{}, ErrSignatureNotVerified
		}
		identity, ok, err := v.Signatures.VerifyPID(peer.PID)
		if err != nil {
			return Caller{}, fmt.Errorf("%w: %v", ErrSignatureNotVerified, err)
		}
		if !ok || identity == "" {
			return Caller{}, ErrCallerSignature
		}
		if len(v.AllowedIdentities) > 0 && !v.AllowedIdentities[identity] {
			return Caller{}, fmt.Errorf("%w: identity=%q", ErrCallerSignature, identity)
		}
		caller.Identity = identity
		caller.SignatureVerified = true
		return caller, nil
	}
	if label := strings.TrimSpace(v.LocalCallerLabel); label != "" {
		caller.Identity = fmt.Sprintf("%s (uid=%d pid=%d, unverified local caller)", label, peer.UID, peer.PID)
	} else {
		caller.Identity = fmt.Sprintf("uid:%d:pid:%d:unverified", peer.UID, peer.PID)
	}
	return caller, nil
}

// DenyAllVerifier rejects every caller.
type DenyAllVerifier struct{}

func (DenyAllVerifier) Verify(context.Context, Peer) (Caller, error) {
	return Caller{}, ErrCallerUIDNotAllowed
}

// AllowAllVerifier is for tests only.
type AllowAllVerifier struct {
	Identity string
}

func (v AllowAllVerifier) Verify(_ context.Context, peer Peer) (Caller, error) {
	identity := v.Identity
	if identity == "" {
		identity = "test-caller"
	}
	return Caller{PID: peer.PID, UID: peer.UID, Identity: identity, SignatureVerified: true}, nil
}
