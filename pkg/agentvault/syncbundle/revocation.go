package syncbundle

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
)

var (
	ErrRevocationInvalid   = errors.New("invalid revocation list")
	ErrRevocationSignature = errors.New("revocation list signature invalid")
	ErrRevocationRollback  = errors.New("revocation list revision rollback/replay rejected")
)

func revocationSigningBytes(list *RevocationList) ([]byte, error) {
	if list == nil {
		return nil, ErrRevocationInvalid
	}
	copyList := *list
	copyList.Signature = nil
	return json.Marshal(copyList)
}

func revocationHash(list *RevocationList) (string, error) {
	payload, err := revocationSigningBytes(list)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:]), nil
}

// SignRevocationList signs a revisioned revocation list with the Mac issuer
// Ed25519 key. Revision must be >= 1; IssuedAt defaults to now.
func SignRevocationList(priv ed25519.PrivateKey, list *RevocationList) error {
	if list == nil {
		return ErrRevocationInvalid
	}
	if len(priv) != ed25519.PrivateKeySize {
		return errors.New("invalid issuer ed25519 private key")
	}
	if list.Version == 0 {
		list.Version = RevocationListVersion
	}
	if list.Version != RevocationListVersion {
		return fmt.Errorf("%w: version %d", ErrUnsupportedVersion, list.Version)
	}
	if list.Revision < 1 {
		return fmt.Errorf("%w: revision must be >= 1", ErrRevocationInvalid)
	}
	if list.IssuedAt == 0 {
		list.IssuedAt = time.Now().Unix()
	}
	payload, err := revocationSigningBytes(list)
	if err != nil {
		return err
	}
	list.Signature = ed25519.Sign(priv, payload)
	return nil
}

// VerifyRevocationList checks version/revision and the Ed25519 signature.
func VerifyRevocationList(issuerPub ed25519.PublicKey, list *RevocationList) error {
	if list == nil {
		return ErrRevocationInvalid
	}
	if list.Version != RevocationListVersion {
		return fmt.Errorf("%w: version %d", ErrUnsupportedVersion, list.Version)
	}
	if list.Revision < 1 || list.IssuedAt <= 0 {
		return fmt.Errorf("%w: revision/issued_at required", ErrRevocationInvalid)
	}
	if len(issuerPub) != ed25519.PublicKeySize || len(list.Signature) != ed25519.SignatureSize {
		return ErrRevocationSignature
	}
	payload, err := revocationSigningBytes(list)
	if err != nil {
		return err
	}
	if !ed25519.Verify(issuerPub, payload, list.Signature) {
		return ErrRevocationSignature
	}
	return nil
}

// LoadSignedRevocationFile loads and verifies a signed revocation list.
func LoadSignedRevocationFile(path string, issuerPub ed25519.PublicKey) (*RevocationList, error) {
	list, err := LoadRevocationFile(path)
	if err != nil {
		return nil, err
	}
	if err := VerifyRevocationList(issuerPub, list); err != nil {
		return nil, err
	}
	return list, nil
}

// RevocationTracker verifies signed revocation lists and rejects rollback to
// an older revision (or a different payload at the same revision). When
// StatePath is set, the last accepted revision/hash is persisted atomically so
// a restart cannot silently accept an old list.
type RevocationTracker struct {
	IssuerPublicKey ed25519.PublicKey
	StatePath       string

	mu           sync.Mutex
	lastRevision int64
	lastHash     string
	current      *RevocationList
}

type revocationState struct {
	Revision int64  `json:"revision"`
	Hash     string `json:"hash"`
}

func NewRevocationTracker(issuerPub ed25519.PublicKey) *RevocationTracker {
	return &RevocationTracker{IssuerPublicKey: append(ed25519.PublicKey(nil), issuerPub...)}
}

func NewFileRevocationTracker(issuerPub ed25519.PublicKey, statePath string) (*RevocationTracker, error) {
	t := NewRevocationTracker(issuerPub)
	t.StatePath = statePath
	data, err := os.ReadFile(statePath)
	if errors.Is(err, os.ErrNotExist) {
		return t, nil
	}
	if err != nil {
		return nil, err
	}
	var state revocationState
	if err := json.Unmarshal(data, &state); err != nil {
		return nil, fmt.Errorf("%w: parse state: %v", ErrRevocationInvalid, err)
	}
	if state.Revision < 0 || (state.Revision > 0 && len(state.Hash) != 64) {
		return nil, fmt.Errorf("%w: invalid state", ErrRevocationInvalid)
	}
	t.lastRevision = state.Revision
	t.lastHash = state.Hash
	return t, nil
}

// Apply verifies and advances the tracker to list. Lower revisions and
// same-revision different payloads are rejected as rollback/equivocation;
// reloading the exact same revision/hash is idempotent.
func (t *RevocationTracker) Apply(list *RevocationList) error {
	if t == nil {
		return ErrRevocationInvalid
	}
	if err := VerifyRevocationList(t.IssuerPublicKey, list); err != nil {
		return err
	}
	hash, err := revocationHash(list)
	if err != nil {
		return err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if list.Revision < t.lastRevision {
		return fmt.Errorf("%w: got revision %d after %d", ErrRevocationRollback, list.Revision, t.lastRevision)
	}
	if list.Revision == t.lastRevision {
		if t.lastHash != "" && hash != t.lastHash {
			return fmt.Errorf("%w: revision %d changed payload", ErrRevocationRollback, list.Revision)
		}
	} else {
		if err := t.persistStateLocked(revocationState{Revision: list.Revision, Hash: hash}); err != nil {
			return err
		}
		t.lastRevision = list.Revision
		t.lastHash = hash
	}
	copied := cloneRevocationList(list)
	t.current = copied
	return nil
}

// SetInitialStateRevision seeds the tracker from a persisted revision/hash
// without setting a current list (useful before loading the matching signed
// list; Apply of that same revision/hash is idempotent).
func (t *RevocationTracker) SetInitialState(revision int64, hash string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if revision > t.lastRevision {
		t.lastRevision = revision
		t.lastHash = hash
	}
}

func (t *RevocationTracker) persistStateLocked(state revocationState) error {
	if t.StatePath == "" {
		return nil
	}
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	tmp := t.StatePath + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, t.StatePath)
}

// Current returns a deep copy of the current list (or nil).
func (t *RevocationTracker) Current() *RevocationList {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return cloneRevocationList(t.current)
}

func (t *RevocationTracker) IsRevoked(bundleID, uuid, field string) bool {
	current := t.Current()
	return current != nil && current.IsRevoked(bundleID, uuid, field)
}

func (t *RevocationTracker) LastRevision() int64 {
	if t == nil {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastRevision
}

func cloneRevocationList(list *RevocationList) *RevocationList {
	if list == nil {
		return nil
	}
	copied := *list
	copied.Revoked = append([]Revocation(nil), list.Revoked...)
	copied.Signature = append([]byte(nil), list.Signature...)
	return &copied
}
