// Package syncbundle implements the dummy-only phase-2 format for a synced,
// encrypted bundle of explicitly opted-in low-risk API keys for VM/offline
// fallback. Each item is encrypted separately with X25519 + HKDF-SHA256 +
// ChaCha20-Poly1305, the bundle is signed with Ed25519, and expiry,
// versioning and revocation checks run before any plaintext is returned.
//
// This phase enforces values that start with "dummy-" so no real secret can be
// accidentally sealed. It does not read a master password or full vault.
package syncbundle

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/hazcod/enpass-cli/pkg/agentvault"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	FormatVersion         = 1
	RevocationListVersion = 1
	keyInfo               = "enpass-agent-vault/sync-bundle/v1/item-key"
)

var (
	ErrUnsupportedVersion = errors.New("unsupported sync bundle format version")
	ErrBundleExpired      = errors.New("sync bundle expired")
	ErrInvalidSignature   = errors.New("sync bundle signature invalid")
	ErrWrongRecipientKey  = errors.New("sync bundle recipient key mismatch")
	ErrDecrypt            = errors.New("sync bundle item decrypt failed")
	ErrInvalidItem        = errors.New("invalid sync bundle item")
	ErrItemRevoked        = errors.New("sync bundle item revoked")
	ErrItemNotFound       = errors.New("sync bundle item not found")
)

// PlainItem is one opted-in low-risk key in the bundle (dummy-only in phase 2).
type PlainItem struct {
	UUID  string `json:"uuid"`
	Field string `json:"field"`
	Value string `json:"value"`
}

// SealedItem is one independently encrypted item.
type SealedItem struct {
	UUID               string `json:"uuid"`
	Field              string `json:"field"`
	EphemeralPublicKey []byte `json:"ephemeral_public_key"`
	Salt               []byte `json:"salt"`
	Nonce              []byte `json:"nonce"`
	Ciphertext         []byte `json:"ciphertext"`
}

// Bundle is the signed, versioned, expiring encrypted bundle format.
type Bundle struct {
	Version            int          `json:"version"`
	ID                 string       `json:"id"`
	CreatedAt          int64        `json:"created_at"`
	ExpiresAt          int64        `json:"expires_at"`
	RecipientPublicKey []byte       `json:"recipient_public_key"`
	Items              []SealedItem `json:"items"`
	Signature          []byte       `json:"signature"`
}

// SealParams configures SealBundle.
type SealParams struct {
	ID                 string
	Items              []PlainItem
	RecipientPublicKey *ecdh.PublicKey
	IssuerPrivateKey   ed25519.PrivateKey
	CreatedAt          time.Time
	ExpiresAt          time.Time
	// Auditor optionally records a metadata-only sync_bundle_seal event (no
	// values). Never receives secret material.
	Auditor *agentvault.Auditor
}

func itemAAD(bundleID string, item SealedItem, expiresAt int64) []byte {
	return []byte(fmt.Sprintf("enpass-agent-vault/sync-bundle/v%d|%s|%s|%s|%d", FormatVersion, bundleID, item.UUID, item.Field, expiresAt))
}

func bundleSigningBytes(b *Bundle) ([]byte, error) {
	copyBundle := *b
	copyBundle.Signature = nil
	return json.Marshal(copyBundle)
}

// SealBundle encrypts each dummy item independently and signs the envelope.
// The raw function always enforces the dummy- gate; controlled real-item mode
// is only reachable through SealBundleWithPolicy with the explicit environment
// gate + per-item policy checks.
func SealBundle(params SealParams) (*Bundle, error) {
	return sealBundle(params, false)
}

func sealBundle(params SealParams, allowRealValues bool) (*Bundle, error) {
	if params.RecipientPublicKey == nil {
		return nil, errors.New("recipient public key is required")
	}
	if len(params.IssuerPrivateKey) != ed25519.PrivateKeySize {
		return nil, errors.New("issuer ed25519 private key is required")
	}
	if len(params.Items) == 0 {
		return nil, fmt.Errorf("%w: no items", ErrInvalidItem)
	}
	if params.CreatedAt.IsZero() {
		params.CreatedAt = time.Now()
	}
	if params.ExpiresAt.IsZero() || !params.ExpiresAt.After(params.CreatedAt) {
		return nil, fmt.Errorf("%w: expires_at must be after created_at", ErrInvalidItem)
	}
	bundleID := params.ID
	if bundleID == "" {
		raw := make([]byte, 16)
		if _, err := rand.Read(raw); err != nil {
			return nil, err
		}
		bundleID = hex.EncodeToString(raw)
	}

	seen := make(map[string]struct{}, len(params.Items))
	sealedItems := make([]SealedItem, 0, len(params.Items))
	for _, item := range params.Items {
		if item.UUID == "" || item.Field == "" {
			return nil, fmt.Errorf("%w: uuid and field are required", ErrInvalidItem)
		}
		if allowRealValues {
			if strings.TrimSpace(item.Value) == "" {
				return nil, fmt.Errorf("%w: empty value", ErrInvalidItem)
			}
		} else if !strings.HasPrefix(item.Value, "dummy-") {
			return nil, fmt.Errorf("%w: values must start with \"dummy-\" (set %s=1 with per-item sync_allowed/mac_off_allowed for approved website-login sync)", ErrInvalidItem, EnableRealSyncEnv)
		}
		key := item.UUID + "\x00" + item.Field
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("%w: duplicate item %s/%s", ErrInvalidItem, item.UUID, item.Field)
		}
		seen[key] = struct{}{}

		sealed, err := sealItem(params.RecipientPublicKey, bundleID, item, params.ExpiresAt.Unix())
		if err != nil {
			return nil, err
		}
		sealedItems = append(sealedItems, sealed)
	}

	bundle := &Bundle{
		Version:            FormatVersion,
		ID:                 bundleID,
		CreatedAt:          params.CreatedAt.Unix(),
		ExpiresAt:          params.ExpiresAt.Unix(),
		RecipientPublicKey: append([]byte(nil), params.RecipientPublicKey.Bytes()...),
		Items:              sealedItems,
	}
	payload, err := bundleSigningBytes(bundle)
	if err != nil {
		return nil, err
	}
	bundle.Signature = ed25519.Sign(params.IssuerPrivateKey, payload)
	return bundle, nil
}

func sealItem(recipientPub *ecdh.PublicKey, bundleID string, item PlainItem, expiresAt int64) (SealedItem, error) {
	ephemeralPriv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return SealedItem{}, err
	}
	shared, err := ephemeralPriv.ECDH(recipientPub)
	if err != nil {
		return SealedItem{}, fmt.Errorf("derive item key: %w", err)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return SealedItem{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return SealedItem{}, err
	}
	sealed := SealedItem{
		UUID:               item.UUID,
		Field:              item.Field,
		EphemeralPublicKey: append([]byte(nil), ephemeralPriv.PublicKey().Bytes()...),
		Salt:               salt,
		Nonce:              nonce,
	}
	key, err := hkdf.Key(sha256.New, shared, salt, keyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return SealedItem{}, err
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return SealedItem{}, err
	}
	sealed.Ciphertext = aead.Seal(nil, nonce, []byte(item.Value), itemAAD(bundleID, sealed, expiresAt))
	return sealed, nil
}

// VerifyBundle verifies version, expiry, recipient key, issuer signature and
// duplicate item identifiers without decrypting any value.
func VerifyBundle(bundle *Bundle, recipientPriv *ecdh.PrivateKey, issuerPub ed25519.PublicKey, now time.Time) error {
	if bundle == nil {
		return fmt.Errorf("%w: nil bundle", ErrInvalidItem)
	}
	if bundle.Version != FormatVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, bundle.Version)
	}
	if now.Unix() >= bundle.ExpiresAt {
		return ErrBundleExpired
	}
	if recipientPriv == nil {
		return ErrWrongRecipientKey
	}
	if len(bundle.RecipientPublicKey) == 0 || !equalBytes(bundle.RecipientPublicKey, recipientPriv.PublicKey().Bytes()) {
		return ErrWrongRecipientKey
	}
	if len(issuerPub) != ed25519.PublicKeySize || len(bundle.Signature) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	payload, err := bundleSigningBytes(bundle)
	if err != nil {
		return err
	}
	if !ed25519.Verify(issuerPub, payload, bundle.Signature) {
		return ErrInvalidSignature
	}
	seen := make(map[string]bool, len(bundle.Items))
	for _, sealed := range bundle.Items {
		if sealed.UUID == "" || sealed.Field == "" {
			return fmt.Errorf("%w: missing item uuid/field", ErrInvalidItem)
		}
		key := sealed.UUID + "\x00" + sealed.Field
		if seen[key] {
			return fmt.Errorf("%w: duplicate item %s/%s", ErrInvalidItem, sealed.UUID, sealed.Field)
		}
		seen[key] = true
	}
	return nil
}

// OpenBundle verifies the bundle, then decrypts non-revoked items. Callers
// that need one item should use OpenBundleItem so unrelated ciphertexts are
// never decrypted.
func OpenBundle(bundle *Bundle, recipientPriv *ecdh.PrivateKey, issuerPub ed25519.PublicKey, revocations *RevocationList, now time.Time) ([]PlainItem, error) {
	if err := VerifyBundle(bundle, recipientPriv, issuerPub, now); err != nil {
		return nil, err
	}
	items := make([]PlainItem, 0, len(bundle.Items))
	for _, sealed := range bundle.Items {
		if revocations != nil && revocations.IsRevoked(bundle.ID, sealed.UUID, sealed.Field) {
			continue
		}
		plain, err := openItem(recipientPriv, bundle.ID, bundle.ExpiresAt, sealed)
		if err != nil {
			return nil, err
		}
		items = append(items, plain)
	}
	return items, nil
}

// OpenBundleItem verifies the complete signed bundle but decrypts only the
// exact requested UUID/field. All other ciphertexts remain unopened.
func OpenBundleItem(bundle *Bundle, recipientPriv *ecdh.PrivateKey, issuerPub ed25519.PublicKey, revocations *RevocationList, now time.Time, uuid, field string) (PlainItem, error) {
	if strings.TrimSpace(uuid) == "" || strings.TrimSpace(field) == "" {
		return PlainItem{}, fmt.Errorf("%w: uuid and field required", ErrInvalidItem)
	}
	if err := VerifyBundle(bundle, recipientPriv, issuerPub, now); err != nil {
		return PlainItem{}, err
	}
	if revocations != nil && revocations.IsRevoked(bundle.ID, uuid, field) {
		return PlainItem{}, ErrItemRevoked
	}
	for _, sealed := range bundle.Items {
		if sealed.UUID != uuid || sealed.Field != field {
			continue
		}
		return openItem(recipientPriv, bundle.ID, bundle.ExpiresAt, sealed)
	}
	return PlainItem{}, ErrItemNotFound
}

func openItem(recipientPriv *ecdh.PrivateKey, bundleID string, expiresAt int64, sealed SealedItem) (PlainItem, error) {
	if sealed.UUID == "" || sealed.Field == "" {
		return PlainItem{}, fmt.Errorf("%w: missing uuid/field", ErrInvalidItem)
	}
	if len(sealed.EphemeralPublicKey) != 32 || len(sealed.Nonce) != chacha20poly1305.NonceSize || len(sealed.Salt) == 0 {
		return PlainItem{}, ErrDecrypt
	}
	ephemeralPub, err := ecdh.X25519().NewPublicKey(sealed.EphemeralPublicKey)
	if err != nil {
		return PlainItem{}, ErrDecrypt
	}
	shared, err := recipientPriv.ECDH(ephemeralPub)
	if err != nil {
		return PlainItem{}, ErrDecrypt
	}
	key, err := hkdf.Key(sha256.New, shared, sealed.Salt, keyInfo, chacha20poly1305.KeySize)
	if err != nil {
		return PlainItem{}, ErrDecrypt
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return PlainItem{}, ErrDecrypt
	}
	plaintext, err := aead.Open(nil, sealed.Nonce, sealed.Ciphertext, itemAAD(bundleID, sealed, expiresAt))
	if err != nil {
		return PlainItem{}, ErrDecrypt
	}
	return PlainItem{UUID: sealed.UUID, Field: sealed.Field, Value: string(plaintext)}, nil
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}

// Revocation targets a bundle/item/field. Empty BundleID or ItemUUID acts as a
// wildcard for that scope.
type Revocation struct {
	BundleID  string `json:"bundle_id,omitempty"`
	ItemUUID  string `json:"item_uuid,omitempty"`
	Field     string `json:"field,omitempty"`
	Reason    string `json:"reason,omitempty"`
	RevokedAt int64  `json:"revoked_at"`
}

// RevocationList is checked before decryption. Signed lists include Revision,
// IssuedAt and an Ed25519 Signature by the Mac issuer key; RevocationTracker
// verifies signatures and rejects rollback to an older revision.
type RevocationList struct {
	Version   int          `json:"version"`
	Revision  int64        `json:"revision,omitempty"`
	IssuedAt  int64        `json:"issued_at,omitempty"`
	Revoked   []Revocation `json:"revoked"`
	Signature []byte       `json:"signature,omitempty"`
}

func (r *RevocationList) IsRevoked(bundleID, uuid, field string) bool {
	if r == nil {
		return false
	}
	for _, rev := range r.Revoked {
		if rev.BundleID != "" && rev.BundleID != bundleID {
			continue
		}
		if rev.ItemUUID != "" && rev.ItemUUID != uuid {
			continue
		}
		if rev.Field != "" && rev.Field != field {
			continue
		}
		return true
	}
	return false
}

func LoadRevocationFile(path string) (*RevocationList, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var list RevocationList
	if err := json.Unmarshal(data, &list); err != nil {
		return nil, fmt.Errorf("parse revocation list: %w", err)
	}
	if list.Version == 0 {
		list.Version = RevocationListVersion
	}
	if list.Version != RevocationListVersion {
		return nil, fmt.Errorf("%w: revocation list version %d", ErrUnsupportedVersion, list.Version)
	}
	return &list, nil
}

func SaveRevocationFile(path string, list *RevocationList) error {
	if list == nil {
		return errors.New("nil revocation list")
	}
	copyList := *list
	copyList.Version = RevocationListVersion
	data, err := json.MarshalIndent(&copyList, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o600)
}

// DecryptRequest asks the mock VM flow for one approved bundle item.
type DecryptRequest struct {
	Agent  string `json:"agent"`
	UUID   string `json:"uuid"`
	Field  string `json:"field"`
	Reason string `json:"reason"`
}

// VMDecryptFlow is the mock decrypt-only-after-approval flow for a synced
// bundle. It does not expose a get_secret/list-all-secrets operation.
type VMDecryptFlow struct {
	Bundle              *Bundle
	RecipientPrivateKey *ecdh.PrivateKey
	IssuerPublicKey     ed25519.PublicKey
	Revocations         *RevocationList
	Approver            agentvault.Approver
	Auditor             *agentvault.Auditor
	Now                 func() time.Time
}

func (f *VMDecryptFlow) now() time.Time {
	if f.Now == nil {
		return time.Now()
	}
	return f.Now()
}

// DecryptItem requires approval bound to the requested item/reason, then
// decrypts only that item if the bundle is valid, unexpired and unrevoked.
func (f *VMDecryptFlow) DecryptItem(ctx context.Context, req DecryptRequest) (string, error) {
	if req.UUID == "" || req.Field == "" {
		return "", fmt.Errorf("%w: uuid and field required", ErrInvalidItem)
	}
	if strings.TrimSpace(req.Reason) == "" {
		return "", agentvault.ErrReasonRequired
	}
	if f.Revocations != nil && f.Bundle != nil && f.Revocations.IsRevoked(f.Bundle.ID, req.UUID, req.Field) {
		_ = f.audit(map[string]any{
			"event":  "bundle_decrypt",
			"uuid":   req.UUID,
			"field":  req.Field,
			"agent":  req.Agent,
			"result": "revoked",
		})
		return "", ErrItemRevoked
	}
	approver := f.Approver
	if approver == nil {
		approver = agentvault.UnavailableApprover{}
	}
	agent := strings.TrimSpace(req.Agent)
	if agent == "" {
		agent = "vm-sync-bundle"
	}
	approvalReq := agentvault.ApprovalRequest{
		Agent:          agent,
		Cwd:            "/",
		UUID:           req.UUID,
		Title:          "Synced selected-key bundle",
		Field:          req.Field,
		Env:            "(sync-bundle)",
		Reason:         req.Reason,
		Argv:           []string{"sync-bundle:decrypt-one"},
		TimeoutSeconds: 120,
	}
	approved, err := approver.Approve(ctx, approvalReq)
	auditEvent := map[string]any{
		"event":    "bundle_approval",
		"approved": approved && err == nil,
		"agent":    req.Agent,
		"uuid":     req.UUID,
		"field":    req.Field,
		"reason":   strings.TrimSpace(req.Reason),
	}
	if err != nil {
		auditEvent["approval_error"] = err.Error()
	}
	_ = f.audit(auditEvent)
	if err != nil {
		return "", err
	}
	if !approved {
		return "", agentvault.ErrApprovalDenied
	}

	if f.Bundle != nil && f.Revocations != nil && f.Revocations.IsRevoked(f.Bundle.ID, req.UUID, req.Field) {
		return "", ErrItemRevoked
	}
	items, err := OpenBundle(f.Bundle, f.RecipientPrivateKey, f.IssuerPublicKey, f.Revocations, f.now())
	if err != nil {
		_ = f.audit(map[string]any{
			"event":  "bundle_decrypt",
			"uuid":   req.UUID,
			"field":  req.Field,
			"result": "error",
		})
		return "", err
	}
	for _, item := range items {
		if item.UUID == req.UUID && item.Field == req.Field {
			_ = f.audit(map[string]any{
				"event":  "bundle_decrypt",
				"uuid":   req.UUID,
				"field":  req.Field,
				"result": "ok",
			})
			return item.Value, nil
		}
	}
	_ = f.audit(map[string]any{
		"event":  "bundle_decrypt",
		"uuid":   req.UUID,
		"field":  req.Field,
		"result": "not_found",
	})
	return "", ErrItemNotFound
}

func (f *VMDecryptFlow) audit(event map[string]any) error {
	if f.Auditor == nil {
		return nil
	}
	return f.Auditor.Append(event)
}
