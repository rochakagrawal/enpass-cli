package passkey

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
)

// softAuthenticator is a test-only ES256 software authenticator that emits
// WebAuthn registration (attestation none) and assertion responses. It is
// never used by the production relay.
type softAuthenticator struct {
	key       *ecdsa.PrivateKey
	credID    []byte
	rpID      string
	origin    string
	signCount uint32
}

func newSoftAuthenticator(t *testing.T, rpID, origin string) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	credID := make([]byte, 32)
	if _, err := rand.Read(credID); err != nil {
		t.Fatal(err)
	}
	return &softAuthenticator{key: key, credID: credID, rpID: rpID, origin: origin}
}

func (a *softAuthenticator) cosePublicKey(t *testing.T) []byte {
	t.Helper()
	x := make([]byte, 32)
	y := make([]byte, 32)
	a.key.PublicKey.X.FillBytes(x)
	a.key.PublicKey.Y.FillBytes(y)
	data, err := webauthncbor.Marshal(map[int]any{
		1:  2,
		3:  -7,
		-1: 1,
		-2: x,
		-3: y,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func clientDataJSON(t *testing.T, ceremony, challenge, origin string) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"type":        ceremony,
		"challenge":   challenge,
		"origin":      origin,
		"crossOrigin": false,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func (a *softAuthenticator) create(t *testing.T, challenge string) []byte {
	t.Helper()
	rpHash := sha256.Sum256([]byte(a.rpID))
	var authData []byte
	authData = append(authData, rpHash[:]...)
	flags := byte(protocol.FlagUserPresent | protocol.FlagUserVerified | protocol.FlagAttestedCredentialData)
	authData = append(authData, flags)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], a.signCount)
	authData = append(authData, counter[:]...)
	authData = append(authData, make([]byte, 16)...) // zero AAGUID
	var credLen [2]byte
	binary.BigEndian.PutUint16(credLen[:], uint16(len(a.credID)))
	authData = append(authData, credLen[:]...)
	authData = append(authData, a.credID...)
	authData = append(authData, a.cosePublicKey(t)...)

	attObj, err := webauthncbor.Marshal(map[string]any{
		"fmt":      "none",
		"attStmt":  map[string]any{},
		"authData": authData,
	})
	if err != nil {
		t.Fatal(err)
	}
	cd := clientDataJSON(t, "webauthn.create", challenge, a.origin)
	resp := map[string]any{
		"id":                      base64.RawURLEncoding.EncodeToString(a.credID),
		"rawId":                   base64.RawURLEncoding.EncodeToString(a.credID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"transports":        []string{"internal", "hybrid"},
		},
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type assertSpec struct {
	challenge  string
	origin     string
	rpID       string
	credential []byte
	key        *ecdsa.PrivateKey
	signCount  *uint32
	omitUV     bool
}

func (a *softAuthenticator) assert(t *testing.T, challenge string, spec assertSpec) []byte {
	t.Helper()
	if spec.challenge != "" {
		challenge = spec.challenge
	}
	origin := a.origin
	if spec.origin != "" {
		origin = spec.origin
	}
	rpID := a.rpID
	if spec.rpID != "" {
		rpID = spec.rpID
	}
	credID := a.credID
	if spec.credential != nil {
		credID = spec.credential
	}
	key := a.key
	if spec.key != nil {
		key = spec.key
	}
	var count uint32
	if spec.signCount != nil {
		count = *spec.signCount
	} else {
		a.signCount++
		count = a.signCount
	}
	rpHash := sha256.Sum256([]byte(rpID))
	flags := byte(protocol.FlagUserPresent | protocol.FlagUserVerified)
	if spec.omitUV {
		flags = byte(protocol.FlagUserPresent)
	}
	var authData []byte
	authData = append(authData, rpHash[:]...)
	authData = append(authData, flags)
	var counter [4]byte
	binary.BigEndian.PutUint32(counter[:], count)
	authData = append(authData, counter[:]...)

	cd := clientDataJSON(t, "webauthn.get", challenge, origin)
	clientHash := sha256.Sum256(cd)
	sigData := append(append([]byte(nil), authData...), clientHash[:]...)
	digest := sha256.Sum256(sigData)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	resp := map[string]any{
		"id":                      base64.RawURLEncoding.EncodeToString(credID),
		"rawId":                   base64.RawURLEncoding.EncodeToString(credID),
		"type":                    "public-key",
		"authenticatorAttachment": "platform",
		"clientExtensionResults":  map[string]any{},
		"response": map[string]any{
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(cd),
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	}
	data, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
