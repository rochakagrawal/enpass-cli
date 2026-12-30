package passkey

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type storedCredential struct {
	Version             int                 `json:"version"`
	Credential          webauthn.Credential `json:"credential"`
	EnrollmentTokenHash string              `json:"enrollment_token_hash"`
	RegisteredAt        int64               `json:"registered_at"`
}

type enrollmentTokenFile struct {
	Version   int    `json:"version"`
	Token     string `json:"token"`
	CreatedAt int64  `json:"created_at"`
	ExpiresAt int64  `json:"expires_at"`
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

func randomToken() (string, error) {
	raw, err := randomBytes(32)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func hashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func atomicWriteFile(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create state directory: %w", err)
		}
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename state file: %w", err)
	}
	return nil
}

func atomicWriteJSON(path string, value any, mode os.FileMode) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWriteFile(path, data, mode)
}

func checkPrivateFile(path string, expectedMode os.FileMode) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("file %s must be 0600 (found %04o)", path, info.Mode().Perm())
	}
	_ = expectedMode
	return os.ReadFile(path)
}

// WriteEnrollmentToken generates a new one-time enrollment token into a 0600
// JSON file. It never prints or returns the token itself, only the expiry.
func WriteEnrollmentToken(path string, ttl time.Duration, now time.Time) (int64, error) {
	if path == "" {
		return 0, errors.New("enrollment token path is required")
	}
	if now.IsZero() {
		now = time.Now()
	}
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	token, err := randomToken()
	if err != nil {
		return 0, err
	}
	expiresAt := now.Add(ttl).Unix()
	file := enrollmentTokenFile{
		Version:   1,
		Token:     token,
		CreatedAt: now.Unix(),
		ExpiresAt: expiresAt,
	}
	if err := atomicWriteJSON(path, file, 0o600); err != nil {
		return 0, err
	}
	return expiresAt, nil
}

func readEnrollmentToken(path string) (enrollmentTokenFile, error) {
	var file enrollmentTokenFile
	data, err := checkPrivateFile(path, 0o600)
	if err != nil {
		return file, err
	}
	if err := json.Unmarshal(data, &file); err != nil {
		return file, errors.New("invalid enrollment token file")
	}
	if file.Version != 1 || file.Token == "" || file.ExpiresAt <= 0 {
		return file, errors.New("invalid enrollment token file")
	}
	return file, nil
}

func loadStoredCredential(path string) (*storedCredential, error) {
	data, err := checkPrivateFile(path, 0o600)
	if err != nil {
		return nil, err
	}
	var stored storedCredential
	if err := json.Unmarshal(data, &stored); err != nil {
		return nil, errors.New("invalid stored credential file")
	}
	if stored.Version != 1 || len(stored.Credential.ID) == 0 || len(stored.Credential.PublicKey) == 0 {
		return nil, errors.New("invalid stored credential file")
	}
	return &stored, nil
}

func saveStoredCredential(path string, stored *storedCredential) error {
	if path == "" {
		return errors.New("credential path is required")
	}
	return atomicWriteJSON(path, stored, 0o600)
}
