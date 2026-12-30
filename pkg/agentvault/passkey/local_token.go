package passkey

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LocalTokenHeader is the bearer token required by the relay's localhost
// runner API. The token is a local process-authorization check (Muse/OpenCode
// runners), not containment against server root or other same-UID processes
// that can read the 0600 token file.
const LocalAPITokenMinLen = 32

// LoadOrCreateLocalToken reads a 0600 local API bearer token file, generating
// one atomically when absent. The token is never logged.
func LoadOrCreateLocalToken(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("local API token file path is required")
	}
	if data, err := os.ReadFile(path); err == nil {
		token := strings.TrimSpace(string(data))
		if len(token) < LocalAPITokenMinLen {
			return "", fmt.Errorf("local API token file %s is invalid", path)
		}
		return token, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	token := base64.RawURLEncoding.EncodeToString(raw)
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(token+"\n"), 0o600); err != nil {
		return "", err
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return "", err
	}
	return token, nil
}

// LoadLocalToken reads an existing local API token file (0600).
func LoadLocalToken(path string) (string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return "", errors.New("local API token file path is required")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(data))
	if len(token) < LocalAPITokenMinLen {
		return "", fmt.Errorf("local API token file %s is invalid", path)
	}
	return token, nil
}

func localTokenMatches(expected, header string) bool {
	if expected == "" {
		return false
	}
	const prefix = "Bearer "
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := strings.TrimSpace(strings.TrimPrefix(header, prefix))
	if len(got) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(expected)) == 1
}
