//go:build windows
// +build windows

package unlock

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"github.com/sirupsen/logrus"
	"golang.org/x/sys/windows"
)

// BiometricStore on Windows keeps the same interface as the macOS Keychain
// store but protects the derived vault database key with Windows DPAPI
// (CurrentUser scope) in %LocalAppData%\enpass-cli\<sha256(vault)>.dpapi.
// No master password is stored and no Touch ID equivalent is required, so
// -biometric -remember unlocks silently after the first master-password run.
type BiometricStore struct {
	logger              logrus.Logger
	account             string
	path                string
	wasReadSuccessfully bool
	remember            bool
}

const dpapiEntropy = "enpass-cli.vault-key.v1"

func NewBiometricStore(account string, logLevel logrus.Level) (*BiometricStore, error) {
	if account == "" {
		return nil, errors.New("empty credential store account")
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return nil, fmt.Errorf("could not locate local app data: %w", err)
	}
	sum := sha256.Sum256([]byte(account))
	store := &BiometricStore{
		logger:  *logrus.New(),
		account: account,
		path:    filepath.Join(base, "enpass-cli", hex.EncodeToString(sum[:])+".dpapi"),
	}
	store.logger.SetLevel(logLevel)
	return store, nil
}

// SetRemember is accepted for parity with the macOS store. Windows has no
// biometric prompt, so reads always use the DPAPI-protected key when present.
func (store *BiometricStore) SetRemember(remember bool) {
	store.remember = remember
}

func (store *BiometricStore) Read() ([]byte, error) {
	store.logger.Debug("reading credentials from Windows DPAPI store")
	data, err := os.ReadFile(store.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	key, err := dpapiUnprotect(data)
	if err != nil {
		return nil, fmt.Errorf("could not decrypt Windows DPAPI vault key: %w", err)
	}
	store.wasReadSuccessfully = len(key) > 0
	return key, nil
}

func (store *BiometricStore) Write(dbKey []byte) error {
	if store.wasReadSuccessfully {
		return nil
	}
	if len(dbKey) == 0 {
		return errors.New("empty database key")
	}
	store.logger.Debug("writing credentials to Windows DPAPI store")
	protected, err := dpapiProtect(dbKey)
	if err != nil {
		return err
	}
	dir := filepath.Dir(store.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", store.path, os.Getpid())
	if err := os.WriteFile(tmp, protected, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, store.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (store *BiometricStore) Clean() error {
	store.wasReadSuccessfully = false
	err := os.Remove(store.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func dataBlob(data []byte) *windows.DataBlob {
	if len(data) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(data)), Data: &data[0]}
}

func dpapiProtect(data []byte) ([]byte, error) {
	entropy := []byte(dpapiEntropy)
	var out windows.DataBlob
	if err := windows.CryptProtectData(
		dataBlob(data),
		nil,
		dataBlob(entropy),
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&out,
	); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	result := make([]byte, out.Size)
	copy(result, unsafe.Slice(out.Data, out.Size))
	return result, nil
}

func dpapiUnprotect(data []byte) ([]byte, error) {
	entropy := []byte(dpapiEntropy)
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(
		dataBlob(data),
		nil,
		dataBlob(entropy),
		0,
		nil,
		windows.CRYPTPROTECT_UI_FORBIDDEN,
		&out,
	); err != nil {
		return nil, err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	result := make([]byte, out.Size)
	copy(result, unsafe.Slice(out.Data, out.Size))
	return result, nil
}
