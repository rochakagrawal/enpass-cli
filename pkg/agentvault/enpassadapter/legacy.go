package enpassadapter

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/hazcod/enpass-cli/pkg/enpass"
	"github.com/hazcod/enpass-cli/pkg/unlock"
	"github.com/sirupsen/logrus"
	"golang.org/x/term"
)

// PromptCredentialProvider reads the Enpass master password from /dev/tty in
// the broker process. It is never sourced from MASTERPW or ENP_PIN* and is not
// exercised by tests in this phase.
type PromptCredentialProvider struct {
	Prompt string
}

func (p PromptCredentialProvider) MasterPassword(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open controlling terminal for vault credential: %w", err)
	}
	defer tty.Close()
	prompt := p.Prompt
	if prompt == "" {
		prompt = "Enpass master password (broker-local, never env): "
	}
	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, err
	}
	password, err := term.ReadPassword(int(tty.Fd()))
	if _, newlineErr := fmt.Fprintln(tty); err == nil && newlineErr != nil {
		err = newlineErr
	}
	if err != nil {
		return nil, fmt.Errorf("read vault credential: %w", err)
	}
	return password, nil
}

// OpenLegacyEnpass opens the existing enpass-cli vault path inside the broker.
// It must only be passed as GateDeps.Opener to OpenGated. Only the sensitive
// (password) field per UUID is exposed by the current upstream API; a full
// UUID+field reader still needs a small upstream helper before real use.
func OpenLegacyEnpass(ctx context.Context, cfg Config, masterPassword []byte) (FieldReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	vault, err := enpass.NewVault(cfg.VaultPath, logrus.ErrorLevel)
	if err != nil {
		return nil, err
	}
	creds := &enpass.VaultCredentials{Password: string(masterPassword)}
	if err := vault.Open(creds); err != nil {
		vault.Close()
		return nil, err
	}
	return &legacyReader{vault: vault}, nil
}

// openLegacyEnpassBiometric reuses the existing enpass-cli biometric store:
// Touch ID (LocalAuthentication) unlocks the stored derived DB key from
// Keychain, then the vault is opened with that in-memory key. The key is never
// logged, returned, or shown to the agent, and is zeroed after Open.
func openLegacyEnpassBiometric(ctx context.Context, cfg Config) (FieldReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolvedPath, err := filepath.EvalSymlinks(cfg.VaultPath)
	if err != nil {
		return nil, fmt.Errorf("resolve real vault path: %w", err)
	}
	// Existing enpass-cli uses the full resolved vault path as the Keychain
	// account string (see cmd/enpasscli initializeBiometricStore).
	store, err := unlock.NewBiometricStore(resolvedPath, logrus.ErrorLevel)
	if err != nil {
		return nil, fmt.Errorf("prepare existing biometric vault unlock: %w", err)
	}
	dbKey, err := store.Read()
	if err != nil {
		return nil, fmt.Errorf("unlock vault with existing Touch ID/Keychain item: %w", err)
	}
	defer ZeroBytes(dbKey)
	if len(dbKey) == 0 {
		return nil, errors.New("no stored biometric vault key; unlock once with enpass-cli -biometric in your own terminal")
	}

	vault, err := enpass.NewVault(cfg.VaultPath, logrus.ErrorLevel)
	if err != nil {
		return nil, err
	}
	creds := &enpass.VaultCredentials{DBKey: dbKey}
	if err := vault.Open(creds); err != nil {
		vault.Close()
		return nil, err
	}
	return &legacyReader{vault: vault}, nil
}

// openLegacyEnpassBiometricAfterApproval opens the existing enpass-cli
// biometric store WITHOUT any LocalAuthentication prompt. It is only allowed
// when the single combined item approval was performed by the native helper
// with auth_method="biometrics" and that approval is bound to this request.
// It reads the existing plain generic-password Keychain item directly via the
// existing remember path, never logs/returns the key, and zeroes it after Open.
func openLegacyEnpassBiometricAfterApproval(ctx context.Context, cfg Config, authMethod string) (FieldReader, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if authMethod != "biometrics" {
		return nil, fmt.Errorf("%w: auth_method=%q", ErrBiometricApprovalRequired, authMethod)
	}
	resolvedPath, err := filepath.EvalSymlinks(cfg.VaultPath)
	if err != nil {
		return nil, fmt.Errorf("resolve real vault path: %w", err)
	}
	// Existing enpass-cli uses the full resolved vault path as the Keychain
	// account string (see cmd/enpasscli initializeBiometricStore).
	store, err := unlock.NewBiometricStore(resolvedPath, logrus.ErrorLevel)
	if err != nil {
		return nil, fmt.Errorf("prepare existing biometric vault unlock: %w", err)
	}
	// SetRemember(true) skips the redundant LAContext prompt; this path is
	// only reached after the native helper's single Touch ID approval.
	store.SetRemember(true)
	dbKey, err := store.Read()
	if err != nil {
		return nil, fmt.Errorf("read stored vault key after biometric approval: %w", err)
	}
	defer ZeroBytes(dbKey)
	if len(dbKey) == 0 {
		return nil, errors.New("no stored biometric vault key; unlock once with enpass-cli -biometric in your own terminal")
	}

	vault, err := enpass.NewVault(cfg.VaultPath, logrus.ErrorLevel)
	if err != nil {
		return nil, err
	}
	creds := &enpass.VaultCredentials{DBKey: dbKey}
	if err := vault.Open(creds); err != nil {
		vault.Close()
		return nil, err
	}
	return &legacyReader{vault: vault}, nil
}

type legacyReader struct {
	vault *enpass.Vault
}

func (r *legacyReader) GetField(ctx context.Context, uuid, field string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	var card *enpass.Card
	var err error
	switch strings.ToLower(strings.TrimSpace(field)) {
	case "password", "sensitive":
		card, err = r.vault.GetEntryByUUID(uuid)
	case "username", "email", "login":
		card, err = r.vault.GetFieldByUUID(uuid, field, "username", "email", "login")
	default:
		return "", fmt.Errorf("%w: field %q is not supported by the legacy reader", ErrUnsupportedField, field)
	}
	if err != nil {
		return "", err
	}
	if card == nil {
		return "", errors.New("entry not found")
	}
	if card.IsTrashed() || card.IsDeleted() {
		return "", errors.New("entry is trashed or deleted")
	}
	return card.Decrypt()
}

// OpenBiometricVaultForExport opens the existing enpass-cli biometric vault
// store for the Mac-side sync exporter. It performs Rochak's Touch ID unlock
// through the same stored derived-key path, returns a narrow FieldReader, and
// is only called by the explicit exporter command in Rochak's Terminal (never
// by the agent broker/consumer).
func OpenBiometricVaultForExport(ctx context.Context, vaultPath string) (*RealVaultSource, error) {
	if strings.TrimSpace(vaultPath) == "" {
		return nil, errors.New("vault path is required")
	}
	reader, err := openLegacyEnpassBiometric(ctx, Config{VaultPath: vaultPath})
	if err != nil {
		return nil, err
	}
	if reader == nil {
		return nil, errors.New("biometric vault opener returned no reader")
	}
	return &RealVaultSource{reader: reader}, nil
}

func (r *legacyReader) Close() error {
	if r.vault != nil {
		r.vault.Close()
	}
	return nil
}
