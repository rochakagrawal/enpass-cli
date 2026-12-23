package enpassadapter

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/hazcod/enpass-cli/pkg/enpass"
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

type legacyReader struct {
	vault *enpass.Vault
}

func (r *legacyReader) GetField(ctx context.Context, uuid, field string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if field != "password" && field != "sensitive" {
		return "", fmt.Errorf("%w: field %q (only sensitive/password field is supported by the current Enpass API)", ErrUnsupportedField, field)
	}
	card, err := r.vault.GetEntryByUUID(uuid)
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

func (r *legacyReader) Close() error {
	if r.vault != nil {
		r.vault.Close()
	}
	return nil
}
