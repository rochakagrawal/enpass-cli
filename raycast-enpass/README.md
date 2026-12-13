# Enpass Secrets — Raycast extension

Search your Enpass vault from Raycast and copy any field — password, Client ID/Secret, username, URL, or the current TOTP code — using a pinned build of [enpass-cli](https://github.com/hazcod/enpass-cli) from the fork [rochakagrawal/enpass-cli](https://github.com/rochakagrawal/enpass-cli) (base commit `c288645`, branch `audited`).

Read-only commands only (`show`, `dryrun`). No network code, no `MASTERPW` environment variable.

## Requirements

- macOS with Touch ID enrolled.
- `enpasscli` built from the fork (expected at `/opt/homebrew/bin/enpasscli`):

  ```sh
  cd enpass-cli && go build -o /opt/homebrew/bin/enpasscli ./cmd/enpasscli
  ```

- **Full Disk Access for Raycast.** Enpass keeps the vault inside its own macOS container, which macOS blocks from everything else. System Settings → Privacy & Security → Full Disk Access → add Raycast, then quit and reopen Raycast.

## First run

1. Run **Unlock Vault with Master Password** once. enpasscli needs the master password a single time to cache the derived key in your login keychain; the password goes to its hidden prompt and is not stored anywhere.
2. After that, **Search Enpass** unlocks with Touch ID only.

## How it works

- **Vault folder.** The preference is a starting point: the extension looks for `vault.enpassdb` in that folder, its parents, and Enpass's standard container location (`~/Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass/Enpass/Vaults/primary`). If several vaults exist, the most recently modified one wins.
- **One unlock per open.** A single `enpasscli -json -detailed -biometric -nonInteractive -vault=<path> show` call loads every entry. The result is shared between the effect runs Raycast's development build performs, and cached for two minutes, so reopening the command does not prompt Touch ID again. `⌘R` forces a fresh read (and a new Touch ID prompt).
- **Search is local.** Typing filters the already-loaded rows, so there is no CLI call per keystroke.
- **Secrets stay off screen.** `sensitive` fields render as dots; copying uses Raycast's concealed clipboard. TOTP codes are derived locally from the stored secret and roll over on 30-second boundaries.
- **Notes, sections and custom fields** are all first-class rows; section labels become context ("INCOMING · Port No.").

## JSON shape this parses

`enpasscli -json -detailed show` at `c288645` returns entries with nested `fields`:

```json
[
  {
    "uuid": "489e13cc-…",
    "title": "Whatever",
    "subtitle": "johndoe@whatever.com",
    "category": "login",
    "fields": [
      { "type": "username", "value": "johndoe@whatever.com" },
      { "type": "password", "sensitive": true, "value": "…" },
      { "type": "section", "label": "INCOMING" },
      { "type": "text", "label": "URL", "value": "https://…" },
      { "type": "totp", "label": "TOTP", "sensitive": true, "value": "<base32>", "totp_code": "123456" }
    ]
  }
]
```

The original hand-written draft assumed a flat `{ title, fieldName: value }` object, which produced no fields at all. This version parses `fields[]`, keeps `section` rows as context, and treats `sensitive` and `totp` values as secrets.

## Development

```sh
npm install
npm run dev     # ray develop — registers the dev extension in Raycast
npm run build   # type-check and build
```
