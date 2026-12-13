# Enpass Secrets — Raycast extension

Search your Enpass vault from Raycast and copy any field: password, Client ID/Secret, username, or the current TOTP code.

It talks only to a pinned build of [enpass-cli](https://github.com/hazcod/enpass-cli) (fork: [rochakagrawal/enpass-cli](https://github.com/rochakagrawal/enpass-cli), base commit `c288645`), read-only commands only (`show`), unlocked with macOS biometrics. No network code, no `MASTERPW` environment variable.

## Requirements

- macOS with Touch ID enrolled for the Enpass vault.
- `enpasscli` built from the fork at `audited` (expected at `/opt/homebrew/bin/enpasscli`):

  ```sh
  cd enpass-cli && go build -o /opt/homebrew/bin/enpasscli ./cmd/enpasscli
  ```

- The folder that contains `vault.enpassdb`, set in the extension preferences. The default is Enpass's macOS container:

  `~/Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass/vaults/primary`

  Reading that folder requires **Full Disk Access** for Raycast (System Settings → Privacy & Security → Full Disk Access). Without it the extension shows a "could not read the Enpass vault" error.

## How it works

1. On open, it runs one `enpasscli -json -detailed -biometric -nonInteractive -vault=<path> show`, which prompts Touch ID once and unlocks the vault (result cached by enpass-cli's own unlock cache).
2. Every non-empty field of every entry becomes a row, grouped per entry. Search is local, so typing is instant — no CLI call per keystroke.
3. Values of `sensitive` fields are never rendered on screen; copying uses Raycast's concealed clipboard. TOTP codes are computed locally from the stored secret and roll over every 30 seconds.
4. `⌘R` re-runs the CLI and refreshes the vault.

## JSON shape this parses

`enpasscli -json -detailed show` at `c288645` returns an array of entries, each with nested `fields`:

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

The original hand-written draft assumed a flat `{ title, fieldName: value }` object and therefore produced no fields; this version parses `fields[]`, keeps section labels (`section` rows) as context, and treats `sensitive`/`totp` values as secrets.

## Development

```sh
npm install
npm run dev     # ray develop — registers the dev extension in Raycast
npm run build   # type-checks and builds
```
