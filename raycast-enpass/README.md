# Enpass Secrets — Raycast extension

Search your Enpass vault from Raycast and copy any field — password, Client ID/Secret, username, URL, or the current TOTP code — using a pinned build of [enpass-cli](https://github.com/hazcod/enpass-cli) from the fork [rochakagrawal/enpass-cli](https://github.com/rochakagrawal/enpass-cli) (base commit `c288645`, branch `audited`).

No network code. Master passwords are only passed transiently via `MASTERPW` on Windows first unlock; macOS uses Touch ID/Keychain.

## Requirements

- macOS with Touch ID enrolled, or Windows 10/11 with Raycast for Windows.
- `enpasscli` built from the fork:
  - macOS: `/opt/homebrew/bin/enpasscli`
  - Windows: `%LOCALAPPDATA%\enpass-cli\enpasscli.exe` (or set the binary path preference)

  ```sh
  cd enpass-cli && go build -o /opt/homebrew/bin/enpasscli ./cmd/enpasscli
  ```

  On Windows, build the Go fork with CGO/SQLCipher and MinGW and place
  `enpasscli.exe` at the path above:

  ```powershell
  $env:CGO_ENABLED = "1"
  $env:GOOS = "windows"
  $env:GOARCH = "amd64"
  $env:CC = "x86_64-w64-mingw32-gcc"
  go build -o enpasscli.exe ./cmd/enpasscli
  ```

- **Full Disk Access for Raycast.** Enpass keeps the vault inside its own macOS container, which macOS blocks from everything else. System Settings → Privacy & Security → Full Disk Access → add Raycast, then quit and reopen Raycast.

## First run (once, in a terminal)

enpasscli needs the master password a single time so it can cache the derived vault key in your login keychain:

```sh
enpasscli -biometric -vault "~/Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass/Enpass/Vaults/primary" dryrun
```

Approve Touch ID, type the master password, and wait for the command to exit. After that,
**Search Enpass** unlocks with Touch ID only. The password is never stored; only the derived key is,
and it is read back with Touch ID.

This terminal step needs Full Disk Access for whichever app runs it (or run it from a shell that has it).

## Windows first run (no terminal step)

On Windows there is no Touch ID/Keychain equivalent. Open **Search Enpass** (or
**Create Login Entry**) once and enter the Enpass master password in the form.
`enpasscli.exe` derives the vault key and stores only that derived key protected
with **Windows DPAPI (CurrentUser)** at:

`%LOCALAPPDATA%\enpass-cli\<sha256(vault-path)>.dpapi`

Later opens call `enpasscli.exe -biometric -remember -nonInteractive` and unlock
silently from that DPAPI key; the master password itself is never saved. If the
master password changes, the next open prompts once and replaces the saved key.
To forget it:

```powershell
enpasscli.exe -vault "%USERPROFILE%\Documents\Enpass\Vaults\primary" forget
```

Vault detection checks the saved preference and standard Windows locations:
`%USERPROFILE%\Documents\Enpass\Vaults`, `%APPDATA%\Sinew Software Systems Pvt Ltd\Enpass`,
and the Microsoft Store `LocalState\Vaults` package folder. macOS-only features
(Agent Export, ScreenDropX floating reference) are hidden/unavailable on Windows.

## How it works

- **Vault folder.** The preference is a starting point: the extension looks for `vault.enpassdb` in that folder, its parents, and Enpass's standard container location (`~/Library/Containers/in.sinew.Enpass-Desktop.App/Data/Library/Application Support/Enpass/Enpass/Vaults/primary`). If several vaults exist, the most recently modified one wins.
- **One unlock per open.** A single `enpasscli -json -detailed -biometric -nonInteractive -vault=<path> show` call loads every entry. The result is shared between the effect runs Raycast's development build performs, and cached for two minutes, so reopening the command does not prompt Touch ID again. `⌘R` forces a fresh read (and a new Touch ID prompt).
- **Ranked search.** An entry-title or field-name match sorts first; a match buried in a URL, username or notes row sorts last. Within an entry, key fields are shown first in scan order — username/email, URL, password, notes — followed by other fields in their original vault order. Secret values are never searched, so a shared password cannot be discovered through the search bar.
- **Search is local.** Typing filters the already-loaded rows, so there is no CLI call per keystroke.
- **Secrets stay off screen.** `sensitive` fields render as dots; copied values (including passwords) are deliberately not concealed, so Search Enpass copies appear in Raycast Clipboard History. TOTP codes are derived locally from the stored secret and roll over on 30-second boundaries.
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
npm run dev     # ray develop — registers the extension under Raycast's Development section
npm run build   # type-check and build
```

## Adding an entry

**Create Login Entry** creates a login entry straight in the vault via
`enpasscli create` — title, username, password, URL and notes. The password field
starts empty so a password you already have can be pasted straight in; ⌘G generates
one, copies it to the clipboard and fills the field.

**Clipboard History picker:** press `⌘K` in the form and choose **Clipboard
History (Last 6)…** (or `⌘⇧H`) to open a picker showing the six most recent
Raycast Clipboard History entries (`Clipboard.readText({ offset: 0..5 })`) with
their full text in the detail pane. Select an entry and choose **Use as
Username** or **Use as Password (Reveal in Form)**; the form stays in place and
the password is revealed in the field so you can see exactly what was inserted.
Items copied with `concealed: true` by other extensions are not in Raycast's
history and cannot be shown.

Limits worth knowing:

- Only **login** category entries: enpasscli's writer supports nothing else yet.
- Only the standard login fields. Custom fields (e.g. a "Client Secret" row),
  TOTP seeds, attachments and other templates still have to be added in Enpass.
- It is a **write** to the live vault. Enpass reloads the vault when you switch back
  to it, so there is no need to quit the app; just don't edit the same entry in both
  apps at the same moment. Enpass keeps automatic backups in
  `…/Application Support/Enpass/Enpass/Backups/` if anything goes wrong.
- ⌘G generates a 20-character password, fills the field and copies it to the clipboard,
  so it can be pasted on the site after the entry is created.
- The read path stays read-only (`show`); only this command writes.

## Floating reference card in ScreenDropX

In **Search Enpass**, select any field row and press `⌘K` → **Show Floating
Reference** (`⌘⇧F`) to open a selectable, always-on-top text card in ScreenDropX
containing the entry title and **every non-empty field** in its original vault
order (using the entry's own labels; unlabeled fields use their plain type name),
plus notes. No labels are guessed and no fields are omitted. The card is
delivered in the `screendropx://float-reference?data=<base64url(JSON)>` URL
scheme — no clipboard or temporary plaintext file is used. Close it with its
window close button or `⌘W`. The matching ScreenDropX feature lives in
`Screendrop/FloatingReferencePresenter.swift`.

## Export Snippets (keyboard extension JSON)

In **Search Enpass**, the actions menu (`⌘K`, or `⌘⇧S`) has **Export Snippets**. It
writes a Raycast-compatible snippets JSON file (an array of `{ "name", "text" }`
items, with the existing optional `keyword`) to
`~/Desktop/Enpass Snippets/Snippets YYYY-MM-DD HH.MM.SS.json` (mode `0600`).
Change the destination with the **Snippets export folder** preference.

Only password-only API-key style entries are exported: the entry must have a
single `password` field (plus optional `section` fields) and no URL, username,
email, TOTP or custom fields, and either carry the legacy
`Imported from Raycast snippet` note or have a title matching API/key/token/
secret/Client ID/PAT/webhook/bearer/MCP/license/credential/auth. Website logins
and bank/eStatement passwords are excluded. The export reads the already-loaded
vault entries in memory; it does not unlock or modify the vault.

## Installing a normal (non-Development) copy

`ray develop` always shows up in Raycast's **Development** section with Raycast's
generic development icon. To get the extension's own icon and normal placement,
import a built copy:

```sh
npm run dist    # builds into ~/dev/raycast-enpass-dist (package.json, search.js, assets/icon.png)
```

then in Raycast run **Import Extension** and choose that folder. Raycast copies
`package.json`, root `*.js`, and `assets/` into its own extensions folder and
registers it as an installed extension.

**Import exactly that output folder** (`~/dev/raycast-enpass-dist`) — not this
project folder, not a `dist/` subfolder, and not `.test-build/` (that is only
`tsc` test output with no manifest). The build script verifies the Remote
Vault actions are present in the bundles and fails loudly otherwise; if your
installed copy lacks them, it is a stale import: remove the old Enpass Secrets
copy in Raycast → Settings → Extensions first, re-run `npm run dist`, then
import again. Remote Vault actions live inside **Search Enpass** (item actions
⌘K: tick/untick) and the **Edit/Create form checkboxes**, not as top-level
commands.

Notes:

- Stop `npm run dev` after importing, otherwise two copies of the command exist.
- After code changes, run `npm run dist` and import again (same folder) to update it.
- Preferences belong to the installed copy, so set the binary and vault folder once
  in Raycast → Extensions → Enpass Secrets.

## Two agent options: Allow Agent Use on Mac / Add to Remote Vault

Everywhere you create or edit a login (Create Login Entry, Search → Edit Entry,
or the standalone Edit command) shows **two options only**, and Search field
actions expose the same two toggles (⌘⇧M / ⌘⇧R):

1. **Allow Agent Use on Mac** — default off. Exposes this login to the Mac
   agent vault as a `website_login` item using the exact origin parsed from the
   URL field (HTTPS required; HTTP only for explicit localhost/127.0.0.1 dummy
   pages). Website-login fill+submit is available to Muse or OpenCode through
   the single MCP entry point. Only metadata is written; the password is never
   stored in the policy file.
2. **Add to Remote Vault (Mac-off sync to Lightsail)** — appears/enables only
   after option 1 is on. Default off. The single toggle sets
   `sync_allowed` + `mac_off_allowed` + the legacy `~/.agent-vault/policy.json`
   Remote Vault opt-in together; turning it off clears all three, marks the
   item **revoked** in the Mac policy (`remote_vault_revoked` + a
   `revoked_remote_vault_items` tombstone with `revocation_export_pending`)
   and tries to run the signed-revocation exporter. Turning option 1 off also
   clears Remote Vault, removes the item, and leaves the same revoked
   tombstone when the item was synced. **Unticking does not delete the
   Lightsail copy by itself**: the permanent bundle stays decryptable by
   Lightsail root until the signed revocation is applied there (see
   "Removing an item from Remote Vault" below). Enabling it
   shows this plain warning:

   > Server compromise warning: if Remote Vault (Mac-off sync to Lightsail) is
   > enabled, this encrypted item is copied to Lightsail. Anyone with root on
   > Lightsail can decrypt synced items without phone approval. Phone approval
   > is policy control, not protection from a compromised server. Leave this off
   > unless you accept that risk for this item.

Migration is fail-closed: both old flags/states on (Coleman) stays on; any
half-enabled state (`sync_allowed` only, `mac_off_allowed` only, or a legacy
Remote Vault opt-in without the agent Remote Vault state) becomes off and its
legacy opt-in is removed. The options read-modify-write
`~/.agent-vault-policy.json` atomically with mode `0600`, preserving existing
command-secret policy entries. Each managed entry records UUID, title and exact
site origin (plus `kind: "website_login"`, exact `allowed_origins`,
`mac_only: true`, `command_execution_allowed: false`, `sync_allowed`,
`mac_off_allowed`, `risk_class: "low_risk"`, username/password field names,
rate limit and max sync expiry, permanent by default: 3153600000 seconds /
100 years; signed revocation is the off-switch). The same file is loaded by the Mac broker
(`enpass-agent-broker -policy ...`) and by the Mac-off sync policy loader,
which skips items with `sync_allowed: false`. Existing command-secret items are
never overwritten by these options. Pre-permanent entries with
`max_expiry_seconds: 3600` are migrated to `3153600000` on load and persisted
on the next save.

**Propagation (automatic, no restarts):** ticking/unticking here writes the
policy file immediately. On the Mac, the broker (`-policy` file) re-reads it
on the next Muse/OpenCode request — the next `list_opted_items` already
reflects the change. For Lightsail, install
`scripts/install-agent-policy-sync-launchagent.sh` once on the Mac: its
30-second watcher copies only this policy file (metadata, 0600) to Lightsail
`~/.agent-vault/sync/policy.json`, and the Lightsail list then hides unticked
items within that interval. That policy sync never copies bundles/secrets and
does not delete the Lightsail bundle — use the removal flow below for that.

### Removing an item from Remote Vault (exact flow)

1. In Raycast (Create/Edit/Search), untick **Add to Remote Vault** — or untick
   **Allow Agent Use on Mac** / use Remove Agent Use to delete the opt-in.
   The Mac policy immediately marks the item revoked (`sync_allowed` /
   `mac_off_allowed` false, `remote_vault_revoked: true`, tombstone
   `revoked_remote_vault_items[]` with `revocation_export_pending: true`) and
   clears the legacy opt-in. Search rows then show
   `Remote Vault: Revocation pending`, with a
   **Copy Remote Vault Revocation Command** action.
2. Raycast tries to run the exporter for you (preference
   `syncExportBinaryPath`, default `~/dev/enpass-cli/bin/enpass-agent-sync-export`):
   `enpass-agent-sync-export -revoke -uuid <uuid> -out-dir ~/.agent-vault/mac-sync-export -issuer-key ~/.agent-vault/sync-issuer.ed25519.hex`.
   This is metadata-only (no vault unlock, no secret read) and creates signed
   revocation revision N+1. If the binary cannot run, Raycast copies that
   exact command to the clipboard instead — run it in Terminal. Either way a
   failure toast states plainly that the Lightsail copy is **not deleted yet**.
3. Copy the printed signed `*.revocations.json` to Lightsail
   `~/.agent-vault/sync/` over SSH, then on Lightsail run:
   `scripts/apply-remote-vault-revocation.sh --uuid <uuid> --revocations ~/.agent-vault/sync/<file>.revocations.json`.
   That applies the revision to `revocation-state.json`, deletes the bundle +
   manifest + revocations files, marks the item revoked in `policy.json`,
   audits metadata, and verifies `list_opted_items` no longer shows it.
   Until step 3 completes, Lightsail root can still decrypt the synced copy.
   Re-enabling Remote Vault in Raycast clears the Mac tombstone (a fresh
   export is still required after a Lightsail-side revocation was applied).

## Remote Vault Export (Muse VM / Lightsail) — one flow for every kind

The **Remote Vault Export (Muse VM)** command (`agent-export`) lets you
explicitly choose which Enpass items may be exported to the Lightsail agent
vault. Default deny: nothing is opted in until you opt it in, and no secret
value is shown in the metadata list or stored in policy/manifest files.

**One unified listing:** the screen shows **all** opted-in items grouped by
kind — **Website login** (`.avb` bundles) and **API key** (`.cms` bundles, or
`.avb` for agent-policy items) — read from both `~/.agent-vault-policy.json`
and `~/.agent-vault/policy.json`. The same uuid+field in both files exports
once (as `.avb`), never twice.

**Opt in:** tick **Add to Remote Vault** in Search/Create/Edit (⌘K), or run
this command, pick a field, and choose **Opt In for Agent Export…** (env var
name e.g. `AIRLABS_API_KEY`, allowed commands, timeout; saved metadata-only
at `~/.agent-vault/policy.json`). Opt out or edit anytime from the same list.

**Muse can open this screen for you (you still approve):** the command has a
Raycast deeplink —
`raycast://extensions/rochakagrawal/enpass-secrets/agent-export` — and the
repo script `scripts/trigger-remote-vault-export.sh` opens it over SSH from
Lightsail (`--ssh <target>`, `--dry-run` to preview, `--local` on the Mac,
`--open-only` to skip the auto-export context). The deeplink carries launch
context `{action:"export-opted-in"}` so the command opens straight at the
export action; Raycast may ask once to allow the deeplink. There is also a
**Copy Remote Vault Export Deeplink** action here. Nothing is auto-approved:
the fallback if the deeplink is denied is Raycast hotkey → search
“Remote Vault Export” → ⌘⇧E. Exact flow/failure states:
`docs/agent-vault-e2e.md` §9.

**Export:** configure the Lightsail public certificate path in extension
preferences (default `~/.agent-vault/vault.crt`) and click **Export Remote
Vault Items (Touch ID)** (⌘⇧E). One signed approval helper prompt
(`--batch-export`) asks for a single Touch ID approval listing agent
`Muse VM/Lightsail`, every opted-in item by kind (website-login origin or
API-key env, `.cms`/`.avb` bundle), destination
`Lightsail /home/ubuntu/.agent-vault/*.cms`, cert SHA-256 fingerprint and
reason. Denying stops everything; nothing is synced. Only after approval:

- API-key `.cms` items: the extension reads the opted-in values into memory
  and runs OpenSSL CMS encryption per item (stdin only; no plaintext temp
  files), writing `~/.agent-vault/<slug>.cms` (0600) +
  `~/.agent-vault/exported.json` (0600 metadata manifest), then auto-syncs
  to Lightsail when remote sync is configured.
- Website-login/API-key `.avb` items: Raycast runs the signed Go exporter
  (`enpass-agent-sync-export`, preference `syncExportBinaryPath`) per item —
  it does its own Touch ID vault unlock (deny = that item skipped) — then
  syncs the encrypted `.avb` + `.manifest.json` + `.revocations.json` set to
  Lightsail `~/.agent-vault/sync/` (preference `syncRemoteDir`). Failures
  keep the local encrypted files and open a report screen with the exact
  manual command (`ENPASS_AGENT_ENABLE_REAL_SYNC=1 …`); a per-item action
  **Copy Sync Export Command (.avb)** copies it anytime.

Muse then verifies arrival on Lightsail with
`scripts/verify-remote-vault-arrival.sh` + `list_opted_items` (metadata
only) and reports what arrived — or plainly that it did not.

**Revoke:** the exported list in Agent Export has **Revoke Export (Local +
Remote)**, which confirms local+remote deletion, deletes the local `.cms`,
removes the manifest entry, deletes the remote `.cms`, and uploads the updated
`exported.json`. If the remote is unreachable, local deletion still succeeds
and a pending remote-delete tombstone is recorded in
`~/.agent-vault/sync-state.json` for **Sync Now** to retry (shown in the Remote
Sync status/UI toast).

Preferences: `vaultCertPath`, `agentExportDir` (default `~/.agent-vault`),
`agentPolicyPath`, `syncExportBinaryPath`, `syncRecipientPublicKeyPath`
(default `~/.agent-vault/recipient.x25519.pub.hex`, PUBLIC key only) and
`syncRemoteDir` (default `/home/ubuntu/.agent-vault/sync` for `.avb` sets),
`agentLabel`, `lightsailDestination`, `exportReason`, `approvalHelperPath`
and `opensslPath`. Run `npm run test:export` for dummy policy/CMS/batch tests.

**Search & Create shortcuts:** In **Search Enpass**, select a field row and
press `⌘K` to choose **Add to Remote Vault (Mac-off sync to Lightsail)**
(toggles to **Remove from Remote Vault (Mac-off sync to Lightsail)** when on;
rows show a `Remote Vault: On · ENV` tag). For a website-login item with Mac
agent access it writes the three flags together; for legacy command-secret
fields it keeps the Agent Export opt-in behavior. Toggling uses the same
defaults as Agent Export (`/opt/homebrew/bin/python3`, timeout 30, default env
from title/field); env collisions are auto-suffixed rather than overwriting.
**Create Login Entry** uses the same two options above (default off, second
only after first) and writes both policy files. If entry creation succeeds but
writing the agent policy fails, the entry stays and a failure toast says so
(no rollback).

## Remote sync to Lightsail

**Only encrypted `<slug>.cms` files + metadata-only `exported.json` are synced
over SSH.** Plaintext secrets never leave the Mac; sync never adds another
Touch ID prompt (the one batch approval is still only for export).

### Setup (choose one transport; both use `/usr/bin/ssh`)

1. **Tailscale (preferred, private tailnet only):**
   - Install Tailscale on the Lightsail instance and join it to your tailnet
     (`tailscale up` there); enable MagicDNS.
   - On the Mac (Tailscale already running) set **Remote host** to the
     Lightsail Tailscale MagicDNS name, e.g. `quantumready-opencode.tailnet.ts.net`
     (or its tailnet IP). No public port is exposed.
   - Ensure SSH login works over Tailscale for the chosen user/key/agent.
2. **SSH key / host:**
   - Put the private key on the Mac or use ssh-agent (for example
     `~/.ssh/amazon_lightsail`), verify `ssh -i <key> ubuntu@<host>` works,
     and set **Remote host** to that host/IP or `~/.ssh/config` alias.

Extension preferences:

- `remoteSyncEnabled` — default **off** (local-only; files remain in `~/.agent-vault`).
- `syncAfterExport` — default **on** (when sync is enabled+configured, export
  attempts sync after the local encrypted export succeeds; failure keeps the
  local export and reports the error).
- `remoteHost` — default empty; Tailscale MagicDNS name preferred or SSH host/IP.
- `remoteUser` — default `ubuntu`.
- `remotePort` — default `22`.
- `remoteDir` — default `/home/ubuntu/.agent-vault`.
- `sshIdentityFile` — default **empty** (uses ssh-agent / `~/.ssh/config`; set
  explicitly to a private key path such as `~/.ssh/amazon_lightsail` only if
  that private key actually exists on the Mac).

Transport safety: argv-array `execFile`/`spawn` with no local shell string
interpolation; strict host/user/port/path/slug validation rejects shell
metacharacters and `..` traversal; SSH uses `BatchMode=yes`,
`ConnectTimeout=10`, `StrictHostKeyChecking=accept-new` (trust-on-first-use into
`~/.ssh/known_hosts`; changed host keys are rejected) and `NumberOfPasswordPrompts=0`.
Remote dir is created `0700`; files are uploaded to a temporary name, `chmod
600`, and renamed atomically. Manifest is metadata-only.

### Agent Export sync UI/actions

The **Remote Vault Export (Muse VM)** command shows a **Remote Sync (Lightsail)**
section with configured `user@host:port → remoteDir`, last sync result/time,
and pending remote deletes. Actions:

- **Sync Now** — upload current manifest's encrypted `.cms` files +
  `exported.json` to `/home/ubuntu/.agent-vault/`, and retry any pending remote
  deletes from local `~/.agent-vault/sync-state.json` (0600, metadata only).
- **Dry Run Sync** — lists exactly which remote files would be uploaded/deleted
  without changing local or remote state.
- **Test Connection** — runs SSH `true` with the configured options.
- **Fetch Public Vault Certificate** — copies only the remote public
  `vault.crt` to `vaultCertPath` (default `~/.agent-vault/vault.crt`), validates
  it is a public X.509 certificate (never fetches any private key), and shows
  its SHA-256 fingerprint.
- **Revoke Export (Local + Remote)** — confirm dialog states both local and
  remote deletion; deletes local `.cms`, removes manifest entry, deletes remote
  `.cms`, and uploads the updated `exported.json`. If remote is unreachable,
  local deletion still completes, a pending remote-delete tombstone is written
  to `sync-state.json`, the UI/toast reports it, and **Sync Now** retries it.

Files on Lightsail: `/home/ubuntu/.agent-vault/<slug>.cms` (0600) and
`/home/ubuntu/.agent-vault/exported.json` (0600, metadata only) for `.cms`;
`<bundle-id>.avb` + `<bundle-id>.manifest.json` +
`<bundle-id>.revocations.json` (+ `issuer-public-key.hex`) in
`/home/ubuntu/.agent-vault/sync/` (0600) for `.avb`. Local files:
`~/.agent-vault/<slug>.cms`, `exported.json`, `policy.json`, `sync-state.json`,
and `~/.agent-vault/mac-sync-export/` for `.avb` sets. **Sync Now uploads
`.cms` only**; `.avb` sets sync as part of Remote Vault Export (or copy them
over SSH 0600 manually — exact command on each item/report screen).
