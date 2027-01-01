# Agent vault — Raycast settings + Mac/Lightsail website-login end-to-end runbook

**Status (26 Dec 2026):** code and dummy proofs are implemented on `agent-vault`.
No real Coleman password was read, sealed, printed, committed or tested from
Lightsail; no real bundle was transferred or deployed. Rochak approved
installing the extension in Mac Chrome and building a Muse cloud browser path;
the Mac GUI/signing + real Touch ID sealing steps remain with Rochak/Muse.
Muse cloud browser fill remains **blocked** pending parent-platform extension
and native-messaging support confirmation.


**30 Dec 2026 update:** Website-login approval now **auto-submits by default**
(`submit=true`; explicit `"submit": false` for fill-only; page-field fill via
`field`/`target_field` defaults to no submit unless explicitly approved). The
extension never submits on empty/missing fields, origin mismatch, or
captcha/MFA detection and reports metadata only (filled/submitted/result URL
origin+path/title). Mac Touch ID window and phone passkey page state plainly
that approving will log in. Raycast now exposes only two options everywhere:
**Allow Agent Use on Mac** and **Add to Remote Vault (Mac-off sync to
Lightsail)**; the single Remote Vault toggle sets `sync_allowed` +
`mac_off_allowed` + legacy Remote Vault opt-in together, off clears all, and
migration is fail-closed (both-on Coleman stays on; only-one-on becomes off).
Only **Muse** or **OpenCode** may request credentials: broker allowlist is
pinned to signed `codesign:<TEAMID>:enpass-agent-mcp` +
`codesign:<TEAMID>:enpass-agent-bridge`; `enpass-agent-mcp -agent Muse|OpenCode`
is the single entry point; Lightsail passkey localhost API requires the 0600
`local-api-token` bearer token and runner requires `ENPASS_AGENT_CALLER_TOKEN`.
Mac-off `api_key` command items use the same passkey Face ID approval with
exact command/env/item/reason/expiry and masked output; `website_login` stays
fill+submit only. Cloud extension package sha256 is now
`f92c2a872596e6019b275842ba483ab01f6dedd55f98fc978fad411e76b42056`.

**30 Dec 2026 permanent Remote Vault decision (supersedes earlier 1h design):**
Remote Vault entries remain permanently available on Lightsail. Effective
expiry is 100 years: `syncbundle.PermanentSyncLifetime` /
`RealSyncMaxLifetime`, exact `max_expiry_seconds` = **3,153,600,000** seconds.
`enpass-agent-sync-export` defaults to permanent and `-expiry 0` means
permanent; Raycast's `DEFAULT_SYNC_MAX_EXPIRY_SECONDS` is 3153600000 (still the
same two options only). **Signed revocation is the off-switch**; approval is
still required per use, only Muse/OpenCode may request, audit is metadata-only,
origin is exact, and website-login auto-submit remains default. `enpass-agent-mcp`
auto-routes: reachable Mac broker socket -> broker Touch ID for list/login/
run_with_secret; otherwise if Remote Vault sync dir has `policy.json` +
`*.manifest.json` -> metadata list from policy/manifest and website-login via
sync runner + passkey relay, returning `approval_url` in the result for Rochak's
iPhone Face ID. Flags/env for the Lightsail fallback: `-sync-dir` /
`ENPASS_AGENT_SYNC_DIR` (`~/.agent-vault/sync`), `-sync-runner` /
`ENPASS_AGENT_SYNC_RUNNER` (`~/.local/bin/enpass-agent-sync-runner`),
`-passkey-relay-url` / `ENPASS_AGENT_PASSKEY_RELAY_URL`
(`http://127.0.0.1:8792`), `-login-bridge-socket` /
`ENPASS_AGENT_LOGIN_BRIDGE_SOCKET` (`~/.agent-vault/login-bridge.sock`).

## Pinned extension and native host names

- Extension public key (`"key"` in
  `browser-extension/enpass-agent-login/manifest.json`, public key only; private
  key stays `~/.agent-vault/extension-key.pem`, 0600, never committed):
  ID = **`fcnbojnioladklnhnmdfjpahlflbfnbg`**.
- **Chrome native-messaging host names cannot contain hyphens.**
  Real Chromium testing showed the originally proposed
  `app.getquantumready.enpass-login-bridge` is rejected with `Invalid native
  messaging host name specified`; the working name is
  **`app.getquantumready.enpass_login_bridge`** (same manifest filename
  `app.getquantumready.enpass_login_bridge.json`). All code/docs/scripts use
  the underscore name.
- Cloud package: `browser-extension/enpass-agent-login-fcnbojnioladklnhnmdfjpahlflbfnbg.zip`
  (sha256 `f92c2a872596e6019b275842ba483ab01f6dedd55f98fc978fad411e76b42056`),
  rebuilt by `scripts/package-agent-login-extension.sh`.

## 1. Mac Chrome install (Rochak/Muse)

Pull, rebuild Raycast, rebuild/re-sign changed Mac binaries, reload extension:

```sh
cd ~/dev/enpass-cli && git pull   # branch agent-vault
# Raycast (symlink ~/dev/raycast-enpass -> repo/raycast-enpass):
cd ~/dev/raycast-enpass && npm ci && npx tsc --noEmit && npm run dist
# Then Raycast -> Import Extension -> choose the dist folder (or `npm run dev`).

# Approval helper + broker/MCP/bridge/exporter changed -> rebuild in Rochak's Terminal:
cd ~/dev/enpass-cli
swiftc -O macos/AgentVaultApproval/KeychainDesign.swift \
  macos/AgentVaultApproval/main.swift -o bin/enpass-agent-approval
bin/enpass-agent-approval --self-test \
  --login-render-ui-out /tmp/agent-vault-website-login-window.png
go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
go build -o bin/enpass-agent-broker ./cmd/enpass-agent-broker
go build -o bin/enpass-agent-mcp ./cmd/enpass-agent-mcp
go build -o bin/enpass-agent-sync-export ./cmd/enpass-agent-sync-export
# Sign changed binaries with Rochak's Developer ID in his Terminal (SSH codesign fails with locked keychain):
# enpass-agent-approval, enpass-agent-bridge, enpass-agent-broker, enpass-agent-mcp, and sync-export if signed.
```

Reload the extension in `chrome://extensions` (same pinned ID
`fcnbojnioladklnhnmdfjpahlflbfnbg`; **Reload** or reload unpacked folder) so the
auto-submit/background/bridge JS update is active. No extension re-keying is
needed; the native host name stays `app.getquantumready.enpass_login_bridge`.

Install the native host manifest for Mac Chrome (pins
`allowed_origins` to `chrome-extension://fcnbojnioladklnhnmdfjpahlflbfnbg/`
and path to the signed bridge):

```sh
scripts/install-agent-login-bridge.sh --browser chrome
# writes ~/Library/Application Support/Google/Chrome/NativeMessagingHosts/app.getquantumready.enpass_login_bridge.json
```

Load the extension in Chrome via `chrome://extensions` → Developer mode →
**Load unpacked** → `browser-extension/enpass-agent-login` (the pinned `key`
makes its ID `fcnbojnioladklnhnmdfjpahlflbfnbg`). Keep it enabled in a normal
user profile, not an automated/headless profile.

Mac Edge is also approved (Rochak 30 Dec 2026; same Touch ID route, same
unchanged Chromium MV3 extension):

```sh
scripts/install-agent-login-bridge.sh --browser edge
# writes ~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/app.getquantumready.enpass_login_bridge.json
```

Load the same `browser-extension/enpass-agent-login` folder unpacked via
`edge://extensions` → Developer mode → **Load unpacked** (pinned ID
`fcnbojnioladklnhnmdfjpahlflbfnbg`; Edge uses the same `chrome-extension://`
allowed origin). Windows is not built per Rochak.

Broker LaunchAgent must pass both the agent policy and bridge socket (plus
existing verified-caller/helper flags; no `-dummy-allow-unsigned-caller` in
normal use) and the **pinned caller allowlist only**
(`codesign:2XBV69FNQQ:enpass-agent-mcp` + `codesign:2XBV69FNQQ:enpass-agent-bridge`;
anything else fails broker startup):

```text
-policy /Users/<rochak>/.agent-vault-policy.json
-login-bridge-socket /Users/<rochak>/.agent-vault/login-bridge.sock
-allow-caller-identity codesign:2XBV69FNQQ:enpass-agent-mcp
-allow-caller-identity codesign:2XBV69FNQQ:enpass-agent-bridge
```

MCP is the single entry point both Muse and OpenCode use; configure each
client's MCP server invocation with its agent name:

```text
enpass-agent-mcp -agent Muse       # Muse
enpass-agent-mcp -agent OpenCode   # OpenCode (also default; env ENPASS_AGENT_AGENT)
```

Any other agent name or caller identity is rejected in approval/audit.

Restart the LaunchAgent, open a normal Chrome tab on the approved site, and
check `~/.agent-vault/login-bridge.sock` exists (`srw-------`). The socket
appears only after Chrome launches the signed native host.

## 2. Real sync mode gates (default dummy gate untouched)

- `SealBundleWithPolicy` keeps the `dummy-*` value gate by default.
- Real mode requires **all**: `ENPASS_AGENT_ENABLE_REAL_SYNC=1`;
  `sync_allowed=true` AND `mac_off_allowed=true`; `risk_class=low_risk`;
  bundle lifetime permanent/100y max (3,153,600,000 seconds; earlier 1h cap
  superseded 30 Dec 2026); signed revocation list (the off-switch);
  metadata-only audit. For `website_login`: `command_execution_allowed=false`,
  exact origin, fill+submit only. For `api_key` command items: env +
  allowed_commands, allowlisted argv + masked output.
- Real mode accepts `api_key` command items and `website_login` fill+submit
  items; legacy command_secret items, website_login command execution,
  master/full-vault names, missing/false flags are rejected.
- Tests: `pkg/agentvault/syncbundle/real_sync_test.go` proves rejection
  without env, with env but sync_allowed false/mac_off false/non-website kind,
  over-permanent expiry, permanent bundle acceptance, and that signed
  revocation (and rollback) still reject a permanent bundle.

## 3. Lightsail Chromium + native host + website-login consumer

Exact Chromium profile setup on Lightsail (dummy proof uses an ephemeral
profile; a persistent profile for real use):

```sh
cd ~/Rochak/enpass-cli
go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
go build -o bin/enpass-agent-sync-runner ./cmd/enpass-agent-sync-runner
PROFILE="$HOME/.agent-vault/chromium-profile"
scripts/install-agent-login-bridge.sh --browser chromium \
  --native-hosts-dir "$PROFILE/NativeMessagingHosts"
xvfb-run -a chromium \
  --no-sandbox --disable-gpu --disable-dev-shm-usage --no-first-run \
  --user-data-dir="$PROFILE" \
  --disable-extensions-except="$PWD/browser-extension/enpass-agent-login" \
  --load-extension="$PWD/browser-extension/enpass-agent-login" \
  "http://127.0.0.1:8080/dummy-login"
```

`--native-hosts-dir` is required when using a custom `--user-data-dir`:
Chromium reads native-messaging manifests from
`<user-data-dir>/NativeMessagingHosts` (confirmed in Chromium E2E).
Run the consumer (phone approval required; no command execution path):

```sh
# Passkey mode requires the relay's local 0600 token; the same value must be in
# ENPASS_AGENT_CALLER_TOKEN (only local Muse/OpenCode runner processes).
export ENPASS_AGENT_CALLER_TOKEN="$(cat "$HOME/.agent-vault-approve/local-api-token")"
ENPASS_AGENT_ENABLE_REAL_SYNC=1 bin/enpass-agent-sync-runner \
  -mode website-login \
  -bundle "$HOME/.agent-vault/sync/<id>.avb" \
  -policy "$HOME/.agent-vault-policy.json" \
  -revocations "$HOME/.agent-vault/sync/<id>.revocations.json" \
  -revocation-state "$HOME/.agent-vault/sync/revocation-state.json" \
  -issuer-public-key "$HOME/.agent-vault/sync/issuer-public-key.hex" \
  -recipient-private-key "$HOME/.agent-vault/sync/recipient.x25519.hex" \
  -passkey-relay-url "http://127.0.0.1:8792" \
  -local-token-file "$HOME/.agent-vault-approve/local-api-token" \
  -login-bridge-socket "$HOME/.agent-vault/login-bridge.sock" \
  -audit "$HOME/.agent-vault/login-audit.jsonl" <<'JSON'
{"agent":"Muse","uuid":"<item-uuid>","origin":"https://experts.coleman.colemanerm.com","reason":"approved login fill+submit","submit":true}
JSON

# Mac-off api_key command uses the same passkey relay/token with -mode command:
ENPASS_AGENT_ENABLE_REAL_SYNC=1 bin/enpass-agent-sync-runner \
  -mode command ... -passkey-relay-url "http://127.0.0.1:8792" ... <<'JSON'
{"agent":"OpenCode","uuid":"<api-key-uuid>","field":"password","reason":"approved API call","argv":["/usr/bin/python3","/tmp/script.py"],"cwd":"/tmp"}
JSON
```

Approval page shows exact command/env/item/reason/expiry; website_login stays
fill+submit only and is never command-executed. Local token limits: same-UID
processes can read the 0600 token file and server root can bypass local checks;
this is authorization hygiene, not containment against compromised server root.

The runner validates policy/origin/revocation, submits a metadata-only
`kind=website_login` phone approval request (origin/action/username+password
field names only), verifies the signed Ed25519 decision against the pinned
phone key/hash/expiry/replay cache, re-checks revocation, decrypts only the
requested username/password fields in memory, sends one fill over the 0600
bridge socket, zeroes buffers, and returns only a metadata receipt
(`ok`, `status`, `request_id`, `item_uuid`, `origin`, `fill_mode`). Extension
checks exact top-level tab origin, visible login fields, fills via native value
setter + input/change events, **submits by default** (`requestSubmit`/button
click/safe Enter fallback) while skipping submit on empty/missing fields,
origin mismatch, or captcha/MFA detection, reports metadata only, supports
explicit fill-only and page-field fill, and rejects origin mismatches.

**Phone approval reality:** the verification interface and relay protocol are
implemented and tested with a dummy phone Ed25519 key (`phone.DecisionVerifier`
/ `offline.ApprovalVerifier`). There is **no real phone app, APNs key/device
token, or deployed relay** in this repo. Real Coleman use still requires
Rochak's phone app/device key enrollment + relay endpoint (or a manually
operated relay that produces a valid signed decision); no fake approval is
accepted.

## 4. Muse cloud browser status — BLOCKED pending platform confirmation

No documented custom extension or native-messaging install route exists in
Muse docs as provided. The same pinned extension is packaged (zip above) and is
ready to load, but a cloud browser must support **all** of:

1. loading this unpacked/pinned MV3 extension in the normal user browser
   profile (persistent, not headless/automation);
2. launching a native-messaging host on the same machine/container with access
   to `bin/enpass-agent-bridge` and the runner's private socket (or an approved
   equivalent relay);
3. granting the extension `nativeMessaging`, `scripting`, `tabs`,
   `host_permissions` and preserving exact tab origin semantics.

Until the Muse parent-browser platform confirms and provides that route, Muse
cloud browser fill is **not working/claimed**; the proven working Lightsail
consumer is Chromium with the extension loaded via `--load-extension` and a
native-host manifest. Do not represent the cloud browser as covered by the
Lightsail Chromium proof.

## 5. Mac exporter (Rochak Touch ID) — exact commands, do not run from Lightsail

Lightsail key setup (once; public key file may be copied to Mac; private key
stays 0600 on Lightsail; root can decrypt synced items without phone approval):

```sh
# On Lightsail:
go run ./cmd/enpass-agent-sync-keygen -type x25519 \
  -private-out ~/.agent-vault/sync/recipient.x25519.hex \
  -public-out ~/.agent-vault/sync/recipient.x25519.pub.hex
# Phone key: generate on the real phone/device when available; dummy tests use test keys.
```

Mac export (Rochak Terminal; `ENPASS_AGENT_ENABLE_REAL_SYNC=1` explicit; Touch
ID unlock of existing Enpass biometric key; username/password read in memory
only; no secret in argv/stdout/files except encrypted bundle):

```sh
cd ~/dev/enpass-cli
# Copy only the PUBLIC recipient key from Lightsail to:
#   ~/.agent-vault/recipient.x25519.pub.hex
ENPASS_AGENT_ENABLE_REAL_SYNC=1 bin/enpass-agent-sync-export \
  -policy ~/.agent-vault-policy.json \
  -uuid bd9f6176-7648-4023-880c-2409cc8ed416 \
  -vault-path "<Enpass vault directory>" \
  -recipient-public-key ~/.agent-vault/recipient.x25519.pub.hex \
  -issuer-key ~/.agent-vault/sync-issuer.ed25519.hex \
  -issuer-public-key ~/.agent-vault/sync-issuer.pub.hex \
  -out-dir ~/.agent-vault/mac-sync-export
# Optional: -expiry 0 means permanent (default is permanent, 100y cap);
# signed revocation remains the off-switch.
```

Output files are 0700 dir / 0600 bundle + manifest + signed revocations +
metadata audit (issuer public copy 0644). The command prints metadata-only JSON
(receipt). Copy artifacts to Lightsail over the approved SSH transport; keep
0700/0600; never copy the issuer private key or extension private key off Mac.

```sh
# Example from Mac after Touch ID export (metadata-only transfer):
scp ~/.agent-vault/mac-sync-export/website-login-*.avb \
    ~/.agent-vault/mac-sync-export/website-login-*.manifest.json \
    ~/.agent-vault/mac-sync-export/website-login-*.revocations.json \
    ~/.agent-vault/mac-sync-export/issuer-public-key.hex \
    ubuntu@<lightsail>:.agent-vault/sync/
```

This Lightsail session did **not** seal or transfer any real Coleman bundle.

## 6. Dummy verification proofs

```sh
# Full Go tests + race tests
go test ./... -count=1
go test -race ./pkg/agentvault ./pkg/agentvault/broker ./pkg/agentvault/weblogin \
  ./pkg/agentvault/offline ./pkg/agentvault/syncbundle ./pkg/agentvault/phone \
  ./pkg/agentvault/macexport ./pkg/agentvault/enpassadapter ./cmd/enpass-agent-mcp -count=1

# Dummy e2e (Mac broker injection -> sync -> phone approval -> revoke) and
# real-mode gate tests / offline website-login runner tests
go test ./pkg/agentvault -run TestDummyEndToEnd -v -count=1
go test ./pkg/agentvault/syncbundle -run TestRealSync -v -count=1
go test ./pkg/agentvault/offline -run TestWebsiteLoginRunner -v -count=1
go test ./pkg/agentvault/macexport -v -count=1
node browser-extension/enpass-agent-login/fill.test.mjs

# Real Chromium on Lightsail: extension + native host + local dummy login page
# + gated dummy bundle + dummy phone approval + fill + origin mismatch + revoke
scripts/run-lightsail-login-e2e.sh
```

The real Chromium proof observed page metadata only:
`usernameFilled=true passwordFilled=true usernameLen=29 passwordLen=25`
(no values logged), then redirected the tab to a different origin and got
`origin_mismatch`, then revoked and got `ErrItemRevoked` / rollback rejected;
audit contained no dummy credential variants.

## Real Coleman Chrome login test procedure (Mac, after Muse steps)

1. Muse: `git pull`; rebuild Raycast (`cd ~/dev/raycast-enpass && npm ci && npx tsc --noEmit && npm run dist`, import dist in Raycast); reload extension in `chrome://extensions` (same pinned ID); in Rochak's Terminal rebuild + Developer ID re-sign changed binaries listed in section 1; install native-host manifest; update LaunchAgent flags with pinned identities; restart LaunchAgent. Confirm `~/.agent-vault/login-bridge.sock` is `srw-------` after opening Chrome.
2. Use the two Raycast options only: ensure **Allow Agent Use on Mac** is on and **Add to Remote Vault (Mac-off sync to Lightsail)** matches desired state (legacy policy.json entry is written too). For the Coleman item verify `~/.agent-vault-policy.json` has exact origin/allowed_origins and both sync flags true when Remote Vault on (no secret values).
3. Reload Chrome extension, open a normal Chrome tab at `https://experts.coleman.colemanerm.com` login page (not headless/agent browser). From Muse/OpenCode call the single MCP entry point with its configured `-agent` (`Muse` or `OpenCode`) and `request_website_login` for the Coleman UUID/origin/reason (default submit=true for full login).
4. Approve the wide Touch ID window: verify it shows item, agent Muse/OpenCode, exact `SITE ORIGIN`, action saying it will fill **and submit the login form (will log in)**; then exactly one Touch ID. Confirm browser fields fill then login form submits once; extension returns metadata-only receipt (`submitted:true`, result_url origin+path only, result_title sanitized) with no secret in tool output, broker audit, or logs. Verify captcha/MFA page state reports `challenge_detected` with no submission; fill-only test uses explicit `submit:false`.
5. Check audit metadata: `filled`, `submitted`, `result_url` (origin/path only), no query secrets, no values; confirm `caller_allowed` shows signed `codesign:2XBV69FNQQ:enpass-agent-mcp` and agent Muse/OpenCode. Try a request with another agent/identity and confirm rejection before approval.
6. Remove from Remote Vault properly (untick alone does **not** delete the Lightsail copy): untick **Add to Remote Vault** in Raycast (or delete the opt-in) — Mac policy marks the item revoked with a pending tombstone and Raycast runs/copies the signed revocation export — then copy the signed `*.revocations.json` to Lightsail and run `scripts/apply-remote-vault-revocation.sh --uuid <uuid> --revocations ~/.agent-vault/sync/<file>` (see §7). No broker restart is needed for the tick/untick itself (live reload, §8); the synced policy also hides the item on Lightsail within the 30s sync interval. Rotate password if any doubt. No real Coleman password is committed/logged; this session did not perform the real test.

## 7. Removing an item from Remote Vault (untick in Raycast) — exact flow

**Answer to Rochak's 30 Dec question:** removing Coleman (or any item) on the
Mac did **not** previously remove the Lightsail Remote Vault copy — the
permanent bundle stayed there. Removal sync is now implemented as follows;
untick alone still does not delete the Lightsail copy until step 3 is applied
there (Raycast on the Mac cannot delete Lightsail files, and the signed
revocation must be applied to `revocation-state` first so rollback is safe).

1. **Mac — untick in Raycast.** In Create/Edit/Search untick **Add to Remote
   Vault (Mac-off sync to Lightsail)**, or delete the opt-in (untick
   **Allow Agent Use on Mac** / Search → Remove Agent Use / Remove from
   Remote Vault ⌘⇧R). The Mac policy (`~/.agent-vault-policy.json`) is saved
   immediately with: `sync_allowed=false`, `mac_off_allowed=false`, legacy
   opt-in removed, `remote_vault_revoked=true` + `remote_vault_revoked_at` on
   a retained Mac-only item, and a `revoked_remote_vault_items` tombstone
   (`revocation_export_pending=true`). Search shows
   `Remote Vault: Revocation pending` with a **Copy Remote Vault Revocation
   Command** action. Re-ticking Remote Vault clears the tombstone/markers.
2. **Mac — signed revocation (Raycast tries automatically).** Raycast runs
   the exporter (preference `syncExportBinaryPath`, default
   `~/dev/enpass-cli/bin/enpass-agent-sync-export`):
   `enpass-agent-sync-export -revoke -uuid <uuid> -out-dir ~/.agent-vault/mac-sync-export -issuer-key ~/.agent-vault/sync-issuer.ed25519.hex`
   (optional `-bundle-id <id>` / `-field <field>` scoping).
   `-revoke` is metadata-only: no Touch ID vault unlock, no secret read, no
   `ENPASS_AGENT_ENABLE_REAL_SYNC`, no vault/recipient flags; it loads the
   existing issuer key (refuses to generate a new one), builds signed
   revision N+1 preserving prior entries, writes the 0600
   `<bundle>.revocations.json` (or `<uuid>.revocations.json`) and audits
   metadata (`mac_sync_revoke`). If the binary cannot run, Raycast copies
   that exact command to the clipboard and toasts that the Lightsail copy is
   **not deleted yet**. On success the tombstone pending flag clears; the
   Lightsail apply step is still required.
3. **Lightsail — apply.** Copy the signed revocations file to
   `~/.agent-vault/sync/` over SSH (0600), then:

   ```sh
   cd ~/Rochak/enpass-cli   # after git pull; rebuild runner+mcp if changed:
   # go build -o ~/.local/bin/enpass-agent-sync-runner ./cmd/enpass-agent-sync-runner
   # go build -o ~/.local/bin/enpass-agent-mcp ./cmd/enpass-agent-mcp
   scripts/apply-remote-vault-revocation.sh \
     --uuid <uuid> --revocations ~/.agent-vault/sync/<file>.revocations.json \
     [--dry-run] [--bundle-id <id>] [--force] [--runner <path>] [--mcp <path>]
   ```

   The script (metadata only; no Chromium, no secret):
   verifies `--revocations` names the UUID at revision ≥1; finds the
   bundle(s) containing the UUID via `*.manifest.json` (refuses a multi-item
   bundle unless `--force`); installs the signed list as
   `<bundle>.revocations.json`; runs `enpass-agent-sync-runner -mode
   apply-revocation` to verify the issuer signature and advance
   `revocation-state.json` monotonically (tamper/rollback rejected, nothing
   deleted on failure); deletes `<bundle>.avb` + `<bundle>.manifest.json` +
   `<bundle>.revocations.json`; marks the item `remote_vault_revoked=true`,
   `sync_allowed=false`, `mac_off_allowed=false` in `policy.json` (atomic
   0600); appends a metadata line to `revocation-apply-audit.jsonl`; and
   verifies files/manifests/state/policy plus `list_opted_items` (MCP with an
   unreachable broker socket) no longer shows the UUID. Re-running with the
   same file is idempotent. Runner/MCP `list_opted_items` also hides items
   named by any signed revocation file still present in the sync dir, and
   policy items with `remote_vault_revoked=true` are never sync-eligible.
4. **Verify.** `list_opted_items` no longer shows the UUID (empty list when
   it was the only item); the runner rejects the old bundle/revision; audit
   shows `remote_vault_revocation_applied` metadata only. Until step 3,
   Lightsail root can still decrypt the synced copy — untick ≠ deleted.

**Permanent migration for existing 3600 items:** new Raycast opt-ins and the
exporter default are permanent (`3153600000`). Raycast migrates existing
website-login items with `max_expiry_seconds: 3600` (or anything below the
permanent default) to `3153600000` on load, persisted on next save. One-line
manual equivalent (Mac policy; repeat on the Lightsail `policy.json` copy):

```sh
python3 -c "import json,pathlib; p=pathlib.Path.home()/'.agent-vault-policy.json'; d=json.loads(p.read_text()); [i.update(max_expiry_seconds=3153600000) for i in d.get('items',[]) if i.get('kind')=='website_login']; p.write_text(json.dumps(d,indent=2)+'\n')"
```

Dummy proofs: `macexport` revoke tests (permanent dummy bundle rejected after
signed N+1, rollback rejected, no secret reader exists on the revoke path),
MCP `TestListSyncMetadataExcludesRevoked`, Raycast tombstone/migration/
exporter-trigger tests, plus a manual dummy CLI+script run (export
`-revoke` rev1→rev2 → apply script deletes dummy bundle, state at rev2,
MCP list empty, idempotent re-run).

## 8. Tick/untick propagation — how Muse/OpenCode know (30 Dec 2026)

**Answer to Rochak's 30 Dec question:** agents get no push notification.
Every `list_opted_items` / `run_with_secret` / `request_website_login` call
re-reads the *current* policy, so the next call after a Raycast change is
already correct. The two routes differ only in how the policy file reaches
them:

- **Mac (broker reachable): immediate, no broker restart.** The broker is
  started with `-policy ~/.agent-vault-policy.json` and binds that file for
  live reload (`AgentVault.BindPolicyFile`): each request hash-compares the
  file and swaps in a freshly compiled policy when it changed (metadata-only
  `policy_reloaded` audit event with the item count). Tick **Allow Agent Use
  on Mac** → the next MCP list/run/login sees the item. Untick it → the item
  is gone from the next list and run/login fail with `not opted in` before
  any approval prompt. Untick only **Add to Remote Vault** → the Mac item
  stays (Allow is still on) with `sync_allowed=false` +
  `remote_vault_revoked=true`. An unreadable/invalid policy file fails
  closed (the request returns a `policy reload failed` error; the stale
  ticked policy is never served), and `{"items":[]}` is a valid empty list.
- **Lightsail (Mac off): within the sync interval (30s poll).** The Mac
  LaunchAgent `app.getquantumready.enpass-agent-policy-sync` runs
  `scripts/sync-agent-policy-to-lightsail.sh --watch --interval 30`, which
  polls the policy mtime/size and, only on change, copies the file
  (metadata only, remote mode 0600 via temp file + atomic mv) to
  `ubuntu@54.251.4.194:~/.agent-vault/sync/policy.json` using
  `~/.ssh/agent-vault-lightsail` (see install steps below). The MCP Lightsail
  route re-reads that synced `policy.json` plus `*.manifest.json` and signed
  revocations on every call and lists an item only while the current policy
  ticks it (`sync_allowed=true` + `mac_off_allowed=true`, not
  `remote_vault_revoked`, no `revoked_remote_vault_items` tombstone) **and** a
  non-revoked bundle manifest still exposes it.
  - Tick **Add to Remote Vault**: Mac sees it immediately; Lightsail lists
    it only after the encrypted bundle has also been exported/copied (the
    policy sync never copies bundles or secrets) and the manifest is present,
    within one 30s poll of the policy landing.
  - Untick **Add to Remote Vault** (or delete the opt-in): Mac updates
    immediately (§7 tombstone/revocation flow); within ≤30s of the policy
    sync, Lightsail `list_opted_items` hides the item and
    `request_website_login` is blocked at the MCP policy gate — **but the
    bundle file is still on Lightsail and root can still decrypt it until
    the signed revocation is applied (§7 step 3). List-hidden ≠ deleted.**
    The sync script never copies bundles/secrets/keys automatically;
    revocation files (`*.revocations.json` from the removal exporter) are
    copied only when the LaunchAgent was installed with
    `--include-revocations`, and even then the §7 apply step is still
    required to advance `revocation-state` and delete the bundle.

Mac install (once; afterwards tick/untick needs no broker restart — restart
the broker LaunchAgent only when its binary changes):

```sh
cd ~/dev/enpass-cli && git pull   # branch agent-vault
go build -o bin/enpass-agent-broker ./cmd/enpass-agent-broker
go build -o bin/enpass-agent-mcp ./cmd/enpass-agent-mcp
# Re-sign both with Rochak's Developer ID in his Terminal, then restart the
# broker LaunchAgent once so the live-reload binary is running.

# Dedicated SSH key for the policy sync (skip if it already exists):
ssh-keygen -t ed25519 -f ~/.ssh/agent-vault-lightsail -C agent-vault-policy-sync
ssh-copy-id -i ~/.ssh/agent-vault-lightsail.pub ubuntu@54.251.4.194

scripts/install-agent-policy-sync-launchagent.sh
# optional: --interval 30 (default) | --include-revocations | --no-load
launchctl print gui/$(id -u)/app.getquantumready.enpass-agent-policy-sync | head -n 40
tail -f ~/.agent-vault/policy-sync.log   # metadata only: synced/unchanged, counts, sha256 prefix
# Uninstall: scripts/install-agent-policy-sync-launchagent.sh --uninstall
```

Dummy proofs (no real policy/secret touched):
`TestBrokerReloadsPolicyFileTickUntickWithoutRestart` (broker: tick → next
list/run, untick → excluded + no approval, empty → `[]`, invalid JSON →
fail-closed error, recovery — same broker process throughout),
`TestLightsailListReflectsSyncedPolicyTickUntick` (MCP Lightsail route:
synced-policy untick and tombstone hide the item and block manifest
resolution; re-tick restores it),
`TestMCPAutoRouteMacBrokerReflectsLivePolicyTickUntick` (MCP → broker route),
and `scripts/sync-agent-policy-to-lightsail.test.sh` (stub ssh/scp: copy on
change only, 0600 remote file, invalid JSON/key-missing fail closed,
revocations opt-in copies no `.avb`, watch mode picks up changes, installer
`--dry-run` plist).

## 9. Remote Vault export trigger — Muse opens the screen, Rochak approves (2 Jan 2027)

**Why:** website-login use is already Muse-driven (MCP call → approval window
→ Touch ID), but Remote Vault *export* of an API key needed manual Raycast
steps (find the command, then find Export). Export is now one unified flow
triggered by Muse over SSH; approval stays human, exactly once per export
batch. No auto-approval, no bypass, no secret travels to Muse.

**The one flow (all kinds together):** the Raycast command (title now
**Remote Vault Export (Muse VM)**, command name unchanged `agent-export`)
lists every opted-in item by kind — **Website login** (`.avb` bundles) and
**API key** (`.cms` bundles, or `.avb` when the item lives in the agent
policy) — from both policy files, de-duplicated (same uuid+field exports
once, as `.avb`). **Export Remote Vault Items (Touch ID)** (⌘⇧E) shows the
single wide approval window listing all of them with kind/origin/env/
destination/cert fingerprint, then: `.cms` items are CMS-encrypted in
Raycast and synced by Raycast's remote-sync prefs; each `.avb` item is
sealed by `enpass-agent-sync-export` (which does its own Touch ID vault
unlock per item — deny it and only that item is skipped) and the encrypted
`.avb`+manifest+revocations set is synced to Lightsail
`~/.agent-vault/sync/`. Any step that fails stops that leg only, keeps the
local encrypted files, and opens a report screen with the exact manual
command. Denying the batch approval exports/syncs nothing.

**Exact flow:**

1. **Rochak ticks** “Add to Remote Vault (Mac-off sync to Lightsail)” on the
   item in Raycast (Search ⌘K / Create / Edit) and **tells Muse the item
   name** (e.g. “export Airlabs”). Policy sync to Lightsail is automatic
   (30s, §8); the bundle itself still needs this export.
2. **Muse triggers the Mac screen over SSH** (dry-run first when unsure):
   ```sh
   scripts/trigger-remote-vault-export.sh --print-deeplink
   # raycast://extensions/rochakagrawal/enpass-secrets/agent-export?context=%7B%22action%22%3A%22export-opted-in%22%7D
   scripts/trigger-remote-vault-export.sh --dry-run --ssh <rochak@mac-tailnet-name-or-alias>
   scripts/trigger-remote-vault-export.sh --ssh <rochak@mac-tailnet-name-or-alias> [--identity ~/.ssh/<key>]
   # or: ENPASS_MAC_SSH_TARGET=<target> scripts/trigger-remote-vault-export.sh
   # --open-only opens the screen without the auto-export context.
   # On the Mac itself: scripts/trigger-remote-vault-export.sh --local
   ```
   The deeplink opens the command straight at the export action (launch
   context `{action:"export-opted-in"}`; Raycast commonly asks **once** to
   allow the deeplink — Rochak chooses Allow/Always, per-command Open is
   also fine). Raycast has no AppleScript command dictionary, so the
   URL/`open` route above is the supported trigger; the plain fallback is
   Raycast hotkey → search “Remote Vault Export” → ⌘⇧E.
3. **Rochak checks the listed items** in the approval window (title, kind,
   origin/env, destination, cert fingerprint, reason) and approves **Touch
   ID**, or Deny to stop everything. `.avb` sealing may then show its normal
   Touch ID vault-unlock per item.
4. **Muse verifies arrival on Lightsail** (metadata only, no Chromium):
   ```sh
   scripts/verify-remote-vault-arrival.sh            # ~/.agent-vault/sync/*.manifest.json + exported.json
   # cross-check: MCP list_opted_items (auto-routes to the Lightsail sync dir)
   ```
   Muse reports plainly what arrived (title/kind/bundle name) or that it
   did **not** arrive.

**Failure states (plain):**

| Failure | What Rochak/Muse sees | Next step |
|---|---|---|
| Mac off / Remote Login off / SSH key not authorized / wrong target | Trigger script exits nonzero before opening anything; guidance printed | Turn Mac on+unlocked, enable Remote Login, add Lightsail pubkey to Mac `~/.ssh/authorized_keys`; or fallback: hotkey → “Remote Vault Export” → ⌘⇧E |
| Deeplink permission denied / Raycast not running | Mac shows nothing (or `open` fails in `--local` mode) | Allow the deeplink once, or use the hotkey fallback above |
| Old approval helper (not re-signed) | Batch window rejects website-login rows (“opt-in item metadata incomplete”) | Rebuild/re-sign the helper (Mac steps below); `.cms`-only export still works with the old helper |
| Touch ID denied/cancelled (batch or per-item unlock) | “Export not approved” / per-item report line; nothing (or only that item) skipped; **nothing synced for denied items** | Re-run trigger when ready; check the report screen |
| No items ticked | “No Remote Vault items opted in” toast | Tick “Add to Remote Vault” in Raycast first |
| `.avb` exporter binary/recipient key missing | Report screen with the exact `ENPASS_AGENT_ENABLE_REAL_SYNC=1 enpass-agent-sync-export …` command | Build/sign the exporter, copy Lightsail recipient **public** key to the Mac, set prefs, re-run |
| Remote sync disabled/unconfigured | Local encrypted files kept; report screen says so plainly | Enable Raycast remote sync prefs (host/user/dir/key) and re-run, or copy files over SSH (0600) |
| Export OK but verify says NOT ARRIVED | Muse reports not arrived | Check Mac→Lightsail SSH reachability + sync prefs; the policy sync (§8) landing alone does **not** mean a bundle arrived |

**Mac import steps for this change (once):**

```sh
cd ~/dev/enpass-cli && git pull   # branch agent-vault
# 1) Approval helper changed (kind/origin/bundle batch rows) — rebuild + re-sign
#    with Rochak's Developer ID in his Terminal (SSH codesign fails locked):
swiftc -O macos/AgentVaultApproval/KeychainDesign.swift macos/AgentVaultApproval/main.swift -o bin/enpass-agent-approval
bin/enpass-agent-approval --self-test
# 2) Go binaries unchanged by this change, but .avb export runs the sync exporter:
go build -o bin/enpass-agent-sync-export ./cmd/enpass-agent-sync-export   # sign if you sign it
# 3) Raycast: rebuild dist and import the dist OUTPUT folder only
#    (remove the old Enpass Secrets copy first; stop `npm run dev`):
cd ~/dev/raycast-enpass && npm ci && npx tsc --noEmit && npm run dist
#    Raycast -> Import Extension -> ~/dev/raycast-enpass-dist
# 4) Set/confirm prefs on the imported copy: approvalHelperPath,
#    syncExportBinaryPath, syncRecipientPublicKeyPath
#    (~/.agent-vault/recipient.x25519.pub.hex — PUBLIC key only, from Lightsail),
#    syncRemoteDir (/home/ubuntu/.agent-vault/sync), remote sync host/dir/key.
# 5) One-time SSH-to-Mac for the trigger: Remote Login on; add the Lightsail
#    host's public key to ~/.ssh/authorized_keys; test from Lightsail:
#    scripts/trigger-remote-vault-export.sh --dry-run --ssh <target>
#    First real trigger: allow the Raycast deeplink prompt on the Mac.
```

Dummy proofs (no Mac, no real secret): `scripts/trigger-remote-vault-export.test.sh`
(stub ssh/open: exact deeplink, dry-run calls nothing, SSH failure plain,
local mode, verify-script arrival/not-arrived), Raycast
`npm run test:export` (deeplink construction, launch-context parsing,
unified listing/dedupe/grouping, sync-export argv + receipt parsing, `.avb`
asset-name/sync rules), `npx tsc --noEmit`, `bash scripts/build-dist.sh`
(verified: deeplink/export strings in `agent-export.js`). The Swift helper
change is source-only until the Mac rebuild+re-sign above.

## Remaining Rochak phone/Mac steps

1. Load pinned extension in Mac Chrome + install native-host manifest and
   restart broker with `-login-bridge-socket` and pinned caller identities;
   confirm socket exists and MCP clients pass `-agent Muse`/`-agent OpenCode`.
2. Rochak/Muse run the Mac exporter command above with Touch ID for Coleman
   (or `-kind api-key -field password` for an approved api_key item); transfer
   artifacts 0600; record issuer/recipient public-key fingerprints.
3. Real passkey registration is on `https://approve.getquantumready.app`
   (iPhone passkey + Face ID; no phone app/Muse token). Ensure the relay
   service is restarted with the new local bearer token file and runner commands
   set `ENPASS_AGENT_CALLER_TOKEN`; dummy proof does not authorize real key sync.
4. For real Coleman Mac-off fill, open the exact approved origin in the
   Lightsail Chromium profile and approve the phone passkey page (which plainly
   states it will submit/log in); verify only metadata receipt and no secret in
   logs/audit.
5. Revoke via signed revision N+1 + state update and rotate provider key /
   keys; rollback is rejected.
6. Confirm Muse cloud-browser extension/native-messaging support before
   claiming cloud-browser fill (currently BLOCKED/unsupported). Mac Edge is
   supported via `--browser edge` + `edge://extensions` load-unpacked (same
   unchanged MV3 extension); Firefox is not built; **Windows is not built
   per Rochak (30 Dec 2026)** — no Windows native host, installer, or
   device-token endpoint.
