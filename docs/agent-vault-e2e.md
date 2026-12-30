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
6. Revoke/remove the Raycast opt-ins (both options off) + restart broker if needed; rotate password if any doubt. No real Coleman password is committed/logged; this session did not perform the real test.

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
