# Agent vault — Raycast settings + Mac/Lightsail website-login end-to-end runbook

**Status (26 Dec 2026):** code and dummy proofs are implemented on `agent-vault`.
No real Coleman password was read, sealed, printed, committed or tested from
Lightsail; no real bundle was transferred or deployed. Rochak approved
installing the extension in Mac Chrome and building a Muse cloud browser path;
the Mac GUI/signing + real Touch ID sealing steps remain with Rochak/Muse.
Muse cloud browser fill remains **blocked** pending parent-platform extension
and native-messaging support confirmation.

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
  (sha256 `3504e2db0f93c6907378c003ee6e624710ced27024de81a58449d8dfbccfe98d`),
  rebuilt by `scripts/package-agent-login-extension.sh`.

## 1. Mac Chrome install (Rochak/Muse)

Build/sign bridge + updated approval helper/broker/MCP in Rochak's Terminal:

```sh
cd ~/dev/enpass-cli && git pull   # branch agent-vault, expected HEAD includes extension/real-sync commits
swiftc -O macos/AgentVaultApproval/KeychainDesign.swift \
  macos/AgentVaultApproval/main.swift -o bin/enpass-agent-approval
bin/enpass-agent-approval --self-test \
  --login-render-ui-out /tmp/agent-vault-website-login-window.png
go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
go build -o bin/enpass-agent-broker ./cmd/enpass-agent-broker
go build -o bin/enpass-agent-mcp ./cmd/enpass-agent-mcp
# Sign all four with Rochak's Developer ID in his Terminal (SSH codesign fails with locked keychain).
```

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

Broker LaunchAgent must pass both the agent policy and bridge socket (plus
existing verified-caller/helper flags; no `-dummy-allow-unsigned-caller` in
normal use):

```text
-policy /Users/<rochak>/.agent-vault-policy.json
-login-bridge-socket /Users/<rochak>/.agent-vault/login-bridge.sock
```

Restart the LaunchAgent, open a normal Chrome tab on the approved site, and
check `~/.agent-vault/login-bridge.sock` exists (`srw-------`). The socket
appears only after Chrome launches the signed native host.

## 2. Real sync mode gates (default dummy gate untouched)

- `SealBundleWithPolicy` keeps the `dummy-*` value gate by default.
- Real mode requires **all**: `ENPASS_AGENT_ENABLE_REAL_SYNC=1`; item
  `kind=website_login`; `sync_allowed=true` AND `mac_off_allowed=true`;
  `command_execution_allowed=false`; `risk_class=low_risk`; origin exact;
  bundle lifetime <= 1h; signed revocation list; metadata-only audit.
- Only website_login items are accepted in real mode. Command-secret items,
  master/full-vault names, missing/false flags are rejected.
- Tests: `pkg/agentvault/syncbundle/real_sync_test.go` proves rejection
  without env, with env but sync_allowed false/mac_off false/non-website kind,
  long expiry, and acceptance only gated+opted-in; revoke/rollback still work.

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
ENPASS_AGENT_ENABLE_REAL_SYNC=1 bin/enpass-agent-sync-runner \
  -mode website-login \
  -bundle "$HOME/.agent-vault/sync/<id>.avb" \
  -policy "$HOME/.agent-vault-policy.json" \
  -revocations "$HOME/.agent-vault/sync/<id>.revocations.json" \
  -revocation-state "$HOME/.agent-vault/sync/revocation-state.json" \
  -issuer-public-key "$HOME/.agent-vault/sync/issuer-public-key.hex" \
  -recipient-private-key "$HOME/.agent-vault/sync/recipient.x25519.hex" \
  -phone-public-key "$HOME/.agent-vault/sync/phone.ed25519.pub.hex" \
  -relay-url "https://<phone-relay>" \
  -login-bridge-socket "$HOME/.agent-vault/login-bridge.sock" \
  -audit "$HOME/.agent-vault/login-audit.jsonl" <<'JSON'
{"agent":"muse-lightsail-agent","uuid":"<item-uuid>","origin":"https://experts.coleman.colemanerm.com","reason":"approved login fill"}
JSON
```

The runner validates policy/origin/revocation, submits a metadata-only
`kind=website_login` phone approval request (origin/action/username+password
field names only), verifies the signed Ed25519 decision against the pinned
phone key/hash/expiry/replay cache, re-checks revocation, decrypts only the
requested username/password fields in memory, sends one fill over the 0600
bridge socket, zeroes buffers, and returns only a metadata receipt
(`ok`, `status`, `request_id`, `item_uuid`, `origin`, `fill_mode`). Extension
checks exact top-level tab origin, visible login fields, fills via native value
setter + input/change events, never auto-submits, and rejects origin mismatches.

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
  -out-dir ~/.agent-vault/mac-sync-export \
  -expiry 30m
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

## Remaining Rochak phone/Mac steps

1. Load pinned extension in Mac Chrome + install native-host manifest and
   restart broker with `-login-bridge-socket`; confirm socket exists.
2. Rochak/Muse run the Mac exporter command above with Touch ID for Coleman;
   transfer artifacts 0600; record issuer/recipient public-key fingerprints.
3. Enroll real phone/device Ed25519 key and deploy a real phone approval
   relay/APNs path; dummy key proof does not authorize real phone use.
4. For real Coleman Mac-off fill, open the exact approved origin in the
   Lightsail Chromium profile and approve the phone request; verify only
   metadata receipt and no secret in logs/audit.
5. Revoke via signed revision N+1 + state update and rotate provider key /
   keys; rollback is rejected.
6. Confirm Muse cloud-browser extension/native-messaging support before
   claiming cloud-browser fill (currently BLOCKED).
