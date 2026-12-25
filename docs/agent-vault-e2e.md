# Agent vault — Raycast settings + dummy/Coleman-ready end-to-end runbook

**Status (25 Dec 2026):** Raycast checkboxes and Go policy/broker/sync/offline
changes are implemented and dummy-tested. No real Coleman password was read,
exported, logged or tested by these changes; no real sync bundle or deployment
was created. Rochak performs the Mac UI/signing steps and decides whether to
tick Coleman Research for real use.

## What the Raycast checkboxes write

The same two controls appear in **Create Login Entry**, **Edit Login** (pushed
from Search and standalone Edit), and as Search field actions (⌘⇧M / ⌘⇧L):

1. **Allow agent use on Mac** — default off. Requires an https URL (HTTP only
   for explicit localhost/127.0.0.1 dummy pages); writes `website_login` policy
   with exact `origin`/`allowed_origins`, UUID, title, username/password field
   metadata, `mac_only: true`, `command_execution_allowed: false`.
2. **Allow Mac-off sync to Lightsail** — only after checkbox 1; default off;
   shows the plain warning that root on Lightsail can decrypt synced items
   without phone approval. Turning checkbox 1 off clears/removes the item.

Policy path preference default: `~/.agent-vault-policy.json` (mode 0600,
atomic write). Existing command-secret policy entries are preserved; the
checkbox refuses to overwrite a command-secret entry with the same UUID.
`sync_allowed` defaults false and is written true only when checkbox 2 is
checked; `mac_off_allowed` mirrors it for the sync exporter. No value/password
is ever written to the policy file.

## Step 1 — Rochak ticks Coleman Research in Raycast

1. Pull/rebuild the Raycast extension (see `raycast-enpass/README.md`; `npm run
   dist` then import, or run dev). Confirm the new preference **Agent access
   policy path** defaults to `~/.agent-vault-policy.json`.
2. In **Search Enpass**, find the Coleman Research login and open **Edit Entry**
   (or use the row action **Allow Agent Use on Mac**). Make sure the URL field
   holds the real site URL (for example `https://www.colemanresearch.com/...`);
   the origin is derived exactly from it.
3. Tick **Allow agent use on Mac** (first checkbox). Leave **Allow Mac-off sync
   to Lightsail** off unless you explicitly accept the plain server-compromise
   warning for this item and want it copied into encrypted Mac-off bundles.
4. Save. Verify `~/.agent-vault-policy.json` is mode 0600 and contains metadata
   only: `uuid`, `title`, `origin`/`allowed_origins`, `kind: "website_login"`,
   `mac_only: true`, `command_execution_allowed: false`, `sync_allowed` and
   field names — never the password.
5. For a dummy-first trial before Coleman, create a dummy login on a loopback
   page (`http://127.0.0.1:8080`) and tick the same boxes; use `dummy-*` values
   only. No real password is used by the dummy tests.

## Step 2 — Mac website-login injection (dummy then Coleman-ready)

Mac build/signing steps required first (source changes are in this repo):

```sh
# In Rochak's Terminal, from the repo root:
mkdir -p bin
swiftc -O macos/AgentVaultApproval/KeychainDesign.swift \
  macos/AgentVaultApproval/main.swift -o bin/enpass-agent-approval
bin/enpass-agent-approval --self-test --login-render-ui-out /tmp/agent-vault-website-login-window.png
go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
go build -o bin/enpass-agent-broker ./cmd/enpass-agent-broker
go build -o bin/enpass-agent-mcp ./cmd/enpass-agent-mcp
```

Sign with Rochak's Developer ID as usual (SSH codesign fails when keychain is
locked; sign in his Terminal). Install the Chromium MV3 extension under
`browser-extension/enpass-agent-login/` plus native-messaging host manifest
named `app.getquantumready.enpass-login-bridge` pinned to the extension ID;
ensure the private socket directory is 0700 and the bridge socket is 0600.

Run the broker on the Mac with the policy file written by Raycast and the
login bridge socket (plus existing verified-caller flags and approval helper;
no `-dummy-allow-unsigned-caller` in normal use):

```sh
enpass-agent-broker \
  -policy "$HOME/.agent-vault-policy.json" \
  -login-bridge-socket "$HOME/.agent-vault/login-bridge.sock" \
  -approval-helper "$PWD/bin/enpass-agent-approval" \
  -allow-uid "$(id -u)" \
  -allow-caller-identity "codesign:<TEAMID>:<signing-identifier>"
```

The MCP shim exposes `request_website_login {uuid, origin, reason}` (never a
password/username). On the Mac open a normal user browser tab at the exact
approved origin, call the tool with the Coleman UUID/origin/reason, review the
wide window's big `SITE ORIGIN`, action and details, then approve with one Touch
ID. The extension checks top-level exact origin/visible login inputs, fills via
native setter + input/change events, does not auto-submit, and returns only
`filled`/`origin_mismatch`/`login_fields_not_found`/error metadata. Check the
audit log has `website_login_request` / `website_login_approval` /
`website_login_inject` metadata and no password value.

## Step 3 — Mac-off sync + Lightsail use + phone approval + revoke (dummy proof)

1. On the Mac, seal a short-lived bundle using the same policy file only for
   items with `sync_allowed: true` (`syncbundle.LoadExportPolicyFile` skips
   `sync_allowed: false`; `SealBundleWithPolicy` enforces `dummy-*` values in
   this phase), write `<bundle>.avb` + metadata-only manifest at 0600, and
   create a signed revisioned revocation list (issuer Ed25519 key; keep the
   recipient private key 0600 on Lightsail).
2. On Lightsail run:
   `enpass-agent-sync-runner -bundle <file> -policy ~/.agent-vault-policy.json
   -revocations <signed.json> -revocation-state <state.json>
   -issuer-public-key <hex> -recipient-private-key <hex>
   -phone-public-key <hex> -relay-url <relay base URL> -audit <audit.jsonl>`
   with one metadata-only `offline.RunRequest` JSON on stdin.
3. Phone side fetches details with `GET /v1/requests/{id}`, shows item, purpose,
   agent, VM, exact command/argv/cwd and expiry, approves with the device-bound
   Ed25519 key. Runner verifies signature/hash/expiry/replay against the pinned
   phone key, re-checks the signed revocation list, decrypts only the requested
   item, runs allowlisted argv directly (no shell), masks output and audits
   metadata only. Output/audit must contain no secret.
4. **Revoke/rotate:** sign revision N+1 revoking bundle/uuid/field, publish it
   over the authenticated channel, update the runner state file; verify runner
   returns `ErrItemRevoked` and rollback to an older revision returns
   `ErrRevocationRollback`. Rotate the provider key and, if rotating keys,
   issue new issuer/recipient/phone keys and re-pin public keys; old issuer
   bundles are rejected.

## Dummy verification commands

```sh
go test ./... -count=1
go test ./pkg/agentvault -run TestDummyEndToEnd -v -count=1
go test -race ./pkg/agentvault ./pkg/agentvault/broker ./pkg/agentvault/weblogin \
  ./pkg/agentvault/offline ./pkg/agentvault/syncbundle ./pkg/agentvault/phone ./cmd/enpass-agent-mcp -count=1
node browser-extension/enpass-agent-login/fill.test.mjs
cd raycast-enpass && npm run test:export && npx tsc --noEmit
```

No real opt-ins beyond Airlabs, no real Coleman password use, no real APNs,
and no real Mac/Lightsail deployment are performed by these tests.
