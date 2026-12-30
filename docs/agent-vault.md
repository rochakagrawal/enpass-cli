# Enpass agent vault — implementation overview

**Status (25 Dec 2026):** signed helper / verified-caller broker are live on
Rochak's Mac (per Rochak: signing done 25 Dec, verified-caller live, Airlabs
test passed with `key_present` true; no secret values recorded here). The
default vault remains the in-memory/file dummy vault and dummy values must
start with `dummy-`. Website-login injection and Mac-off sync/phone approval
are now implemented dummy-first (see dedicated docs and files below); no new
real item opt-in, installed browser bridge/extension, real sync bundle, phone
account/APNs, or network service was created by those slices.


## 30 Dec 2026 update (Rochak decisions)

- **Auto-submit supersedes no-auto-submit:** `website_login` now fills and
  **submits** the login form by default (`submit=true`; fill-only only with
  explicit `submit=false`). Submission is skipped and reported as
  `challenge_detected` (or field/origin failure) when fields are empty/not
  found, origin mismatches, or a captcha/MFA marker is detected before submit.
  Extension/background/bridge report metadata only: filled, submitted,
  resulting URL origin+path (query/fragment stripped) and sanitized title; no
  values in receipt/audit. Mac Touch ID window (Swift source) and phone
  passkey page plainly state when approving will log in. Page-field fill fills
  one credential field on the exact approved origin (approval shows item +
  origin + field) and only submits when explicitly approved in the request.
- **Raycast two options only everywhere:** `Allow Agent Use on Mac` and
  `Add to Remote Vault (Mac-off sync to Lightsail)`. The separate Mac-off
  checkbox/action is removed. The single Remote Vault toggle sets
  `sync_allowed` + `mac_off_allowed` + the legacy `~/.agent-vault/policy.json`
  opt-in together; off clears all. Migration is fail-closed: both-on (Coleman)
  stays on; only-one-on becomes off. Plain server root-decrypt risk warning
  remains in help text.
- **Beyond website logins (dummy-tested, no real secret sync/export):**
  canonical `api_key` policy kind formalizes the existing Mac Airlabs path
  (named env var into one approved allowlisted command after Touch ID, masked
  output, metadata-only audit). Mac-off `api_key` command items can be exported
  (`macexport.ExportSelectedAPIKey` / `enpass-agent-sync-export -kind api-key
  -field ...`) and run only through the passkey Face ID approval flow showing
  exact command/env/item/reason/expiry, allowlisted argv, masked output,
  replay/expiry/revocation. Real gate accepts `api_key` command items only;
  `website_login` stays fill+submit only and is never command-executed.
  Page-field fill is part of the website-login path above. Hard limits
  unchanged: no master/full vault, per-item opt-in, approval every use, no
  `get_secret` to agent, root-decrypt risk documented.
- **Caller restriction:** only **Muse** and **OpenCode** may request credentials
  on Mac, Windows (future), or Lightsail. No other agent/tool. Mac broker
  allowlist is pinned to signed `codesign:<TEAMID>:enpass-agent-mcp` and
  `codesign:<TEAMID>:enpass-agent-bridge` identities only (same team; invalid
  identities fail startup); the signed MCP shim is the single entry point both
  use (`-agent Muse|OpenCode`, default OpenCode) and supplies the canonical
  agent name; broker/approval/phone/passkey validation rejects any agent except
  Muse/OpenCode. Lightsail passkey relay localhost API requires a 0600 local
  bearer token (loopback + token), runner CLI requires the matching local caller
  token in `ENPASS_AGENT_CALLER_TOKEN` for passkey mode, and both request paths
  reject non-Muse/OpenCode agents. **Limits stated honestly:** the Lightsail
  token is same-UID readable and server root can still bypass local checks;
  this is authorization hygiene against accidental/other-agent use, not
  containment against compromised server root or a malicious same-UID process.
- **Remote Vault is permanent (supersedes earlier 1h design, Rochak 30 Dec
  2026):** synced Remote Vault entries stay available on Lightsail permanently.
  Effective expiry is 100 years (`syncbundle.PermanentSyncLifetime`, exact
  `max_expiry_seconds` / `expires_at` lift = 3,153,600,000 seconds), the Mac
  exporter defaults to permanent and `-expiry 0` means permanent, and Raycast
  writes `max_expiry_seconds: 3153600000`. Root-access risk is accepted and
  not re-litigated. **Signed revocation is the off-switch**; approval is still
  required per use, only Muse/OpenCode may request, audit stays metadata-only,
  origin stays exact, and website-login auto-submit stays default.
- **MCP auto approval routing:** `enpass-agent-mcp` no longer makes the agent
  choose Mac vs iPhone. If the Mac broker socket is reachable,
  `list_opted_items` / `request_website_login` / `run_with_secret` go to the
  broker (Touch ID on Mac). If the broker is unavailable and the Lightsail sync
  dir has `policy.json` + `*.manifest.json`, `list_opted_items` returns
  policy/manifest metadata and `request_website_login` runs
  `enpass-agent-sync-runner` + passkey relay, returning `approval_url` in the
  result for the agent to send Rochak (Face ID on iPhone). Flags/env:
  `-sync-dir` / `ENPASS_AGENT_SYNC_DIR` (default `~/.agent-vault/sync`),
  `-sync-runner` / `ENPASS_AGENT_SYNC_RUNNER` (default
  `~/.local/bin/enpass-agent-sync-runner`), `-passkey-relay-url` /
  `ENPASS_AGENT_PASSKEY_RELAY_URL` (default `http://127.0.0.1:8792`),
  `-login-bridge-socket` / `ENPASS_AGENT_LOGIN_BRIDGE_SOCKET` (default
  `~/.agent-vault/login-bridge.sock`). `-agent Muse|OpenCode` validation is
  unchanged.
- **Windows is future:** not built in this task. Planned shape: signed Windows
  broker helper + Chrome/Edge native bridge + Windows Hello approval, same MCP
  single entry point/pinned identity/Muse-OpenCode restriction, no new agent
  tools; gaps are code signing/allowlist equivalent, Windows Hello approval
  helper UX, native-messaging install, and browser policy/extension verification.
  Chrome on Mac remains the finished first target; Edge/Firefox later.

## What is real vs mock/stub

| Area | Implemented | Real vs mock | Verified by |
|---|---|---|---|
| Policy / allowlist / default deny | `pkg/agentvault/policy.go` | Real code, dummy policy data | Go tests |
| Dummy vault (memory + JSON file) | `pkg/agentvault/vault.go` | Dummy only; rejects values not starting `dummy-` | Go tests |
| Masking + env sanitisation | `pkg/agentvault/masking.go`, `executor.go` | Real, tested for exact/base64/URL variants and `MASTERPW`/`ENP_PIN*` stripping | Go tests |
| Hash-chained audit | `pkg/agentvault/audit.go` | Real SHA-256 chain; not HMAC/signed yet | Go tests |
| Unix-socket broker + client | `pkg/agentvault/broker` | Real Unix socket, PID/UID peer credential lookup on macOS/Linux | Go tests (real peer creds test) |
| Caller code-signature check | `broker/verify.go`, `broker/signature_darwin.go` | **Real macOS SecCode checker** (`SecCodeCopyGuestWithAttributes` + `SecCodeCheckValidity` + strict `SecStaticCodeCheckValidity` + signing info, Developer ID requirement, exact identity allowlist; fail-closed on error/empty allowlist). `StaticSignatureChecker` is test-only; non-macOS/no-cgo fallback rejects all | Go tests (real ad-hoc signed helper process accepted with test requirement; default Developer ID requirement rejects ad-hoc; wrong identity/empty allowlist/invalid pid/malformed requirement denied) |
| Request-hash binding | `broker.HashApprovalRequest` | Real SHA-256 over agent/cwd/item/field/env/reason/argv/timeout | Go tests |
| Single-use approval tokens | `broker/tokens.go` | Real in-memory TTL + binding + single-use store | Go tests (reuse, expiry, mismatch) |
| Native approval helper | `macos/AgentVaultApproval/main.swift` | **Real Swift/AppKit/LocalAuthentication source**: wide pre-Touch-ID window (item big, reason, agent, exact command/details, Approve with Touch ID/Deny) then one biometrics-only Touch ID with short `Use <item>? <purpose>` reason, no password fallback. Website-login source adds large exact `SITE ORIGIN` row, action/notice stating plainly when approving will log in (submit) vs fill-only, field/submit metadata and short `Use <item> on <host>? <purpose>` reason; validates agent is exactly Muse or OpenCode. Offscreen PNG proofs in `docs/`; website-login Swift source changes need Mac rebuild/re-sign + `--self-test --login-render-ui-out` proof | `swiftc` + `--self-test` + `--render-ui-out` |
| Website-login injection | `pkg/agentvault/weblogin.go`, `pkg/agentvault/weblogin`, `cmd/enpass-agent-bridge`, `browser-extension/enpass-agent-login`, `scripts/install-agent-login-bridge.sh` | **Dummy-first real code**: `website_login` Mac-only policy kind with exact origins + rate limit + per-item `sync_allowed` (default false); Raycast Create/Edit/Search checkboxes write UUID/title/origin policy; broker/MCP `request_website_login`; wide-window+Touch ID approval with origin/action; in-memory username/password only after biometrics; 0600 Unix native-messaging bridge with strict metadata-only responses; MV3 extension origin/top-level/visible-field checks, native value setter + input/change, submit default (requestSubmit/click/Enter fallback) with captcha/MFA detection and fill-only/field-fill options. Extension ID pinned `fcnbojnioladklnhnmdfjpahlflbfnbg`; native host name `app.getquantumready.enpass_login_bridge` (hyphen invalid in Chrome). Real Chromium on Lightsail E2E proves extension/native-host/gated dummy bundle/dummy phone approval/fill+submit/origin-mismatch/revoke; Muse cloud browser fill blocked pending platform extension route. No real Coleman password used | Go tests + Node fake-DOM tests + `scripts/run-lightsail-login-e2e.sh`; Swift self-test source pending Mac build |
| Keychain derived-key design | `macos/AgentVaultApproval/KeychainDesign.swift` | **Code/design only**: compiled, SecAccessControl creation self-tested; **no Keychain item created/read/deleted** | `swiftc` + `--self-test` |
| Phone approval relay | `pkg/agentvault/phone` | **Mock relay** over loopback/httptest; real Ed25519 sign/verify, expiry, replay cache, hash binding; metadata-only push + `GET /v1/requests/{id}` detail fetch; push transport is `MockPushTransport` only (no APNs) | Go tests |
| Synced encrypted bundle | `pkg/agentvault/syncbundle` | Real X25519 + HKDF-SHA256 + ChaCha20-Poly1305 per-item encryption, Ed25519 signature, expiry/version; explicit low-risk `ExportPolicy` (website-login sync allowed only with per-item `sync_allowed: true`, rejects master/full-vault), metadata manifest + 0600 writer, signed revisioned revocations with rollback/equivocation protection, requested-item-only decrypt; dummy values only | Go tests |
| Mac-off offline runner | `pkg/agentvault/offline`, `cmd/enpass-agent-sync-runner`, `cmd/enpass-agent-sync-export`, `pkg/agentvault/macexport` | **Dummy-first runner + gated real website-login/api_key paths**: real sync requires `ENPASS_AGENT_ENABLE_REAL_SYNC=1` + per-item sync_allowed + mac_off_allowed; lifetime is permanent (100y = 3,153,600,000 seconds) with signed revocation as the off-switch (supersedes earlier 1h cap); website_login requires command_execution_allowed=false and stays fill+submit only; api_key command items run allowlisted argv with masked output via passkey Face ID approval showing exact command/env/item/reason/expiry; Mac exporter reads only selected fields (username/password or api_key field) into memory and defaults to permanent expiry (`-expiry 0` = permanent); Lightsail `-mode website-login` fills+submits via bridge after approval, metadata-only receipt, no command execution; passkey local API requires local bearer token + Muse/OpenCode. Real Coleman not sealed/transferred | signed bundle verification -> phone approval request/relay detail fetch (mock push) -> pinned Ed25519 decision verify/hash/expiry/replay -> revocation re-check -> requested item decrypt -> direct allowlisted argv + masking + metadata-only audit, no secret-return method. Server root-decrypt risk accepted; no real deployment/sync | Go tests |
| Real Enpass adapter | `pkg/agentvault/enpassadapter` | Interface + gates implemented and tested with fakes/mock opener; legacy opener compiles against existing `pkg/enpass`; **disabled by default, untested against a real vault** | Go tests (fakes only) |
| MCP stdio shim | `cmd/enpass-agent-mcp` | Auto-routes by reachability: reachable Mac broker (Touch ID) or Lightsail Remote Vault sync dir fallback (`list_opted_items` metadata from policy/manifest; `request_website_login` via sync runner + passkey relay returning `approval_url` for iPhone Face ID); only `list_opted_items` + `run_with_secret` + `request_website_login`; no `get_secret`; `-agent Muse|OpenCode` validated; explicit `-in-process-dummy` test fallback | Go tests |
| Broker daemon CLI | `cmd/enpass-agent-broker` | Dummy vault default; `-dummy-approve` clearly labelled test flag and refused with `-real-vault`; default approval is unavailable/fail-closed | Builds; package tests |

## Architecture

```
Muse / OpenCode / agent
        │ MCP stdio (only list_opted_items, run_with_secret)
        ▼
enpass-agent-mcp shim  (no vault key, no secret)
        │ Unix socket JSON-lines, 0600, version 1
        ▼
enpass-agent-broker
  ├─ peer PID/UID lookup ──► caller verifier
  │     ├─ UID/PID allowlist
  │     └─ code-signature checker (stub; fails closed by default)
  ├─ policy: opt-in UUID+field, env name, command allowlist, max timeout
  ├─ approval:
  │     ├─ native macOS helper (AppKit details + LAContext deviceOwnerAuthentication)
  │     ├─ phone relay mock (Ed25519 signed decisions; APNs transport not implemented)
  │     └─ dummy test approver only via explicit `-dummy-approve`
  ├─ single-use approval token (short TTL, bound to request hash)
  ├─ vault:
  │     ├─ default: dummy in-memory/file vault (fake `dummy-*` values)
  │     └─ gated real Enpass adapter (disabled unless explicit config + env + approval)
  ├─ executor: direct argv (no shell), cwd, timeout, process-group kill,
  │            secret injected into env only, unlock env stripped
  ├─ output masking: exact/base64/URL variants, 1 MiB caps
  └─ hash-chained JSONL audit (metadata + argv hash only; never secret/output)

Offline / VM fallback (mock flow):
syncbundle.SealBundle → encrypted per-item bundle (X25519 recipient, Ed25519 issuer)
→ VM VMDecryptFlow.DecryptItem → approval gate → version/expiry/signature/revocation
→ decrypt only requested non-revoked item
```

## Request flows

### Muse / OpenCode on the Mac

1. Start `enpass-agent-broker` with the dummy vault (default) and either the
   native helper or `UnavailableApprover` (fail-closed).
2. Configure the MCP client to run `enpass-agent-mcp` (default
   `-broker-socket /tmp/enpass-agent-broker.sock` or
   `ENPASS_AGENT_BROKER_SOCKET`).
3. Agent calls `list_opted_items` to see only opted-in metadata.
4. Agent calls `run_with_secret` with `uuid`, `reason`, `argv` (optional `cwd`,
   `timeout`). The shim forwards the request; the broker ignores any caller
   supplied agent field and uses the verified peer identity.
5. Broker validates policy/reason/allowlist/timeout, shows **one combined
   approval prompt** for the item request. In real-vault biometric mode the
   prompt includes the plain line that approving also enables the real Enpass
   vault adapter for this one opted-in item/request only (no separate gate
   prompt). The broker then consumes the single-use token bound to the
   request hash, lazily opens the real vault only after that approval, injects
   the secret into the child environment, runs argv without a shell, masks
   output, and audits the combined gate/approval and run.

### Phone approval (mock protocol)

- Request: `POST /v1/requests` with `ApprovalRequest` including `RequestHash`,
  expiry, agent, item/field/env, reason, argv, cwd. Server recomputes and checks
  the hash, stores pending, calls `PushTransport` (mock only).
- Phone: signs `SignedDecision` with Ed25519 over protocol version, request ID,
  request hash, approve/deny, issue/expiry times and random nonce.
- Relay: `POST /v1/decisions` verifies signature, expiry, request hash, decision
  expiry <= request expiry, and rejects replayed decisions/nonces. Client polls
  `GET /v1/requests/{id}/decision`.
- Not wired to APNs or a phone app. `DecisionVerifier` also blocks nonce replay
  on the verifying side.

### VM offline fallback (mock)

- Bundle format version `1`: recipient X25519 public key, per-item ephemeral
  X25519 public key + salt + nonce + ChaCha20-Poly1305 ciphertext, Ed25519
  signature over the envelope, bundle-level created/expiry timestamps.
- Each item derives its own key via HKDF-SHA256; AAD binds bundle ID, item
  UUID/field and expiry.
- Revocation list JSON (version 1) matches bundle/item/field; revoked items are
  skipped by `OpenBundle` and rejected by `VMDecryptFlow.DecryptItem` before
  approval. No master password or full vault is involved.
- `VMDecryptFlow` is an in-process mock: requires `Approver` (dummy/test stub in
  tests), verifies bundle, decrypts only the requested item, and audits without
  secrets.

## Approval UX

The Swift helper (`macos/AgentVaultApproval`, built to
`bin/enpass-agent-approval`) reads one JSON `ApprovalRequest` from stdin and
fails closed if the agent, item title/UUID, field, env name, reason, working
directory, exact argv, or timeout is missing/blank/unknown. It first shows a
wide, readable AppKit approval window **before** Touch ID:

- large item title
- purpose/reason
- verified agent identity
- real-vault notice banner when active (`Approving also enables the real
  Enpass vault adapter for this one opted-in item/request only.`)
- scrollable details: item UUID, field, injected env var name, exact working
  directory, exact argv (one argument per line), timeout, residual-risk warning

Buttons: **Approve with Touch ID** / **Deny**. Closing the window is a denial.
Only an explicit Approve click proceeds to exactly one
`LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, ...)`
prompt (`localizedFallbackTitle = ""`, no password fallback, no retry). Its
`localizedReason` is intentionally short and names item + purpose first, for
example `Use Airlabs API key? <reason>` (capped ~100 characters); full context
stays in the wide window. Output is
`{"approved":true|false,"auth_method":"biometrics","reason":"..."}` only for
a successful biometric approval. No secret is ever sent to the helper. The
batch export approval uses the same wide window and a short `Export N items to
<destination>? <purpose>` Touch ID reason. Rebuild and re-sign
`bin/enpass-agent-approval` with Rochak's Developer ID before live use; the
existing signed binary predates this window change.

`KeychainDesign.swift` documents/compiles the derived-key design:
`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`, `.biometryCurrentSet` or
`.userPresence` via `SecAccessControlCreateWithFlags`, data-protection keychain
query flags, and a 60-second in-memory reuse window constant. No Keychain item
is created or touched in this phase.

## Threat model and residual risk

**Mitigated in this phase**

- Default deny: items must be explicitly opted in; commands must match the
  allowlist; no `get_secret` or list-values tool exists.
- Unlock environment: broker/shim refuse to start with `MASTERPW`/`ENP_PIN*`
  set; child commands get sanitised env; real-vault gate also checks this.
- Agent identity supplied by the client is overwritten with verified broker
  peer identity.
- Approval is bound to request hash (agent/cwd/item/field/env/reason/argv/timeout);
  tokens are single-use, short-lived, and checked against binding.
- Output masking covers exact, base64 (padded/raw/URL-safe), and URL-encoded
  variants; audit records never contain secrets or command output, only metadata
  and argv hash.
- Real Enpass adapter is disabled by default and requires explicit config +
  `ENPASS_AGENT_ENABLE_REAL_VAULT=1` + explicit approval + broker-local
  credential prompt.

**Residual risk (explicitly not solved)**

- An approved command can still exfiltrate the injected secret via network,
  files, child processes, or encodings not covered by masking. Masking is
  leakage reduction, not containment. There is no sandbox/network-deny profile
  yet.
- Caller code-signature verification is implemented on macOS with
  Security.framework SecCode and fails closed; normal mode requires
  `-allow-caller-identity` for the exact signed caller identity and denies all
  if the allowlist is empty. `-dummy-allow-unsigned-caller` remains a labelled
  dummy-trial fallback only and must not be used with new real secrets. Real
  normal use still needs the MCP shim/broker signed and the LaunchAgent moved
  off the dummy flag (Rochak signs in his Terminal).
- Touch ID enforcement is app-level; the helper needs rebuilding/re-signing
  with Developer ID to pick up the new wide window + short Touch ID reason, and
  helper/caller signing + XPC/broker signature checks remain part of rollout.
- Website-login/Coleman-type browser injection is design-only in
  [agent-vault-website-login.md](agent-vault-website-login.md); no browser
  extension/native bridge or new real opt-in exists. Mac-off sync/phone
  approval is design-only in
  [agent-vault-mac-off-sync.md](agent-vault-mac-off-sync.md); the plain server
  root-decrypt risk must be accepted for low-risk items only and no real sync
  is authorised.
- Keychain `SecAccessControl` design is compiled/self-tested only; actual
  biometric-gated storage and dummy-item cleanup are pending.
- Audit log is hash-chained but not signed/MACed; a local attacker who can
  rewrite the file could recompute a chain. Append-only/secure storage is later.
- Unix socket permissions are 0600 and caller UID/PID checks are real, but socket
  directory and process supervision/launchd hardening are not implemented.
- Phone relay uses mock transport; no APNs/device attestation/phone app; relay
  is not wired into broker approval.
- Sync bundle uses dummy-* values only and has no secure key distribution,
  deployment, or rolling/revocation delivery mechanism yet.
- Real Enpass adapter current upstream API only supports the sensitive/password
  field by UUID (`GetEntryByUUID`); custom fields need an upstream UUID+field
  reader. It has not been tested against any real vault.

## Enabling one low-risk real key — exact steps requiring Rochak approval

Do **not** enable the real adapter until the security prerequisites below are
explicitly approved. Current default remains dummy.

1. **Signing identity:** provide/approve Developer ID Application signing,
   notarisation, hardened runtime, and entitlements for broker + approval
   helper + MCP caller. Real macOS SecCode caller verification is implemented
   and tested (`SecCodeSignatureChecker` + `-allow-caller-identity`); rebuild/
   re-sign the binaries and move the LaunchAgent off the dummy unsigned flag
   before relying on verified-caller mode for real secrets.
2. **Vault path + field:** approve one vault directory and one low-risk,
   rotatable API key item. Confirm whether the key is stored in the sensitive
   password field; otherwise add an upstream `GetFieldByUUID(uuid, field)` helper
   in `pkg/enpass` and test it on a copied dummy vault first.
3. **Policy file:** write a policy JSON with exactly that UUID, field, env name,
   one allowed executable absolute path/argv pattern, and `max_timeout_seconds`.
   Keep all other items out of the policy.
4. **Environment hygiene:** ensure `MASTERPW` and `ENP_PIN*` are not set in the
   broker/shim environment.
5. **Boot broker explicitly (normal verified-caller mode):** start `enpass-agent-broker` with
   `-real-vault -vault-path <approved path> -policy <policy.json> -approval-helper <signed bin/enpass-agent-approval> -allow-uid <your uid> -allow-caller-identity codesign:<TEAMID>:<signing-identifier> -socket <private path>` and
   `ENPASS_AGENT_ENABLE_REAL_VAULT=1`. The broker verifies the caller's live
   macOS SecCode signature (Developer ID-anchored requirement) plus exact
   identity allowlist; empty allowlist or any verification failure denies.
   Sign the caller/MCP binary with the same Developer ID team before relying on
   this; normal use no longer needs `-dummy-allow-unsigned-caller`. The default
   `-vault-unlock=biometric` uses `RealVaultSession`: opt-in/env checks still
   fail closed at startup, but no vault gate prompt or vault open happens until
   one item request is approved. The wide approval window then one combined
   biometric Touch ID includes the real-vault enable notice; approval grants a
   single-use item/field grant, then the broker reuses the existing enpass-cli
   Touch ID/Keychain biometric store (the stored derived key is read in-memory
   only, never shown/logged, and zeroed after opening the vault).
   `-vault-unlock=prompt` keeps the separate standalone gate + tty master
   password fallback; it is not used by the normal combined item flow. Never
   use `-dummy-approve` with `-real-vault` (the binary refuses it). For a
   labelled dummy trial only, `-dummy-allow-unsigned-caller` can be paired with
   `-local-caller-label`; the alert and audit always mark it unverified and it
   is not a code-signature check. Direct Muse cloud access is **not installed**;
   see [agent-vault-muse-relay.md](agent-vault-muse-relay.md) for the assessed
   design and decision needed.
6. **Trial one key:** run one approved command against the one opted-in key,
   verify masked output and audit metadata, verify denial/expiry/revocation
   paths, then rotate the key and revoke the policy item.

## Rollback / revoke

- Stop broker (Ctrl-C/SIGTERM); socket is removed on clean shutdown. Remove
  stale socket only if broker is dead.
- Remove the policy item (or revert to default dummy policy) and restart broker.
- Rotate/revoke the opted API key at the provider; for synced bundles add a
  revocation entry (`bundle_id`/`item_uuid`/`field`) and reload. Delete any
  distributed bundle for full rollback.
- Unset `ENPASS_AGENT_ENABLE_REAL_VAULT` to make real adapter refusals immediate.
- Keychain design rollback path is `KeychainDesign.deleteDerivedKey()` for a
  future signed helper; no item exists yet.
- Keep audit logs for review; remove local dummy audit/socket files as needed.
- Revert the commit on `agent-vault` to return to the phase-1 dummy slice.

## Build and test

```shell
go test ./... -count=1

# Native helper build + self-test (does not touch Touch ID or Keychain items)
mkdir -p bin
swiftc -O macos/AgentVaultApproval/KeychainDesign.swift \
  macos/AgentVaultApproval/main.swift -o bin/enpass-agent-approval
bin/enpass-agent-approval --self-test \
  --render-out /tmp/agent-vault-approval-render-dummy.txt \
  --render-ui-out /tmp/agent-vault-approval-window-dummy.png \
  --login-render-ui-out /tmp/agent-vault-website-login-window-dummy.png
cat /tmp/agent-vault-approval-render-dummy.txt
# Offscreen render proof (dummy data only):
#   docs/agent-vault-approval-window.png
#   docs/agent-vault-batch-window.png
#   /tmp/agent-vault-website-login-window-dummy.png (Mac build after signing)
go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
go build -o bin/enpass-agent-sync-runner ./cmd/enpass-agent-sync-runner

# Code-signature checker tests (real SecCode against ad-hoc signed test helper)
go test ./pkg/agentvault/broker -run 'TestSecCode|TestPolicyVerifier' -v -count=1

# Website-login dummy tests (Go policy/flow/bridge/MCP + extension logic)
go test ./pkg/agentvault ./pkg/agentvault/weblogin ./pkg/agentvault/broker ./cmd/enpass-agent-mcp -count=1
node browser-extension/enpass-agent-login/fill.test.mjs
# Full dummy end-to-end (Raycast policy -> Mac injection -> sync -> phone -> revoke)
go test ./pkg/agentvault -run TestDummyEndToEnd -v -count=1
# Raycast policy helper tests + full extension type-check
cd raycast-enpass && npm run test:export && npx tsc --noEmit

# Mac-off sync/offline dummy tests (policy, signed revocations, runner)
go test ./pkg/agentvault/syncbundle ./pkg/agentvault/offline ./pkg/agentvault/phone -v -count=1

# Dummy broker local demo (unsigned dummy caller + dummy auto-approve; no real data)
# Normal/real use: omit -dummy-allow-unsigned-caller and pass -allow-caller-identity.
# Website-login injection stays fail-closed unless -login-bridge-socket points at
# the signed local enpass-agent-bridge socket.
go run ./cmd/enpass-agent-broker \
  -socket /tmp/enpass-agent-broker.sock \
  -audit /tmp/agent-vault-audit.jsonl \
  -approval-helper "$(pwd)/bin/enpass-agent-approval" \
  -allow-uid "$(id -u)" -dummy-allow-unsigned-caller -dummy-approve

# MCP shim talks to broker over the socket
ENPASS_AGENT_BROKER_SOCKET=/tmp/enpass-agent-broker.sock go run ./cmd/enpass-agent-mcp
```

See [agent-vault-e2e.md](agent-vault-e2e.md) for the Raycast checkbox
runbook and dummy/Coleman-ready end-to-end Mac + Lightsail test steps.

## Blockers needing Rochak

- Mac signing/deploy for the new website-login Swift window/bridge/extension
  (and rebuild/re-sign any updated helper/bridge/MCP binaries): build
  `enpass-agent-approval` with `--self-test --login-render-ui-out <png>`,
  build `enpass-agent-bridge`, install native-messaging manifest pinned to the
  extension ID, add `-login-bridge-socket` and verified-caller flags where
  needed; notarisation decision and hardened-runtime entitlements remain.
- Approval to run a disposable Keychain dummy-item test (and cleanup) for the
  `SecAccessControl` design.
- Website-login/Coleman-type injection real opt-in: target browser + exact
  real item UUIDs/origins + whether to enable/real test (dummy flow is
  implemented; no real item is in policy, no real Coleman password used).
- Mac-off sync decisions: explicit acceptance of server root-decrypt risk,
  exact low-risk item list/UUID/field, Lightsail runner/service account,
  issuer/recipient/phone key generation + enrollment/pinning, real APNs key/
  team/device token + phone app/device key enrollment, revocation/rotation
  cadence, and approval for a dummy-then-real trial (dummy runner implemented
  in `pkg/agentvault/offline`; still no APNs/network deployment).
- Real Enpass vault path, item UUID/field, policy values, and approval for any
  further low-risk real key trial beyond the existing Airlabs item.
- Decision on sandbox/network-denial execution profile and signed/MACed audit
  storage for residual-risk containment.
