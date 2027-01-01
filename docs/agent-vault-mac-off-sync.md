# Agent vault — Mac-off encrypted sync bundle + phone approval (design + implementation)

**Status (30 Dec 2026): Remote Vault entries are PERMANENT on Lightsail
(supersedes the earlier 1h design; Rochak accepted root-access risk and
declined re-litigation).** Effective expiry is 100 years
(`syncbundle.PermanentSyncLifetime` / `RealSyncMaxLifetime`, exact
`max_expiry_seconds` = 3,153,600,000 seconds). The Mac exporter defaults to
permanent (`-expiry 0` = permanent), Raycast writes the same permanent default,
and **signed revocation is the off-switch**. Approval is still required per
use, only Muse/OpenCode may request, audit is metadata-only, origin stays
exact, and website-login auto-submit remains default. Real Coleman still
requires Mac pull/sign, `max_expiry` policy update, and a fresh permanent
re-export. The default dummy-*
seal gate remains intact. Explicit `ENPASS_AGENT_ENABLE_REAL_SYNC=1` enables
real values only for `website_login` items with `sync_allowed=true` AND
`mac_off_allowed=true` AND `command_execution_allowed=false` (fill+submit only)
and `api_key` command items with `sync_allowed=true` + `mac_off_allowed=true` +
env/allowed_commands, low-risk class, permanent (100y) lifetime, signed revocation and
metadata-only audit. The Lightsail
consumer is `offline.Runner.RunWebsiteLogin` / `enpass-agent-sync-runner -mode
website-login -login-bridge-socket ...`: it never executes commands or returns
a secret. It is proven with dummy values in real Chromium on Lightsail (see
`docs/agent-vault-e2e.md` and `scripts/run-lightsail-login-e2e.sh`). The Mac
exporter command is `cmd/enpass-agent-sync-export` (Rochak Touch ID + explicit
env gate). Real phone app/APNs/relay deployment remains NOT provisioned; tests
use dummy phone Ed25519 key/relay. Muse cloud browser fill is blocked pending
extension/native-messaging support. No real Coleman bundle was sealed or
transferred by Lightsail; root-decrypt risk below is unchanged.

**30 Dec 2026 passkey update:** phone approval route chosen by Rochak is a
passkey approval page at `https://approve.getquantumready.app` using an iPhone
passkey + Face ID (no iPhone app, no Muse token). Relay, registration,
offline-runner verifier integration, tests, systemd service, Caddy vhost and
TLS/DNS verification are complete; only Rochak's passkey registration with the
one-time token (and then the deployed dummy E2E) remains. See
"Passkey approval route" below. No real secret sync or real Coleman bundle was
created; root-decrypt risk is unchanged.

**Earlier dummy-first slice (25 Dec):** No real bundle
was created, no real item was opted in or exported, no server/VM runner was
installed, no APNs key/phone account/phone app was created, and no real sync
was performed. Implemented and tested with `dummy-*` values only:
per-item explicit low-risk export policy (`pkg/agentvault/syncbundle/policy.go`)
rejecting master/full-vault/unknown material and allowing website-login items
only when `sync_allowed: true` (default false; Raycast's second checkbox);
signed
revisioned revocation lists with rollback/equivocation protection and
persisted state; metadata-only bundle manifest + 0600 bundle/manifest writer;
`OpenBundleItem` decrypting only the requested item; Mac-off runner
(`pkg/agentvault/offline`) that verifies bundle -> builds phone approval request
-> phone fetches metadata + signs Ed25519 decision -> runner verifies hash/
signature/expiry/replay -> re-checks revocation -> decrypts only requested item
-> direct allowlisted argv execution with masked output and metadata-only audit
-> zeroes secret bytes; phone relay metadata detail fetch; and a runner CLI
skeleton (`cmd/enpass-agent-sync-runner`). APNs transport remains
`MockPushTransport`; server root-decrypt risk below is unchanged and still
must be explicitly accepted by Rochak for any real key.

**26 Dec additions:** real sync gate/tests in `pkg/agentvault/syncbundle`
(policy `sync_allowed`/`mac_off_allowed`/`command_execution_allowed` metadata;
`RealSyncMaxLifetime` was initially 1h, now permanent/100y per 30 Dec 2026);
phone `website_login` approval metadata without
argv/env; `pkg/agentvault/offline/weblogin_runner.go` consumer with
`ApprovalVerifier` interface + pinned phone `DecisionVerifier`; Mac exporter
`pkg/agentvault/macexport` + `cmd/enpass-agent-sync-export` (reads
username/password via Touch ID biometric unlock, writes 0700/0600 bundle,
manifest, signed revocation revision 1, metadata audit); key helper
`cmd/enpass-agent-sync-keygen`; pinned extension ID/install scripts/package.


**30 Dec 2026 update — API-key command path + auto-submit + caller restriction:**
Mac-off command/API-key consumer is now dummy-proven end to end through the
passkey relay: synced `kind=api_key` items are approved with Face ID on
`https://approve.getquantumready.app` showing the exact command/argv, env var,
item, reason and expiry; only the allowlisted argv[0] runs directly (no shell),
the key is injected only into the named env var, output is masked, audit is
metadata-only, and replay/expiry/revocation fail closed. The real sync gate
accepts `website_login` fill+submit items (still `command_execution_allowed=false`,
never command-executed) and **`api_key` command items only** for command
execution; legacy `command_secret` is not accepted in real mode. Mac exporter
now supports both website-login and api-key selection
(`enpass-agent-sync-export -kind website-login|api-key ...`), dummy-tested only;
since 2 Jan 2027 Raycast's unified Remote Vault Export also drives it after
the single batch approval (`.avb` leg), and Muse can open that screen over
SSH via `scripts/trigger-remote-vault-export.sh` — exact flow in
`docs/agent-vault-e2e.md` §9;
no real secret sync/export occurred. Website-login auto-submit now defaults
true (fill-only explicit `submit=false`) and reports only metadata (result URL
origin+path). **Caller restriction:** passkey relay localhost API now requires
a 0600 local bearer token (`local-api-token` next to credential file, created
at relay start) in addition to loopback; runner passkey mode requires the same
token in `ENPASS_AGENT_CALLER_TOKEN`; only agent names **Muse** or **OpenCode**
are accepted in approval/audit/requests (phone/passkey/runner validation).
Same-UID local processes can read the token file and server root can still
bypass local checks — this is authorization hygiene, not containment; the
server root-decrypt risk statement below is unchanged. Windows is future
(plan/gap in `docs/agent-vault.md`), not built. Chrome on Mac finishes first.

## Passkey approval route (chosen 30 Dec 2026, deployed on Lightsail)

Rochak chose the passkey route for Mac-off phone approval: approval page at
`https://approve.getquantumready.app`, iPhone passkey + Face ID, **no iPhone
app**, and **no Muse token**. The Ed25519 mock `phone` protocol and
`phone.RelayClient` remain intact for tests; production passkey approval uses
the new relay and `ApprovalVerifier` implementation.

Implemented and tested (dummy values only; no real secret sync):

- `pkg/agentvault/passkey` uses `github.com/go-webauthn/webauthn` v0.17.4 with
  RP ID `approve.getquantumready.app`, origin
  `https://approve.getquantumready.app`, user verification required, resident
  key preferred, attestation `none`. Software-authenticator tests cover
  registration + assertion verification, wrong challenge / origin / RP ID hash
  / credential / key / UV flag, replay, expiry, deny, sign-count regression,
  attestation/token rules, public request-creation blocking, rate limiting, and
  an offline `RunWebsiteLogin` dummy E2E (approve + deny).
- Request flow: the runner-only localhost API (`127.0.0.1:8792`,
  `POST /v1/requests`, `GET /v1/requests/{id}`) accepts metadata (item title,
  origin/action or field/env/argv, agent, reason, request hash, nonce) with
  expiry <= 120s and stores the request ephemerally in memory. The public UI
  listener (`127.0.0.1:8791`) is the only one proxied by Caddy and has no
  request-creation/polling routes. `GET /approve/{id}` shows the metadata
  clearly on mobile. The WebAuthn challenge is `SHA-256(domain tag ||
  request_hash || nonce || expires_at || 32 random bytes)`, so it is bound to
  the exact request hash, nonce and expiry and remains unpredictable. Approve
  calls `navigator.credentials.get`; the relay verifies challenge, origin,
  RP ID hash, UV flag, signature, pinned credential ID and sign count
  (CloneWarning/regression rejected), then marks the request approved once and
  rejects replay. Deny records a denial without WebAuthn. The runner poll
  returns approved / denied / expired.
- Registration: one-time enrollment token generated locally into a 0600 JSON
  file (`/home/ubuntu/.agent-vault-approve/enrollment-token.json`, 24h TTL,
  single-use). `/register` requires the token; one pinned credential is stored
  in 0600 JSON (`/home/ubuntu/.agent-vault-approve/credential.json`).
  Successful registration stores only the token hash, removes the token file,
  and rejects reuse even if an old token file is restored; re-registering
  requires a new token. Tokens, assertions, signatures and secrets are never
  logged; audit is metadata-only hash-chained JSONL
  (`/home/ubuntu/.agent-vault-approve/audit.jsonl`).
- Local caller restriction: `LocalHandler` requires loopback + bearer token;
  `cmd/enpass-agent-approve-relay` creates/loads `local-api-token` (0600);
  `cmd/enpass-agent-sync-runner` passkey mode requires
  `ENPASS_AGENT_CALLER_TOKEN` matching the token file and sends the bearer
  header. Request agent must be exactly Muse or OpenCode (rejected otherwise).
- Runner integration: `offline.ApprovalRelay` lets Runner use either
  `*phone.RelayClient` (Ed25519 mock/tests) or `passkey.Client`.
  `passkey.RelayVerifier` implements `offline.ApprovalVerifier` by checking
  the relay's authoritative approved/denied status, request hash, nonce and
  expiry and consuming the decision once. `cmd/enpass-agent-sync-runner` adds
  `-passkey-relay-url` (localhost API) for passkey mode while keeping the
  Ed25519 flags/path for tests.
- Deployment/security: systemd service `enpass-agent-approve-relay.service`
  (enabled, `Restart=on-failure`, runs as `ubuntu`, state dir 0700,
  `MemoryHigh=96M`, `MemoryMax=128M`). Caddy vhost
  `approve.getquantumready.app` was added without touching `opencode`/`voice`
  vhosts; it sets security headers, CSP (`script-src 'self'`, no inline),
  `Permissions-Policy` WebAuthn directives, noindex headers, 64KB request-body
  limit, and a 404 block for `/v1/*`. The relay also enforces body limits,
  same-origin JSON POSTs, and per-IP rate limits on register/approve attempts.
  `/healthz` returns service status and whether a credential is registered.
- Live verification 30 Dec 2026: DNS A `approve.getquantumready.app` ->
  `54.251.4.194` (Cloudflare DNS-only record; verified live, so the DNS step
  is complete). Caddy obtained a Let's Encrypt certificate automatically and
  `https://approve.getquantumready.app/healthz` returns 200 with the headers;
  public `POST/GET /v1/requests` return 404; the runner API only listens on
  `127.0.0.1:8792`; existing `voice.getquantumready.app` (200) and
  `opencode.getquantumready.app` (401 basic auth) still respond locally.
- Registration steps for Rochak: Muse reads the token from
  `/home/ubuntu/.agent-vault-approve/enrollment-token.json` over SSH (never
  print/paste it in chat or commit it) and gives Rochak
  `https://approve.getquantumready.app/register` plus the token (enter it
  manually, or use a `#token=...` fragment which is not sent to the server or
  logs). Rochak opens it on iPhone Safari and registers the passkey with Face
  ID. The current token expires `2026-12-31T05:18:42Z` UTC; after successful
  registration the token file is removed and `/healthz` reports
  `"registered": true`.
- Post-registration dummy E2E for Muse: on Lightsail run
  `ENPASS_PASSKEY_DEPLOYED_E2E=1 go test ./pkg/agentvault/passkey -run TestDeployedPasskeyDummyE2E -v -count=1 -timeout 120s`
  (dummy `dummy-*` values only; mock fill injector; no Chromium, no real
  Enpass item). It writes the approval URL to
  `/tmp/opencode/passkey-e2e-approval-url.txt` and prints it; give that URL to
  Rochak to approve on iPhone with Face ID within 60s. Pass requires receipt
  `ok/filled`, one mock fill with the dummy username/password, and metadata-only
  audit with `approved:true` and no dummy secret values.
- Server root-decrypt risk is **unchanged**: see the plain statement below.
  Lightsail root can read the recipient private key and decrypt synced items
  directly, and can also call/bypass the localhost runner API. Passkey approval
  is a strong policy/authorization check against accidental or unauthorized
  agent requests, not cryptographic containment against compromised server
  root.

## Goal and hard scope

When Rochak's Mac is off or unavailable, let an authorized agent on
Lightsail/VM use an explicitly selected **low-risk, rotatable API key** from a
small encrypted sync bundle after a phone approval bound to the exact request.

Hard limits:

- **Never** export/sync the Enpass master password, Enpass vault database,
  derived vault key, full vault, SSH keys, identity/payment items, or
  website-login/Coleman-type items.
- Only per-item UUID + field entries explicitly listed in a Mac-side sync
  policy and confirmed by Rochak. No wildcard, no "all items", no full-vault
  database copy, no master-password prompt in the sync path.
- Low-risk API keys only (individually approved, scoped, rotatable, revocable
  at the provider). If a key could cause serious harm if the server is
  compromised, it does not belong in the bundle.
- Phone approval is required for each run; no default/free decrypt endpoint,
  no `get_secret` API; the agent receives only masked command output.
- No real sync without Rochak's explicit approval of the item list, server,
  phone/APNs setup, and risk below.

## Server root-decrypt risk — read this plainly

**A server/VM that can decrypt the bundle for a Mac-off run can also decrypt
every item in that bundle without phone approval.** In the practical design
below, the Lightsail/VM runner holds the X25519 recipient private key (or an
equivalent root-readable secret) so it can decrypt after an approved request.
Anyone with root on that server, the server's disk/backups, or the ability to
run code as the runner/root can read that key, call the decryption code
directly, bypass or fake the phone-approval check, and capture the plaintext
key when the runner injects it into a command. Phone approval is a strong
**policy and signature check against accidental or unauthorized agent
requests**, not a cryptographic guarantee against a compromised server root.
Encrypted-at-rest + signature + expiry protect against bundle-file theft,
backup leakage, tampering, replay, and stale bundles; they do **not** hide keys
from the machine that must decrypt and inject them.

Consequences:

1. Treat any synced low-risk key as **known to the Lightsail/VM server root**.
   The only real containment is provider-side scoping/limits,
   rotation/revocation (signed revocation is the off-switch for permanent
   Remote Vault entries), and never syncing anything high-value.
2. If Rochak is not willing to accept server root-decrypt risk for a given key,
   that key stays Mac-only (or uses a future design where the phone/server
   cannot decrypt raw keys, e.g. a provider-side OAuth/token exchange or
   execution that never exposes the raw key). Even a stronger design must
   assume the machine injecting a raw secret into a command can see it at
   injection time.
3. No amount of phone UI polish changes point 1. State it in every approval
   screen/runbook for this path and require explicit risk acceptance.

## Architecture

```text
MAC (online only during export/setup)
  opted-in low-risk API key(s) from Enpass, read after explicit approval
  → per-item encryption: X25519 recipient (server) ephemeral + HKDF-SHA256
    + ChaCha20-Poly1305, AAD binds bundle id/item/field/expiry
  → Ed25519 issuer signature by Mac key
  → encrypted bundle file (<bundle>.avb, 0600; permanent by default) + metadata-only manifest
        │ SSH/scp with pinned host key (existing Lightsail path) or approved
        │ authenticated transport; never chat/logs/plaintext files
        ▼
LIGHTSAIL / VM (Mac off)
  enpass-agent-vm-runner (new, small, signed/audited server process)
  ├─ verifies bundle signature/version/expiry/recipient key/revocations
  ├─ policy: per-item allowlist (uuid+field, env name, exact command/argv,
  │  cwd, timeout, max runs/rate limit); deny everything else
  ├─ agent request {uuid, reason, argv, cwd, timeout}  (no get_secret API)
  ├─ builds phone ApprovalRequest + request hash (agent, item, field, env,
  │  reason, exact argv/cwd/timeout, expiry) and sends push metadata only
  ├─ phone: user sees item, purpose, agent, exact command, VM, expiry;
  │  approves/denies with device biometrics; phone signs SignedDecision
  │  with its Ed25519 key (device-bound key; no export)
  ├─ runner verifies decision signature, hash binding, expiry, nonce replay
  │  (DecisionVerifier), revocation list, policy; deny/expire/replay → no decrypt
  ├─ decrypts ONLY requested non-revoked item in memory, injects into child
  │  env (no shell), runs allowlisted argv, masks output, zeroes buffers
  └─ hash-chained metadata-only audit; returns masked output to agent
```

The Mac's vault key/master password never leaves the Mac. The bundle contains
only individually encrypted selected low-risk values plus public metadata.

## Existing foundation and gaps

Already present (dummy/mock only, verified by Go tests):

- `pkg/agentvault/syncbundle`: format version 1, per-item X25519 + HKDF-SHA256
  + ChaCha20-Poly1305 with AAD binding bundle ID/item UUID/field/expiry,
  Ed25519 bundle signature, expiry, recipient-key match, revocation list,
  `VMDecryptFlow` (mock in-process approver), and a hard `dummy-*` value gate.
- `pkg/agentvault/phone`: request/decision structs, canonical request hash,
  Ed25519 sign/verify, expiry/clock-skew checks, `DecisionVerifier` replay
  cache, `MockPushTransport` only; no APNs, no phone app, no real relay server.

Gaps to real Mac-off use (must all be implemented and tested with dummy items
before any real key):

- `VMDecryptFlow` returns the item value as a string; real runner must keep
  that private and expose only `run_with_secret`-style execution with masked
  output, never a get/list secret API.
- `syncbundle` currently only accepts `dummy-*` values; real mode needs an
  explicit eligibility gate/policy and Rochak approval, keeping dummy default.
- Revocation list is a local trusted JSON file, not yet signed/authenticated;
  server must only accept revocation updates over an authenticated channel or
  signed by the Mac issuer key, with last-known-good/rollback protection.
- Phone push transport is mocked; no APNs key/team/device token, no phone app,
  no device enrollment/key pinning/rotation/revocation. APNs credentials belong
  in secret stores, never repo/chat/docs (names only).
- No Lightsail runner service, policy file, key storage, audit/alerting, or
  end-to-end test harness yet.
- No server root-decrypt mitigation (see plain statement above); only risk
  acceptance + low-risk scoping/rotation.

## Bundle format and eligibility gate

- Reuse `syncbundle` per-item format (already real crypto); add a Mac-side
  sync export policy separate from the command broker policy, listing exact
  `uuid`, `field`, `title`, `env`, `allowed_commands`, `timeout_seconds`,
  `max_expiry`, and `mac_off_allowed: true`.
- Exporter rejects: master password / vault-derived keys, full vault/database
  export, wildcard entries, website-login/Coleman/Login items, SSH/identity/
  payment/note items, items without explicit `mac_off_allowed`, duplicate
  UUID/field, values that look like master/full-vault material, or any item not
  in the explicit allowlist. Reading is per-item from Enpass after local Touch
  ID/approval; the exporter never opens/asks for the master password itself.
- Bundle lifetime: permanent by default per Rochak 30 Dec 2026 (effective
  100 years / 3,153,600,000 seconds; supersedes the earlier short/<=1h
  design). `expires_at` is still recorded and the hard ceiling is 100 years;
  signed revocation is the off-switch and approval remains required per use.
- Metadata manifest contains bundle ID, created/expiry, item UUID/title/field/
  env/commands/timeout, issuer/recipient public-key fingerprints, revocations
  version/hash; never values. File permissions 0600; upload via existing
  pinned SSH host key/port; no bundle in git/chat/logs.
- Server checks issuer public key pin, recipient public key match, signature,
  version, expiry, revocations, and per-item policy before creating an approval
  request; damaged/tampered/expired/revoked bundles fail closed with no decrypt.

## Key management

- **Mac issuer Ed25519 key:** generated/stored on Mac in Keychain/Secure
  Enclave with biometric/user-presence protection; public key pinned in server
  config; rotation/revocation procedure and backup decision needed from Rochak.
- **Server recipient X25519 private key:** required on Lightsail/VM runner to
  decrypt; root-readable (server root-decrypt risk). Store 0600 in a dedicated
  service account path or secret store; never repo/chat/logs; rotate by issuing
  a new recipient keypair and re-exporting/expiring old bundles. Per-bundle
  recipient keys reduce cross-bundle exposure only; root on the runner still
  decrypts everything in that bundle without phone approval.
- **Phone Ed25519 signing key:** generated on phone, stored device-bound in
  Secure Enclave/Keychain with biometric gate, non-exportable; public key
  pinned in server/relay config per device; enrollment requires Rochak/out-of-
  band confirmation; loss/rotation revokes old public key. No phone private key
  in APNs/repo/chat/logs.
- **APNs:** key/team/device token provisioned later by Rochak, stored in secret
  store only; notification payload contains no secret, only generic/request ID
  plus minimal metadata (prefer generic push + authenticated fetch for details).

## Phone approval UX and protocol

- The phone request matches `phone.ApprovalRequest` fields (version, ID,
  agent, item UUID/title/field/env, reason, argv, cwd, created/expires,
  request_hash), with `request_hash` over canonical JSON. Server recomputes and
  verifies hash before push; request expiry <= 60s (configurable lower, never
  longer than bundle expiry).
- Phone approval screen mirrors the Mac wide window: item title big, purpose,
  agent, origin/server/VM, expiry countdown, and exact command/argv in a
  scrollable details area; buttons Approve / Deny; approve/deny signs with the
  device key after device biometrics (no password fallback); deny/timeout signs
  nothing or deny only; no secret is ever sent to or shown on the phone.
- Push notification text stays short and metadata-minimal; opening the app
  fetches full details over authenticated TLS. Never put a key, command output,
  or secret in a push/log.
- Relay/server verifies `SignedDecision` with pinned phone public key:
  version, request ID/hash match, decision approve/deny, issued/expiry times,
  clock skew <= 60s, decision expiry <= request expiry, nonce/decision replay
  cache (persistent enough for request lifetime), and single-use request ID.
  Any failure, timeout, deny, unknown key, replay, or missing decision means no
  decrypt and no run.
- Run request binds the approval to agent + item/field/env + reason + exact
  argv/cwd/timeout + expiry; after approval the runner must re-check policy and
  revocation immediately before decrypt and kill/zero on any error. Only one
  item decrypt per approval; no bulk decrypt/list.

## Residual risks (explicit)

- **Server root decrypts all bundle items without phone approval and can
  capture any key at injection.** Phone approval cannot fix this; limit
  blast radius with low-risk scoped keys, permanent availability accepted by
  Rochak, rotation, provider restrictions, signed revocation (the off-switch),
  rate limits, and monitoring.
- Agent command can still exfiltrate the injected key via network/files/child
  processes/encodings not covered by masking; masking is leakage reduction,
  not containment. Server egress policy/sandboxing is a separate decision.
- Server/VM or backup compromise exposes bundle ciphertext + recipient key;
  root also can read audit files and may modify them unless shipped off-host
  or anchored. Hash-chain alone is not tamper-proof against root.
- Phone compromise/malware or APNs account compromise could approve requests;
  device-bound key + biometrics + pinned public key + request review reduce
  but do not eliminate this. Lost phone requires revoking its public key.
- Revocation list integrity/rollback: must be signed/authenticated; local JSON
  alone can be rolled back by root. Expiry limits stale bundle use.
- Metadata leakage: item titles, agent, reason, command hash/argv details on
  phone/relay/APNs/audit; keep notifications minimal, audit metadata-only no
  secrets/output.
- Clock skew and replay: enforced server-side with expiry <= 60s and nonce
  cache; monitor failed verifies.
- No master/full vault ever in bundle; no real sync until the eligibility gate
  and dummy end-to-end tests pass and Rochak approves the exact item list.

## Dummy implementation status (25 Dec 2026)

Implemented files/tests (all dummy values only; no real bundle or deployment):

- `pkg/agentvault/syncbundle/policy.go`: explicit `ExportPolicy` allowlist
  requiring `risk_class: "low_risk"` and explicit per-item sync permission;
  command items require `mac_off_allowed: true`, website-login items require
  `sync_allowed: true` (default false — the generalized website-login sync ban
  is now per-item, decided by Rochak) plus exact origin and username/password
  metadata; rejects unknown kinds, forbidden master/full-vault/derived-key/
  database names, protected env names, invalid origins/expiry, and
  `LoadExportPolicyFile` skips `sync_allowed: false` items so one Raycast policy
  file can hold both Mac-only and sync-enabled logins; `SealBundleWithPolicy`
  keeps the hard `dummy-*` value gate; `BuildManifest` (metadata only, no
  values) and `WriteBundleAndManifest` (0600 files).
- `pkg/agentvault/syncbundle/revocation.go`: `SignRevocationList` /
  `VerifyRevocationList`, signed file loader, `RevocationTracker` rejecting
  lower revisions, same-revision different payloads, wrong issuer/tamper, and
  persisting last accepted revision/hash for restart rollback protection.
  Rotation is new issuer/recipient/phone keys + new signed revocation revision
  + re-seal (permanent by default unless operator sets shorter); old issuer
  bundles are rejected. Signed revocation remains the off-switch.
- `pkg/agentvault/syncbundle/bundle.go`: `VerifyBundle`, duplicate-item
  rejection, `OpenBundleItem` decrypts only the requested UUID/field (test
  proves a re-signed bundle with corrupted unrequested ciphertext still opens
  the requested item; bulk `OpenBundle` fails on that corruption).
- `raycast-enpass/src/agentAccessPolicy.ts`: two checkboxes in Create/Edit/
  Search write `~/.agent-vault-policy.json` with UUID/title/origin; second
  checkbox (Mac-off sync) only after Mac access, plain Lightsail root-decrypt
  warning, atomic 0600, preserves command-secret entries; tested by Node tests
  and full Raycast type-check.
- `pkg/agentvault/offline/runner.go`: phone approval flow using the relay
  protocol (`phone.GetRequest` fetches metadata/details, phone signs bounded
  Ed25519 decision, runner verifies pinned key + hash + expiry + replay cache,
  re-checks signed revocation list, decrypts only requested item, executes
  allowlisted argv directly with no shell, masks output variants, audits
  metadata only, zeroes secret slices, never exposes a get_secret API).
- `pkg/agentvault/phone`: relay `GET /v1/requests/{id}` metadata detail fetch
  for the phone UI; push notification remains metadata-only mock transport.
- `cmd/enpass-agent-sync-runner`: runner CLI skeleton taking bundle/policy/
  signed revocations/state/pinned public keys/recipient key/relay URL and one
  metadata-only JSON request; no deployment, no real keys committed.
- Tests: `go test ./pkg/agentvault/syncbundle ./pkg/agentvault/offline ./pkg/agentvault/phone -v -count=1`
  cover eligibility denials, seal/manifest/0600/no-secret, signed revocation
  tamper/rollback/persistence, requested-only decryption, phone approve/deny/
  timeout/replay/expiry, masked command output with no secret in audit/logs,
  revocation re-check after approval, and wrong rotated issuer rejection.

Remaining Rochak steps before any real Mac-off sync: explicitly accept the
server root-decrypt risk for each named low-risk key, approve exact UUID/field
list + server/host/user, generate/store Mac issuer + server recipient + phone
device keys, enroll/pin phone public key, choose real APNs/phone app transport
and deployment service account, then run one dummy trial and rotate/revoke. No
real sync or new Enpass opt-in is authorised by this slice.

## Implementation plan (dummy-first, no real sync)

### Phase 0 — Rochak decisions and risk acceptance

- Explicitly accept or reject server root-decrypt risk for each low-risk key;
  approve exact item UUID/field list, server host/user, phone/APNs/device key
  enrollment, bundle lifetime/rotation, allowed commands, and egress policy.
- Until then, no real item is added to any sync policy and no bundle leaves the
  Mac; keep existing dummy-only guard.

### Phase 1 — harden format/eligibility (still dummy values)

- Add sync export policy parser/validator + explicit `mac_off_allowed` gate;
  reject master/full-vault/wildcard/website-login/Coleman/high-risk categories;
  keep `dummy-*` enforcement until real mode is explicitly enabled.
- Sign revocation lists with Mac issuer key (or authenticated channel) and add
  rollback/version tests. Add `syncbundle` tests for per-item AAD mismatch,
  expired/revoked/tampered/duplicate/wrong recipient/wrong issuer, and server
  decrypting only requested item.
- Refactor mock `VMDecryptFlow` into a runner flow that executes an allowlisted
  command with env injection/masking and returns no secret; add tests that no
  get/list secret path exists.

### Phase 2 — phone protocol transport (dummy items)

- Implement real phone app/protocol layer: device key enrollment/pinning,
  biometric-gated signing, request detail screen, push transport (APNs keys in
  secret store, names only), authenticated detail fetch, persistent replay
  cache; keep `MockPushTransport` for tests. Add E2E tests for approve, deny,
  timeout, wrong hash/expiry/replay/wrong key/revoked phone key.
- Keep requests dummy-only until Rochak approves real item trial.

### Phase 3 — Lightsail/VM runner (local mock E2E, dummy items)

- New small runner service for Lightsail (separate service account, 0600 key/
  policy files, restricted filesystem/log perms, hash-chained audit, masking/
  executor, no shell, per-item rate limits, kill switch). Bundle storage +
  authenticated SSH transport with pinned host key; no secret logs.
- Local/mocked E2E tests first: Mac exporter dummy bundle → runner → mock/real
  phone protocol → decrypt one → run dummy command → masked output → audit scan
  for secrets; verify deny/expiry/replay/revocation/tamper paths and explicit
  phone-display details. No actual Lightsail deployment without Rochak.

### Phase 4 — trial only with Rochak approval

- One approved low-risk rotatable key (never master/full vault/website login).
- Verify bundle file encrypted (no plaintext strings on disk), server root
  risk demonstrated/understood, phone deny/timeout/replay/expired/revoked all
  fail closed, runner output masked, audit/logs free of secret, rate limits,
  then rotate provider key and revoke bundle/item.
- Document rollback and delete bundle/key material from server after trial.

## Rollback / revoke

**Remote Vault removal sync (30 Dec 2026).** Removing an item on the Mac did
not delete the Lightsail copy (permanent bundles stay until revoked). The
flow is now: untick **Add to Remote Vault** in Raycast (or delete the opt-in)
→ Mac policy marks the item `remote_vault_revoked` with a
`revoked_remote_vault_items` tombstone (`revocation_export_pending`) →
Raycast runs (or copies the command for)
`enpass-agent-sync-export -revoke -uuid <uuid>` which signs revision N+1 with
the Mac issuer key, metadata-only and with no secret read → copy the signed
`*.revocations.json` to Lightsail `~/.agent-vault/sync/` → run
`scripts/apply-remote-vault-revocation.sh --uuid <uuid> --revocations <file>`.
The script applies the signed list to `revocation-state.json` via
`enpass-agent-sync-runner -mode apply-revocation` (signature +
rollback-protected, monotonic), deletes bundle+manifest+revocations files
for that UUID's bundle(s), marks `policy.json` revoked, audits metadata, and
verifies `list_opted_items` excludes the UUID. Until a revocation is applied
on Lightsail, Lightsail root can still decrypt the synced copy. Full steps:
`docs/agent-vault-e2e.md` §7. Existing `max_expiry_seconds: 3600` items are
migrated to permanent `3153600000` by Raycast on load/next save.

**Tick/untick propagation (30 Dec 2026).** Agents learn of Raycast changes
by re-reading the current policy on every request, never by push: the Mac
broker live-reloads `~/.agent-vault-policy.json` (hash-compared) on each
list/run/login, so a Mac tick/untick is visible on the next call with no
broker restart (invalid file = fail-closed error, empty items = `[]`).
For Lightsail, the Mac LaunchAgent `app.getquantumready.enpass-agent-policy-sync`
(`scripts/install-agent-policy-sync-launchagent.sh`, running
`scripts/sync-agent-policy-to-lightsail.sh --watch --interval 30`) copies
only that metadata policy file (0600) to
`ubuntu@54.251.4.194:~/.agent-vault/sync/policy.json` when it changes;
MCP `list_opted_items` there re-reads the synced policy + manifests +
revocations each call and excludes unticked/revoked/tombstoned items
(`sync_allowed=false`) even before the bundle is deleted. Policy sync alone
never creates a Lightsail listing (a ticked item also needs its exported
bundle/manifest) and never deletes one (signed-revocation apply in §7 /
above remains the deletion step; list-hidden ≠ deleted). Bundles, secrets
and keys are never auto-synced; revocation files only with the installer's
`--include-revocations` opt-in. Full flow + Mac install steps:
`docs/agent-vault-e2e.md` §8.

- Delete synced bundle files from Lightsail/VM and backups under operator
  control; remove server recipient key if path retired.
- Add revocation entry (bundle_id/item_uuid/field) over authenticated channel;
  keep last-known-good version to resist rollback.
- Rotate/revoke the provider API key; remove item from sync/command policies
  and restart runner; revoke phone device public key if phone lost.
- Stop/disable runner service/systemd unit; keep audit metadata for review;
  revert the feature commits on `agent-vault`. Enpass item remains untouched
  and Mac-only if not re-approved.
