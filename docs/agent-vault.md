# Enpass agent vault — phase 2 (dummy-only broker skeleton)

**Status:** dummy-only implementation. No real Enpass vault, master password,
Keychain item, APNs credential, phone account, or network service was accessed
or created. The default vault remains the in-memory/file dummy vault and all
dummy values must start with `dummy-`. Nothing in this phase is pushed or
deployed.

## What is real vs mock/stub

| Area | Implemented | Real vs mock | Verified by |
|---|---|---|---|
| Policy / allowlist / default deny | `pkg/agentvault/policy.go` | Real code, dummy policy data | Go tests |
| Dummy vault (memory + JSON file) | `pkg/agentvault/vault.go` | Dummy only; rejects values not starting `dummy-` | Go tests |
| Masking + env sanitisation | `pkg/agentvault/masking.go`, `executor.go` | Real, tested for exact/base64/URL variants and `MASTERPW`/`ENP_PIN*` stripping | Go tests |
| Hash-chained audit | `pkg/agentvault/audit.go` | Real SHA-256 chain; not HMAC/signed yet | Go tests |
| Unix-socket broker + client | `pkg/agentvault/broker` | Real Unix socket, PID/UID peer credential lookup on macOS/Linux | Go tests (real peer creds test) |
| Caller code-signature check | `broker/verify.go` | **Stub / fail-closed** (`UnimplementedSignatureChecker`); `StaticSignatureChecker` and `PolicyVerifier` are tested stubs | Go tests |
| Request-hash binding | `broker.HashApprovalRequest` | Real SHA-256 over agent/cwd/item/field/env/reason/argv/timeout | Go tests |
| Single-use approval tokens | `broker/tokens.go` | Real in-memory TTL + binding + single-use store | Go tests (reuse, expiry, mismatch) |
| Native approval helper | `macos/AgentVaultApproval/main.swift` | **Real Swift/AppKit/LocalAuthentication source, compiled and self-tested; Touch ID runtime not exercised, unsigned** | `swiftc` + `--self-test` |
| Keychain derived-key design | `macos/AgentVaultApproval/KeychainDesign.swift` | **Code/design only**: compiled, SecAccessControl creation self-tested; **no Keychain item created/read/deleted** | `swiftc` + `--self-test` |
| Phone approval relay | `pkg/agentvault/phone` | **Mock relay** over loopback/httptest; real Ed25519 sign/verify, expiry, replay cache, hash binding; push transport is `MockPushTransport` only (no APNs) | Go tests |
| Synced encrypted bundle | `pkg/agentvault/syncbundle` | Real X25519 + HKDF-SHA256 + ChaCha20-Poly1305 per-item encryption, Ed25519 signature, expiry/version/revocation; dummy values only; **VM flow is a local mock** (no actual VM sync) | Go tests |
| Real Enpass adapter | `pkg/agentvault/enpassadapter` | Interface + gates implemented and tested with fakes/mock opener; legacy opener compiles against existing `pkg/enpass`; **disabled by default, untested against a real vault** | Go tests (fakes only) |
| MCP stdio shim | `cmd/enpass-agent-mcp` | Forwards to broker by default; only `list_opted_items` + `run_with_secret`; no `get_secret`; explicit `-in-process-dummy` test fallback | Go tests |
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
directory, exact argv, or timeout is missing/blank/unknown. It displays a
scrollable AppKit alert containing:

- agent identity
- item title and UUID, field
- injected environment variable name
- reason
- exact working directory (the broker resolves it to an absolute path and
  shows the same path used to run the child)
- exact argv (one argument per line)
- timeout
- residual-risk warning
- when real-vault mode is active, a plain line: `Approving also enables the
  real Enpass vault adapter for this one opted-in item/request only.`

Buttons: **Approve with Touch ID** / **Deny**. Approve calls
`LAContext.evaluatePolicy(.deviceOwnerAuthentication, ...)`, which uses Touch ID
or the system's allowed device-owner authentication fallback depending on Mac
configuration. Output is `{"approved":true|false,"reason":"..."}`. No secret is
ever sent to the helper. The helper is unsigned in this phase and its Touch ID
flow has not been run against a signed helper.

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
- Caller code-signature verification is not implemented (`UnimplementedSignatureChecker`
  fails closed). `-dummy-allow-unsigned-caller` is dummy-only and must not be
  used with real secrets.
- The Swift helper is unsigned and Touch ID enforcement is app-level; a signed,
  hardened-runtime helper and XPC/broker signature checks are required before
  real use.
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
   helper; implement and test real macOS code-signature verification for the
   broker's caller checks (replace `UnimplementedSignatureChecker`).
2. **Vault path + field:** approve one vault directory and one low-risk,
   rotatable API key item. Confirm whether the key is stored in the sensitive
   password field; otherwise add an upstream `GetFieldByUUID(uuid, field)` helper
   in `pkg/enpass` and test it on a copied dummy vault first.
3. **Policy file:** write a policy JSON with exactly that UUID, field, env name,
   one allowed executable absolute path/argv pattern, and `max_timeout_seconds`.
   Keep all other items out of the policy.
4. **Environment hygiene:** ensure `MASTERPW` and `ENP_PIN*` are not set in the
   broker/shim environment.
5. **Boot broker explicitly:** start `enpass-agent-broker` with
   `-real-vault -vault-path <approved path> -policy <policy.json> -approval-helper <signed bin/enpass-agent-approval> -allow-uid <your uid> -socket <private path>` and
   `ENPASS_AGENT_ENABLE_REAL_VAULT=1`. The default `-vault-unlock=biometric`
   uses `RealVaultSession`: opt-in/env checks still fail closed at startup, but
   no vault gate prompt or vault open happens until one item request is
   approved. That single combined Touch ID prompt includes the real-vault
   enable notice; approval grants a single-use item/field grant, then the
   broker reuses the existing enpass-cli Touch ID/Keychain biometric store (the
   stored derived key is read in-memory only, never shown/logged, and zeroed
   after opening the vault). `-vault-unlock=prompt` keeps the separate
   standalone gate + tty master password fallback; it is not used by the
   normal combined item flow. Never use `-dummy-approve` with `-real-vault`
   (the binary refuses it). For an unverified local trial caller,
   `-dummy-allow-unsigned-caller` can be paired with `-local-caller-label`; the
   alert and audit always mark it unverified and it is not a code-signature
   check. Direct Muse cloud access is **not installed**; see
   [agent-vault-muse-relay.md](agent-vault-muse-relay.md) for the assessed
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
  --render-out /tmp/agent-vault-approval-render-dummy.txt
cat /tmp/agent-vault-approval-render-dummy.txt

# Dummy broker local demo (unsigned dummy caller + dummy auto-approve; no real data)
go run ./cmd/enpass-agent-broker \
  -socket /tmp/enpass-agent-broker.sock \
  -audit /tmp/agent-vault-audit.jsonl \
  -approval-helper "$(pwd)/bin/enpass-agent-approval" \
  -allow-uid "$(id -u)" -dummy-allow-unsigned-caller -dummy-approve

# MCP shim talks to broker over the socket
ENPASS_AGENT_BROKER_SOCKET=/tmp/enpass-agent-broker.sock go run ./cmd/enpass-agent-mcp
```

## Blockers needing Rochak

- Developer ID signing identity, notarisation decision, hardened-runtime
  entitlements, and a real Touch ID test on his Mac.
- Approval to implement/verify real `SecCode` caller verification and replace
  the stub checker.
- Approval to run a disposable Keychain dummy-item test (and cleanup) for the
  `SecAccessControl` design.
- APNs key/team/device token + phone app for real push; phone relay currently
  mock-only.
- Real Enpass vault path, item UUID/field, policy values, and approval for one
  low-risk real key trial after the above.
- Decision on sandbox/network-denial execution profile and signed/MACed audit
  storage for residual-risk containment.
