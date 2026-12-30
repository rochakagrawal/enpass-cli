# Enpass agent vault — direct Muse access design

**Status:** design only; nothing installed or exposed. Dummy/local proof is
preferred. Real-vault trial remains Mac-local; no secret ever leaves the Mac.


**30 Dec 2026 caller restriction:** only **Muse** and **OpenCode** may request
credentials on Mac, Windows (future), or Lightsail; no other agent/tool. The
Mac broker allowlist stays pinned to signed `codesign:<TEAMID>:enpass-agent-mcp`
+ `codesign:<TEAMID>:enpass-agent-bridge` identities only; the signed MCP shim
is the single entry point both use (`-agent Muse|OpenCode`) and the canonical
agent name in every approval/audit must be Muse or OpenCode (anything else
rejected). Lightsail passkey relay/runner require localhost + local 0600 bearer
token + the matching caller-token env for runner passkey mode, and reject
non-Muse/OpenCode agents. Limits: same-UID processes can read the local token
file and server root can bypass local checks; this is authorization hygiene,
not containment. Direct remote/cloud Muse access below remains design-only and
would still need the explicit transport/auth decision.

## Assessment of what already exists (24 Dec 2026)

Observed names/config paths only; no token, key, or config contents were read.

- `Muse.app` (`/Applications/Muse.app`) is present/running; there is no `muse`
  CLI in PATH. Muse currently reaches the Mac through its own app/Chrome bridge,
  not through `enpass-agent-broker`.
- Existing local pieces:
  - `cmd/enpass-agent-broker`: Unix-domain socket only (`0600`, local peer
    UID/PID checks), policy allowlist, combined single-prompt Touch ID approval,
    masking, hash-chained audit.
  - `cmd/enpass-agent-mcp`: local stdio MCP shim forwarding only
    `list_opted_items` and `run_with_secret` to the Unix socket. It has no
    network listener and no vault key.
  - `opencode serve --hostname 127.0.0.1 --port 4096` (local OpenCode/Rune) is
    an OpenCode route, **not** a direct Muse route. Registering
    `enpass-agent-mcp` in Mac OpenCode config does not let cloud Muse call it
    directly; it only lets Mac OpenCode call it. Not done here.
- Existing network primitives on the Mac, not currently authorized for this
  broker:
  - `Tailscale.app` / `IPNExtension` running; `tailscale` CLI not in PATH.
  - `cloudflared tunnel run --token-file ...` running as a system service with
    an existing token file (contents not read). Reusing that shared tunnel
    would require an explicit ingress/hostname/auth decision and risks exposing
    or colliding with another service.
  - `WireGuard.app` running (config/keys not read).
  - `~/Library/Application Support/opencode-relay` exists; this is an existing
    OpenCode relay, and we should not create a second OpenCode relay.

**Feasibility decision:** a safe direct-Muse install is not possible without a
new explicit transport/auth decision from Rochak. Do not expose the broker on a
public unauthenticated endpoint, do not reuse the shared `cloudflared` tunnel
or OpenCode relay without authorization, and do not invent a second OpenCode
relay. The concrete design below is the smallest safe shape when that decision
is made.

## Target properties

- Muse cloud agent requests an explicitly opted-in item with a reason and exact
  command; Rochak approves once with Touch ID on the Mac.
- Secret is injected only into the child command environment on the Mac.
- Muse never receives the secret, the vault key/master password, or a URL
  containing the key; only masked/truncated output is returned.
- No public unauthenticated endpoint. No secret in transit to cloud.
- Fail closed on unknown caller, expired/replayed request, missing context,
  policy denial, approval denial, or unavailable vault.
- Audit records the signed request identity/metadata, approval decision, and
  run result without secrets or output.

## Components

```text
Muse cloud agent
   │  authenticated remote MCP / signed request envelope (no secret)
   ▼
Mac relay/bridge (new, small, user-signed, least privilege)
   │  Unix socket 0600, local peer UID check
   ▼
enpass-agent-broker (existing)
   ├─ combined Touch ID approval (agent=Muse, item/field/env/reason/cwd/argv/timeout)
   ├─ single-use approval token bound to request hash
   ├─ real vault opened only after approval via existing biometric/Keychain store
   ├─ secret injected into child env on Mac, masked output, audit
   ▼
masked result returned to Muse through relay
```

The relay holds **no vault key and never handles a raw secret**. It verifies
the remote caller, preserves the signed agent identity, calls the existing
broker Unix-socket protocol, and returns only the broker's masked result.

## Transport and authentication options (choose one)

### Option A (preferred): dedicated private connectivity only

Use a **private tailnet/ACL-scoped route** (existing Tailscale if Rochak
authorizes a dedicated node/service or ACL) or a **Muse-native remote MCP
connector with OAuth/mTLS** if Muse provides one. Requirements:

- No public listener; bind only to the private Tailscale address or an
  authenticated Muse connector. Do not use `cloudflared` public hostname
  without a separate explicitly authenticated route/access policy.
- mTLS or an Ed25519-signed request whose public key is pinned in the relay;
  private key stays in Muse/cloud secret store, never in repo/chat.
- Audience/device binding, short request expiry (<= 60s), nonce replay cache.
- TLS in transit even inside private network.

### Option B: Muse cloud cannot join a private tailnet

Add a dedicated authenticated connector under Mac control: outbound-only TLS
from Mac to a Muse-approved endpoint, mutually authenticated/pinned, with
Ed25519 request signing by Muse and response signing by Mac. Still no public
inbound port. This is new infra and needs an explicit owner/credential/service
decision; no paid service or credentials are created here.

## Message shape (MCP tools over the authenticated relay)

```json
// request envelope (signed by Muse identity, public key pinned on Mac)
{
  "version": 1,
  "request_id": "uuid",
  "issued_at": 1798072000,
  "expires_at": 1798072060,
  "nonce": "random-128-bit",
  "audience": "enpass-agent-broker-on-rochak-mac",
  "agent": "Muse",
  "session_id": "muse-session-id",
  "payload": {
    "uuid": "opted-in-item-uuid",
    "reason": "Muse Airlabs API test call",
    "cwd": "/tmp",
    "timeout": 30,
    "argv": ["/opt/homebrew/bin/python3", "/tmp/airlabs-api-test.py"]
  },
  "request_hash": "sha256(canonical_json(envelope_without_signature))",
  "signature": "base64(ed25519_sign(private_key, request_hash))"
}
```

Relay checks: pinned key, audience, version, expiry > now with <=60s lifetime,
nonce not seen (replay cache persists at least envelope lifetime), payload
shape, policy opt-in then forwards to local broker. Tool surface remains only
`list_opted_items` (metadata only) and `run_with_secret`; no `get_secret`, no
filesystem/raw SQL, no network ACL bypass.

## Approval binding, replay, audit

- Canonical request hash covers **agent identity + session id + request_id +
  issued_at/expires_at + nonce + item UUID/title/field/env + reason + cwd +
  exact argv + timeout**. The broker's combined approval alert displays agent
  `Muse`, item title/UUID/field, env name, reason, cwd, exact argv, timeout,
  plus the line that approval also enables the real vault adapter for that one
  opted-in request only.
- Existing single-use approval token remains bound to the full approval
  request hash; replaying the same envelope/request is rejected at relay
  nonce cache and broker token store; expired envelopes are rejected before
  approval.
- Every decision is audited without secret/output: `request_id`, verified
  remote `agent`/`session_id`, `request_hash`, `uuid`, `title`, `field`, `env`,
  `reason`, `cwd`, `argv_hash`, `timeout_seconds`, approval result, exit code.
- Errors fail closed before Touch ID prompt or vault read; missing
  agent/item/reason/argv/cwd/timeout is rejected.

## Smallest safe code changes needed before enabling relay

1. Relay process (signed with existing Developer ID identity) that verifies
   request envelopes and forwards to broker Unix socket; **no secret access**.
2. Broker protocol extension for a **trusted local relay** to pass a verified
   signed agent identity (`agent: "Muse"`, session id, request hash) instead of
   the broker deriving identity only from local Unix peer. Local direct callers
   remain default-deny / labelled unverified local; relay identity is accepted
   only from a configured local peer UID/PID or signed relay socket.
3. Replay/nonce cache and expiry enforcement in relay/broker; auth key
   provisioning/rotation/revocation procedure.
4. Launchd supervision/rollback and dummy-only end-to-end test before any real
   item.

## Exact decision needed from Rochak

1. **Transport/trust anchor:** choose Option A (Tailscale/Tailscale-only
   private route or Muse-native connector) vs Option B (dedicated outbound
   authenticated connector), and authorize exact hostname/port/ACL or connector
   service. Do not reuse the existing shared `cloudflared` tunnel or OpenCode
   relay without explicit approval.
2. **Identity key:** approve generating/pinning a Muse request-signing keypair
   (public key on Mac, private key in Muse secret store) or mTLS cert; decide
   rotation/revocation owner.
3. **Broker extension:** approve adding trusted-relay signed-identity support
   (the only way `agent: Muse` becomes verified rather than an unverified local
   label).
4. **Scope:** confirm which policy items/commands Muse is allowed to request
   and request/approval expiry limits.

Until those decisions are made, Muse should continue asking Mac OpenCode to
run requests; no public listener, no new relay, and no secret leaves the Mac.
