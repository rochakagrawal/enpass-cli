# Agent vault — website-login injection (design + implementation)

**Status (26 Dec 2026): Mac + Lightsail Chromium consumer implemented and
dummy-proven; real Coleman still requires Mac signing/install + real phone
approval step.** Extension ID is pinned by the public `key` in
`browser-extension/enpass-agent-login/manifest.json`:
`fcnbojnioladklnhnmdfjpahlflbfnbg`. The Chrome native-messaging host name is
`app.getquantumready.enpass_login_bridge` (hyphens are rejected by Chrome's
native-messaging name grammar; real Chromium rejected the earlier hyphenated
name). Install scripts: `scripts/install-agent-login-bridge.sh` (macOS Chrome/
Chromium/Edge + Linux Chromium, pinned allowed origin). Cloud package:
`browser-extension/enpass-agent-login-fcnbojnioladklnhnmdfjpahlflbfnbg.zip`.
Lightsail Chromium path (extension loaded with `--load-extension`, native host
manifest under profile `NativeMessagingHosts`, `-mode website-login` runner
over the 0600 bridge socket) is proven with dummy values in
`pkg/agentvault/offline/chromium_e2e_test.go` via
`scripts/run-lightsail-login-e2e.sh`. **Muse cloud browser fill is BLOCKED**
pending parent-platform confirmation of custom MV3 extension + native-messaging
host support; do not claim cloud browser works. No real Coleman password was
read/printed/sealed/transferred.


**30 Dec 2026 update — auto-submit + page-field fill + caller restriction:**
Rochak explicitly wants the approved website login **completed, not fill-only**.
The previous "no auto-submit" rule is **superseded by Rochak 30 Dec 2026**.
For `website_login`, `submit` defaults to **true**: after filling username +
password on the exact approved origin the extension clicks the submit button /
uses `form.requestSubmit` (or a safe login button/Enter fallback), never submits
if fields are empty/not found, origin mismatches, or a captcha/MFA challenge is
detected first, and reports only metadata (`filled`, `submitted`, resulting
URL origin+path with query/fragment stripped, sanitized page title). Fill-only
is still available when the request explicitly sets `"submit": false`. The Mac
Touch ID window (Swift source) and the phone passkey approval page both state
plainly when approving will log in (submit) vs fill only. Audit records include
filled/submitted/result URL origin+path/title metadata only, never values.
Page-field fill (task 3c) lets an approved request fill exactly one credential
field (`field` = policy username_field or password_field, optional
`target_field` page input name/id) on the exact approved origin; approval shows
item + origin + field and **submit is false unless the request explicitly sets
`submit: true`**. Caller restriction (task 4): only Muse or OpenCode may request
credentials, through the signed single MCP entry point; broker allowlist is
pinned to signed `enpass-agent-mcp` + `enpass-agent-bridge` identities only.
Tests: Node fake-DOM fill+submit/fill-only/captcha/missing-field/origin-mismatch
tests, Go broker/offline/approval tests, and the real Chromium dummy local
login-page fill+submit E2E (`scripts/run-lightsail-login-e2e.sh`, now observes
one submit and metadata-only receipt). Cloud package sha256 is now
`f92c2a872596e6019b275842ba483ab01f6dedd55f98fc978fad411e76b42056`.

**30 Dec 2026 update — Mac Edge approved, no Windows bridge (Rochak 30 Dec 2026):**
Mac Chrome + Mac Edge are the Touch ID route. `scripts/install-agent-login-bridge.sh
--browser edge` writes the native-host manifest to
`~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/app.getquantumready.enpass_login_bridge.json`
pinned to `chrome-extension://fcnbojnioladklnhnmdfjpahlflbfnbg/` (Edge uses the
same `chrome-extension://` allowed-origin scheme), then load
`browser-extension/enpass-agent-login` unpacked via `edge://extensions` →
Developer mode → **Load unpacked**. The extension is unchanged: same Chromium
MV3 code as Chrome (Edge supports the same `chrome.*` APIs used here —
`runtime.connectNative`, `tabs`, `scripting` — and the pinned `key` gives the
same extension ID `fcnbojnioladklnhnmdfjpahlflbfnbg`), so no Edge fork is
needed; `node browser-extension/enpass-agent-login/fill.test.mjs` covers the
shared fill logic and `scripts/install-agent-login-bridge.test.sh` covers the
Edge/Chrome/Chromium manifest paths/content. `--browser chrome` /
`--browser chromium` (and the Lightsail profile `--native-hosts-dir` path)
keep working unchanged. Lightsail Chromium remains the separate Face ID
(passkey) Mac-off route. The Muse cloud browser remains **unsupported**
pending a platform custom-extension/native-messaging route; do not claim it
works. **Windows is not built per Rochak** — no Windows native host,
installer, or device-token endpoint was built in this change.

**Earlier dummy implementation (25 Dec):** Implemented:
`website_login` policy kind/per-item exact-origin opt-in (Mac-only,
command forbidden, per-item `sync_allowed` default false); Raycast Create/Edit/
Search checkboxes write UUID/title/origin into `~/.agent-vault-policy.json`
(second checkbox "Allow Mac-off sync to Lightsail" only after Mac access,
with plain server-compromise warning); `AgentVault.RequestWebsiteLogin`; broker
`request_website_login` (verified caller identity, wide-window + single Touch
ID approval with site origin/action/metadata only, in-memory username/password
read only after biometric approval, zeroed buffers, metadata-only receipt and
audit events `website_login_request`/`website_login_approval`/
`website_login_inject`); signed local injector bridge protocol
(`pkg/agentvault/weblogin`, `cmd/enpass-agent-bridge`); Chromium MV3 extension
under `browser-extension/enpass-agent-login/` with exact top-level origin
check, visible login-field fill via native value setter + input/change events,
and no auto-submit; approval helper Swift source updated with a big
`SITE ORIGIN` row/action notice and short `Use <item> on <host>? <purpose>`
Touch ID reason. All tests use `dummy-*` values only. **No real Enpass login
item (including any Coleman-type item) was read, opted in, exported, or
tested, and no browser extension/native host was installed on Rochak's Mac.**

**Real Mac-off sync path (26 Dec):** `SealBundleWithPolicy` remains dummy-only
by default. With explicit `ENPASS_AGENT_ENABLE_REAL_SYNC=1` it accepts only
`website_login` items with `sync_allowed=true`, `mac_off_allowed=true`,
`command_execution_allowed=false`, low-risk class and permanent (100y) expiry
(supersedes earlier <=1h cap; signed revocation is the off-switch);
signed revocation/rollback and metadata-only audit apply. `offline.Runner.RunWebsiteLogin`
provides the Lightsail consumer: phone approval bound to metadata (origin/
action/field names), decrypt only that item in memory, fill via local bridge,
zero buffers, metadata receipt only, no command execution. Mac export command:
`cmd/enpass-agent-sync-export`. See [agent-vault-e2e.md](agent-vault-e2e.md)
for exact install/export/Lightsail commands and Muse cloud blocker.

**Scope:** websites-login/credential-entry items that Rochak designates
Mac-only and website-only ("Coleman-type items" in this design means a login
entry whose secret is only ever used to sign in to an approved website, never
a command/environment secret). Examples below use dummy placeholders. Exact
item UUIDs, origins, and the decision to opt any real item in require Rochak's
explicit approval.

## Goal

Let an agent ask the Mac broker to sign into a website with an approved login
item, while:

- the password is written from the broker into the user's real browser page
  and is **never returned to the agent** (no `get_secret`, no tool output, no
  env var, argv, clipboard, file, chat, log, or audit field);
- the agent receives only a metadata receipt (`filled` / `denied` /
  `origin_mismatch` / `expired` / error), never the secret or username value;
- the user explicitly approves the exact item, site origin, agent, and purpose
  in a wide readable window before exactly one Touch ID prompt (same approval
  UX as task 1; no password fallback);
- website-login items are **Mac-only**: they cannot be used by
  `run_with_secret`, command/env execution, Export/Remote Vault, sync bundles,
  phone/VM runner, or any other agent path;
- origin binding prevents filling a credential into a different/phishing site.

## Non-goals

- No general browser automation or DOM access for the agent.
- Auto-submit is the default (Rochak 30 Dec 2026 supersedes the earlier
  no-auto-submit rule); fill-only remains an explicit request flag
  (`submit: false`). Single page-field fill defaults to no submit unless the
  request explicitly approves `submit: true`.
- No export/sync of website-login items to any other machine.
- No entering a login into an agent-controlled/headless/remote-debug browser
  session.

## Architecture

```text
Agent (OpenCode / Muse via approved MCP path)
  │  request_website_login { item_uuid, origin, reason, submit?, field?, target_field? }  (metadata only)
  ▼
enpass-agent-mcp  ── Unix socket, signed-caller verified ──►  enpass-agent-broker
                                                               ├─ policy: kind=website_login, Mac-only,
                                                               │  exact allowed_origins, item enabled
                                                               ├─ policy denies this item to
                                                               │  run_with_secret/export/sync/phone
                                                               ├─ wide approval window + one Touch ID
                                                               │  (item, reason, agent, origin, action)
                                                               ├─ single-use token bound to request hash
                                                               ├─ real vault read only after approval
                                                               │  (Mac-local, in memory only)
                                                               └─ signed injector bridge connection
                                                                    (SecCode-verified helper PID)
                                                                         │ native messaging
                                                                         ▼
                                                               Browser extension (user profile)
                                                                 ├─ verify active tab top-level origin
                                                                 │  exact match + HTTPS (except explicit
                                                                 │  localhost dummy test page)
                                                                 ├─ verify one-time request id/hash/expiry
                                                                 └─ set username/password fields via the
                                                                    native value setter + input/change;
                                                                    submit login form when approved
                                                                    (default true; never on challenge/
                                                                    origin/field failure)
```

The secret path after approval is:

`Enpass vault (Mac memory)` → `broker process memory` → `signed injector
native host ↔ extension native messaging (local IPC)` → `browser page input`.

It never enters `argv`, env, stdout/stderr, audit, logs, clipboard, a file, or
the MCP response.

## Policy model

Website-login items get a distinct policy kind, not a variation of
`run_with_secret`:

```json
{
  "uuid": "dummy-website-login-uuid",
  "title": "Example website login",
  "kind": "website_login",
  "mac_only": true,
  "command_execution_allowed": false,
  "sync_allowed": false,
  "allowed_origins": ["https://example.com"],
  "username_field": "username",
  "password_field": "password",
  "max_requests_per_hour": 10
}
```

Rules:

- `kind: "website_login"` is rejected by `RunWithSecret`, command allowlist
  matching, Export/Remote Vault, sync-bundle export, and phone approval.
- `kind: "command_secret"` (the existing API-key items) is rejected by the
  website-login tool. An item cannot be both.
- `allowed_origins` lists exact `scheme://host[:port]` origins. No wildcards,
  no path matching, no subdomain wildcards by default; any exception needs
  explicit Rochak approval.
- An empty/missing allowlist fails closed.
- `command_execution_allowed` must be `false`; `sync_allowed` defaults to
  `false` and is decided per item (Rochak's Raycast second checkbox). Setting
  `sync_allowed: true` on a website-login policy item now requires both
  `mac_off_allowed: true` AND explicit `command_execution_allowed: false`
  (fail-closed at broker policy load; `mac_allowed: false` is also rejected).
  A website-login item with `sync_allowed: true` may enter a Mac-off sync
  bundle only through the explicit sync export policy; Mac-only items stay out.
- Raycast writes the agent policy file (`~/.agent-vault-policy.json` by
  default) with `uuid`, `title`, `origin`/`allowed_origins`, `mac_only`,
  `mac_allowed`, `command_execution_allowed: false`, `sync_allowed`,
  `mac_off_allowed`, field metadata, rate limit and expiry. Existing
  command-secret policy entries are preserved; no password value is written.
- Adding any real item (for example a Coleman-type login) is a separate
  Rochak-approved opt-in; do not add it during implementation tests.

## Request and approval flow

1. Agent calls `request_website_login` with `uuid`, `origin`, `reason`. There
   is no field for the password, argv, env, or arbitrary JavaScript.
2. MCP shim forwards over the Unix socket. The broker verifies the caller with
   the real SecCode checker (task 2) and uses the verified identity as
   `agent`; the agent cannot spoof it.
3. Broker validates policy: item exists, kind is `website_login`, `mac_only`,
   `origin` exactly matches `allowed_origins`, reason is non-blank, rate limit
   not exceeded, no forbidden unlock env, and the injector bridge is connected
   and SecCode-verified.
4. Broker computes a request hash binding agent, uuid, origin, reason, request
   id, nonce, and expiry. It shows the wide approval window:
   - big item title (`Example website login`);
   - purpose/reason;
   - agent identity;
   - `SITE ORIGIN: https://example.com` prominently;
   - action `Fill username + password and submit the login on the active browser tab`
     (or explicit fill-only/page-field wording); approval plainly states it will log in;
   - details: item UUID, username field, password field (metadata only),
     injector/browser label, expiry, residual-risk text.
5. Buttons: **Approve with Touch ID** / **Deny**. Approve leads to exactly one
   `LAContext.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, ...)`
   prompt with a short reason such as `Use Example website login on
   example.com? <reason>`. There is no password fallback and no retry prompt.
6. Only after a successful biometric decision does the broker issue/consume
   the single-use approval token, read the requested fields from the real
   vault in memory, and send one injection command over the already-connected
   signed injector bridge. The vault is never opened at startup for this tool.
7. The injector native host forwards to the extension. The extension checks:
   - request id/hash/expiry and one-time use;
   - active tab is a top-level document (not an iframe);
   - top-level URL origin exactly matches the approved origin;
   - target page still matches the approved host after any redirect;
   - the target is a normal login input and is visible/focusable.
   On mismatch it returns a failure and the broker zeroes the secret; it never
   falls back to another tab, domain, or field.
8. On success the extension sets the username (if approved) and password via
   the native HTML input value setter and dispatches `input`/`change` events so
   the page sees user-style input; it does not submit. The broker returns only
   a metadata receipt to the agent and audits metadata (never field values).
9. On deny, window close, Touch ID cancel/failure, timeout, origin mismatch,
   expired/replayed request, missing bridge, or any validation error, no
   injection happens and the broker returns a generic error/denied response.

## Agent invisibility properties

- MCP tool surface adds only `request_website_login`; no `get_secret`, no
  `get_website_login`, no list-values, no browser DOM/JS tool.
- Response schema contains only `{ok, status, request_id, item_uuid, origin,
  fill_mode}`; no password/username value and no secret-derived output.
- Secret handling never uses `run_with_secret`'s env/argv executor, masking, or
  audit argv fields. Masking is not the control; the secret is never in the
  child/command path at all.
- Errors and audit events use fixed codes and metadata only; they never include
  field values, native-messaging payloads, page HTML, or screenshots.
- Memory: broker and injector keep values in bounded buffers; zero byte slices
  and strings where feasible after use; avoid Swift `String` copies in native
  code where practical; no crash dumps containing secrets (set no core/PII
  logging where controllable).
- `clipboard` is never touched.

## Browser extension and native host

- One signed native host binary (new, separate from
  `enpass-agent-approval`) listed in the browser's native-messaging manifest
  with `allowed_origins` pinned to the exact extension ID.
- The native host connects to the broker Unix socket like any local client;
  the broker verifies its PID with the real SecCode checker and accepts only an
  allowlisted identity such as
  `codesign:<TEAMID>:app.getquantumready.enpass_login_bridge`.
- The extension ID is fixed/pinned in the host manifest and broker config; no
  wildcard extension origin.
- Native messages carry one-time request id/hash, origin, optional username,
  and password only after approval. No logging of message bodies. Request
  messages carry no secret.
- Initial target: Chromium Manifest V3 extension shared unchanged by Chrome,
  Chromium and Mac Edge (Rochak 30 Dec 2026 approved Edge on Mac as well; load
  unpacked via `chrome://extensions` or `edge://extensions`). Start with one
  browser profile; do not install into automated/headless profiles. Windows
  is not built per Rochak: no Windows native host, installer, or
  device-token endpoint.
- The extension refuses to operate when the tab is not a normal user browser
  tab (no `chrome://`, `edge://`, `about:`, PDF viewer, devtools, or
  non-approved origin) and shows no password in extension popup/options.

## Residual risk (explicit)

- After injection the password exists in the page DOM and browser memory; page
  JavaScript and anything with browser/DevTools/screen access could observe
  it. This design protects against the **broker/MCP agent** receiving the
  secret; it does not protect against a compromised website, malicious page
  script, malicious browser extension, or an agent that also controls the
  browser/screen. Do not use an agent-controlled browser session for
  injection.
- A malicious page on the exact approved origin can log the login as the user
  would; exact-origin allowlisting is essential and still trusts the site.
- Browser/native-host/extension updates can change trust; pin and review
  before updating, and keep developer ID/hardened runtime signatures.
- The Mac must be awake and unlocked enough for Touch ID; Mac-off is not
  covered by this design (see `agent-vault-mac-off-sync.md`).
- Auto-submit logs the user into the exact approved origin (Rochak 30 Dec
  2026); the approval window/page states this plainly. Submission is still only
  for the exact approved origin and is skipped on captcha/MFA/field/origin
  failure. Batch/VM/headless login use remains out of scope.
- User may approve the wrong item/origin by habit; the wide window displays the
  exact origin in large text and the Touch ID prompt names item + host.

## Dummy implementation status (25 Dec 2026)

Implemented and tested on Lightsail with dummy values only:

- `pkg/agentvault/policy.go`: `kind: "website_login"` schema validation
  (`mac_only=true`, `command_execution_allowed` must not be true,
  `sync_allowed` default false and per-item opt-in, `origin`/`allowed_origins`
  exact normalized origins with no wildcards/paths and HTTPS except explicit
  loopback dummy pages, `username_field`/`password_field`, per-item hourly
  request limit). `RunWithSecret` rejects website-login items;
  `RequestWebsiteLogin` rejects command-secret items.
- `pkg/agentvault/weblogin.go`: Mac-only platform guard, origin/rate-limit
  checks, wide approval request with `kind=website_login`, site origin, action,
  item/field metadata and request id (no secret), biometrics-only approval
  enforcement, in-memory username/password read only after approval, injector
  call, zeroed byte buffers, metadata-only receipt, metadata-only audit events.
- `pkg/agentvault/broker`: `request_website_login` protocol method/client;
  verified caller identity overwrites any client-supplied agent; injector is
  optional/fail-closed (`-login-bridge-socket` on the broker).
- `pkg/agentvault/weblogin`: strict metadata-only Unix bridge client,
  Chromium native-messaging frame host (`NativeBridge`), mock injector for
  tests, private 0600 socket enforcement and unknown-field rejection so an
  accidental secret in a response is never accepted.
- `cmd/enpass-agent-bridge`: local native-messaging host skeleton (no
  deployment); `browser-extension/enpass-agent-login/`: MV3 manifest,
  background worker and self-contained page injection function.
- `macos/AgentVaultApproval/main.swift`: wide window now shows a large
  `SITE ORIGIN (exact match required)` row, action/notice and details for
  website-login approvals; Touch ID reason is short
  `Use <item> on <host>? <purpose>`. Source self-test includes dummy
  website-login render/UI/prompt checks; **needs Mac rebuild + Developer ID
  re-sign before use** (`--login-render-ui-out` produces the screenshot proof
  on the Mac).
- Tests:
  `go test ./pkg/agentvault ./pkg/agentvault/weblogin ./pkg/agentvault/broker ./cmd/enpass-agent-mcp -count=1`
  and `node browser-extension/enpass-agent-login/fill.test.mjs` (dummy fill +
  origin mismatch + iframe + missing-field denial assertions).
- Raycast settings: `raycast-enpass/src/agentAccessPolicy.ts` plus Create,
  EditLogin, Edit and Search actions. Tests (`node --test
  raycast-enpass/tests/agentAccessPolicy.test.cjs`, full Raycast type-check)
  verify UUID/title/origin policy writes, checkbox dependency, server warning,
  default deny and preservation of existing command-secret entries.
- End-to-end dummy Go test: `TestDummyEndToEndRaycastPolicyToMacInjectionSyncPhoneApprovalRevoke`
  in `pkg/agentvault/e2e_dummy_test.go` loads a Raycast-shaped policy, runs
  broker website-login injection with dummy values, seals per-item sync bundle,
  phone-approved Lightsail command use with mask/audit, and signed revocation.
- No real item or origin is in any default policy. The default broker policy
  remains the dummy command-secret item; website-login requires an explicit
  Mac-only policy file and bridge socket.

Remaining Mac steps (require Rochak): build/re-sign helper + bridge, install
native-messaging manifest for the pinned extension ID, put a verified caller
identity on the broker, and only then explicitly opt in one low-risk dummy
test item (never a real Coleman password without Rochak's approval). No real
opt-in was created by this slice.

## Implementation plan

### Phase 0 — decisions and dummy-only scaffolding (needs Rochak approval)

- Confirm target browser(s) and whether Coleman-type items are exactly the
  website-login class; confirm exact real UUIDs and `allowed_origins` only when
  Rochak is ready to opt in.
- Add policy schema/validation for `kind: website_login`, `mac_only`,
  `allowed_origins`; reject malformed/overlapping classifications. No real
  items in the policy.
- Add cross-path denial tests: `RunWithSecret`, Export/Remote Vault, sync
  bundle, phone runner all reject website-login items; website-login tool
  rejects command-secret items.

### Phase 1 — approval + broker tool + dummy injector

- Extend broker protocol/MCP with `request_website_login` (metadata only) and
  a new `WebsiteLoginApprover`/request hash; reuse the task 1 wide approval
  window with site-origin row and website-specific details; short Touch ID
  reason `Use <item> on <host>? <reason>`; single Touch ID.
- Build a signed local test injector bridge + test extension loading a
  localhost dummy login page and filling `dummy-*` values only.
- Add audit events: `website_login_request`, `website_login_caller`,
  `website_login_approval`, `website_login_inject` (`result`, origin, uuid,
  request hash; never value).

### Phase 2 — real vault read after approval (dummy/real gate)

- After Touch ID + token consume, read only the approved item's username/
  password fields through the gated real-vault session; do not open vault at
  startup; zero buffers after send; no clipboard/files/env/argv.
- Ensure no `get_secret` path; injector receives secret only over the
  authenticated local channel from broker.
- Full test matrix with dummy vault item + localhost test page before touching
  any real login item.

### Phase 3 — hardening and real opt-in trial (only after Rochak approval)

- Sign/notarize native host and approval helper; harden runtime; verify
  SecCode identity allowlist; manifest pinned extension ID.
- Manual acceptance with disposable dummy page: approve fills exact fields,
  Deny/Touch ID cancel/timeout/wrong origin/iframe/redirect/replay/expired all
  fail closed; agent response/audit/chat/log scans contain no dummy secret.
- Only after Rochak approves one real website-login item (e.g. a designated
  Coleman-type item): add its UUID/origin to policy, test with its real login
  page while watching no secret appears in agent output/audit, then document
  revocation and remove opt-in if not desired.

## Rollback / revoke

- Remove the item from the website-login policy and restart broker.
- Disconnect/disable the native host and remove the extension from the user
  profile; revoke broker allowlist identity for the bridge.
- Rotate the website password at the site if any doubt; audit metadata shows
  request/approval/inject outcomes without secrets.
- Revert the feature commits on `agent-vault`; website-login items remain
  untouched in Enpass and are never exported.
