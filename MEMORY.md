# enpass-cli — Memory

Changing facts and preferences for this project live here. Instructions/rules live in `AGENTS.md`.

## Sync note
Synced through GitHub across Lightsail, Mac and Windows. Pull before work, commit and push memory updates after.
Raycast extension: `raycast-enpass/` in this repo; Mac `~/dev/raycast-enpass` symlinks to it.

## Agent vault — state recorded 25 Dec 2026
- Signed approval helper (`bin/enpass-agent-approval`, Developer ID/hardened runtime), single Touch ID, broker LaunchAgent `app.getquantumready.enpass-agent-broker`, FDA granted, Airlabs API key opted in via `~/.agent-vault-policy.json`. Real vault trial succeeded earlier; Airlabs ping returned 403 from Airlabs (key rejected/expired) but the chain works. Never commit secrets or real opt-ins.
- Approval UX (25 Dec source, rebuild/re-sign pending): `macos/AgentVaultApproval/main.swift` now shows a wide AppKit window before Touch ID (big item, purpose/reason, agent, real-vault banner, scrollable exact command/details, Approve with Touch ID / Deny), then exactly one biometrics-only Touch ID with short `Use <item>? <purpose>` reason; no password fallback. Batch export uses the same window/short reason. Offscreen render proof via `--render-ui-out` / `--batch-render-ui-out`.
- Caller verification (25 Dec): `pkg/agentvault/broker/signature_darwin.go` implements real macOS SecCode verification (`SecCodeSignatureChecker`) with Developer ID default requirement + strict static validation + exact `AllowedIdentities` allowlist; `PolicyVerifier` fails closed on nil checker/empty allowlist/errors. Broker normal mode uses it and accepts repeatable `-allow-caller-identity codesign:<TEAMID>:<identifier>`; no `-dummy-allow-unsigned-caller` needed in normal use. Live LaunchAgent still has the dummy flag until Rochak signs the MCP/broker and moves it to verified mode. Non-macOS/no-cgo checker rejects all.
- Design docs: `docs/agent-vault-website-login.md` (Mac-only website-login/Coleman-type injection, password into browser page unseen by agent, no new opt-in) and `docs/agent-vault-mac-off-sync.md` (low-risk encrypted sync bundle + phone approval, never master/full vault, plain server root-decrypt risk, no real sync). Both need Rochak decisions before implementation/opt-in.
- Signing rule: SSH `codesign` fails when keychain locked; Rochak signs in his Terminal. Do not add real Enpass opt-ins (website-login/Coleman or sync items) without Rochak's explicit approval.
- Lightsail verification (25 Dec): re-checked tasks 1–4 against source/docs/render proofs and ran full Go tests. Fixed broker client race where immediate caller denial could surface as `broken pipe` instead of the denial reason (pkg/agentvault/broker/protocol.go), and added a non-macOS/no-cgo fail-closed checker test. Still no new real opt-ins, browser bridge, sync bundle, or network service.

## Handoff — Mac off, Lightsail default (25 Dec 2026)
- Rochak is switching the Mac off; work for this project moves to Lightsail OpenCode by default. Do not start new work on the Mac; no Mac signing/deployments until Rochak is back.
- Agent-vault tasks 1–4 were completed and pushed to `origin/agent-vault` in commit `4fe185f` (wide approval window + short Touch ID reason, real SecCode caller verification, website-login design/plan, Mac-off sync/phone design with server root-decrypt risk stated). Safe partial work is committed and pushed; no new Enpass opt-ins or real sync/bundle were created.
- Live Mac items still pending Rochak: rebuild/re-sign approval helper + MCP/broker, update LaunchAgent off `-dummy-allow-unsigned-caller`, and all decisions/opt-ins for tasks 3–4.
