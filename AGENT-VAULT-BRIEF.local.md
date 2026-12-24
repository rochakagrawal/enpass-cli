# Enpass agent-vault completion brief (from Muse, 25 Dec 2026)

Work in ~/dev/enpass-cli, branch agent-vault. Read AGENTS.md, MEMORY.md, docs/agent-vault.md first. git pull before work.

Proven 25 Dec 2026: signed approval helper (Developer ID, hardened runtime), one Touch ID only, broker LaunchAgent app.getquantumready.enpass-agent-broker auto-starts, Full Disk Access granted to bin/enpass-agent-broker, Airlabs API key item opted in via ~/.agent-vault-policy.json, real vault trial succeeded, secret never shown, audit clean. Airlabs ping returned 403 from Airlabs (key rejected/expired), chain itself works.

Tasks in order:
1. Approval prompt formatting: Touch ID box is long/narrow wall of text, item and reason buried. Short clear Touch ID reason naming item+purpose first (e.g. Use Airlabs API key? <reason>). Full details in a wide readable window before Touch ID: item big, reason, agent, exact command in details, Approve with Touch ID / Deny. Exactly one Touch ID, no password fallback. Screenshot/render proof.
2. Caller code-signature verification: replace UnimplementedSignatureChecker stub, remove need for -dummy-allow-unsigned-caller in normal use, keep fail-closed. Tests.
3. Website-login injection design+implementation plan: password into browser page unseen by agent, Coleman-type items Mac-only. Do not opt in any new real item without Rochak approval.
4. Mac-off: encrypted sync bundle + phone approval for low-risk items only, never master/full vault, state server root-decrypt risk plainly. Design first, no real sync without Rochak approval.

Rules: no secrets in code/docs/logs/chat. No new Enpass opt-ins without Rochak. Commit+push AGENTS/MEMORY updates. Report pass/fail per task with evidence. Signing: SSH codesign fails keychain-locked; Rochak signs in his Terminal.
