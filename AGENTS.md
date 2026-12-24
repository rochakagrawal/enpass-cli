# AGENTS.md

## Cross-machine memory sync (Lightsail / Mac / Windows)

This project is synced through GitHub so Lightsail, Mac and Windows stay in sync.

- At the start of work in this project on any machine, run `git pull` before reading or using `AGENTS.md` / `MEMORY.md` or project preferences. If the pull fails, report it plainly instead of working from stale facts.
- After updating `AGENTS.md`, `MEMORY.md`, preferences or project memory, commit and push those changes automatically without being asked, and report what was saved/pushed. If the push fails, flag it immediately.
- This is an AI instruction, not background sync: nothing moves while OpenCode is closed or another project is open. Each machine pulls the latest when a session starts in this project there.
- The Raycast extension lives in `raycast-enpass/` inside this repo. On the Mac, `~/dev/raycast-enpass` is a symlink to that folder, so there is one copy only. Do not recreate a separate outer copy.
- Never put passwords, API keys, identity numbers, account numbers or other secrets in `AGENTS.md` / `MEMORY.md`. Keep secrets in Enpass.
