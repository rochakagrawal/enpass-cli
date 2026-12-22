#!/bin/bash
# Check how far this fork is behind hazcod/enpass-cli master.
# Meant to run weekly (launchd), and safely on login after a missed slot.
set -u
cd "$(dirname "$0")/.." || exit 1
git remote get-url upstream >/dev/null 2>&1 || git remote add upstream https://github.com/hazcod/enpass-cli.git
git fetch upstream master --quiet 2>/dev/null || { echo "fetch failed"; exit 1; }
behind=$(git rev-list --count HEAD..upstream/master)
ahead=$(git rev-list --count upstream/master..HEAD)
upstream_head=$(git rev-parse upstream/master)
state="$HOME/.local/state/enpass-cli-upstream"
mkdir -p "$state"
{
  echo "checked: $(date '+%Y-%m-%d %H:%M')"
  echo "branch: $(git rev-parse --abbrev-ref HEAD) @ $(git rev-parse --short HEAD)"
  echo "behind upstream: $behind"
  echo "fork-only commits: $ahead"
  echo "--- new upstream commits ---"
  git log --oneline HEAD..upstream/master | head -20
} > "$state/report.txt"
if [ "$behind" -eq 0 ]; then
  rm -f "$state/notified"
elif [ "$(cat "$state/notified" 2>/dev/null || true)" != "$upstream_head" ]; then
  # One notification per new upstream head, so logins do not repeat it.
  osascript -e "display notification \"$behind new upstream commit(s) in hazcod/enpass-cli\" with title \"enpass-cli upstream\"" >/dev/null 2>&1 || true
  echo "$upstream_head" > "$state/notified"
fi
cat "$state/report.txt"
