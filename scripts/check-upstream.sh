#!/bin/bash
# Weekly check: how far is this fork behind hazcod/enpass-cli master?
set -u
cd "$(dirname "$0")/.." || exit 1
git remote get-url upstream >/dev/null 2>&1 || git remote add upstream https://github.com/hazcod/enpass-cli.git
git fetch upstream master --quiet 2>/dev/null || { echo "fetch failed"; exit 1; }
behind=$(git rev-list --count HEAD..upstream/master)
ahead=$(git rev-list --count upstream/master..HEAD)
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
if [ "$behind" -gt 0 ]; then
  osascript -e "display notification \"$behind new upstream commit(s) in hazcod/enpass-cli\" with title \"enpass-cli upstream\"" >/dev/null 2>&1 || true
fi
cat "$state/report.txt"
