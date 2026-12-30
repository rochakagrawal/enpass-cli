#!/usr/bin/env bash
# Install (macOS) the LaunchAgent that keeps the Lightsail Remote Vault
# policy.json in step with Raycast tick/untick on this Mac.
#
# The agent runs scripts/sync-agent-policy-to-lightsail.sh --watch, which
# polls ~/.agent-vault-policy.json every --interval seconds (default 30) and,
# only when the file changed, copies it (metadata only, 0600) to
# ubuntu@54.255.222.214:~/.agent-vault/sync/policy.json. It never copies
# secret values or encrypted bundles. Revocation files are copied only with
# --include-revocations (see the sync script header).
#
# Install:   scripts/install-agent-policy-sync-launchagent.sh [--interval 30]
#            [--include-revocations] [--no-load]
# Uninstall: scripts/install-agent-policy-sync-launchagent.sh --uninstall
# Preview:   scripts/install-agent-policy-sync-launchagent.sh --dry-run
#            (prints the plist and plan; writes/loads nothing, works on Linux)
#
# SSH key: if ~/.ssh/agent-vault-lightsail is missing the install still
# completes but the agent fails closed until you create/authorize it:
#   ssh-keygen -t ed25519 -f ~/.ssh/agent-vault-lightsail -C agent-vault-policy-sync
#   ssh-copy-id -i ~/.ssh/agent-vault-lightsail.pub ubuntu@54.255.222.214
set -euo pipefail

LABEL="app.getquantumready.enpass-agent-policy-sync"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYNC_SCRIPT="$REPO_ROOT/scripts/sync-agent-policy-to-lightsail.sh"

expand_home() {
  case "$1" in
    "~") printf '%s\n' "$HOME" ;;
    "~/"*) printf '%s/%s\n' "$HOME" "${1:2}" ;;
    *) printf '%s\n' "$1" ;;
  esac
}

POLICY="$(expand_home "${AGENT_POLICY_SYNC_SOURCE:-~/.agent-vault-policy.json}")"
HOST="${AGENT_POLICY_SYNC_HOST:-ubuntu@54.255.222.214}"
REMOTE_DIR="${AGENT_POLICY_SYNC_REMOTE_DIR:-.agent-vault/sync}"
KEY="${AGENT_POLICY_SYNC_KEY:-$HOME/.ssh/agent-vault-lightsail}"
REVOCATIONS_DIR="$(expand_home "${AGENT_POLICY_SYNC_REVOCATIONS_DIR:-~/.agent-vault/mac-sync-export}")"
INTERVAL=30
INCLUDE_REVOCATIONS=0
DRY_RUN=0
NO_LOAD=0
UNINSTALL=0

usage() {
  sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --policy) POLICY="$(expand_home "${2:?--policy needs a value}")"; shift 2 ;;
    --host) HOST="${2:?--host needs a value}"; shift 2 ;;
    --remote-dir) REMOTE_DIR="${2:?--remote-dir needs a value}"; shift 2 ;;
    --key) [ $# -ge 2 ] || { echo "--key needs a value (use --key '' for default SSH config)" >&2; exit 2; }; KEY="$(expand_home "$2")"; shift 2 ;;
    --revocations-dir) REVOCATIONS_DIR="$(expand_home "${2:?--revocations-dir needs a value}")"; shift 2 ;;
    --interval) INTERVAL="${2:?--interval needs a value}"; shift 2 ;;
    --include-revocations) INCLUDE_REVOCATIONS=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --no-load) NO_LOAD=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$INTERVAL" in
  ''|*[!0-9]*) echo "--interval must be a positive integer (seconds)" >&2; exit 2 ;;
esac
if [ "$INTERVAL" -lt 1 ]; then
  echo "--interval must be >= 1" >&2
  exit 2
fi

PLIST_PATH="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG_DIR="$HOME/.agent-vault"
OUT_LOG="$LOG_DIR/policy-sync.log"
ERR_LOG="$LOG_DIR/policy-sync.err.log"

xml_escape() {
  printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' -e 's/"/\&quot;/g'
}

build_plist() {
  local args_xml="" a
  local -a prog_args=("/bin/bash" "$SYNC_SCRIPT" "--watch" "--interval" "$INTERVAL" "--policy" "$POLICY" "--host" "$HOST" "--remote-dir" "$REMOTE_DIR" "--key" "$KEY")
  if [ "$INCLUDE_REVOCATIONS" -eq 1 ]; then
    prog_args+=("--include-revocations" "--revocations-dir" "$REVOCATIONS_DIR")
  fi
  for a in "${prog_args[@]}"; do
    args_xml="${args_xml}    <string>$(xml_escape "$a")</string>
"
  done
  cat <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
$args_xml  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>ThrottleInterval</key>
  <integer>10</integer>
  <key>WorkingDirectory</key>
  <string>$(xml_escape "$HOME")</string>
  <key>StandardOutPath</key>
  <string>$(xml_escape "$OUT_LOG")</string>
  <key>StandardErrorPath</key>
  <string>$(xml_escape "$ERR_LOG")</string>
</dict>
</plist>
PLIST
}

print_key_setup() {
  cat >&2 <<'EOF'
SSH key setup (once, on this Mac):
  ssh-keygen -t ed25519 -f ~/.ssh/agent-vault-lightsail -C agent-vault-policy-sync
  ssh-copy-id -i ~/.ssh/agent-vault-lightsail.pub ubuntu@54.255.222.214
Only the .pub file goes to the server; keep the private key 0600 on this Mac.
EOF
}

if [ "$DRY_RUN" -eq 1 ]; then
  echo "dry-run: would write $PLIST_PATH (label $LABEL, interval ${INTERVAL}s, include_revocations=$INCLUDE_REVOCATIONS)"
  echo "--- plist ---"
  build_plist
  echo "--- end plist ---"
  if [ -n "$KEY" ] && [ ! -f "$KEY" ]; then
    echo "warning: dedicated SSH key missing: $KEY (agent will fail closed until key setup is done)" >&2
    print_key_setup
  fi
  exit 0
fi

OS="$(uname -s)"
if [ "$OS" != "Darwin" ]; then
  echo "error: LaunchAgent install is macOS only (got $OS). Use --dry-run anywhere to preview the plist." >&2
  exit 1
fi
if [ ! -f "$SYNC_SCRIPT" ]; then
  echo "error: sync script not found: $SYNC_SCRIPT" >&2
  exit 1
fi
chmod +x "$SYNC_SCRIPT" 2>/dev/null || true

UID_NUM="$(id -u)"
if [ "$UNINSTALL" -eq 1 ]; then
  launchctl bootout "gui/$UID_NUM/$LABEL" >/dev/null 2>&1 || true
  launchctl unload "$PLIST_PATH" >/dev/null 2>&1 || true
  rm -f "$PLIST_PATH"
  echo "uninstalled $LABEL (plist removed; logs/state in $LOG_DIR kept)"
  exit 0
fi

mkdir -p "$HOME/Library/LaunchAgents" "$LOG_DIR"
chmod 700 "$LOG_DIR" 2>/dev/null || true
touch "$OUT_LOG" "$ERR_LOG" 2>/dev/null || true

TMP_PLIST="${PLIST_PATH}.tmp.$$"
build_plist > "$TMP_PLIST"
chmod 600 "$TMP_PLIST"
mv "$TMP_PLIST" "$PLIST_PATH"
echo "installed $PLIST_PATH"

if [ -n "$KEY" ] && [ ! -f "$KEY" ]; then
  echo "warning: dedicated SSH key missing: $KEY" >&2
  echo "The agent is installed but will fail closed (nothing copied) until:" >&2
  print_key_setup
fi

if [ "$NO_LOAD" -eq 1 ]; then
  echo "not loaded (--no-load). Load it with:"
  echo "  launchctl bootstrap gui/$UID_NUM $PLIST_PATH"
  exit 0
fi

launchctl bootout "gui/$UID_NUM/$LABEL" >/dev/null 2>&1 || true
if ! launchctl bootstrap "gui/$UID_NUM" "$PLIST_PATH" >/dev/null 2>&1; then
  echo "bootstrap failed; falling back to launchctl load -w" >&2
  launchctl load -w "$PLIST_PATH"
fi
echo "loaded $LABEL (polls every ${INTERVAL}s; logs: $OUT_LOG, $ERR_LOG)"
echo "check: launchctl print gui/$UID_NUM/$LABEL | head -n 40"
echo "tick/untick in Raycast, then watch the log: tail -f $LOG_DIR/policy-sync.log"
