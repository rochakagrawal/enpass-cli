#!/usr/bin/env bash
# Trigger the Remote Vault export screen on Rochak's Mac (Muse over SSH).
#
# Opens the Raycast "Remote Vault Export (Muse VM)" command via its deeplink
# (raycast://extensions/rochakagrawal/enpass-secrets/agent-export). The
# default deeplink carries launch context {action:"export-opted-in"}, so the
# command opens straight at the export action and shows the single Touch ID
# approval window listing every opted-in item by kind. Rochak checks that
# list and approves (or denies) himself — this script never approves Touch
# ID, never reads a secret, and only opens a URL on the Mac.
#
# Usage (from Lightsail/Muse):
#   scripts/trigger-remote-vault-export.sh --ssh rochak@<mac-tailnet-name>
#   ENPASS_MAC_SSH_TARGET=rochak@<mac-tailnet-name> scripts/trigger-remote-vault-export.sh
#   scripts/trigger-remote-vault-export.sh --ssh <alias> --identity ~/.ssh/<key>
#   scripts/trigger-remote-vault-export.sh --open-only   # open screen only (no auto-export context)
#   scripts/trigger-remote-vault-export.sh --dry-run ... # print exact commands, connect to nothing
#   scripts/trigger-remote-vault-export.sh --print-deeplink
# Usage (on the Mac itself):
#   scripts/trigger-remote-vault-export.sh --local
set -euo pipefail

DEEPLINK_BASE="raycast://extensions/rochakagrawal/enpass-secrets/agent-export"
EXPORT_CONTEXT_ENCODED="%7B%22action%22%3A%22export-opted-in%22%7D"

TARGET="${ENPASS_MAC_SSH_TARGET:-}"
IDENTITY="${ENPASS_MAC_SSH_IDENTITY:-}"
LOCAL=0
OPEN_ONLY=0
DRY_RUN=0
PRINT_DEEPLINK=0

usage() {
  cat <<'EOF'
Usage:
  trigger-remote-vault-export.sh --ssh <user@host|ssh-alias> [--identity <key-file>] [--open-only] [--dry-run]
  trigger-remote-vault-export.sh --local [--open-only] [--dry-run]
  trigger-remote-vault-export.sh --print-deeplink [--open-only]

Env: ENPASS_MAC_SSH_TARGET (default --ssh target), ENPASS_MAC_SSH_IDENTITY.
The deeplink only opens the Remote Vault Export command on the Mac. Rochak
still checks the listed items and approves Touch ID himself; nothing is
auto-approved and no secret is read or sent by this script.
EOF
}

fail() {
  printf 'error: %s\n' "$1" >&2
  exit 1
}

while [ $# -gt 0 ]; do
  case "$1" in
    --ssh|--host)
      [ $# -ge 2 ] || fail "$1 requires a value"
      TARGET="$2"; shift 2 ;;
    --identity)
      [ $# -ge 2 ] || fail "--identity requires a value"
      IDENTITY="$2"; shift 2 ;;
    --local) LOCAL=1; shift ;;
    --open-only) OPEN_ONLY=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --print-deeplink) PRINT_DEEPLINK=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown argument: $1 (see --help)" ;;
  esac
done

deeplink() {
  if [ "$OPEN_ONLY" -eq 1 ]; then
    printf '%s' "$DEEPLINK_BASE"
  else
    printf '%s?context=%s' "$DEEPLINK_BASE" "$EXPORT_CONTEXT_ENCODED"
  fi
}

LINK="$(deeplink)"

# The deeplink is embedded in a single-quoted remote shell command; refuse
# anything outside the exact expected shape instead of quoting surprises.
if ! printf '%s' "$LINK" | grep -Eq '^raycast://extensions/[a-z0-9-]+/[a-z0-9-]+/[a-z0-9-]+(\?context=%7B%22action%22%3A%22export-opted-in%22%7D)?$'; then
  fail "constructed deeplink failed validation: $LINK"
fi

if [ "$PRINT_DEEPLINK" -eq 1 ]; then
  printf '%s\n' "$LINK"
  exit 0
fi

next_steps() {
  cat <<EOF
Next (on the Mac): Raycast may ask once to allow the deeplink — choose Allow
(or Always). Then check every listed item in the approval window and approve
Touch ID, or Deny to stop. Nothing was approved automatically.
After approval the export syncs to Lightsail automatically; Muse then
verifies arrival with scripts/verify-remote-vault-arrival.sh and
list_opted_items.
EOF
}

if [ "$LOCAL" -eq 1 ]; then
  command -v open >/dev/null 2>&1 || fail "no 'open' command found — run --local on the Mac (macOS provides /usr/bin/open)"
  RAYCAST_APP="${ENPASS_RAYCAST_APP:-/Applications/Raycast.app}"
  if [ ! -d "$RAYCAST_APP" ]; then
    printf 'warning: Raycast.app not found at %s — trying open anyway; if nothing appears, open Raycast first (hotkey), then re-run.\n' "$RAYCAST_APP" >&2
  fi
  if [ "$DRY_RUN" -eq 1 ]; then
    printf 'dry-run (local Mac): '
    printf '%q ' open "$LINK"
    printf '\n'
    exit 0
  fi
  if ! open "$LINK"; then
    fail "open failed for $LINK — is Raycast installed and this Mac session unlocked/logged in at the console? Fallback: press the Raycast hotkey, search 'Remote Vault Export', press Cmd+Shift+E."
  fi
  printf 'opened Raycast Remote Vault Export via deeplink: %s\n' "$LINK"
  next_steps
  exit 0
fi

[ -n "$TARGET" ] || fail "no Mac SSH target: pass --ssh user@host (or an ~/.ssh/config alias), or set ENPASS_MAC_SSH_TARGET. One-time Mac setup: System Settings > General > Sharing > Remote Login on, and this host's public key in ~/.ssh/authorized_keys on the Mac."
if ! printf '%s' "$TARGET" | grep -Eq '^([A-Za-z0-9._-]+@)?[A-Za-z0-9._-]+$'; then
  fail "invalid SSH target '$TARGET' (expected user@host or a plain ~/.ssh/config alias)"
fi
if [ -n "$IDENTITY" ]; then
  if ! printf '%s' "$IDENTITY" | grep -Eq '^[A-Za-z0-9._/~+-]+$'; then
    fail "invalid identity file path '$IDENTITY'"
  fi
fi

SSH_BIN="${ENPASS_MAC_SSH_BIN:-ssh}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o StrictHostKeyChecking=accept-new -o NumberOfPasswordPrompts=0)
if [ -n "$IDENTITY" ]; then
  SSH+=(-i "$IDENTITY" -o IdentitiesOnly=yes)
fi
REMOTE_COMMAND="open '$LINK'"

if [ "$DRY_RUN" -eq 1 ]; then
  printf 'dry-run deeplink: %s\n' "$LINK"
  printf 'dry-run command: '
  printf '%q ' "$SSH_BIN" "${SSH[@]:1}" "$TARGET" "$REMOTE_COMMAND"
  printf '\n'
  exit 0
fi

command -v "$SSH_BIN" >/dev/null 2>&1 || fail "ssh not found ('$SSH_BIN')"
printf 'Opening Raycast Remote Vault Export on %s via deeplink %s\n' "$TARGET" "$LINK"
set +e
"$SSH_BIN" "${SSH[@]:1}" "$TARGET" "$REMOTE_COMMAND"
status=$?
set -e
if [ "$status" -ne 0 ]; then
  cat >&2 <<EOF
error: could not reach the Mac over SSH (target '$TARGET', exit $status). Nothing was opened or approved.
Plain checks: (1) Mac is on, unlocked, and on the same private network/tailnet;
(2) Remote Login is on (System Settings > General > Sharing > Remote Login);
(3) this host's public key is in ~/.ssh/authorized_keys on the Mac (key login,
not password); (4) the target resolves (use the tailnet MagicDNS name/IP or an
~/.ssh/config alias). Fallback without SSH: on the Mac press the Raycast
hotkey, search 'Remote Vault Export (Muse VM)', press Cmd+Shift+E.
EOF
  exit "$status"
fi
printf 'trigger sent to %s.\n' "$TARGET"
next_steps
