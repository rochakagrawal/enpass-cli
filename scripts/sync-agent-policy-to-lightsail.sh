#!/usr/bin/env bash
# Sync the Raycast agent policy (metadata only) from this Mac to Lightsail so
# Muse/OpenCode on Lightsail see tick/untick changes without a manual copy.
#
# What this copies:
#   - ~/.agent-vault-policy.json  ->  ubuntu@54.255.222.214:~/.agent-vault/sync/policy.json
#     (0600 remote, written via a 0600 temp file + atomic mv)
#   - ONLY with --include-revocations: *.revocations.json files from
#     ~/.agent-vault/mac-sync-export/ (signed revocation lists produced by the
#     removal flow; still applied manually via
#     scripts/apply-remote-vault-revocation.sh on Lightsail)
# What this NEVER copies: secret values, encrypted bundles (.avb), manifests,
# Enpass vault data, or any private key. The policy file itself is metadata
# only (Raycast never writes secret values into it); this script validates
# the JSON shape and refuses to sync an unreadable/invalid policy.
#
# Modes:
#   (default)          one sync attempt if the policy changed since the last
#                      successful sync (hash compared against the state file)
#   --watch            poll the policy mtime/size every --interval seconds
#                      (default 30) and sync on change; this is what the
#                      LaunchAgent installed by
#                      scripts/install-agent-policy-sync-launchagent.sh runs
#
# SSH key: ~/.ssh/agent-vault-lightsail is used when present. Generate and
# authorize it once (public key only goes to the server):
#   ssh-keygen -t ed25519 -f ~/.ssh/agent-vault-lightsail -C agent-vault-policy-sync
#   ssh-copy-id -i ~/.ssh/agent-vault-lightsail.pub ubuntu@54.255.222.214
# Pass --key "" to deliberately use your default SSH config/agent instead.
#
# Logs are metadata only: timestamps, byte size, sha256 prefix, item counts,
# and revocation file names. Policy contents, titles, and origins are never
# printed.
set -euo pipefail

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
STATE_FILE="${AGENT_POLICY_SYNC_STATE:-$HOME/.agent-vault/policy-sync.state}"
REVOCATIONS_DIR="$(expand_home "${AGENT_POLICY_SYNC_REVOCATIONS_DIR:-~/.agent-vault/mac-sync-export}")"
SSH_BIN="${AGENT_POLICY_SYNC_SSH:-ssh}"
SCP_BIN="${AGENT_POLICY_SYNC_SCP:-scp}"
MODE="once"
INTERVAL=30
INCLUDE_REVOCATIONS=0
FORCE=0
DRY_RUN=0

usage() {
  sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --policy) POLICY="$(expand_home "${2:?--policy needs a value}")"; shift 2 ;;
    --host) HOST="${2:?--host needs a value}"; shift 2 ;;
    --remote-dir) REMOTE_DIR="${2:?--remote-dir needs a value}"; shift 2 ;;
    --key) [ $# -ge 2 ] || { echo "--key needs a value (use --key '' for default SSH config)" >&2; exit 2; }; KEY="$(expand_home "$2")"; shift 2 ;;
    --state-file) STATE_FILE="$(expand_home "${2:?--state-file needs a value}")"; shift 2 ;;
    --revocations-dir) REVOCATIONS_DIR="$(expand_home "${2:?--revocations-dir needs a value}")"; shift 2 ;;
    --include-revocations) INCLUDE_REVOCATIONS=1; shift ;;
    --interval) INTERVAL="${2:?--interval needs a value}"; shift 2 ;;
    --watch) MODE="watch"; shift ;;
    --once) MODE="once"; shift ;;
    --force) FORCE=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --ssh-bin) SSH_BIN="${2:?--ssh-bin needs a value}"; shift 2 ;;
    --scp-bin) SCP_BIN="${2:?--scp-bin needs a value}"; shift 2 ;;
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
REMOTE_DIR="${REMOTE_DIR%/}"
case "$REMOTE_DIR" in
  ''|*..*) echo "unsafe --remote-dir: $REMOTE_DIR" >&2; exit 2 ;;
esac
case "$HOST" in
  *[!A-Za-z0-9@._-]*) echo "unsafe --host: $HOST" >&2; exit 2 ;;
esac

log() { printf '%s agent-policy-sync %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*"; }
log_err() { printf '%s agent-policy-sync ERROR %s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')" "$*" >&2; }

print_key_setup() {
  cat >&2 <<'EOF'
SSH key setup (once, on this Mac):
  ssh-keygen -t ed25519 -f ~/.ssh/agent-vault-lightsail -C agent-vault-policy-sync
  ssh-copy-id -i ~/.ssh/agent-vault-lightsail.pub ubuntu@54.255.222.214
Only the .pub file goes to the server; keep the private key 0600 on this Mac.
Alternatively pass --key "" to use your default SSH config/agent explicitly.
EOF
}

# policy_info PATH -> "sha256 size items sync_allowed" (validates JSON shape)
policy_info() {
  python3 - "$1" <<'PY'
import hashlib, json, sys
path = sys.argv[1]
try:
    with open(path, "rb") as fh:
        data = fh.read()
except FileNotFoundError:
    print(f"policy file not found: {path}", file=sys.stderr); sys.exit(1)
try:
    doc = json.loads(data.decode("utf-8"))
except Exception as exc:
    print(f"policy file is not valid JSON ({exc}); refusing to sync", file=sys.stderr); sys.exit(1)
if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
    print('policy file shape invalid (expected {"items":[...]}); refusing to sync', file=sys.stderr); sys.exit(1)
items = doc["items"]
sync_allowed = sum(1 for it in items if isinstance(it, dict) and it.get("sync_allowed") is True)
print(f"{hashlib.sha256(data).hexdigest()} {len(data)} {len(items)} {sync_allowed}")
PY
}

# revocations_fp -> combined hash of sorted (name, sha256) for *.revocations.json,
# or "none" when disabled/absent. Used only to detect changes.
revocations_fp() {
  if [ "$INCLUDE_REVOCATIONS" -ne 1 ]; then
    printf 'none\n'
    return 0
  fi
  python3 - "$REVOCATIONS_DIR" <<'PY'
import hashlib, os, sys
d = sys.argv[1]
entries = []
if os.path.isdir(d):
    for name in sorted(os.listdir(d)):
        if name.endswith(".revocations.json") and os.path.isfile(os.path.join(d, name)):
            with open(os.path.join(d, name), "rb") as fh:
                entries.append(name + ":" + hashlib.sha256(fh.read()).hexdigest())
if not entries:
    print("none")
else:
    print(hashlib.sha256("\n".join(entries).encode()).hexdigest())
PY
}

revocations_files() {
  if [ -d "$REVOCATIONS_DIR" ]; then
    for f in "$REVOCATIONS_DIR"/*.revocations.json; do
      [ -e "$f" ] || continue
      printf '%s\n' "$(basename "$f")"
    done | sort
  fi
}

# fingerprint for watch polling: policy mtime_ns+size (+ revocations listing)
fingerprint() {
  python3 - "$POLICY" "$REVOCATIONS_DIR" "$INCLUDE_REVOCATIONS" <<'PY'
import os, sys
policy, rev_dir, include_rev = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    st = os.stat(policy)
    parts = [f"{st.st_mtime_ns}:{st.st_size}"]
except FileNotFoundError:
    parts = ["missing"]
if include_rev == "1" and os.path.isdir(rev_dir):
    for name in sorted(os.listdir(rev_dir)):
        if name.endswith(".revocations.json"):
            st = os.stat(os.path.join(rev_dir, name))
            parts.append(f"{name}:{st.st_mtime_ns}:{st.st_size}")
print("|".join(parts))
PY
}

state_value() { # $1=key
  if [ -f "$STATE_FILE" ]; then
    awk -F= -v k="$1" '$1==k {print substr($0, index($0,"=")+1); exit}' "$STATE_FILE"
  fi
}

SSH_OPTS=()
SCP_OPTS=()
build_ssh_opts() {
  SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
  SCP_OPTS=(-o BatchMode=yes -o ConnectTimeout=10)
  if [ -n "$KEY" ]; then
    SSH_OPTS+=(-i "$KEY" -o IdentitiesOnly=yes)
    SCP_OPTS+=(-i "$KEY" -o IdentitiesOnly=yes)
  fi
}

remote_run() { # $1=command string
  if [ "$DRY_RUN" -eq 1 ]; then
    log "dry-run: would run ssh $HOST: $1"
    return 0
  fi
  "$SSH_BIN" "${SSH_OPTS[@]}" "$HOST" "$1"
}

# sync_one_file LOCAL REMOTE_NAME (basename only; copied via 0600 temp + mv)
sync_one_file() {
  local local_path="$1" remote_name="$2"
  local tmp_name=".${remote_name}.sync-tmp.$$"
  remote_run "mkdir -p $REMOTE_DIR && chmod 700 $REMOTE_DIR"
  if [ "$DRY_RUN" -eq 1 ]; then
    log "dry-run: would scp $remote_name -> $HOST:$REMOTE_DIR/$remote_name (via $tmp_name, mode 0600)"
  else
    "$SCP_BIN" "${SCP_OPTS[@]}" "$local_path" "$HOST:$REMOTE_DIR/$tmp_name"
  fi
  remote_run "chmod 600 $REMOTE_DIR/$tmp_name && mv $REMOTE_DIR/$tmp_name $REMOTE_DIR/$remote_name && chmod 600 $REMOTE_DIR/$remote_name"
}

attempt_sync() { # $1=reason
  local reason="$1"
  local info sha size items sync_allowed
  if ! info="$(policy_info "$POLICY")"; then
    log_err "event=check_failed reason=$reason (nothing synced)"
    return 1
  fi
  # shellcheck disable=SC2086
  set -- $info
  sha="$1"; size="$2"; items="$3"; sync_allowed="$4"
  local rev_fp
  rev_fp="$(revocations_fp)"
  local prev_sha prev_rev
  prev_sha="$(state_value sha256)"
  prev_rev="$(state_value revocations_fp)"

  if [ "$DRY_RUN" -ne 1 ] && [ "$FORCE" -ne 1 ] && [ "$sha" = "$prev_sha" ] && [ "$rev_fp" = "$prev_rev" ]; then
    log "event=unchanged reason=$reason bytes=$size sha256=${sha:0:12} items=$items sync_allowed=$sync_allowed (no copy)"
    return 0
  fi

  if [ -z "$KEY" ]; then
    log "no dedicated key (--key \"\"); using default SSH config/agent"
  elif [ ! -f "$KEY" ]; then
    if [ "$DRY_RUN" -eq 1 ]; then
      log "dry-run: dedicated SSH key missing (would fail closed): $KEY"
    else
      log_err "dedicated SSH key not found: $KEY; refusing to sync (nothing copied)"
      print_key_setup
      return 2
    fi
  fi
  build_ssh_opts

  if [ "$FORCE" -eq 1 ] || [ "$sha" != "$prev_sha" ]; then
    sync_one_file "$POLICY" "policy.json" || return 1
    log "event=synced reason=$reason file=policy.json bytes=$size sha256=${sha:0:12} items=$items sync_allowed=$sync_allowed dest=$HOST:$REMOTE_DIR/policy.json mode=0600"
  fi
  if [ "$INCLUDE_REVOCATIONS" -eq 1 ] && { [ "$FORCE" -eq 1 ] || [ "$rev_fp" != "$prev_rev" ]; }; then
    local names name
    names="$(revocations_files)"
    if [ -z "$names" ]; then
      log "event=revocations_none reason=$reason dir=$REVOCATIONS_DIR"
    else
      while IFS= read -r name; do
        [ -n "$name" ] || continue
        sync_one_file "$REVOCATIONS_DIR/$name" "$name" || return 1
        log "event=synced reason=$reason file=$name dest=$HOST:$REMOTE_DIR/$name mode=0600"
      done <<EOF
$names
EOF
    fi
  fi

  if [ "$DRY_RUN" -eq 1 ]; then
    log "dry-run: state file not written"
    return 0
  fi
  mkdir -p "$(dirname "$STATE_FILE")"
  local state_tmp
  state_tmp="${STATE_FILE}.tmp.$$"
  {
    printf 'sha256=%s\n' "$sha"
    printf 'size=%s\n' "$size"
    printf 'items=%s\n' "$items"
    printf 'sync_allowed=%s\n' "$sync_allowed"
    printf 'revocations_fp=%s\n' "$rev_fp"
    printf 'at=%s\n' "$(date '+%Y-%m-%dT%H:%M:%S%z')"
  } > "$state_tmp"
  chmod 600 "$state_tmp"
  mv "$state_tmp" "$STATE_FILE"
  return 0
}

if [ "$MODE" = "once" ]; then
  attempt_sync "once"
  exit $?
fi

# Watch mode: poll mtime/size (policy + optional revocations), sync on change.
# A failed attempt keeps the old fingerprint so the next tick retries.
trap 'log "event=stopping"; exit 0' INT TERM
log "event=watch_start interval=${INTERVAL}s include_revocations=$INCLUDE_REVOCATIONS dest=$HOST:$REMOTE_DIR/policy.json"
LAST_OK_FP=""
while true; do
  FP="$(fingerprint)"
  if [ "$FP" != "$LAST_OK_FP" ]; then
    if attempt_sync "watch"; then
      LAST_OK_FP="$FP"
    else
      log_err "event=watch_retry next_in=${INTERVAL}s"
    fi
  fi
  sleep "$INTERVAL"
done
