#!/usr/bin/env bash
# Tests sync-agent-policy-to-lightsail.sh + the LaunchAgent installer with
# stub ssh/scp binaries and a fake remote home. No network, no real policy,
# no browser. The stub "remote" filesystem is $FAKE_HOME.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYNC="$REPO_ROOT/scripts/sync-agent-policy-to-lightsail.sh"
INSTALLER="$REPO_ROOT/scripts/install-agent-policy-sync-launchagent.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

FAKE_HOME="$TMP/remote-home"
CALLS="$TMP/calls.log"
mkdir -p "$FAKE_HOME" "$TMP/stub-bin" "$TMP/src" "$TMP/state"
export FAKE_HOME CALLS
: > "$CALLS"

cat > "$TMP/stub-bin/ssh" <<'STUB'
#!/bin/sh
printf 'ssh %s\n' "$*" >> "$CALLS"
for last; do :; done
cd "$FAKE_HOME" || exit 1
HOME="$FAKE_HOME" exec sh -c "$last"
STUB
cat > "$TMP/stub-bin/scp" <<'STUB'
#!/bin/sh
printf 'scp %s\n' "$*" >> "$CALLS"
while [ $# -gt 2 ]; do shift; done
src="$1"
dest="$2"
rel="${dest#*:}"
mkdir -p "$FAKE_HOME/$(dirname "$rel")"
cp "$src" "$FAKE_HOME/$rel"
STUB
chmod +x "$TMP/stub-bin/ssh" "$TMP/stub-bin/scp"

KEY="$TMP/agent-vault-lightsail"
: > "$KEY"
chmod 600 "$KEY"
POLICY="$TMP/src/agent-vault-policy.json"
STATE="$TMP/state/policy-sync.state"
REMOTE_POLICY="$FAKE_HOME/.agent-vault/sync/policy.json"

write_policy() { # $1 = sync_allowed literal (true/false)
  cat > "$POLICY" <<JSON
{"version":1,"items":[{"uuid":"dummy-remote-uuid","title":"Dummy Remote","kind":"website_login","origin":"https://remote.example","allowed_origins":["https://remote.example"],"mac_only":true,"mac_allowed":true,"mac_off_allowed":$1,"sync_allowed":$1,"command_execution_allowed":false,"risk_class":"low_risk","field":"password","username_field":"username","password_field":"password","max_expiry_seconds":3153600000}]}
JSON
}

scp_count() { grep -c '^scp ' "$CALLS" || true; }
mode600() {
  python3 - "$1" <<'PY'
import os, stat, sys
assert stat.S_IMODE(os.stat(sys.argv[1]).st_mode) == 0o600, oct(os.stat(sys.argv[1]).st_mode)
PY
}

run_sync() {
  bash "$SYNC" --policy "$POLICY" --host stub@127.0.0.1 --key "$KEY" \
    --state-file "$STATE" --ssh-bin "$TMP/stub-bin/ssh" --scp-bin "$TMP/stub-bin/scp" "$@"
}

# 1. First sync copies the (ticked) policy to the fake remote, 0600, and
#    records state. Revocation files are NOT copied without the opt-in flag.
write_policy true
out="$(run_sync --once)"
echo "$out" | grep -q 'event=synced'
echo "$out" | grep -q 'file=policy.json'
test -f "$REMOTE_POLICY"
cmp "$POLICY" "$REMOTE_POLICY"
mode600 "$REMOTE_POLICY"
test -f "$STATE"
[ "$(scp_count)" -eq 1 ]
if ls "$FAKE_HOME/.agent-vault/sync/"*.revocations.json >/dev/null 2>&1; then
  echo "revocations copied without --include-revocations" >&2; exit 1
fi

# 2. Unchanged policy: no second copy.
out="$(run_sync --once)"
echo "$out" | grep -q 'event=unchanged'
[ "$(scp_count)" -eq 1 ]

# 3. Untick on the Mac syncs within the next run (remote now sync_allowed:false).
write_policy false
out="$(run_sync --once)"
echo "$out" | grep -q 'event=synced'
[ "$(scp_count)" -eq 2 ]
cmp "$POLICY" "$REMOTE_POLICY"
grep -q '"sync_allowed":false' "$REMOTE_POLICY"

# 4. Invalid JSON fails closed: nonzero exit, nothing copied, remote intact.
printf '{"items":[' > "$POLICY"
set +e
out="$(run_sync --once 2>&1)"
rc=$?
set -e
[ "$rc" -ne 0 ]
echo "$out" | grep -q 'refusing to sync'
[ "$(scp_count)" -eq 2 ]
grep -q '"sync_allowed":false' "$REMOTE_POLICY"

# 5. --dry-run reports the plan but copies nothing and writes no state change.
write_policy true
before_state="$(cat "$STATE")"
out="$(run_sync --once --dry-run)"
echo "$out" | grep -q 'dry-run'
[ "$(scp_count)" -eq 2 ]
[ "$(cat "$STATE")" = "$before_state" ]
grep -q '"sync_allowed":false' "$REMOTE_POLICY"

# 6. Missing dedicated SSH key fails closed with setup instructions.
set +e
out="$(bash "$SYNC" --policy "$POLICY" --host stub@127.0.0.1 --key "$TMP/missing-key" \
  --state-file "$STATE" --ssh-bin "$TMP/stub-bin/ssh" --scp-bin "$TMP/stub-bin/scp" --once 2>&1)"
rc=$?
set -e
[ "$rc" -ne 0 ]
echo "$out" | grep -q 'ssh-keygen'
[ "$(scp_count)" -eq 2 ]

# 7. --include-revocations copies revocation files (0600) but never bundles.
REV_DIR="$TMP/src/mac-sync-export"
mkdir -p "$REV_DIR"
printf '{"version":1,"revision":2,"revoked":[{"item_uuid":"dummy-remote-uuid"}]}\n' > "$REV_DIR/dummy-bundle.revocations.json"
printf 'dummy-bundle-bytes-not-a-real-secret\n' > "$REV_DIR/dummy-bundle.avb"
out="$(run_sync --once --include-revocations --revocations-dir "$REV_DIR")"
echo "$out" | grep -q 'file=dummy-bundle.revocations.json'
test -f "$FAKE_HOME/.agent-vault/sync/dummy-bundle.revocations.json"
mode600 "$FAKE_HOME/.agent-vault/sync/dummy-bundle.revocations.json"
test ! -e "$FAKE_HOME/.agent-vault/sync/dummy-bundle.avb"
cmp "$POLICY" "$REMOTE_POLICY"

# 8. Watch mode: a change is picked up by polling (1s interval in the test)
#    without restarting the process.
write_policy false
WATCH_LOG="$TMP/watch.log"
run_sync --watch --interval 1 > "$WATCH_LOG" 2>&1 &
WATCH_PID=$!
cleanup_watch() { kill "$WATCH_PID" 2>/dev/null || true; }
trap 'cleanup_watch; rm -rf "$TMP"' EXIT
found=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  if grep -q '"sync_allowed":false' "$REMOTE_POLICY" 2>/dev/null && [ "$(wc -l < "$CALLS" | tr -d ' ')" -gt 0 ]; then
    # remote already false from step 3/7; wait for a fresh synced event instead
    if grep -q 'event=synced' "$WATCH_LOG" 2>/dev/null; then found=1; break; fi
  fi
done
[ "$found" -eq 1 ]
grep -q 'event=watch_start' "$WATCH_LOG"
# Now flip back to ticked and wait for the watcher to copy it.
write_policy true
found=0
for _ in 1 2 3 4 5 6 7 8 9 10; do
  sleep 1
  if grep -q '"sync_allowed":true' "$REMOTE_POLICY" 2>/dev/null; then found=1; break; fi
done
cleanup_watch
wait "$WATCH_PID" 2>/dev/null || true
trap 'rm -rf "$TMP"' EXIT
[ "$found" -eq 1 ]

# 9. Installer --dry-run prints a plist with the watcher args and writes
#    nothing; a real install attempt off macOS fails closed.
INSTALL_HOME="$TMP/home-install"
out="$(HOME="$INSTALL_HOME" bash "$INSTALLER" --dry-run --interval 45)"
echo "$out" | grep -q 'app.getquantumready.enpass-agent-policy-sync'
echo "$out" | grep -q '<string>--watch</string>'
echo "$out" | grep -q '<string>45</string>'
echo "$out" | grep -q 'sync-agent-policy-to-lightsail.sh'
test ! -e "$INSTALL_HOME/Library/LaunchAgents/app.getquantumready.enpass-agent-policy-sync.plist"

set +e
out="$(HOME="$INSTALL_HOME" bash "$INSTALLER" 2>&1)"
rc=$?
set -e
if [ "$(uname -s)" != "Darwin" ]; then
  [ "$rc" -ne 0 ]
  echo "$out" | grep -q 'macOS only'
fi

# 10. Regression: ~/ paths expand against $HOME (no literal ~/ segment).
TILDE_HOME="$TMP/home-tilde"
mkdir -p "$TILDE_HOME"
write_policy true
cp "$POLICY" "$TILDE_HOME/agent-vault-policy.json"
out="$(HOME="$TILDE_HOME" bash "$SYNC" --policy '~/agent-vault-policy.json' --host stub@127.0.0.1 \
  --key "$KEY" --state-file "$TMP/state/tilde.state" \
  --ssh-bin "$TMP/stub-bin/ssh" --scp-bin "$TMP/stub-bin/scp" --once --dry-run)"
echo "$out" | grep -q 'event=synced\|would scp'
case "$out" in
  *'~/agent-vault-policy'*) echo "tilde path not expanded: $out" >&2; exit 1 ;;
esac
out="$(HOME="$TILDE_HOME" bash "$INSTALLER" --dry-run)"
echo "$out" | grep -q "<string>$TILDE_HOME/.agent-vault-policy.json</string>"

echo "sync-agent-policy-to-lightsail tests passed"
