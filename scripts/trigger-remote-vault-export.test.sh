#!/usr/bin/env bash
# Tests trigger-remote-vault-export.sh + verify-remote-vault-arrival.sh with
# stub ssh/open binaries and dummy manifests. No network, no Mac, no secret,
# no browser.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TRIGGER="$REPO_ROOT/scripts/trigger-remote-vault-export.sh"
VERIFY="$REPO_ROOT/scripts/verify-remote-vault-arrival.sh"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/stub-bin"
CALLS="$TMP/calls.log"
: > "$CALLS"
export CALLS ENPASS_RAYCAST_APP="$TMP/Raycast.app"
mkdir -p "$ENPASS_RAYCAST_APP"

cat > "$TMP/stub-bin/ssh" <<'STUB'
#!/bin/sh
printf 'ssh %s\n' "$*" >> "$CALLS"
exit "${STUB_SSH_EXIT:-0}"
STUB
cat > "$TMP/stub-bin/open" <<'STUB'
#!/bin/sh
printf 'open %s\n' "$*" >> "$CALLS"
exit "${STUB_OPEN_EXIT:-0}"
STUB
chmod +x "$TMP/stub-bin/ssh" "$TMP/stub-bin/open"
export PATH="$TMP/stub-bin:$PATH"

EXPECTED_AUTO="raycast://extensions/rochakagrawal/enpass-secrets/agent-export?context=%7B%22action%22%3A%22export-opted-in%22%7D"
EXPECTED_OPEN="raycast://extensions/rochakagrawal/enpass-secrets/agent-export"
TARGET="rochak@dummy-mac.tailnet.ts.net"

# 1. Deeplink printing is exact (context only with auto-export).
[ "$(bash "$TRIGGER" --print-deeplink)" = "$EXPECTED_AUTO" ]
[ "$(bash "$TRIGGER" --print-deeplink --open-only)" = "$EXPECTED_OPEN" ]

# 2. Dry-run prints the exact ssh command and calls nothing.
: > "$CALLS"
out="$(bash "$TRIGGER" --dry-run --ssh "$TARGET")"
printf '%s\n' "$out" | grep -q "dry-run deeplink: $EXPECTED_AUTO"
printf '%s\n' "$out" | grep -q "dry-run command: ssh .* $TARGET open"
[ ! -s "$CALLS" ]

# 3. Remote trigger sends one ssh call whose last arg opens the exact deeplink.
out="$(bash "$TRIGGER" --ssh "$TARGET")"
printf '%s\n' "$out" | grep -q "Nothing was approved automatically"
[ "$(grep -c '^ssh ' "$CALLS")" -eq 1 ]
grep -q "open '$EXPECTED_AUTO'" "$CALLS"

# 4. Open-only remote sends the bare deeplink (no auto-export context).
: > "$CALLS"
bash "$TRIGGER" --ssh "$TARGET" --open-only >/dev/null
grep -q "open '$EXPECTED_OPEN'" "$CALLS"
if grep -q 'context=' "$CALLS"; then echo "open-only leaked context" >&2; exit 1; fi

# 5. Identity flag is passed through as separate argv entries.
: > "$CALLS"
bash "$TRIGGER" --ssh mac-alias --identity "$TMP/dummy-key" >/dev/null
grep -q -- "-i $TMP/dummy-key" "$CALLS"
grep -q "mac-alias" "$CALLS"

# 6. SSH failure: nonzero exit + plain guidance, nothing claimed opened.
: > "$CALLS"
set +e
out="$(STUB_SSH_EXIT=255 bash "$TRIGGER" --ssh "$TARGET" 2>&1)"
status=$?
set -e
[ "$status" -ne 0 ]
printf '%s\n' "$out" | grep -qi "Remote Login"
printf '%s\n' "$out" | grep -qi "Nothing was opened or approved"

# 7. Missing/invalid target fails closed before any ssh call.
: > "$CALLS"
set +e
bash "$TRIGGER" >/dev/null 2>&1
[ $? -ne 0 ]
bash "$TRIGGER" --ssh 'bad;rm -rf' >/dev/null 2>&1
[ $? -ne 0 ]
bash "$TRIGGER" --ssh '--upload-pack=x' >/dev/null 2>&1
[ $? -ne 0 ]
set -e
[ ! -s "$CALLS" ]

# 8. Local Mac mode opens the deeplink directly; dry-run local opens nothing.
: > "$CALLS"
bash "$TRIGGER" --local >/dev/null
grep -q "^open $EXPECTED_AUTO\$" "$CALLS"
: > "$CALLS"
bash "$TRIGGER" --local --dry-run >/dev/null
[ ! -s "$CALLS" ]

# 9. Verify script reports dummy .avb + .cms arrival from metadata only.
SYNC_DIR="$TMP/.agent-vault/sync"
mkdir -p "$SYNC_DIR"
cat > "$SYNC_DIR/website-login-abc123.manifest.json" <<'JSON'
{"version":1,"bundle_id":"website-login-abc123","items":[{"uuid":"u-login","title":"Dummy Login","field":"username","env":"","allowed_commands":[],"timeout_seconds":0},{"uuid":"u-login","title":"Dummy Login","field":"password","env":"","allowed_commands":[],"timeout_seconds":0}]}
JSON
touch "$SYNC_DIR/website-login-abc123.avb"
cat > "$SYNC_DIR/policy.json" <<'JSON'
{"version":1,"items":[{"uuid":"u-login","title":"Dummy Login","kind":"website_login","origin":"https://dummy.example","sync_allowed":true,"mac_off_allowed":true}]}
JSON
cat > "$TMP/exported.json" <<'JSON'
{"version":1,"exports":[{"slug":"dummy-token-token","file":"dummy-token-token.cms","item_uuid":"u-key","item":"Dummy Token","field":"token","env":"DUMMY_TOKEN","exported_at":"2027-01-02T00:00:00Z","cert_fingerprint":"SHA256:dummy"}]}
JSON
out="$(bash "$VERIFY" "$SYNC_DIR" "$TMP/exported.json")"
printf '%s\n' "$out" | grep -q "avb: title='Dummy Login' kind=website_login"
printf '%s\n' "$out" | grep -q "present=true"
printf '%s\n' "$out" | grep -q "cms: title='Dummy Token' kind=api_key"
printf '%s\n' "$out" | grep -q "ARRIVED"

# 10. Verify script fails plain when nothing arrived.
set +e
out="$(bash "$VERIFY" "$TMP/empty-sync" "$TMP/no-exported.json" 2>&1)"
status=$?
set -e
[ "$status" -eq 1 ]
printf '%s\n' "$out" | grep -q "NOT ARRIVED"

echo "trigger-remote-vault-export tests passed"
