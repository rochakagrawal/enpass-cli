#!/usr/bin/env bash
# Tests install-agent-login-bridge.sh manifest paths/content for Mac
# Chrome/Chromium/Edge without launching any browser. Stubs uname to Darwin.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
INSTALLER="$REPO_ROOT/scripts/install-agent-login-bridge.sh"
EXT_ID="fcnbojnioladklnhnmdfjpahlflbfnbg"
HOST_NAME="app.getquantumready.enpass_login_bridge"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

mkdir -p "$TMP/bin" "$TMP/stub-bin"
printf '#!/bin/sh\nexit 0\n' > "$TMP/bin/enpass-agent-bridge"
chmod +x "$TMP/bin/enpass-agent-bridge"
printf '#!/bin/sh\necho Darwin\n' > "$TMP/stub-bin/uname"
chmod +x "$TMP/stub-bin/uname"

assert_manifest() {
  # $1 = manifest path, $2 = expected bridge path
  python3 - "$1" "$2" "$HOST_NAME" "$EXT_ID" <<'PY'
import json, os, stat, sys
path, bridge, host, ext = sys.argv[1:5]
with open(path) as f:
    data = json.load(f)
assert data["name"] == host, data
assert data["path"] == bridge, data
assert data["type"] == "stdio", data
assert data["allowed_origins"] == [f"chrome-extension://{ext}/"], data
assert stat.S_IMODE(os.stat(path).st_mode) == 0o600, oct(os.stat(path).st_mode)
PY
}

run_case() {
  # $1 = browser, $2 = home subdir
  HOME="$TMP/$2" PATH="$TMP/stub-bin:$PATH" \
    bash "$INSTALLER" --browser "$1" --bridge "$TMP/bin/enpass-agent-bridge" >/dev/null
}

# Edge (Mac): only the Microsoft Edge manifest is written.
run_case edge home-edge
EDGE_MANIFEST="$TMP/home-edge/Library/Application Support/Microsoft Edge/NativeMessagingHosts/$HOST_NAME.json"
test -f "$EDGE_MANIFEST"
assert_manifest "$EDGE_MANIFEST" "$TMP/bin/enpass-agent-bridge"
test ! -e "$TMP/home-edge/Library/Application Support/Google/Chrome/NativeMessagingHosts/$HOST_NAME.json"
test ! -e "$TMP/home-edge/Library/Application Support/Chromium/NativeMessagingHosts/$HOST_NAME.json"

# Chrome (Mac): unchanged Google/Chrome path/content.
run_case chrome home-chrome
CHROME_MANIFEST="$TMP/home-chrome/Library/Application Support/Google/Chrome/NativeMessagingHosts/$HOST_NAME.json"
test -f "$CHROME_MANIFEST"
assert_manifest "$CHROME_MANIFEST" "$TMP/bin/enpass-agent-bridge"
test ! -e "$TMP/home-chrome/Library/Application Support/Microsoft Edge/NativeMessagingHosts/$HOST_NAME.json"

# Chromium (Mac): unchanged Chromium path/content.
run_case chromium home-chromium
CHROMIUM_MANIFEST="$TMP/home-chromium/Library/Application Support/Chromium/NativeMessagingHosts/$HOST_NAME.json"
test -f "$CHROMIUM_MANIFEST"
assert_manifest "$CHROMIUM_MANIFEST" "$TMP/bin/enpass-agent-bridge"

# auto (Mac): Chrome + Chromium + Edge.
run_case auto home-auto
test -f "$TMP/home-auto/Library/Application Support/Google/Chrome/NativeMessagingHosts/$HOST_NAME.json"
test -f "$TMP/home-auto/Library/Application Support/Chromium/NativeMessagingHosts/$HOST_NAME.json"
AUTO_EDGE_MANIFEST="$TMP/home-auto/Library/Application Support/Microsoft Edge/NativeMessagingHosts/$HOST_NAME.json"
test -f "$AUTO_EDGE_MANIFEST"
assert_manifest "$AUTO_EDGE_MANIFEST" "$TMP/bin/enpass-agent-bridge"

# --native-hosts-dir override still works (Lightsail Chromium profile path).
mkdir -p "$TMP/custom-profile"
HOME="$TMP/home-override" PATH="$TMP/stub-bin:$PATH" \
  bash "$INSTALLER" --browser edge --bridge "$TMP/bin/enpass-agent-bridge" \
  --native-hosts-dir "$TMP/custom-profile/NativeMessagingHosts" >/dev/null
OVERRIDE_MANIFEST="$TMP/custom-profile/NativeMessagingHosts/$HOST_NAME.json"
test -f "$OVERRIDE_MANIFEST"
assert_manifest "$OVERRIDE_MANIFEST" "$TMP/bin/enpass-agent-bridge"

# Unknown browser is rejected (no Windows/other browser is silently accepted).
if HOME="$TMP/home-bogus" PATH="$TMP/stub-bin:$PATH" \
  bash "$INSTALLER" --browser bogus --bridge "$TMP/bin/enpass-agent-bridge" >/dev/null 2>&1; then
  echo "expected --browser bogus to fail" >&2
  exit 1
fi

# Extension is unchanged Chromium MV3 usable as-is in Edge: same manifest
# keys/permissions, pinned key, and chrome.* native-messaging APIs that
# Edge supports identically (no Edge-specific code fork).
python3 - "$REPO_ROOT" "$EXT_ID" <<'PY'
import json, os, sys
root, ext = sys.argv[1], sys.argv[2]
with open(os.path.join(root, "browser-extension/enpass-agent-login/manifest.json")) as f:
    m = json.load(f)
assert m["manifest_version"] == 3, m
assert "nativeMessaging" in m["permissions"], m
assert "scripting" in m["permissions"], m
assert "tabs" in m["permissions"], m
assert m["background"]["service_worker"] == "background.js", m
assert m.get("key"), "public key must pin the extension ID"
with open(os.path.join(root, "browser-extension/enpass-agent-login/background.js")) as f:
    bg = f.read()
assert "connectNative" in bg
assert "chrome.scripting.executeScript" in bg
assert "app.getquantumready.enpass_login_bridge" in bg
PY

echo "install-agent-login-bridge tests passed"
