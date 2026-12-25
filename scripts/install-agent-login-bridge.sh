#!/usr/bin/env bash
# Installs the native-messaging host manifest for the pinned Enpass Agent Login
# Bridge extension ID on macOS Chrome/Chromium or Linux Chrome/Chromium.
# It does not install the extension itself (load unpacked via chrome://extensions)
# and does not read or write any vault secret.
set -euo pipefail

EXTENSION_ID="fcnbojnioladklnhnmdfjpahlflbfnbg"
HOST_NAME="app.getquantumready.enpass_login_bridge"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BRIDGE_PATH="$REPO_ROOT/bin/enpass-agent-bridge"
BROWSER="auto"
NATIVE_HOSTS_DIR_OVERRIDE=""

usage() {
  cat <<'USAGE'
Usage: scripts/install-agent-login-bridge.sh [--browser auto|chrome|chromium] [--bridge /abs/path] [--native-hosts-dir DIR]
Writes the native messaging host manifest pinned to extension ID:
  fcnbojnioladklnhnmdfjpahlflbfnbg
USAGE
}

while [ $# -gt 0 ]; do
  case "$1" in
    --browser) BROWSER="${2:?}"; shift 2 ;;
    --bridge) BRIDGE_PATH="${2:?}"; shift 2 ;;
    --native-hosts-dir) NATIVE_HOSTS_DIR_OVERRIDE="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$BROWSER" in auto|chrome|chromium) ;; *) echo "--browser must be auto, chrome or chromium" >&2; exit 2 ;; esac
case "$BRIDGE_PATH" in /*) ;; *) BRIDGE_PATH="$(cd "$(dirname "$BRIDGE_PATH")" && pwd)/$(basename "$BRIDGE_PATH")" ;; esac
if [ ! -x "$BRIDGE_PATH" ]; then
  echo "warning: bridge binary is not executable or does not exist yet: $BRIDGE_PATH" >&2
  echo "build it first: go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge" >&2
fi

OS="$(uname -s)"
candidates=()
if [ -n "$NATIVE_HOSTS_DIR_OVERRIDE" ]; then
  candidates+=("$NATIVE_HOSTS_DIR_OVERRIDE")
elif [ "$OS" = "Darwin" ]; then
  if [ "$BROWSER" = "auto" ] || [ "$BROWSER" = "chrome" ]; then
    candidates+=("$HOME/Library/Application Support/Google/Chrome/NativeMessagingHosts")
  fi
  if [ "$BROWSER" = "auto" ] || [ "$BROWSER" = "chromium" ]; then
    candidates+=("$HOME/Library/Application Support/Chromium/NativeMessagingHosts")
  fi
elif [ "$OS" = "Linux" ]; then
  cfg="${XDG_CONFIG_HOME:-$HOME/.config}"
  if [ "$BROWSER" = "auto" ] || [ "$BROWSER" = "chrome" ]; then
    candidates+=("$cfg/google-chrome/NativeMessagingHosts")
  fi
  if [ "$BROWSER" = "auto" ] || [ "$BROWSER" = "chromium" ]; then
    candidates+=("$cfg/chromium/NativeMessagingHosts")
  fi
else
  echo "unsupported OS: $OS (use macOS or Linux, or --native-hosts-dir for a custom Chromium profile)" >&2
  exit 1
fi

mkdir -p "$HOME/.agent-vault"
chmod 700 "$HOME/.agent-vault" 2>/dev/null || true

for dir in "${candidates[@]}"; do
  mkdir -p "$dir"
  target="$dir/$HOST_NAME.json"
  tmp="${target}.tmp.$$"
  cat > "$tmp" <<JSON
{
  "name": "$HOST_NAME",
  "description": "Enpass Agent Login Bridge native host (metadata-only fill requests after broker approval)",
  "path": "$BRIDGE_PATH",
  "type": "stdio",
  "allowed_origins": [
    "chrome-extension://$EXTENSION_ID/"
  ]
}
JSON
  chmod 600 "$tmp"
  mv "$tmp" "$target"
  echo "installed native host manifest: $target"
done

cat <<NEXT
Installed for extension ID: $EXTENSION_ID
Next steps:
  1. Build/sign the bridge: go build -o bin/enpass-agent-bridge ./cmd/enpass-agent-bridge
  2. Load unpacked extension in Chrome/Chromium: browser-extension/enpass-agent-login
  3. Start broker with: -login-bridge-socket "\$HOME/.agent-vault/login-bridge.sock"
  4. Open an approved site tab, then request website login; the socket appears
     once the browser launches the native host.
NEXT
