#!/usr/bin/env bash
# Runs the real Chromium extension + native-host + gated dummy bundle +
# dummy-phone-approval fill proof on Lightsail. Dummy values only; no real
# secret is read or printed. Requires Xvfb/xvfb-run and a Chromium binary with
# MV3 extension support (set CHROMIUM_BIN if not auto-detected).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${TMPDIR:-/tmp}/enpass-agent-e2e"
mkdir -p "$WORK"
GO_BIN="${GO_BIN:-$(command -v go || true)}"
if [ -z "$GO_BIN" ]; then
  if [ -x /tmp/opencode/go/bin/go ]; then GO_BIN=/tmp/opencode/go/bin/go; else echo "go not found" >&2; exit 1; fi
fi
CHROMIUM_BIN="${CHROMIUM_BIN:-}"
if [ -z "$CHROMIUM_BIN" ]; then
  for c in \
    "$HOME/.cache/ms-playwright/chromium-1259/chrome-linux64/chrome" \
    "$(command -v chromium || true)" "$(command -v chromium-browser || true)" \
    "$(command -v google-chrome || true)"; do
    if [ -n "$c" ] && [ -x "$c" ]; then CHROMIUM_BIN="$c"; break; fi
  done
fi
if [ -z "$CHROMIUM_BIN" ]; then echo "Chromium binary not found; set CHROMIUM_BIN" >&2; exit 1; fi
BRIDGE_BIN="$WORK/enpass-agent-bridge"
"$GO_BIN" build -o "$BRIDGE_BIN" "$REPO_ROOT/cmd/enpass-agent-bridge"
echo "using chromium: $CHROMIUM_BIN"
echo "running real Chromium dummy E2E (dummy values only; no secrets logged)"
cd "$REPO_ROOT"
CHROMIUM_BIN="$CHROMIUM_BIN" BRIDGE_BIN="$BRIDGE_BIN" GO_BIN="$GO_BIN" \
  xvfb-run -a env ENPASS_AGENT_CHROMIUM_E2E=1 \
  ENPASS_E2E_CHROMIUM="$CHROMIUM_BIN" ENPASS_E2E_BRIDGE_BIN="$BRIDGE_BIN" \
  "$GO_BIN" test ./pkg/agentvault/offline -run TestChromiumExtensionFillE2E -v -count=1
