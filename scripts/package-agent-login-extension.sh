#!/usr/bin/env bash
# Builds a deterministic zip of the pinned Enpass Agent Login Bridge extension
# for cloud/browser distribution (Chrome/Chromium MV3 load-unpacked or CRX
# packaging by the parent browser platform). Contains no secrets.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXT_DIR="$REPO_ROOT/browser-extension/enpass-agent-login"
EXT_ID="fcnbojnioladklnhnmdfjpahlflbfnbg"
OUT="${1:-$REPO_ROOT/browser-extension/enpass-agent-login-$EXT_ID.zip}"
rm -f "$OUT"
python3 - "$EXT_DIR" "$OUT" <<'PY'
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
files = ["manifest.json", "background.js", "fill.js"]
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
    for name in files:
        path = os.path.join(src, name)
        info = zipfile.ZipInfo(name, date_time=(2026, 12, 26, 0, 0, 0))
        info.external_attr = 0o644 << 16
        info.compress_type = zipfile.ZIP_DEFLATED
        with open(path, "rb") as f:
            z.writestr(info, f.read())
print(out)
PY
sha256sum "$OUT"
