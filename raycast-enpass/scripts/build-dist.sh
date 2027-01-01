#!/bin/zsh
# Build an importable copy of the extension.
#
# Raycast's "Import Extension" command takes a folder that already contains
# package.json, the bundled *.js at its root, and assets/ — exactly what
# `ray build -e dist` produces, plus the icon. After running this, run
# "Import Extension" in Raycast and pick the output folder.
set -euo pipefail

cd "$(dirname "$0")/.."
OUT="${1:-$HOME/dev/raycast-enpass-dist}"

rm -rf "$OUT"
npx ray build -e dist -o "$OUT" -I
mkdir -p "$OUT/assets"
cp icon.png "$OUT/assets/icon.png"

echo "Importable copy ready: $OUT"

# Verification guard (v0.2.32 lesson): a stale dist silently loses the
# Remote Vault actions. Fail loudly unless the freshly built bundles
# provably contain them and the manifest commands are complete.
for f in search.js edit.js create.js; do
  if ! grep -q "Remote Vault" "$OUT/$f"; then
    echo "ERROR: $f in $OUT has no Remote Vault actions - stale or partial build, refusing to pass." >&2
    exit 1
  fi
done
for cmd in search create edit agent-export; do
  if ! grep -q "\"name\": \"$cmd\"" "$OUT/package.json"; then
    echo "ERROR: command $cmd missing from $OUT/package.json" >&2
    exit 1
  fi
done
echo "Verified: Remote Vault actions present in search.js/edit.js/create.js; commands complete."

echo "Raycast → Import Extension → choose that folder."
