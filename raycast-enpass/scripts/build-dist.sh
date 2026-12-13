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
echo "Raycast → Import Extension → choose that folder."
