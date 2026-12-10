#!/usr/bin/env bash
# Package a distributable zip: payload + websrv homebrew layout + docs
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/dist"

# Recompile against the current headers as well as the current sources.
make -C "$ROOT" -B all
mkdir -p "$OUT/PS5Etcher/sce_sys"
cp "$ROOT/ps5_etcher.elf"        "$OUT/PS5Etcher/eboot.elf"
cp "$ROOT/homebrew.js"           "$OUT/PS5Etcher/homebrew.js"
cp "$ROOT/sce_sys/icon0.png"     "$OUT/PS5Etcher/sce_sys/icon0.png"
cp "$ROOT/README.md"             "$OUT/PS5Etcher/README.md"
cp "$ROOT/LICENSE"               "$OUT/PS5Etcher/LICENSE" 2>/dev/null || true

stage="$(mktemp -d "$OUT/.package-XXXXXX")"
trap 'rm -f "$stage/PS5Etcher.zip"; rmdir "$stage"' EXIT
( cd "$OUT" && zip -qr "$stage/PS5Etcher.zip" PS5Etcher )
unzip -p "$stage/PS5Etcher.zip" PS5Etcher/eboot.elf | cmp - "$ROOT/ps5_etcher.elf"
mv "$stage/PS5Etcher.zip" "$OUT/PS5Etcher.zip"
echo "packaged: $OUT/PS5Etcher.zip"
unzip -l "$OUT/PS5Etcher.zip"
