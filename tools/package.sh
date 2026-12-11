#!/usr/bin/env bash
# Package a distributable zip: payload + websrv homebrew layout + docs
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
OUT="$ROOT/dist"

# Recompile against the current headers as well as the current sources.
make -C "$ROOT" -B all
APP=PS5ISOManager
mkdir -p "$OUT/$APP/sce_sys"
rm -rf "$OUT/$APP/xmb"  # no standalone tile installer anymore (in-manager)
cp "$ROOT/ps5_iso_manager.elf"   "$OUT/$APP/eboot.elf"
cp "$ROOT/homebrew.js"           "$OUT/$APP/homebrew.js"
cp "$ROOT/sce_sys/icon0.png"     "$OUT/$APP/sce_sys/icon0.png"
cp "$ROOT/README.md"             "$OUT/$APP/README.md"
cp "$ROOT/LICENSE"               "$OUT/$APP/LICENSE" 2>/dev/null || true
if [ "${DOWNLOAD_HTTP_BACKEND:-native}" = curl ]; then
  CURL_ROOT="${DOWNLOAD_HTTP_PS5_CURL_ROOT:-build-download}"
  case "$CURL_ROOT" in
    /*) ;;
    *) CURL_ROOT="$ROOT/$CURL_ROOT" ;;
  esac
  mkdir -p "$OUT/$APP/licenses"
  cp "$CURL_ROOT/deps/licenses/"*.txt "$OUT/$APP/licenses/"
fi

# No standalone tile installer ELF: tile registration is built into
# the manager itself (tools/xmb-installer/tile_install.c is linked
# into ps5_iso_manager.elf and runs on first launch), so executing
# the main ELF alone performs the whole setup.
stage="$(mktemp -d "$OUT/.package-XXXXXX")"
trap 'rm -f "$stage/PS5ISOManager.zip"; rmdir "$stage"' EXIT
( cd "$OUT" && zip -qr "$stage/PS5ISOManager.zip" "$APP" )
unzip -p "$stage/PS5ISOManager.zip" "$APP/eboot.elf" | cmp - "$ROOT/ps5_iso_manager.elf"
mv "$stage/PS5ISOManager.zip" "$OUT/PS5ISOManager.zip"
echo "packaged: $OUT/PS5ISOManager.zip"
unzip -l "$OUT/PS5ISOManager.zip"
