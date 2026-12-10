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
cp "$ROOT/ps5_iso_manager.elf"   "$OUT/$APP/eboot.elf"
cp "$ROOT/homebrew.js"           "$OUT/$APP/homebrew.js"
cp "$ROOT/sce_sys/icon0.png"     "$OUT/$APP/sce_sys/icon0.png"
cp "$ROOT/README.md"             "$OUT/$APP/README.md"
cp "$ROOT/LICENSE"               "$OUT/$APP/LICENSE" 2>/dev/null || true

# Optional PS5 home-screen (XMB) tile installer: a one-time payload that
# registers /user/app/ISOM00001 via AppInstUtil (ftpsrv pattern).  It
# embeds the just-built manager ELF as its payload.elf fallback, so it
# must be compiled after `make -B all` above, from the repo root
# (its .incbin paths are root-relative).  Fail packaging loudly if the
# SDK is missing rather than silently shipping a zip without the tile.
: "${PS5_PAYLOAD_SDK:?PS5_PAYLOAD_SDK must be set (needed for the XMB installer)}"
mkdir -p "$OUT/$APP/xmb"
( cd "$ROOT" && "$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall -Wextra \
    -o "$OUT/$APP/xmb/install-xmb.elf" tools/xmb-installer/install_xmb.c \
    -lSceAppInstUtil )
cp "$ROOT/tools/xmb-installer/param.json"  "$OUT/$APP/xmb/param.json"
cp "$ROOT/tools/xmb-installer/websrv.html" "$OUT/$APP/xmb/websrv.html"

stage="$(mktemp -d "$OUT/.package-XXXXXX")"
trap 'rm -f "$stage/PS5ISOManager.zip"; rmdir "$stage"' EXIT
( cd "$OUT" && zip -qr "$stage/PS5ISOManager.zip" "$APP" )
unzip -p "$stage/PS5ISOManager.zip" "$APP/eboot.elf" | cmp - "$ROOT/ps5_iso_manager.elf"
unzip -p "$stage/PS5ISOManager.zip" "$APP/xmb/install-xmb.elf" | cmp - "$OUT/$APP/xmb/install-xmb.elf"
mv "$stage/PS5ISOManager.zip" "$OUT/PS5ISOManager.zip"
echo "packaged: $OUT/PS5ISOManager.zip"
unzip -l "$OUT/PS5ISOManager.zip"
