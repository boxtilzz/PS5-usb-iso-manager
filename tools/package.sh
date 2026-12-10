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
if [ "${DOWNLOAD_HTTP_BACKEND:-native}" = curl ]; then
  CURL_ROOT="${DOWNLOAD_HTTP_PS5_CURL_ROOT:-build-download}"
  case "$CURL_ROOT" in
    /*) ;;
    *) CURL_ROOT="$ROOT/$CURL_ROOT" ;;
  esac
  mkdir -p "$OUT/$APP/licenses"
  cp "$CURL_ROOT/deps/licenses/"*.txt "$OUT/$APP/licenses/"
fi

# Optional PS5 home-screen (XMB) tile installer: a one-time payload that
# registers /user/app/ISOM00001 via the shared single-title AppInstUtil
# logic in tools/xmb-installer/tile_install.c (the manager itself uses
# the same code for its default first-launch attempt).  The standalone
# installer embeds the just-built manager ELF as its payload.elf
# fallback - never itself - so it must be compiled after `make -B all`
# above, from the repo root (its .incbin paths are root-relative, in
# install_xmb.c and tile_assets.S).  Fail packaging loudly if the SDK
# is missing rather than silently shipping a zip without the tile.
: "${PS5_PAYLOAD_SDK:?PS5_PAYLOAD_SDK must be set (needed for the XMB installer)}"
mkdir -p "$OUT/$APP/xmb"
( cd "$ROOT" && "$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall -Wextra \
    -o "$OUT/$APP/xmb/install-xmb.elf" \
    tools/xmb-installer/install_xmb.c \
    tools/xmb-installer/tile_install.c \
    tools/xmb-installer/tile_assets.S \
    -lSceAppInstUtil -lSceIpmi )
test -s "$OUT/$APP/xmb/install-xmb.elf"
# The installer must import AppInstUtil initialisation and must carry
# the embedded manager payload (payload_size symbol), or packaging
# built the wrong thing.
"$PS5_PAYLOAD_SDK/bin/prospero-nm" "$OUT/$APP/xmb/install-xmb.elf" \
  | grep -q "U sceAppInstUtilInitialize"
"$PS5_PAYLOAD_SDK/bin/prospero-nm" "$OUT/$APP/xmb/install-xmb.elf" \
  | grep -q "payload_size"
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
