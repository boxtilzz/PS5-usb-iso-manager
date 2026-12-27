#!/usr/bin/env bash
# Static regression guard for PS5-only startup paths (no hardware needed).
#
# WHY: these failures only show on console — missing libSceIpmi beside
# AppInstUtil prevents payload load, an unbounded sceAppInstUtilInitialize
# blocks tile registration forever, family-allowlist drift makes every app
# refuse the InstallAll fallback, and the browser launch needs the 2-arg
# PS5 ABI plus explicit ShellUIUtil module load.
# HOW TO FIX: restore the named literal/call in the named source file
# (see zftpd-work/src/app/main.c, ps5_tile.c and scaffold platform_ps5.c).
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
cd "$ROOT"
FAIL=0
need() { # label file literal
  if grep -qF -- "$3" "$2" 2>/dev/null; then
    echo "PASS: $1"
  else
    echo "FAIL: $1 — missing '$3' in $2. WHY: PS5 startup regression; HOW: restore '$3' (see comment header)."
    FAIL=1
  fi
}

need "AppInstUtil dependency linked" Makefile '-lSceAppInstUtil -lSceIpmi'
need "bounded initialize timeout" tools/xmb-installer/tile_install.c 'TILE_INIT_TIMEOUT_MS'
need "bounded initialize worker" tools/xmb-installer/tile_install.c 'tile_init_worker'
need "family includes zftpd" tools/xmb-installer/tile_install.c 'ZFTP00001'
need "family includes LinkOpener" tools/xmb-installer/tile_install.c 'LINK5805F'
need "tile resolves AppInstUtil names via dlsym fallback" tools/xmb-installer/tile_install.c 'dlsym('
need "InstallAll scan skips non-dirs" tools/xmb-installer/tile_install.c '!S_ISDIR(est.st_mode)'
need "browser fallback passes reserved arg" src/platform_ps5.c 'sceSystemServiceLaunchWebBrowser(url, NULL)'
need "ShellUIUtil module path" src/platform_ps5.c '/system_ex/common_ex/lib/libSceShellUIUtil.sprx'
need "ShellUIUtil loaded via kernel module API" src/platform_ps5.c 'sceKernelLoadStartModule'

[ "$FAIL" = 0 ] && echo "PS5-STARTUP-SOURCES: PASS" || echo "PS5-STARTUP-SOURCES: FAIL"
exit "$FAIL"
