/* PS5 USB ISO Manager - home-screen (XMB) tile registration, shared logic
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Single-title registration following the documented ps5-payload-sdk
 * install_app sample and ps5-payload-dev websrv/ftpsrv installers:
 * write sce_sys/param.json + sce_sys/icon0.png (plus the websrv launch
 * page, and optionally an embedded payload.elf) under /user/app/<id>,
 * initialise libSceAppInstUtil and register exactly that one title
 * directory with sceAppInstUtilAppInstallTitleDir(id, "/user/app/", 0).
 *
 * Deliberate deviations from the upstream installers, required here:
 *  - no sceAppInstUtilAppUnInstall and no AppInstallAll fallback
 *    (ftpsrv uninstalls first; both fall back to registering every
 *    title dir): an existing title is never unregistered, replaced or
 *    overridden.  Files already on disk are compared byte-for-byte
 *    with the tile assets and a mismatch aborts instead of overwriting.
 *  - no kernel_set_ucred_authid/caps or other credential change: the
 *    call runs with whatever credentials the launching loader gave
 *    this process, and a denial is reported with its exact SCE error.
 *  - idempotent and resumable: if registration already happened this
 *    is a no-op; if a previous attempt wrote some (identical) tile
 *    files but did not register, those are kept and registration is
 *    retried.  (The old installer created the directory/files with
 *    mkdir/O_EXCL and therefore failed forever after one partial run.)
 *
 * This header is compiled into both the manager (src/platform_ps5.c
 * wrapper, payload = NULL: the caller must first have verified the
 * canonical installed eboot exists, because a tile that only points
 * at argv[0] - which loaders may not back by a real file - would be
 * dead after Quit) and the standalone install-xmb.elf
 * (tools/package.sh, payload = the manager ELF embedded at package
 * build time in install_xmb.c, never the installer embedding itself).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define XMB_TILE_TITLE_ID   "ISOM00001"
#define XMB_TILE_APP_DIR    "/user/app/" XMB_TILE_TITLE_ID
#define XMB_TILE_APPMETA_DIR "/user/appmeta/" XMB_TILE_TITLE_ID

/* Embedded tile assets, defined by tile_assets.S (linked into both
 * binaries above).  Paths in that file are repository-root relative,
 * like the installer's previous INCASSET paths. */
extern const uint8_t xmb_param_json[];
extern const size_t  xmb_param_json_size;
extern const uint8_t xmb_icon0_png[];
extern const size_t  xmb_icon0_png_size;
extern const uint8_t xmb_websrv_html[];
extern const size_t  xmb_websrv_html_size;
/* Exact v0.2.2 launcher-page bytes (websrv-legacy-v0.2.2.html),
 * embedded only to recognise a v0.2.2-written tile page for the
 * gated upgrade in tile_install.c; never written as-is. */
extern const uint8_t xmb_websrv_html_v0_2_2[];
extern const size_t  xmb_websrv_html_v0_2_2_size;

typedef struct {
  const uint8_t *data;
  size_t         size;
} xmb_tile_blob_t;

#define XMB_TILE_INSTALLED 0 /* registered by this call (verified) */
#define XMB_TILE_ALREADY   1 /* already registered; nothing changed */
#define XMB_TILE_PENDING   2 /* registration call succeeded but appmeta
                                is not visible yet: submitted, NOT
                                verified installed (see below) */

/* Attempt the single-title registration described above.
 *
 * payload_or_null:
 *   NULL      - no payload.elf is written; the tile page launches the
 *               canonical installed eboot only (manager first launch;
 *               the caller checks that file beforehand).
 *   non-NULL  - write payload_or_null as payload.elf next to the tile
 *               page as a fallback launch copy (standalone installer;
 *               the page still prefers the canonical eboot).
 *               The blob must be a non-empty ELF image (magic checked).
 *
 * Returns XMB_TILE_INSTALLED/XMB_TILE_ALREADY/XMB_TILE_PENDING, or
 * -1 on failure with err[0..errlen) holding the exact reason
 * (failing call, path, errno, or SCE error code).  No existing title
 * is unregistered or replaced and no file whose content differs from
 * the tile asset is overwritten, with one narrow exception: a
 * websrv.html byte-identical to the known v0.2.2 launcher page may
 * be upgraded to the current page, and only after the existing
 * param.json and icon0.png have both been verified byte-identical
 * to the current tile assets (a v0.2.2 attempt that never registered
 * must be resumable, while unknown files are never touched).
 *
 * XMB_TILE_PENDING: AppInstUtil returned success but
 * /user/appmeta/<id>/param.json was not visible within the bounded
 * verification poll (registration may complete asynchronously).
 * Callers must not report this as installed; the next launch's
 * already-registered check verifies it, and if it never appears the
 * identical tile files make re-registration a clean retry. */
int xmb_tile_install(const xmb_tile_blob_t *payload_or_null, char *err,
                     size_t errlen);
