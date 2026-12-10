/* PS5 Etcher - self-update (download, verify and install a new payload)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Hard limits and the fixed install location.  There is deliberately no
 * API anywhere in this module that accepts a URL or a destination path:
 * the only release that can ever be fetched is the official GitHub
 * release asset below, and the only file it can replace is the fixed
 * homebrew eboot path. */
#define UPDATE_MAX_BYTES    (16ull * 1024 * 1024)
#define UPDATE_INSTALL_DIR  "/data/homebrew/PS5ISOManager"
#define UPDATE_INSTALL_PATH "/data/homebrew/PS5ISOManager/eboot.elf"
#define UPDATE_RELEASE_REPO "boxtilzz/PS5-usb-iso-manager"
#define UPDATE_ASSET_NAME   "ps5_iso_manager.elf"

typedef struct {
  const char *state; /* "idle", "installing", "checking", "done" or "error" */
  int         busy;
  char        version[24]; /* canonical X.Y.Z (no leading "v") of the
                              pending/last update, "" before any attempt */
  char        error[256];
  uint64_t    bytes; /* bytes downloaded so far (file size once checking) */
  uint64_t    total; /* announced Content-Length, 0 when unknown */
} update_status_t;

/* Queue a payload update in the background.
 *
 * version is a semantic X.Y.Z version, optionally prefixed with "v";
 * the fetched tag is always the canonical "vX.Y.Z".  It must be strictly
 * newer than the running ETCHER_VERSION.  sha must be the exact 64-hex
 * SHA-256 published in that release's notes; it is normalized to lower
 * case and the downloaded payload must hash to it before anything is
 * installed.
 *
 * Returns 0 when accepted, -2 when an update is already running and -1
 * for invalid input (including a same/older version, a malformed
 * version, or a missing/malformed SHA-256).  On failure, when err is
 * non-NULL and errlen is non-zero, err holds a human-readable reason;
 * a rejected start does not disturb the previous status. */
int update_start(const char *version, const char *sha, char *err,
                 size_t errlen);

/* Copy a snapshot of the update state.  A NULL pointer is ignored. */
void update_status(update_status_t *status);

/* Cancel any running update and wait for its worker to finish and clean
 * up its temporary file.  Safe to call when idle and more than once. */
void update_shutdown(void);

/* 1 only after this process has verified (size cap, ELF shape and
 * SHA-256) and atomically installed a new eboot.elf, 0 otherwise.  The
 * flag is sticky within the process: a later failed attempt does not
 * clear it, because the previously verified file is still installed.
 * The caller may then offer/perform a restart itself; this module
 * never launches or restarts anything. */
int update_restart_ready(void);
