/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define DOWNLOAD_MAX_URL 4096
#define DOWNLOAD_MAX_NAME 128
/* PS5 download root: a single directory level under /data.  /data is
 * writable by the payload (the updater and flash staging use it the
 * same way), the directory is created with plain mkdir() once the
 * real filesystem root has been switched to, and scan.c scans /data
 * recursively (depth-limited, dot-entries skipped) as well as listing
 * this directory explicitly, so published images are discoverable.
 * Staging happens in a .download-* subdirectory here and is published
 * without overwriting (see publish_staged() in download.c). */
#define DOWNLOAD_PS5_DIR "/data/PS5ISOManagerDownloads"
/* Fallback when the primary directory exists but is owned by a
 * different payload credential context (created 0700 by an older
 * build under another launch route): downloads then use this
 * shared directory instead of failing with EACCES forever. */
#define DOWNLOAD_PS5_DIR_ALT "/data/PS5ISOManagerDownloads-shared"

/* Built-in pinned presets (table in download.c).
 * A preset download takes its URL, canonical saved filename and expected
 * SHA-256 entirely from the compiled-in table: the caller supplies only
 * the preset id, nothing else can be overridden.  No checksum manifest
 * is fetched or trusted at run time. */
typedef enum {
  DOWNLOAD_PRESET_NONE = 0,
  DOWNLOAD_PRESET_BLUEFIN,
  DOWNLOAD_PRESET_BLUEFIN_SERVER,
} download_preset_t;

typedef struct {
  download_preset_t preset;
  const char *id;           /* "bluefin" | "bluefin-server" */
  const char *artifact;     /* canonical upstream (and saved) filename */
  const char *url;          /* download URL (immutable where offered) */
  const char *sha256;       /* pinned lowercase SHA-256 (trust anchor) */
  const char *checksum_url; /* publisher manifest, for display/linking */
  const char *signature_url;/* publisher signature, for display/linking */
  const char *guide_url;
  uint64_t size;            /* expected byte size; 0 = not pinned */
} download_preset_info_t;

typedef struct {
  const char *state;
  int busy, torrents, sha_checked;
  download_preset_t preset;     /* preset of the current/last download */
  char expected_sha256[65];     /* pin (preset) or supplied digest, if any */
  uint64_t bytes, total;
  char path[512], sha256[65], error[256];
  /* Recent custom/preset downloads (most recent first), persisted
   * in <download dir>/.ps5iso-config so links survive restarts and
   * can be filled in from another device without retyping. */
  int nrecent;
  struct {
    char url[DOWNLOAD_MAX_URL];
    char name[DOWNLOAD_MAX_NAME];
    char sha256[65];
  } recent[10];
} download_status_t;

/* Publisher-checksum recheck for a pinned preset: fetches the
 * preset's checksum manifest and compares the artifact's row with
 * the compiled-in pin.  The pin is never replaced by the fetched
 * value; a mismatch is reported as stale (state 3) so the caller
 * can decide explicitly.  state: 0 idle, 1 checking, 2 pin current,
 * 3 upstream differs, 4 error. */
typedef struct {
  int  busy, state;
  char preset[32];
  char pin_sha256[65];
  char upstream_sha256[65];
  char error[256];
} download_preset_check_t;

int download_preset_check(const char *preset_id, char *err, size_t errlen);
void download_preset_check_status(download_preset_check_t *out);

/* All persisted recent-download state (config file in the download
 * folder): checksum receipt lookup by published file path, and
 * clearing link history (receipts are retained). */
int download_recent_reference(const char *path, char sha[65]);
void download_clear_recent(void);

/* Look for a SHA-256 sidecar next to the image at `path` (same
 * directory): SHA256SUMS/CHECKSUM-style manifests (GNU "hash  name"
 * and BSD "SHA256 (name) = hash" rows) plus dedicated <name>.sha256
 * files holding a bare digest.  Rows must name the image's basename.
 * Returns 1 and fills sha[65] on a unique match, 0 when no usable
 * sidecar row exists, -1 when rows conflict. */
int download_sidecar_reference(const char *path, char sha[65]);

/* Returns -2 for a busy worker, -1 for invalid input, 0 for accepted. */
int download_start(const char *url, const char *name, const char *sha256,
                   int torrent, char *err, size_t errlen);

/* Start a pinned preset download.  preset must be exactly "bluefin"
 * (Workstation x86_64 ISO) or "bluefin-server" (Server USB installer
 * v26.12.3412).  The saved filename is the canonical artifact name from
 * the table.  Same return convention as download_start().  Like every
 * download, the preset digest is compared against the staged bytes
 * before the file is published into the image list; a mismatch (for
 * example a stale workstation pin after an upstream rotation) fails
 * closed and publishes nothing.  Starting a preset never flashes. */
int download_start_preset(const char *preset, char *err, size_t errlen);

/* Fill *out (when non-NULL) with the preset table row for id.
 * Returns 1 when id is a known preset, 0 otherwise. */
int download_preset_lookup(const char *id, download_preset_info_t *out);

/* API/JSON string for a preset enum: "bluefin", "bluefin-server" or "". */
const char *download_preset_id(download_preset_t preset);

/* Restart-proof preset reference: when the basename of path is a
 * preset's canonical artifact name, copy that preset's pinned digest
 * into sha (a 65-byte buffer) and return 1; otherwise return 0 and set
 * sha[0] to '\0'.  Renamed copies deliberately do not match -- presets
 * are always saved under the canonical name.  Use this to recover the
 * expected digest for an already-downloaded preset image (e.g. for
 * the PC-recovery flash gate) after a payload restart, when the
 * in-memory download status is gone.  The returned pin is not proof
 * by itself: the caller must still hash the file and compare, which
 * flash does before writing anything. */
int download_preset_reference(const char *path, char sha[65]);

void download_cancel(void);
void download_shutdown(void);
void download_status(download_status_t *status);
