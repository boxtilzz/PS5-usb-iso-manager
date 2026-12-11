/* PS5 Etcher - image/drive discovery
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "platform.h"
#include "util.h"

#define IMG_KIND_ISO 0
#define IMG_KIND_IMG 1
#define IMG_KIND_PUP 2

typedef struct {
  char     path[512];
  char     name[256];
  uint64_t size;
  int      kind;
  /* File identity at scan time, so a later check result can be
   * attributed to this exact file (not just its path). */
  uint64_t dev;
  uint64_t ino;
  int64_t  mtime_sec;
  long     mtime_nsec;
} image_info_t;

/* Typed, read-only diagnosis of a whole USB disk.
 *
 * These values describe what was positively established by a scan.  A
 * diagnosis never authorises a write: flash_start still independently
 * re-enumerates mounts, re-checks confirmation and target identity, and
 * opens the confirmed descriptor O_RDWR before any write.  Nothing here
 * elevates privileges, changes permissions, unmounts or writes bytes.
 *
 * The distinction that matters for recovery:
 *   - MOUNTS_UNKNOWN and PROTECTED are hard blocks (fail closed).
 *   - READ_ONLY / ACCESS_DENIED / BUSY / IO_ERROR / UNSUPPORTED_GEOMETRY
 *     describe the actual media/probe failure instead of calling it
 *     "protected".
 *   - METADATA_CORRUPT and METADATA_UNREADABLE are informational: the
 *     old partition metadata cannot be trusted/compared, but the drive
 *     can still be rebuilt by a full reset. */
typedef enum {
  DRIVE_DIAG_OK = 0,           /* unmounted, known 512-byte geometry */
  DRIVE_DIAG_MOUNTED_USB,      /* only /mnt/usb<digits>; recover may unmount */
  DRIVE_DIAG_METADATA_CORRUPT, /* old MBR/GPT present but invalid */
  DRIVE_DIAG_METADATA_UNREADABLE, /* old metadata could not be read */
  DRIVE_DIAG_BUSY,             /* transient busy/rescan */
  DRIVE_DIAG_UNSUPPORTED_GEOMETRY, /* sector/size unusable for recovery */
  DRIVE_DIAG_READ_ONLY,        /* media/device reports write protection */
  DRIVE_DIAG_ACCESS_DENIED,    /* OS permission denied; never bypassed */
  DRIVE_DIAG_IO_ERROR,         /* probe/read I/O failure */
  DRIVE_DIAG_UNKNOWN_IDENTITY, /* node identity could not be established */
  DRIVE_DIAG_PROTECTED,        /* system/extended-storage mount */
  DRIVE_DIAG_MOUNTS_UNKNOWN,   /* mount inventory unavailable/truncated */
} drive_diag_t;

/* The smallest empty GPT this project's reset path can write: LBA 0..33
 * (protective MBR, primary header, primary entries), one usable sector,
 * backup entry array and backup header.  Keep in sync with flash.c's
 * RESET_GPT_MIN_SECTORS (68). */
#define SCAN_RECOVER_MIN_SECTORS 68u

typedef struct {
  char     name[16];   /* da0 */
  char     path[64];   /* /dev/da0 */
  uint64_t size;
  int      size_known;
  int      accessible;   /* geometry could be read (not writability) */
  char     access_error[64];
  int      protected_;   /* fail-closed: protected mount or unknown mounts */
  char     protect_reason[256];
  int      mount_count;
  char     mounts[4][256];

  /* Typed read-only diagnosis (see drive_diag_t). */
  int      diag;
  char     diag_reason[320]; /* concrete reason, including mount/errno */
  char     diag_action[256]; /* next safe user action */
  /* Preview eligibility only.  scan_drives and Inspect are strictly
   * read-only, so writability is normally untested: 1 here means every
   * other precondition held and this drive may be offered for Recover
   * USB, NOT that a write/open-for-write has succeeded.  The destructive
   * worker performs the authoritative O_RDWR check immediately before
   * reset (after approval). */
  int      recoverable;
  int      mounts_known;     /* complete mount inventory was available */
  int      mounted;          /* any mount for this whole disk */
  int      identity_known;   /* descriptor identity + geometry were obtained */
  /* DRIVE_WRITE_UNKNOWN (scan is read-only) or DRIVE_WRITE_READ_ONLY
   * (a read-only platform query positively reports write protection).
   * Never set to a guessed "writable" value by scan. */
  int      write_state;
  int      geometry_ok;      /* 512-byte sectors, aligned, large enough */
  int      metadata_ok;      /* old MBR/GPT readable and internally valid */
  unsigned sector;           /* logical sector size when size_known */
  uint64_t dev_id;           /* st_rdev of the device node (identity) */
  uint64_t fsdev;            /* st_dev of the containing filesystem */
  uint64_t ino;              /* node inode within fsdev */
  /* Leftover-data scan (read-only sampling of gaps outside the
   * partition layout: pre-partition gap, inter-partition free
   * space, tail beyond the last partition, stale GPT backup).
   * leftover_checked=1 when sampling ran; leftover_regions counts
   * gaps whose sampled bytes were not all zero. */
  int      leftover_checked;
  int      leftover_regions;
  /* 1 when part of the check could not be read (entries unreadable
   * or a sample read failed): the result is unknown, not clean. */
  int      leftover_unknown;
  char     leftover_desc[256];
} drive_info_t;

#define DRIVE_WRITE_UNKNOWN   0 /* not tested; destructive worker tests O_RDWR */
#define DRIVE_WRITE_READ_ONLY 1 /* positively write-protected/read-only */

int scan_images(image_info_t *out, int max, char *err, size_t errlen);
/* 1 when path lives under an app download root (never a USB mount).
 * Used to gate app-folder file deletion. */
int scan_image_in_app_roots(const char *path);
/* Remove orphaned ".download-XXXXXX/image.part|payload.part" staging
 * dirs left in app download roots by a crashed download.  Only exact
 * mkdtemp-template dirs containing only known staging payload files
 * are removed; anything else is left untouched.  Returns the number
 * of staging dirs removed.  Call once at startup, before serving. */
int scan_sweep_staging(void);
int scan_drives(drive_info_t *out, int max);
int scan_drives_snapshot(drive_info_t *out, int max, const mount_info_t *mounts,
                         int nmounts, int probe_metadata);
int device_protected(const char *disk, char *why, size_t whylen);
int image_on_disk(const char *path, const char *disk);
const char *image_kind_name(int kind);

/* Stable machine token and short human label for drive_diag_t. */
const char *drive_diag_name(int diag);
const char *drive_diag_label(int diag);
/* 1 only for diagnoses a full Recover USB may proceed from.  This is
 * advisory: the flash job repeats every safety check, including the
 * authoritative O_RDWR open immediately before reset. */
int drive_diag_allows_recover(int diag);

/* Map a failed media open/read errno to the same typed vocabulary, for
 * the destructive worker and diagnostics.  EROFS -> READ_ONLY,
 * EACCES/EPERM -> ACCESS_DENIED, EBUSY/EAGAIN -> BUSY, geometry errnos
 * -> UNSUPPORTED_GEOMETRY, everything else -> IO_ERROR. */
int drive_diag_from_errno(int err);
