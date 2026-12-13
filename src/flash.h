/* PS5 Etcher - flash engine (image mode + recovery/PUP mode + reset mode)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <limits.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "fat32.h"
#include "image.h"
#include "platform.h"
#include "util.h"

typedef enum {
  FJ_IDLE = 0,
  FJ_PREPARING,
  FJ_FILLING,
  FJ_WRITING,
  FJ_PATCHING,
  FJ_VERIFYING,
  FJ_DONE,
  FJ_ERROR,
  FJ_CANCELLED
} flash_state_t;

#define FJ_MODE_IMAGE 0
#define FJ_MODE_PUP   1
/* Standalone reset: no source file.  Zeroes every addressable sector of
 * the confirmed whole-disk target and writes a fresh empty GPT
 * (protective MBR, matched primary/backup headers, zero partition
 * entries).  Confirmation is "RESET daN" instead of "ERASE daN". */
#define FJ_MODE_RESET 2
#define FJ_MODE_RESTORE 3 /* Whole-device wipe, then one empty FAT32 volume. */

const char *flash_confirm_verb(int mode);

/* P0 preview / P1 staging contract (server owns the one-use token):
 * 1. flash_preview_capture(): read-only (source+target O_RDONLY) snapshot
 *    of target identity/geometry, source identity, mode and options.
 * 2. flash_start_bound(job, &binding, confirm, err, len): no mode/source/
 *    device args - all parameters come from the binding.  Re-opens both
 *    paths read-only and compares actual descriptors with the binding
 *    before queueing (same-size replacement at either path rejects here).
 *    confirm may be NULL iff the server consumed its token for this binding.
 * 3. Worker, non-dry/non-reset: stages a private verified copy (see
 *    flash.c), fsyncs+re-hashes it, re-checks the source snapshot and any
 *    expected digest, then streams image/PUP writes from the staged fd.
 *    Staging/digest/space failures leave the target untouched+mounted.
 * 4. Only then: protected-mount recheck, one O_RDWR promotion compared
 *    against the binding, unmount, write, read-back as before.
 * flash_start() (legacy) captures at submission and forwards to _bound.
 * Returns: 0 queued, -1 rejected (err), -2 busy.  Post-queue writable/
 * unmount failures surface as FJ_ERROR in flash_snapshot(). */

/* Identity snapshot of a regular source file, taken from fstat() on an
 * O_RDONLY descriptor opened for exactly this snapshot.  mtime/ctime
 * are (sec, nsec) pairs; on a platform without nanosecond stat times
 * nsec is 0 and the seconds still catch ordinary in-place edits. */
typedef struct {
  dev_t           dev;
  ino_t           ino;
  mode_t          mode; /* full st_mode; only S_IFMT is compared */
  uint64_t        size;
  int64_t         mtime_sec;
  long            mtime_nsec;
  int64_t         ctime_sec;
  long            ctime_nsec;
} flash_source_snapshot_t;

/* Everything one preview authorizes: target identity/geometry, source
 * snapshot, and the exact operation/options.  Treat as opaque outside
 * flash.c except for the display fields (target.size/sector,
 * source_id.size, device/disk/source strings) the UI preview needs. */
typedef struct {
  int                     valid;
  int                     mode; /* FJ_MODE_* */
  char                    device[64]; /* canonical device path from preview */
  char                    disk[16];   /* daN */
  char                    source[PATH_MAX]; /* canonical; "" for reset */
  platform_media_info_t   target; /* snapshot from the O_RDONLY preview fd */
  flash_source_snapshot_t source_id; /* unused (zero) for reset */
  int                     verify, dry_run, fill_random, reserve_hidden,
                          overwrite_all, uuid_mode;
  /* PC-recovery opt-in, not a mode: capture sets 0 (generic, format-
   * unrestricted); the API sets 1 after capture and _bound preserves
   * it.  When 1 the worker gates on image_require_recovery_fd()
   * (image.h) before writable open/unmount.  Ignored for reset. */
  int                     pc_recovery;
  /* Sanitize opt-in: the API forces verify + whole-drive overwrite
   * when set (for media that may carry malware in unallocated space);
   * the binding carries it so the job status/note can report it.
   * Capture sets 0; the API sets it after capture like pc_recovery. */
  int                     sanitize;
  uint64_t                reserve_mb; /* 0 = all leftover */
  int                     remove_fat;
  char                    grub_params[256];
  int                     grub_default; /* -1 leave */
  int                     grub_timeout; /* -1 leave */
  char                    grub_entry_params[512];
  unsigned char           custom_guid[16]; /* parsed; valid iff CUSTOM */
  char                    expected_sha[65]; /* lowercase hex64, or "" */
} flash_binding_t;

/* 1 iff both bindings are field-for-field identical (target identity
 * and geometry, source snapshot, mode, options, pc_recovery, expected
 * digest).  Note a fresh capture has pc_recovery==0: copy the flag
 * from the submitted binding into a fresh capture before comparing
 * when the API set it after capture.
 * For the server to detect any drift between a captured preview and a
 * later capture, and for tests. */
int flash_binding_equal(const flash_binding_t *a, const flash_binding_t *b);

/* Read-only preview capture.  Opens source (unless reset) and target
 * O_RDONLY only; validates whole-disk form, source-on-target (fd-based,
 * fail closed), protected mounts, sector geometry (512-byte only,
 * the engine's existing limit), reset minimum size, custom GUID and
 * expected digest format (empty, or exactly 64 hex characters).
 * On failure *out is zeroed and err describes why.  Never writes,
 * never unmounts, never starts a job. */
int flash_preview_capture(int mode, const char *source, const char *device,
                          int verify, int dry_run, int fill_random,
                          int reserve_hidden, int overwrite_all,
                          int uuid_mode, const char *custom_hex,
                          const char *expected_sha, uint64_t reserve_mb,
                          int remove_fat, const char *grub_params,
                          int grub_default, int grub_timeout,
                          const char *grub_entry_params,
                          flash_binding_t *out, char *err, size_t errlen);

/* Read-only single-target inspect: one O_RDONLY open, identity +
 * geometry from that descriptor (platform_open_media).  Convenience
 * for inventory/preview code that does not need a full binding.
 * Returns 0 and fills *info_out, or -1 with err filled. */
int flash_inspect_target(const char *device,
                         platform_media_info_t *info_out, char *err,
                         size_t errlen);

/* Read-only single-source inspect: one O_RDONLY open of the canonical
 * source path, fstat snapshot from that descriptor.  When canon_out
 * is non-NULL it receives the canonical (realpath) source path.
 * Returns 0, or -1 with err filled. */
int flash_inspect_source(const char *source,
                         flash_source_snapshot_t *out, char *canon_out,
                         size_t canon_outsz, char *err, size_t errlen);

/* Bound submission: consumes a preview binding (see the flow above).
 * `confirm` may be NULL when the server has already consumed its
 * one-use token for this binding; when non-NULL it must still equal
 * "ERASE daN" / "RESET daN" exactly, as with flash_start().  All
 * operation parameters come from *binding, never from separate args.
 * Synchronously re-validates the actual read-only descriptors against
 * the binding before queueing; the worker then stages/verifies the
 * source (non-dry, non-reset) and only then opens the target for
 * writing.  Returns 0 = queued, -2 = busy, -1 = rejected (err). */
typedef struct flash_job_s flash_job_t;

int flash_start_bound(flash_job_t *job, const flash_binding_t *binding,
                      const char *confirm, char *err, size_t errlen);

struct flash_job_s {
  pthread_mutex_t lock;
  int   state;
  int   mode;
  int   cancel;
  int   thread_running;
  int   verify, dry_run;
  int   fill_random, reserve_hidden, overwrite_all;
  int   uuid_mode;
  uint64_t reserve_mb;
  int   remove_fat;
  char  grub_params[256];
  int   grub_default;
  int   grub_timeout;
  char  grub_entry_params[512];
  unsigned char custom_guid[16];
  char  source[PATH_MAX];
  char  device[64];
  char  disk[16];
  uint64_t source_size;
  uint64_t device_size;
  unsigned device_sector;
  dev_t    device_id;
  int      device_id_valid;
  /* Identity + geometry snapshot of the confirmed target node, taken
   * from the read-only inspect descriptor held in device_fd (always
   * O_RDONLY at queueing time - see the flow above).  The worker
   * re-checks that descriptor, then promotes to a single O_RDWR open
   * whose identity/geometry must match this snapshot and the binding
   * before any unmount, and writes through that writable descriptor -
   * never a re-open by pathname after promotion.  device_fd is -1
   * whenever no descriptor is held (before flash_start stores it, and
   * after the worker takes ownership of it at thread start). */
  platform_media_info_t device_info;
  int                   device_info_valid;
  int                   device_fd;
  /* Pinned source descriptor, opened by flash_start from the accepted
   * request and held in the job while the worker hashes and reads the
   * source through it - never a re-open by pathname, so replacing the
   * path afterwards cannot change (or move onto the target) the file
   * being flashed from.  source_dev/ino/mode snapshot that descriptor's
   * fstat identity (with source_size) for the worker to validate
   * against.  source_fd is -1 whenever no descriptor is held - which is
   * always the case in reset mode (no source, source_id_valid = 0). */
  int                   source_fd;
  dev_t                 source_dev;
  ino_t                 source_ino;
  mode_t                source_mode;
  int                   source_id_valid;
  /* Preview binding this job was submitted under (flash_start_bound),
   * or the binding flash_start captured at submission.  The worker
   * compares the actual inspect/writable descriptors and the staged
   * source against this, never against a fresh pathname lookup alone.
   * binding_valid is 0 only between flash_job_init and _start. */
  flash_binding_t       binding;
  int                   binding_valid;
  /* 1 once the worker has staged and re-verified the private source
   * copy that the write streams from (non-dry image/PUP only).  This
   * says nothing about publisher authenticity: that stays sha_checked
   * (1 only when a supplied expected digest matched the staged bytes). */
  int                   source_staged;
  int                   sanitize; /* binding.sanitize of running/last job */
  int                   salvaged;
  uint64_t              salvaged_bytes;
  /* 1 from the first attempted write to the target onward.  With
   * state==FJ_ERROR it distinguishes a partial/failed write (1) from
   * a preflight failure that left the target untouched (0). */
  int                   target_may_be_modified;
  uint64_t fill_seed;
  uint64_t fill_start, fill_end;
  uint64_t total, done;
  uint64_t speed;
  int      eta;
  uint64_t started, finished;
  /* Monotonic per-job identity: next_id is the counter, id is the
   * running/last job's number (0 before the first job).  The web UI
   * uses it to render every terminal result exactly once, including
   * jobs that fail before the first busy poll. */
  uint64_t id, next_id;
  uint64_t hash_src, hash_out;
  char     sha_src[65];
  /* Digest of the exact bytes staged for writing (decoded bytes for
   * .xz sources), "" until staging completes.  sha_src reports the
   * source-file digest (compressed bytes for .xz, which is what a
   * manual/sidecar reference binds to); the write workers re-read the
   * staged copy, so their "source changed while writing" check must
   * compare against sha_staged, never sha_src. */
  char     sha_staged[65];
  char     sha_expected[65];
  int      sha_checked;
  char     phase[48];
  char     message[256];
  char     error[256];
  char     notes[IMAGE_MAX_NOTES][IMAGE_NOTE_LEN];
  int      nnotes;
  char     analysis[2048];
  image_patchset_t patches;
  fat32_t  layout;
  pthread_t thread;
};

typedef struct {
  int   state, mode, busy;
  int   verify, dry_run, fill_random, reserve_hidden, overwrite_all;
  int   uuid_mode;
  char  source[PATH_MAX], device[64], disk[16], phase[48];
  char  message[256], error[256];
  uint64_t source_size, device_size, fill_start, fill_end;
  uint64_t total, done, speed;
  int   eta;
  double percent;
  char  notes[IMAGE_MAX_NOTES][IMAGE_NOTE_LEN];
  int   nnotes;
  int   fs_patched, reserve_used, gpt_relocated;
  uint64_t reserve_bytes;
  uint64_t hash_src, hash_out;
  char  sha_src[65];
  char  sha_expected[65];
  int   sha_checked;
  /* 1 when the write streams from the worker's private staged copy
   * (staged + fsynced + re-hashed before any writable open/unmount).
   * Distinct from sha_checked: staged without a supplied expected
   * digest is byte-stable but NOT publisher-verified. */
  int   source_staged;
  int   sanitize;    /* binding.sanitize of the running/last job */
  int   salvaged;
  uint64_t salvaged_bytes;
  uint64_t id;     /* running/last job identity (see flash_job_s) */
  int   pc_recovery; /* binding.pc_recovery of the running/last job */
  int   target_may_be_modified; /* see flash_job_t */
  char  analysis[2048];
} flash_snapshot_t;

void flash_job_init(flash_job_t *job);
void flash_job_free(flash_job_t *job);

/* Legacy submission (preserved): captures a binding at submission time
 * and forwards to flash_start_bound().  confirm must be non-NULL and
 * exactly "ERASE daN" / "RESET daN". */
int flash_start(flash_job_t *job, int mode, const char *source,
                const char *device, int verify, int dry_run, int fill_random,
                int reserve_hidden, int overwrite_all, int uuid_mode,
                const char *custom_hex, const char *expected_sha,
                const char *confirm, char *err, size_t errlen);
void flash_cancel(flash_job_t *job);
void flash_snapshot(flash_job_t *job, flash_snapshot_t *snap);
void flash_wait(flash_job_t *job);

const char *flash_state_name(int state);
const char *flash_phase_name(int state);
