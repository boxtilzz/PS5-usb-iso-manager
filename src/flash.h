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

typedef struct {
  pthread_mutex_t lock;
  int   state;
  int   mode;
  int   cancel;
  int   thread_running;
  int   verify, dry_run;
  int   fill_random, reserve_hidden, overwrite_all;
  int   uuid_mode;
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
   * from the authoritative descriptor in flash_start (device_fd, opened
   * O_RDWR, or O_RDONLY for a dry run, and kept open in the job).  The
   * worker writes through that same descriptor - never a re-open -
   * after re-checking its geometry and that the pathname still names
   * the same node (same-size replacement included).  device_fd is -1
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
  uint64_t fill_seed;
  uint64_t fill_start, fill_end;
  uint64_t total, done;
  uint64_t speed;
  int      eta;
  uint64_t started, finished;
  uint64_t hash_src, hash_out;
  char     sha_src[65];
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
} flash_job_t;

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
  char  analysis[2048];
} flash_snapshot_t;

void flash_job_init(flash_job_t *job);
void flash_job_free(flash_job_t *job);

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
