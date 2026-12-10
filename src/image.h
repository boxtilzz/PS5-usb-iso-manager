/* PS5 Etcher - image analysis and ID/seal patch layer
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "util.h"

#define IMAGE_MAX_PATCHES 256
#define IMAGE_MAX_NOTES   48
#define IMAGE_NOTE_LEN    160

#define IMAGE_UUID_KEEP   0
#define IMAGE_UUID_RANDOM 1
#define IMAGE_UUID_CUSTOM 2

typedef struct {
  int uuid_mode; /* IMAGE_UUID_* */
  unsigned char guid[16]; /* custom base GUID (uuid_mode == CUSTOM) */
  int fill_random; /* overwrite space outside the written image */
  int reserve_hidden; /* mark leftover as hidden reserved partition */
  int overwrite_all; /* wipe entire drive before writing (paranoid) */
} image_opts_t;

typedef struct {
  uint64_t off;
  uint32_t len;
  unsigned char *data; /* NULL when zero */
  int zero;
} image_patch_t;

typedef struct {
  image_patch_t patches[IMAGE_MAX_PATCHES];
  int count;
  char notes[IMAGE_MAX_NOTES][IMAGE_NOTE_LEN];
  int nnotes;
  int table_type;      /* 0 none, 1 mbr, 2 gpt */
  uint32_t n_parts;
  uint64_t image_size;
  uint64_t image_sectors;
  uint64_t last_part_end_lba;
  int fs_kind;         /* bitset: FAT/NTFS/EXFAT/EXT/ISO */
  int fs_patched;
  int reserve_used;
  uint64_t reserve_start;
  uint64_t reserve_bytes;
  int gpt_grown;
  uint64_t gpt_new_backup_lba;
} image_patchset_t;

/* Bit flags for fs_kind */
#define IMAGE_FS_NONE  0x00
#define IMAGE_FS_ISO   0x01
#define IMAGE_FS_FAT   0x02
#define IMAGE_FS_NTFS  0x04
#define IMAGE_FS_EXFAT 0x08
#define IMAGE_FS_EXT   0x10

int image_build_patches(int fd, uint64_t image_size, uint64_t device_size,
                        unsigned device_sector, const image_opts_t *opts,
                        image_patchset_t *ps, char *err, size_t errlen);
void image_patchset_free(image_patchset_t *ps);
void image_patchset_json(const image_patchset_t *ps, sbuf_t *out);

/* Apply every patch overlapping [pos, pos+len) onto buf. */
void image_patch_buffer(const image_patchset_t *ps, uint64_t pos,
                        unsigned char *buf, size_t len);

/* GUID <-> text helpers (public for the recovery builder). */
int  image_guid_parse(const char *hex, unsigned char out[16]);
void image_guid_text(const unsigned char g[16], char *out, size_t outsz);
