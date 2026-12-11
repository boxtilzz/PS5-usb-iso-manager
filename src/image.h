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
  uint64_t reserve_mb; /* cap reserved size in MiB; 0 = all leftover */
  int remove_fat; /* drop FAT-volume GPT entries from the table */
  char grub_params[256]; /* extra kernel cmdline params for ESP grub.cfg;
                            "" = untouched */
  int grub_default;    /* GRUB default entry index; -1 = leave */
  int grub_timeout;    /* GRUB timeout seconds; -1 = leave */
  char grub_entry_params[512]; /* per-entry appends "idx:params|idx:params";
                                  "" = none */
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
  int grub_edited;   /* grub.cfg cmdline params were applied */
  int grub_failed;   /* grub params requested but could not be applied */
} image_patchset_t;

/* Bit flags for fs_kind */
#define IMAGE_FS_NONE  0x00
#define IMAGE_FS_ISO   0x01
#define IMAGE_FS_FAT   0x02
#define IMAGE_FS_NTFS  0x04
#define IMAGE_FS_EXFAT 0x08
#define IMAGE_FS_EXT   0x10

typedef struct {
  char title[128];
  /* Kernel params (GRUB: after kernel token; systemd-boot: the
   * options line). 2048 bytes: real Dakota options lines run
   * ~950 chars (long composefs.digest token); the old 256-byte
   * field made the scan discard them whole (blank preview). */
  char params[2048];
  char id[64];      /* systemd-boot entry filename; "" for GRUB */
} grub_entry_t;

typedef struct {
  int          found;
  int          kind; /* 1 = GRUB (grub.cfg), 2 = systemd-boot (Dakota) */
  char         path[64]; /* ESP path of the config that was scanned */
  int          timeout;  /* -1 unknown */
  int          deflt;    /* entry index; -1 unknown / non-numeric */
  int          nentries;
  grub_entry_t entries[16];
} grub_scan_t;

/* Read-only scan for a grub.cfg on any FAT32 volume in the image
 * (GPT/MBR partitions, then superfloppy). 1 = found, 0 = none. */
int image_grub_scan(int fd, uint64_t image_size, grub_scan_t *out,
                    char *err, size_t errlen);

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

/* ------------------------------------------------------------------ */
/* source format recognition (read-only)                               */
/* ------------------------------------------------------------------ */

/* Recognized structural evidence found in a source file.  A caller must
 * not treat any of these as proof that firmware will boot the media. */
#define IMAGE_STRUCT_NONE    0x0000u
#define IMAGE_STRUCT_GPT     0x0001u
#define IMAGE_STRUCT_MBR     0x0002u
#define IMAGE_STRUCT_ISO9660 0x0004u
#define IMAGE_STRUCT_FS      0x0008u

/* Boot evidence is only a hint for display.  image_probe_* never proves
 * that a target boots; boot_validated is always 0. */
#define IMAGE_BOOT_MBR_ACTIVE   0x0001u
#define IMAGE_BOOT_GPT_ESP      0x0002u
#define IMAGE_BOOT_ISO_ELTORITO 0x0004u

typedef struct {
  unsigned structures;    /* IMAGE_STRUCT_* bits */
  unsigned boot_evidence; /* IMAGE_BOOT_* hints, never a pass/fail result */
  uint32_t partitions;    /* used GPT/MBR entries when a table is present */
  int      fs_kind;       /* IMAGE_FS_* for a filesystem at offset 0 */
  int      compressed;    /* known compressed/archive signature at offset 0 */
  int      boot_validated;/* always 0: probing cannot validate bootability */
  char     compression[24]; /* "xz", "gzip", "zip", ... when compressed */
  char     format[64];      /* recognized structures, e.g. "gpt+iso9660" */
  char     detail[192];     /* human-readable explanation */
} image_probe_t;

/* Probe a source from a pinned descriptor, read-only.  Returns 0 when the
 * probe completed (inspect out->compressed and out->structures), or -1 on
 * an I/O/short-read error.  This is the lower-level helper used by the
 * recovery gate and by fixtures; it never modifies the descriptor. */
int image_probe_fd(int fd, uint64_t image_size, image_probe_t *out,
                   char *err, size_t errlen);

/* Strict gate for clean PC-recovery mode only.  Rejects known compressed
 * or archive inputs and sources with no recognized disk/ISO structure.
 * Returns IMAGE_RECOVERY_* below; err is filled with a typed reason.
 * Never call this for ordinary custom raw flashing. */
#define IMAGE_RECOVERY_OK            0
#define IMAGE_RECOVERY_IO           -1
#define IMAGE_RECOVERY_COMPRESSED   -2
#define IMAGE_RECOVERY_UNRECOGNIZED -3

int image_require_recovery_fd(int fd, uint64_t image_size, image_probe_t *out,
                              char *err, size_t errlen);

/* Flash-worker entry point (see src/flash.c): returns 0 when the source is
 * accepted, -1 otherwise with a typed reason in err.  Same policy as
 * image_require_recovery_fd().  This is the only entry point the product
 * needs; it is called with the pinned/staged source descriptor. */
int image_validate_pc_recovery_source(int fd, uint64_t image_size, char *err,
                                      size_t errlen);
