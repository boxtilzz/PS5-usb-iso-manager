/* PS5 Etcher - deterministic FAT32 recovery-USB builder
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Minimum cluster count for a volume to be FAT32 (Microsoft FAT spec). */
#define FAT32_MIN_CLUSTERS 65525u

typedef struct {
  uint64_t part_start_lba;
  uint64_t part_sectors;
  uint32_t bps;
  uint32_t spc;
  uint32_t reserved;      /* sectors before FAT1 (32) */
  uint32_t nfats;         /* 2 */
  uint32_t fat_size;      /* sectors per FAT */
  uint32_t total_sectors; /* partition size in sectors (FAT32 field) */
  uint32_t total_clusters;
  uint32_t free_clusters;
  uint32_t root_cluster;      /* 2 */
  uint32_t ps5_cluster;       /* 3 (0 for empty layouts) */
  uint32_t upd_cluster;       /* 4 (0 for empty layouts) */
  uint32_t pup_start_cluster; /* 5 (0 for empty layouts) */
  uint32_t pup_clusters;
  uint64_t data_start;   /* first data sector (absolute LBA) */
  uint64_t pup_off;      /* PUP payload offset on device (0 for empty) */
  uint64_t fs_end_off;   /* first byte offset past the last byte touched by
                            the builder (for empty layouts: end of the root
                            cluster; see fat32_compute_empty_layout) */
  uint64_t part_bytes;   /* partition size in bytes */
  unsigned char volume_serial[4];
  char label[12];        /* e.g. "PS5" */
  char short_name[12];   /* 8.3 name of the PUP, e.g. "PS5UPD~1PUP" */
  char long_name[64];    /* "PS5UPDATE.PUP" */
  uint64_t pup_size;
  int empty; /* 1 only for layouts from fat32_compute_empty_layout */
} fat32_t;

typedef void (*fat32_progress_cb)(void *ctx, uint64_t done, uint64_t total);
typedef int (*fat32_cancel_cb)(void *ctx);

/* Optional hooks for the builder/verifier; every field may be zero. */
typedef struct {
  fat32_progress_cb progress;
  void             *progress_ctx;
  fat32_cancel_cb   cancelled;   /* non-zero: stop at the next safe point */
  void             *cancel_ctx;
  /* build only: when non-NULL, receives the SHA-256 of the exact PUP byte
   * stream written to the device (the PUP payload, not zero padding). */
  unsigned char    *pup_sha256;
} fat32_io_t;

/* Returns 0 and fills L on success. device_sectors: 512-byte units. */
int fat32_compute_layout(uint64_t device_sectors, uint64_t pup_size,
                         const char *label, int whole_drive, fat32_t *L,
                         char *err, size_t errlen);

/* Write an MBR with the recovery partition (and optional hidden entry). */
int fat32_write_mbr(int devfd, const fat32_t *L, const unsigned char sig[4],
                    int reserve_hidden, uint64_t device_sectors, char *err,
                    size_t errlen);

/* Read sector 0 back and compare it with what fat32_write_mbr wrote. */
int fat32_verify_mbr(int devfd, const fat32_t *L, const unsigned char sig[4],
                     int reserve_hidden, uint64_t device_sectors, char *err,
                     size_t errlen);

/* Write the whole filesystem plus PUP payload. pup_fd is an open PUP file
 * positioned at its start; it is read sequentially.
 * Returns 0 on success, -1 on error, 1 when cancelled (via io->cancelled). */
int fat32_build_recovery(int devfd, const fat32_t *L, int pup_fd,
                         const fat32_io_t *io, char *err, size_t errlen);

/* Byte-for-byte verification of the filesystem and PUP payload written by
 * fat32_build_recovery (sector 0 is checked by fat32_verify_mbr).
 * Returns 0 on success, -1 on error, 1 when cancelled. */
int fat32_verify_recovery(int devfd, const fat32_t *L, int pup_fd,
                          const fat32_io_t *io, char *err, size_t errlen);

/* ---- empty whole-volume FAT32: an ordinary empty USB stick ---- */
/* Layout for fat32_build_empty/fat32_verify_empty. This is the ONLY entry
 * point that accepts an empty payload: fat32_compute_layout still rejects
 * pup_size == 0, so an accidental zero-length PUP cannot silently produce
 * a blank stick. Geometry: 512-byte sectors only (device_sectors is in
 * 512-byte units), partition starts at LBA 2048 (1 MiB alignment) and runs
 * to the end of the device, total_clusters in [FAT32_MIN_CLUSTERS, 2^28),
 * part_sectors <= 0xFFFFFFFF (MBR limit, i.e. device <= 2 TiB). No
 * PS5/UPDATE dirs and no PUP: ps5/upd/pup_start clusters, pup_size,
 * pup_clusters and pup_off are 0, free_clusters = total_clusters - 1 (only
 * the root cluster, 2, is used). Set L->volume_serial before building
 * (same contract as the recovery builder). Returns 0 on success. */
int fat32_compute_empty_layout(uint64_t device_sectors, const char *label,
                               fat32_t *L, char *err, size_t errlen);

/* Write the empty volume: boot sector + FSInfo (+ backups), both FATs in
 * full (FAT[0..2] used, rest zero) and the root cluster (volume label
 * only). Like fat32_build_recovery this does NOT write sector 0 (call
 * fat32_write_mbr) and does NOT fsync. It writes only inside
 * [part_start_lba*512, fs_end_off); every other byte (pre-partition gap,
 * unused reserved sectors 2..5 and 8..31 relative to the partition, all
 * free data clusters and trailing sectors) is left untouched and must
 * already be zero (e.g. the caller's whole-disk wipe) -- fs_end_off is
 * the span boundary the caller needs for its own zero-leftover readback
 * of [fs_end_off, (part_start_lba+part_sectors)*512) and the gap/reserved
 * ranges above. Returns 0 on success, -1 on error, 1 when cancelled. */
int fat32_build_empty(int devfd, const fat32_t *L, const fat32_io_t *io,
                      char *err, size_t errlen);

/* Verify exactly what fat32_build_empty wrote: boot sector, FSInfo,
 * backup boot/FSInfo, both FATs in full (used prefix + zero remainder)
 * and the root cluster. Sector 0 is checked separately by
 * fat32_verify_mbr; the untouched zero areas are the caller's whole-disk
 * wipe readback (see the fs_end_off span in fat32_build_empty).
 * Returns 0 on success, -1 on error, 1 when cancelled. */
int fat32_verify_empty(int devfd, const fat32_t *L, const fat32_io_t *io,
                       char *err, size_t errlen);
