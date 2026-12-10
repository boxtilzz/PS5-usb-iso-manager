/* PS5 Etcher - deterministic FAT32 recovery-USB builder
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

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
  uint32_t ps5_cluster;       /* 3 */
  uint32_t upd_cluster;       /* 4 */
  uint32_t pup_start_cluster; /* 5 */
  uint32_t pup_clusters;
  uint64_t data_start;   /* first data sector (absolute LBA) */
  uint64_t pup_off;      /* byte offset of PUP payload on device */
  uint64_t fs_end_off;   /* last byte offset touched by the builder */
  uint64_t part_bytes;   /* partition size in bytes */
  unsigned char volume_serial[4];
  char label[12];        /* e.g. "PS5" */
  char short_name[12];   /* 8.3 name of the PUP, e.g. "PS5UPD~1PUP" */
  char long_name[64];    /* "PS5UPDATE.PUP" */
  uint64_t pup_size;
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
