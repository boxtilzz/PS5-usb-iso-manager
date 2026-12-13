/* PS5 Etcher - deterministic FAT32 recovery-USB builder
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "fat32.h"
#include "sha256.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define F32_BPS       512
#define F32_RESERVED  32
#define F32_NFATS     2
#define F32_ROOTCLUS  2
#define F32_PS5CLUS   3
#define F32_UPDCLUS   4
#define F32_PUPCLUS   5
#define F32_FSINFO    1
#define F32_BKBOOT    6
#define F32_BKFSINFO  7
#define F32_SLACK_MB  16

/* Raw block devices only accept sector-aligned offsets and lengths. */
static int
sector_aligned(uint64_t off, size_t len) {
  return ((off | (uint64_t)len) & (uint64_t)(F32_BPS - 1)) == 0;
}

static uint64_t
align_up_sector(uint64_t v) {
  return (v + F32_BPS - 1) & ~(uint64_t)(F32_BPS - 1);
}

static int
io_cancelled(const fat32_io_t *io) {
  return io && io->cancelled && io->cancelled(io->cancel_ctx);
}

static void
io_progress(const fat32_io_t *io, uint64_t done, uint64_t total) {
  if(io && io->progress) {
    io->progress(io->progress_ctx, done, total);
  }
}

static void wr32le(unsigned char *p, uint32_t v) {
  p[0] = v & 0xFF;
  p[1] = (v >> 8) & 0xFF;
  p[2] = (v >> 16) & 0xFF;
  p[3] = (v >> 24) & 0xFF;
}
static void wr16le(unsigned char *p, uint16_t v) {
  p[0] = v & 0xFF;
  p[1] = v >> 8;
}

static int
write_at(int fd, uint64_t off, const void *buf, size_t len) {
  if(!sector_aligned(off, len)) {
    errno = EINVAL;
    return -1;
  }
  /* Restart the whole buffer up to three times on EIO/EAGAIN/EBUSY:
   * rewriting identical bytes is idempotent, and a single failed
   * command from a flaky USB bridge should not abort a format whose
   * later verify pass would catch a genuinely bad sector anyway. */
  for(int attempt = 0;; attempt++) {
    const unsigned char *p     = buf;
    size_t               left  = len;
    int                  saved = 0;

    if(lseek(fd, (off_t)off, SEEK_SET) < 0) {
      saved = errno ? errno : EIO;
    } else {
      while(left) {
        ssize_t n = write(fd, p, left);

        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          saved = errno ? errno : EIO;
          break;
        }
        p += n;
        left -= (size_t)n;
      }
      if(!left) {
        return 0;
      }
    }
    if((saved == EIO || saved == EAGAIN || saved == EBUSY) && attempt < 2) {
      usleep(100000u * (unsigned)(attempt + 1));
      continue;
    }
    errno = saved;
    return -1;
  }
}

static int
read_at(int fd, uint64_t off, void *buf, size_t len) {
  if(!sector_aligned(off, len)) {
    errno = EINVAL;
    return -1;
  }
  for(int attempt = 0;; attempt++) {
    unsigned char *p     = buf;
    size_t         left  = len;
    int            saved = 0;

    if(lseek(fd, (off_t)off, SEEK_SET) < 0) {
      saved = errno ? errno : EIO;
    } else {
      while(left) {
        ssize_t n = read(fd, p, left);

        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          saved = errno ? errno : EIO;
          break;
        }
        p += n;
        left -= (size_t)n;
      }
      if(!left) {
        return 0;
      }
    }
    if((saved == EIO || saved == EAGAIN || saved == EBUSY) && attempt < 2) {
      usleep(100000u * (unsigned)(attempt + 1));
      continue;
    }
    errno = saved;
    return -1;
  }
}

/* ------------------------------------------------------------------ */
/* directory entries                                                   */
/* ------------------------------------------------------------------ */

static unsigned char
sfn_checksum(const unsigned char *name) {
  unsigned char sum = 0;
  for(int i = 0; i < 11; i++) {
    sum = (unsigned char)(((sum & 1) << 7) + (sum >> 1) + name[i]);
  }
  return sum;
}

static void
dir_time(unsigned char *e) {
  e[13] = 0;                /* tenth */
  wr16le(e + 14, 0);        /* crt time 00:00:00 */
  wr16le(e + 16, (uint16_t)(((2026 - 1980) << 9) | (1 << 5) | 1));
  wr16le(e + 18, (uint16_t)(((2026 - 1980) << 9) | (1 << 5) | 1));
  wr16le(e + 22, 0);
  wr16le(e + 24, (uint16_t)(((2026 - 1980) << 9) | (1 << 5) | 1));
}

/* short entry: 11-byte padded name, attr, cluster, size */
static void
build_sfn(unsigned char *e, const char *name11, unsigned char attr,
          uint32_t cluster, uint32_t size) {
  memset(e, 0, 32);
  memcpy(e, name11, 11);
  e[11] = attr;
  e[12] = 0;
  dir_time(e);
  wr16le(e + 20, (uint16_t)(cluster >> 16));
  wr16le(e + 26, (uint16_t)(cluster & 0xFFFF));
  wr32le(e + 28, size);
}

/* long-file-name entry (1 slot, up to 13 chars).
 * Layout: attr at byte 11 (0x0F), checksum at byte 13, first-cluster at 26.
 * The character positions are 1,3,5,7,9, 14,16,18,20,22,24, 28,30. */
static const unsigned char lfn_offs[13] = {
    1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};

static void
build_lfn(unsigned char *e, const char *name, unsigned char checksum) {
  memset(e, 0, 32);
  e[0]  = 0x41;  /* sequence 1 | last entry */
  e[11] = 0x0F;  /* long-name attribute */
  e[13] = checksum;
  wr16le(e + 26, 0); /* first cluster 0 */

  int slot = 0;
  for(const char *p = name; *p && slot < 13; p++, slot++) {
    e[lfn_offs[slot]]     = (unsigned char)*p;
    e[lfn_offs[slot] + 1] = 0;
  }
  if(slot < 13) {
    /* NUL terminates the name; remaining slots are 0xFFFF padded. */
    e[lfn_offs[slot]]     = 0x00;
    e[lfn_offs[slot] + 1] = 0x00;
    for(int i = slot + 1; i < 13; i++) {
      e[lfn_offs[i]]     = 0xFF;
      e[lfn_offs[i] + 1] = 0xFF;
    }
  }
}

static void
build_dot_entry(unsigned char *e, const char *name, uint32_t cluster) {
  unsigned char n11[11];
  memset(n11, ' ', 11);
  size_t n = strlen(name);
  if(n > 11) {
    n = 11;
  }
  memcpy(n11, name, n);
  build_sfn(e, (const char *)n11, 0x10, cluster, 0);
}

/* ------------------------------------------------------------------ */
/* structure builders (deterministic: used for write and verify)       */
/* ------------------------------------------------------------------ */

static uint64_t
data_start_lba(const fat32_t *L) {
  return L->part_start_lba + L->reserved + (uint64_t)L->nfats * L->fat_size;
}

static void
build_boot_sector(const fat32_t *L, unsigned char *bs) {
  memset(bs, 0, 512);
  bs[0] = 0xEB; bs[1] = 0x3C; bs[2] = 0x90;
  memcpy(bs + 3, "MSDOS5.0", 8);
  wr16le(bs + 11, F32_BPS);
  bs[13]    = (unsigned char)L->spc;
  wr16le(bs + 14, L->reserved);
  bs[16]    = (unsigned char)L->nfats;
  wr16le(bs + 17, 0);          /* root entries (FAT32) */
  wr16le(bs + 19, 0);          /* total16 */
  bs[21]    = 0xF8;            /* media */
  wr16le(bs + 22, 0);          /* fatsz16 */
  wr16le(bs + 24, 63);         /* sectors per track */
  wr16le(bs + 26, 255);        /* heads */
  wr32le(bs + 28, (uint32_t)(L->part_start_lba & 0xFFFFFFFFull));
  wr32le(bs + 32, L->total_sectors);
  wr32le(bs + 36, L->fat_size);
  wr16le(bs + 40, 0);          /* ext flags */
  wr16le(bs + 42, 0);          /* fs version */
  wr32le(bs + 44, L->root_cluster);
  wr16le(bs + 48, F32_FSINFO);
  wr16le(bs + 50, F32_BKBOOT);
  bs[64]    = 0x80;            /* drive number */
  bs[66]    = 0x29;            /* extended boot signature */
  memcpy(bs + 67, L->volume_serial, 4);
  {
    unsigned char lab[11];
    memset(lab, ' ', 11);
    size_t n = strlen(L->label);
    if(n > 11) {
      n = 11;
    }
    memcpy(lab, L->label, n);
    memcpy(bs + 71, lab, 11);
  }
  memcpy(bs + 82, "FAT32   ", 8);
  bs[510] = 0x55;
  bs[511] = 0xAA;
}

static void
build_fsinfo(const fat32_t *L, unsigned char *fs) {
  uint32_t next_free = 0xFFFFFFFFu; /* no hint */

  if(L->free_clusters) {
    /* Empty layouts: cluster 3 is the first free cluster. */
    uint64_t hint = L->empty ? (uint64_t)L->root_cluster + 1
                             : (uint64_t)L->pup_start_cluster + L->pup_clusters;
    /* Valid data clusters are 2..total_clusters+1. */
    if(hint >= 2 && hint <= (uint64_t)L->total_clusters + 1) {
      next_free = (uint32_t)hint;
    }
  }

  memset(fs, 0, 512);
  wr32le(fs, 0x41615252u);       /* "RRaA" */
  wr32le(fs + 484, 0x61417272u); /* "rrAA" */
  wr32le(fs + 488, L->free_clusters);
  wr32le(fs + 492, next_free);
  wr32le(fs + 508, 0xAA550000u); /* trail signature */
}

/* Bytes of the used FAT prefix: entries 0..2 for empty layouts, through
 * the last PUP cluster for recovery layouts. */
static size_t
fat_prefix_len(const fat32_t *L) {
  if(L->empty) {
    return (size_t)(L->root_cluster + 1) * 4;
  }
  return ((size_t)L->pup_start_cluster + L->pup_clusters) * 4;
}

/* Regenerate the used FAT prefix (clusters 0..F32_PUPCLUS+pup_clusters,
 * or 0..root for empty layouts). */
static int
build_fat_prefix(const fat32_t *L, unsigned char *buf, size_t buflen) {
  size_t need = fat_prefix_len(L);

  if(buflen < need) {
    return -1;
  }
  memset(buf, 0, need);

  wr32le(buf, 0x0FFFFFF8u);   /* FAT[0] */
  wr32le(buf + 4, 0x0FFFFFFFu); /* FAT[1] */
  wr32le(buf + 4 * F32_ROOTCLUS, 0x0FFFFFFFu);
  if(L->empty) {
    return 0;
  }
  wr32le(buf + 4 * F32_PS5CLUS, 0x0FFFFFFFu);
  wr32le(buf + 4 * F32_UPDCLUS, 0x0FFFFFFFu);

  for(uint32_t c = 0; c < L->pup_clusters; c++) {
    uint32_t cluster = L->pup_start_cluster + c;
    uint32_t val = (c + 1 < L->pup_clusters) ? (cluster + 1) : 0x0FFFFFFFu;
    wr32le(buf + 4 * cluster, val);
  }
  return 0;
}

static void
build_root_dir(const fat32_t *L, unsigned char *buf) {
  memset(buf, 0, (size_t)L->spc * F32_BPS);
  unsigned char lab[11];
  memset(lab, ' ', 11);
  size_t n = strlen(L->label);
  if(n > 11) {
    n = 11;
  }
  memcpy(lab, L->label, n);
  build_sfn(buf, (const char *)lab, 0x08, 0, 0);

  if(L->empty) {
    return; /* label only: no PS5/UPDATE dirs on an empty stick */
  }

  unsigned char ps5[11];
  memset(ps5, ' ', 11);
  memcpy(ps5, "PS5", 3);
  build_sfn(buf + 32, (const char *)ps5, 0x10, F32_PS5CLUS, 0);
}

static void
build_ps5_dir(const fat32_t *L, unsigned char *buf) {
  memset(buf, 0, (size_t)L->spc * F32_BPS);
  build_dot_entry(buf, ".", F32_PS5CLUS);
  build_dot_entry(buf + 32, "..", F32_ROOTCLUS);
  unsigned char upd[11];
  memset(upd, ' ', 11);
  memcpy(upd, "UPDATE", 6);
  build_sfn(buf + 64, (const char *)upd, 0x10, F32_UPDCLUS, 0);
}

static void
build_upd_dir(const fat32_t *L, unsigned char *buf) {
  unsigned char sfn[11];

  memset(buf, 0, (size_t)L->spc * F32_BPS);
  build_dot_entry(buf, ".", F32_UPDCLUS);
  build_dot_entry(buf + 32, "..", F32_PS5CLUS);

  memset(sfn, ' ', 11);
  memcpy(sfn, L->short_name, 11);
  unsigned char ck = sfn_checksum(sfn);

  build_lfn(buf + 64, L->long_name, ck);
  build_sfn(buf + 96, (const char *)sfn, 0x20, L->pup_start_cluster,
            (uint32_t)(L->pup_size & 0xFFFFFFFFu));
}

/* ------------------------------------------------------------------ */
/* MBR                                                                 */
/* ------------------------------------------------------------------ */

static void
chs_of(uint64_t lba, unsigned char *out) {
  unsigned heads = 255, spt = 63;
  uint64_t limit = 1023ull * heads * spt;

  if(lba >= limit) {
    out[0] = 0xFE;
    out[1] = 0xFF;
    out[2] = 0xFF;
    return;
  }

  unsigned c = (unsigned)(lba / (heads * spt));
  unsigned h = (unsigned)((lba / spt) % heads);
  unsigned s = (unsigned)(lba % spt) + 1;

  out[0] = (unsigned char)h;
  out[1] = (unsigned char)(((c >> 8) << 6) | (s & 0x3F));
  out[2] = (unsigned char)(c & 0xFF);
}

static void
build_mbr(const fat32_t *L, const unsigned char sig[4], int reserve_hidden,
          uint64_t device_sectors, unsigned char *mbr) {
  memset(mbr, 0, 512);

  memcpy(mbr + 440, sig, 4);

  {
    unsigned char *e = mbr + 446;
    e[4] = 0x0C; /* FAT32 LBA */
    chs_of(L->part_start_lba, e + 1);
    chs_of(L->part_start_lba + L->part_sectors - 1, e + 5);
    wr32le(e + 8, (uint32_t)L->part_start_lba);
    wr32le(e + 12, (uint32_t)L->part_sectors);
  }

  if(reserve_hidden) {
    uint64_t start = L->part_start_lba + L->part_sectors;
    uint64_t dlast = device_sectors - 1;

    if(start <= dlast) {
      uint64_t span = dlast - start + 1;
      if(span > 0xFFFFFFFFull) {
        span = 0xFFFFFFFFull;
      }
      unsigned char *e = mbr + 446 + 16;
      e[4] = 0x27;
      chs_of(start, e + 1);
      chs_of(dlast, e + 5);
      wr32le(e + 8, (uint32_t)start);
      wr32le(e + 12, (uint32_t)span);
    }
  }

  mbr[510] = 0x55;
  mbr[511] = 0xAA;
}

int
fat32_write_mbr(int devfd, const fat32_t *L, const unsigned char sig[4],
                int reserve_hidden, uint64_t device_sectors, char *err,
                size_t errlen) {
  unsigned char mbr[512];

  build_mbr(L, sig, reserve_hidden, device_sectors, mbr);
  if(write_at(devfd, 0, mbr, 512) != 0) {
    snprintf(err, errlen, "failed to write MBR (errno %d)", errno);
    return -1;
  }
  return 0;
}

int
fat32_verify_mbr(int devfd, const fat32_t *L, const unsigned char sig[4],
                 int reserve_hidden, uint64_t device_sectors, char *err,
                 size_t errlen) {
  unsigned char want[512], have[512];

  build_mbr(L, sig, reserve_hidden, device_sectors, want);
  if(read_at(devfd, 0, have, 512) != 0) {
    snprintf(err, errlen, "failed to read MBR (errno %d)", errno);
    return -1;
  }
  if(memcmp(want, have, 512)) {
    for(size_t i = 0; i < 512; i++) {
      if(want[i] != have[i]) {
        snprintf(err, errlen, "MBR mismatch at byte %zu", i);
        return -1;
      }
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* layout                                                              */
/* ------------------------------------------------------------------ */

int
fat32_compute_layout(uint64_t device_sectors, uint64_t pup_size,
                     const char *label, int whole_drive, fat32_t *L,
                     char *err, size_t errlen) {
  memset(L, 0, sizeof(*L));

  L->part_start_lba = 2048; /* 1 MiB in: safe for GPT/MBR alignment */
  L->bps        = F32_BPS;
  L->pup_size   = pup_size;
  L->reserved   = F32_RESERVED;
  L->nfats      = F32_NFATS;
  L->root_cluster = F32_ROOTCLUS;
  L->ps5_cluster  = F32_PS5CLUS;
  L->upd_cluster  = F32_UPDCLUS;
  L->pup_start_cluster = F32_PUPCLUS;

  snprintf(L->label, sizeof(L->label), "%s", label && *label ? label : "PS5");
  snprintf(L->long_name, sizeof(L->long_name), "PS5UPDATE.PUP");
  {
    /* 8.3 short name for "PS5UPDATE.PUP" */
    memcpy(L->short_name, "PS5UPD~1PUP", 11);
  }

  if(device_sectors < 4096) {
    snprintf(err, errlen, "drive too small for a recovery stick");
    return -1;
  }
  if(pup_size == 0) {
    /* Zero PUP stays an error here; empty volumes use
     * fat32_compute_empty_layout, never this function. */
    snprintf(err, errlen, "PUP file is empty");
    return -1;
  }
  if(pup_size > 0xFFFFFFFFull) {
    snprintf(err, errlen, "PUP larger than 4 GB (FAT32 limit)");
    return -1;
  }

  uint32_t spc = (pup_size <= 8ull * 1024 * 1024 * 1024) ? 8 : 32;
  uint64_t cluster_bytes = (uint64_t)spc * F32_BPS;
  uint32_t fat_size_est = 8;

  for(int attempt = 0; attempt < 2; attempt++) {
    L->spc = spc;
    L->pup_clusters =
        (uint32_t)((pup_size + cluster_bytes - 1) / cluster_bytes);

    uint32_t slack_clusters = 0;
    uint32_t need_clusters  = 0;

    uint32_t fat_size = fat_size_est;
    uint32_t clusters = 0;
    for(int i = 0; i < 24; i++) {
      /* adaptive slack: 16 MiB on roomy drives, less on small sticks */
      uint64_t avail = device_sectors - L->part_start_lba;
      uint64_t base  = L->reserved + 2ull * fat_size +
                       (pup_size + F32_BPS - 1) / F32_BPS;
      uint64_t free_sec = avail > base ? avail - base : 0;
      uint64_t want = (uint64_t)F32_SLACK_MB * 1024 * 1024 / F32_BPS;
      uint64_t slack_sec = want < free_sec / 2 ? want : free_sec / 2;

      if(free_sec < 2 * spc + 8) {
        snprintf(err, errlen,
                 "PUP (%llu bytes) does not fit on this drive",
                 (unsigned long long)pup_size);
        return -1;
      }

      slack_clusters = (uint32_t)(slack_sec / spc);
      need_clusters  = L->pup_clusters + slack_clusters + 3;

      if(whole_drive) {
        clusters = (uint32_t)((device_sectors - L->part_start_lba -
                               L->reserved - 2ull * fat_size) / spc);
      } else {
        clusters = need_clusters;
      }
      uint32_t nf = (clusters + 2) * 4 / F32_BPS + 1;
      if(nf == fat_size) {
        break;
      }
      fat_size = nf;
    }

    L->fat_size = fat_size;

    if(whole_drive) {
      uint64_t data_start = L->reserved + 2ull * fat_size;
      L->part_sectors = device_sectors - L->part_start_lba;
      L->total_sectors = (uint32_t)L->part_sectors;
      uint64_t avail = (L->part_sectors - data_start) / spc;
      if(avail < need_clusters) {
        snprintf(err, errlen, "PUP does not fit on this drive");
        return -1;
      }
      L->total_clusters = (uint32_t)avail;
    } else {
      uint64_t sectors = 0;
      int      fat_ok  = 0;

      /* Size the FAT for the PADDED partition.  Padding sectors up to
       * a 2048-sector multiple raises total_clusters beyond the
       * need_clusters the iteration above converged on (by up to
       * 2047/spc clusters); a FAT with fewer entries than
       * total_clusters + 2 is an invalid volume (fsck.fat: "only
       * space for N FAT entries" for a larger cluster count).  Grow
       * fat_size until it covers the padded count: each growth adds
       * only 2 sectors of overhead per FAT sector, so this converges
       * in a few iterations; 8 is a generous bound. */
      for(int k = 0; k < 8; k++) {
        uint64_t data_start = L->reserved + 2ull * fat_size;
        uint32_t padded_clusters, need_fat;

        sectors = data_start + (uint64_t)need_clusters * spc;
        sectors = (sectors + 2047) & ~2047ull;
        if(L->part_start_lba + sectors > device_sectors) {
          snprintf(err, errlen,
                   "PUP (%llu bytes) does not fit on this drive",
                   (unsigned long long)pup_size);
          return -1;
        }
        padded_clusters = (uint32_t)((sectors - data_start) / spc);
        need_fat =
            (uint32_t)(((uint64_t)padded_clusters + 2) * 4 / F32_BPS + 1);
        if(need_fat <= fat_size) {
          L->fat_size      = fat_size;
          L->part_sectors  = sectors;
          L->total_sectors = (uint32_t)sectors;
          L->total_clusters = padded_clusters;
          fat_ok           = 1;
          break;
        }
        fat_size = need_fat;
      }
      if(!fat_ok) {
        snprintf(err, errlen,
                 "internal error: FAT size did not converge");
        return -1;
      }
    }

    if(L->total_clusters < need_clusters) {
      snprintf(err, errlen, "PUP does not fit (cluster math)");
      return -1;
    }
    if(attempt == 0 && L->total_sectors > 0x4000000u /* 32 GiB */ &&
       spc != 32) {
      spc = 32;
      cluster_bytes = (uint64_t)spc * F32_BPS;
      continue;
    }
    break;
  }

  if(L->total_clusters < L->pup_clusters + 3) {
    L->free_clusters = 0;
    snprintf(err, errlen, "PUP does not fit (clusters)");
    return -1;
  }
  if((uint64_t)L->fat_size * F32_BPS / 4 <
     (uint64_t)L->total_clusters + 2) {
    snprintf(err, errlen, "internal error: FAT too small for cluster count");
    return -1;
  }

  L->data_start = data_start_lba(L);
  L->pup_off    = (L->data_start + (uint64_t)(L->pup_start_cluster - 2) * spc) *
                  F32_BPS;
  L->fs_end_off = L->pup_off + (uint64_t)L->pup_clusters * spc * F32_BPS;
  L->part_bytes = L->part_sectors * F32_BPS;

  /* Clusters 2..4 hold the root, /PS5 and /PS5/UPDATE directories; the PUP
   * chain follows. Every other data cluster is free. */
  L->free_clusters = L->total_clusters - (L->pup_clusters + 3);

  return 0;
}

/* Empty whole-volume layout: same 1 MiB start, reserved area, geometry
 * iteration and structures as the recovery layout, but the partition runs
 * to the last sector of the device and holds no files. spc starts at 8
 * (32 above 32 GiB, mirroring fat32_compute_layout) and is halved/doubled
 * only to keep the cluster count inside the FAT32 range
 * [FAT32_MIN_CLUSTERS, 268435445] (valid cluster numbers are 28-bit). */
int
fat32_compute_empty_layout(uint64_t device_sectors, const char *label,
                           fat32_t *L, char *err, size_t errlen) {
  uint64_t part_sectors;
  uint32_t spc, fat_size = 8, clusters = 0;

  memset(L, 0, sizeof(*L));

  L->part_start_lba = 2048; /* 1 MiB in: safe for GPT/MBR alignment */
  L->bps        = F32_BPS;
  L->reserved   = F32_RESERVED;
  L->nfats      = F32_NFATS;
  L->root_cluster = F32_ROOTCLUS;
  L->empty      = 1;
  /* ps5/upd/pup clusters, pup_size, pup_clusters, pup_off and the PUP
   * names stay 0: an empty stick has no directories and no file. */

  snprintf(L->label, sizeof(L->label), "%s", label && *label ? label : "PS5");

  if(device_sectors < 4096) {
    snprintf(err, errlen, "drive too small for a FAT32 volume");
    return -1;
  }
  if(device_sectors - L->part_start_lba > 0xFFFFFFFFull) {
    snprintf(err, errlen, "drive larger than 2 TiB (MBR partition limit)");
    return -1;
  }
  part_sectors = device_sectors - L->part_start_lba;

  spc = part_sectors > 0x4000000ull /* 32 GiB */ ? 32 : 8;
  for(;;) {
    fat_size = 8;
    clusters = 0;
    for(int i = 0; i < 40; i++) {
      uint64_t overhead = L->reserved + 2ull * fat_size;
      uint32_t need_fat;

      clusters =
          part_sectors > overhead
              ? (uint32_t)((part_sectors - overhead) / spc)
              : 0;
      /* Same +1-sector slack as fat32_compute_layout; fat_size only grows
       * here, so this terminates with fat_size covering clusters+2. */
      need_fat = (uint32_t)(((uint64_t)clusters + 2) * 4 / F32_BPS + 1);
      if(need_fat <= fat_size) {
        break;
      }
      fat_size = need_fat;
      if(i == 39) {
        snprintf(err, errlen, "internal error: FAT size did not converge");
        return -1;
      }
    }

    if(clusters < FAT32_MIN_CLUSTERS) {
      if(spc == 1) {
        snprintf(err, errlen,
                 "drive too small for FAT32 (need at least %u clusters)",
                 FAT32_MIN_CLUSTERS);
        return -1;
      }
      spc /= 2;
      continue;
    }
    if(clusters > 268435445u) {
      if(spc >= 128) {
        snprintf(err, errlen, "drive too large for the FAT32 cluster range");
        return -1;
      }
      spc *= 2;
      continue;
    }
    break;
  }

  if((uint64_t)fat_size * F32_BPS / 4 < (uint64_t)clusters + 2) {
    snprintf(err, errlen, "internal error: FAT too small for cluster count");
    return -1;
  }

  L->spc            = spc;
  L->fat_size       = fat_size;
  L->part_sectors   = part_sectors;
  L->total_sectors  = (uint32_t)part_sectors;
  L->total_clusters = clusters;
  L->data_start     = data_start_lba(L);
  L->fs_end_off     = (L->data_start + L->spc) * F32_BPS; /* root cluster end */
  L->part_bytes     = part_sectors * F32_BPS;
  L->free_clusters  = clusters - 1; /* only the root cluster is used */

  return 0;
}

/* Write both FATs in full: used prefix first, then the zero remainder.
 * Shared by the recovery and empty builders. Advances *done_io and
 * reports progress against total. Returns 0/-1/1 (cancelled). */
static int
write_fats(int devfd, const fat32_t *L, const fat32_io_t *io,
           uint64_t *done_io, uint64_t total, char *err, size_t errlen) {
  size_t         prefix = fat_prefix_len(L);
  /* Block devices require sector-aligned write lengths, so round the used
   * prefix up to a full sector (the padding is zero). */
  size_t         pwrite = (prefix + F32_BPS - 1) / F32_BPS * F32_BPS;
  size_t         fatlen = (size_t)L->fat_size * F32_BPS;
  size_t         fbuf;
  unsigned char *fat = NULL;
  int            rc  = -1;

  if(pwrite > fatlen) {
    snprintf(err, errlen, "internal error: FAT prefix exceeds FAT size");
    return -1;
  }

  fbuf = pwrite > 1024 * 1024 ? pwrite : 1024 * 1024;
  fat  = malloc(fbuf);
  if(!fat) {
    snprintf(err, errlen, "out of memory");
    return -1;
  }

  for(int f = 0; f < (int)L->nfats; f++) {
    uint64_t off = (L->part_start_lba + L->reserved +
                    (uint64_t)f * L->fat_size) *
                   F32_BPS;

    memset(fat, 0, pwrite);
    if(build_fat_prefix(L, fat, prefix) != 0) {
      snprintf(err, errlen, "internal error: FAT chain");
      goto out;
    }

    if(write_at(devfd, off, fat, pwrite) != 0) {
      snprintf(err, errlen, "failed to write FAT %d (errno %d)", f + 1, errno);
      goto out;
    }
    *done_io += pwrite;
    io_progress(io, *done_io, total);

    memset(fat, 0, fbuf);
    size_t written = pwrite;
    while(written < fatlen) {
      if(io_cancelled(io)) {
        rc = 1;
        goto out;
      }
      size_t chunk = fatlen - written;
      if(chunk > 1024 * 1024) {
        chunk = 1024 * 1024;
      }
      if(write_at(devfd, off + written, fat, chunk) != 0) {
        snprintf(err, errlen, "failed to write FAT %d (errno %d)", f + 1,
                 errno);
        goto out;
      }
      written += chunk;
      *done_io += chunk;
      io_progress(io, *done_io, total);
    }
  }

  rc = 0;

out:
  free(fat);
  return rc;
}

/* ------------------------------------------------------------------ */
/* build                                                               */
/* ------------------------------------------------------------------ */

int
fat32_build_recovery(int devfd, const fat32_t *L, int pup_fd,
                     const fat32_io_t *io, char *err, size_t errlen) {
  unsigned char bs[512], fs[512], *dir = NULL;
  uint64_t      total, done = 0;
  int           rc = -1;

  if(L->empty || L->pup_size == 0) {
    snprintf(err, errlen, "empty layout has no PUP (use fat32_build_empty)");
    return -1;
  }

  total = 512 + 512 + 512 + 512; /* boot, fsinfo, backups */
  total += 2ull * L->fat_size * F32_BPS;
  total += 3ull * L->spc * F32_BPS;
  total += (uint64_t)L->pup_clusters * L->spc * F32_BPS;

  dir = malloc((size_t)L->spc * F32_BPS);
  if(!dir) {
    snprintf(err, errlen, "out of memory");
    goto out;
  }

  build_boot_sector(L, bs);
  build_fsinfo(L, fs);

  if(write_at(devfd, L->part_start_lba * F32_BPS, bs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_FSINFO) * F32_BPS, fs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_BKBOOT) * F32_BPS, bs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_BKFSINFO) * F32_BPS, fs, 512)) {
    snprintf(err, errlen, "failed to write boot sectors (errno %d)", errno);
    goto out;
  }
  done += 2048;
  io_progress(io, done, total);

  /* FATs: used prefix first, then zero the remainder */
  {
    int frc = write_fats(devfd, L, io, &done, total, err, errlen);

    if(frc != 0) {
      rc = frc;
      goto out;
    }
  }

  /* directory clusters */
  build_root_dir(L, dir);
  if(write_at(devfd, L->data_start * F32_BPS, dir,
              (size_t)L->spc * F32_BPS)) {
    snprintf(err, errlen, "failed to write root dir (errno %d)", errno);
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  build_ps5_dir(L, dir);
  if(write_at(devfd, (L->data_start + L->spc) * F32_BPS, dir,
              (size_t)L->spc * F32_BPS)) {
    snprintf(err, errlen, "failed to write PS5 dir (errno %d)", errno);
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  build_upd_dir(L, dir);
  if(write_at(devfd, (L->data_start + 2ull * L->spc) * F32_BPS, dir,
              (size_t)L->spc * F32_BPS)) {
    snprintf(err, errlen, "failed to write UPDATE dir (errno %d)", errno);
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  /* PUP payload (contiguous clusters) */
  {
    unsigned char *buf = malloc(1024 * 1024);
    sha256_ctx_t   hc;
    uint64_t       cluster_bytes = (uint64_t)L->spc * F32_BPS;
    uint64_t       pad_end =
        L->pup_off + (uint64_t)L->pup_clusters * cluster_bytes;

    if(!buf) {
      snprintf(err, errlen, "out of memory");
      goto out;
    }

    if(lseek(pup_fd, 0, SEEK_SET) < 0) {
      snprintf(err, errlen, "cannot seek PUP source");
      free(buf);
      goto out;
    }

    sha256_init(&hc);

    uint64_t left = L->pup_size;
    uint64_t off  = L->pup_off;
    while(left) {
      if(io_cancelled(io)) {
        free(buf);
        rc = 1;
        goto out;
      }

      size_t want = left > 1024 * 1024 ? 1024 * 1024 : (size_t)left;
      size_t got  = 0;
      while(got < want) {
        ssize_t n = read(pup_fd, buf + got, want - got);
        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          snprintf(err, errlen, "short read from PUP source");
          free(buf);
          goto out;
        }
        got += (size_t)n;
      }
      /* Hash exactly the PUP byte stream that goes to the device. */
      sha256_update(&hc, buf, want);

      /* Block devices need sector-sized writes: the final chunk is
       * zero-padded to the next sector (still inside the PUP clusters). */
      size_t wlen = (size_t)align_up_sector(want);
      if(wlen > want) {
        memset(buf + want, 0, wlen - want);
      }
      if(write_at(devfd, off, buf, wlen) != 0) {
        snprintf(err, errlen, "failed to write PUP (errno %d)", errno);
        free(buf);
        goto out;
      }
      off += want;
      left -= want;
      done += want;
      io_progress(io, done, total);
    }

    /* Zero the rest of the final PUP cluster. The sector holding the last
     * payload byte was already written (payload + zero padding), so only
     * whole sectors remain and no read-modify-write is needed. */
    uint64_t zstart = align_up_sector(off);
    if(zstart < pad_end) {
      memset(buf, 0, 1024 * 1024);
      for(uint64_t z = zstart; z < pad_end;) {
        if(io_cancelled(io)) {
          free(buf);
          rc = 1;
          goto out;
        }
        size_t chunk = pad_end - z > 1024 * 1024 ? 1024 * 1024
                                                 : (size_t)(pad_end - z);
        if(write_at(devfd, z, buf, chunk) != 0) {
          snprintf(err, errlen, "failed to pad PUP (errno %d)", errno);
          free(buf);
          goto out;
        }
        z += chunk;
        done += chunk;
        io_progress(io, done, total);
      }
    }

    if(io && io->pup_sha256) {
      sha256_final(&hc, io->pup_sha256);
    }
    free(buf);
  }

  rc = 0;

out:
  free(dir);
  return rc;
}

/* Write an empty volume (no MBR, no fsync: see fat32_build_empty). */
int
fat32_build_empty(int devfd, const fat32_t *L, const fat32_io_t *io,
                  char *err, size_t errlen) {
  unsigned char bs[512], fs[512], *dir = NULL;
  uint64_t      total, done = 0;
  int           rc = -1;

  if(!L->empty) {
    snprintf(err, errlen, "not an empty layout (use fat32_build_recovery)");
    return -1;
  }

  total = 512 + 512 + 512 + 512; /* boot, fsinfo, backups */
  total += 2ull * L->fat_size * F32_BPS;
  total += (uint64_t)L->spc * F32_BPS; /* root cluster only */

  dir = malloc((size_t)L->spc * F32_BPS);
  if(!dir) {
    snprintf(err, errlen, "out of memory");
    goto out;
  }

  build_boot_sector(L, bs);
  build_fsinfo(L, fs);

  if(write_at(devfd, L->part_start_lba * F32_BPS, bs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_FSINFO) * F32_BPS, fs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_BKBOOT) * F32_BPS, bs, 512) ||
     write_at(devfd, (L->part_start_lba + F32_BKFSINFO) * F32_BPS, fs, 512)) {
    snprintf(err, errlen, "failed to write boot sectors (errno %d)", errno);
    goto out;
  }
  done += 2048;
  io_progress(io, done, total);

  /* FATs: used prefix first, then zero the remainder */
  {
    int frc = write_fats(devfd, L, io, &done, total, err, errlen);

    if(frc != 0) {
      rc = frc;
      goto out;
    }
  }

  /* root cluster: volume label only, no PS5/UPDATE dirs */
  build_root_dir(L, dir);
  if(write_at(devfd, L->data_start * F32_BPS, dir,
              (size_t)L->spc * F32_BPS)) {
    snprintf(err, errlen, "failed to write root dir (errno %d)", errno);
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  rc = 0;

out:
  free(dir);
  return rc;
}

/* ------------------------------------------------------------------ */
/* verify                                                              */
/* ------------------------------------------------------------------ */

static int
expect_equal(int devfd, uint64_t off, const void *exp, size_t len, char *err,
             size_t errlen, const char *what) {
  unsigned char *buf = malloc(len < 1024 * 1024 ? len : 1024 * 1024);
  size_t         done = 0;
  int            rc = -1;

  if(!buf) {
    snprintf(err, errlen, "out of memory");
    return -1;
  }

  const unsigned char *e = exp;
  while(done < len) {
    size_t chunk = len - done;
    if(chunk > 1024 * 1024) {
      chunk = 1024 * 1024;
    }
    if(read_at(devfd, off + done, buf, chunk) != 0) {
      snprintf(err, errlen, "read failed at %llu (errno %d)",
               (unsigned long long)(off + done), errno);
      goto out;
    }
    if(memcmp(buf, e + done, chunk) != 0) {
      snprintf(err, errlen, "%s mismatch at offset %llu", what,
               (unsigned long long)(off + done));
      goto out;
    }
    done += chunk;
  }
  rc = 0;

out:
  free(buf);
  return rc;
}

/* Verify both FATs in full: used prefix equals the chain, remainder zero.
 * Shared by the recovery and empty verifiers. Advances *done_io and
 * reports progress against total. Returns 0/-1/1 (cancelled). */
static int
verify_fats(int devfd, const fat32_t *L, const fat32_io_t *io,
            uint64_t *done_io, uint64_t total, char *err, size_t errlen) {
  size_t         prefix = fat_prefix_len(L);
  /* must match the sector-rounded prefix the builder wrote */
  size_t         pwrite = (prefix + F32_BPS - 1) / F32_BPS * F32_BPS;
  size_t         fatlen = (size_t)L->fat_size * F32_BPS;
  size_t         fbuf;
  unsigned char *fat = NULL;
  int            rc  = -1;

  fbuf = pwrite > 1024 * 1024 ? pwrite : 1024 * 1024;
  fat  = malloc(fbuf);
  if(!fat) {
    snprintf(err, errlen, "out of memory");
    return -1;
  }

  for(int f = 0; f < (int)L->nfats; f++) {
    uint64_t off = (L->part_start_lba + L->reserved +
                    (uint64_t)f * L->fat_size) *
                   F32_BPS;

    memset(fat, 0, pwrite);
    if(build_fat_prefix(L, fat, prefix) != 0) {
      snprintf(err, errlen, "internal error: FAT chain");
      goto out;
    }
    if(expect_equal(devfd, off, fat, pwrite, err, errlen, "FAT chain")) {
      goto out;
    }
    *done_io += pwrite;
    io_progress(io, *done_io, total);

    /* remainder must be zero */
    memset(fat, 0, fbuf);
    size_t checked = pwrite;
    while(checked < fatlen) {
      if(io_cancelled(io)) {
        rc = 1;
        goto out;
      }
      size_t chunk = fatlen - checked;
      if(chunk > 1024 * 1024) {
        chunk = 1024 * 1024;
      }
      if(read_at(devfd, off + checked, fat, chunk) != 0) {
        snprintf(err, errlen, "FAT read failed (errno %d)", errno);
        goto out;
      }
      for(size_t i = 0; i < chunk; i++) {
        if(fat[i]) {
          snprintf(err, errlen, "FAT %d not clean at sector %llu", f + 1,
                   (unsigned long long)((off + checked + i) / F32_BPS));
          goto out;
        }
      }
      checked += chunk;
      *done_io += chunk;
      io_progress(io, *done_io, total);
      memset(fat, 0, fbuf);
    }
  }

  rc = 0;

out:
  free(fat);
  return rc;
}

int
fat32_verify_recovery(int devfd, const fat32_t *L, int pup_fd,
                      const fat32_io_t *io, char *err, size_t errlen) {
  unsigned char bs[512], fs[512];
  unsigned char *dir = NULL;
  uint64_t total, done = 0;
  int      rc = -1;

  if(L->empty || L->pup_size == 0) {
    snprintf(err, errlen, "empty layout has no PUP (use fat32_verify_empty)");
    return -1;
  }

  total = 2048 + 2ull * L->fat_size * F32_BPS + 3ull * L->spc * F32_BPS;
  total += (uint64_t)L->pup_clusters * L->spc * F32_BPS;

  build_boot_sector(L, bs);
  build_fsinfo(L, fs);

  if(expect_equal(devfd, L->part_start_lba * F32_BPS, bs, 512, err, errlen,
                  "boot sector")) {
    goto out;
  }
  done += 512;
  io_progress(io, done, total);

  if(expect_equal(devfd, (L->part_start_lba + F32_FSINFO) * F32_BPS, fs, 512,
                  err, errlen, "FSInfo")) {
    goto out;
  }
  if(expect_equal(devfd, (L->part_start_lba + F32_BKBOOT) * F32_BPS, bs, 512,
                  err, errlen, "backup boot sector")) {
    goto out;
  }
  if(expect_equal(devfd, (L->part_start_lba + F32_BKFSINFO) * F32_BPS, fs, 512,
                  err, errlen, "backup FSInfo")) {
    goto out;
  }
  done += 1536;
  io_progress(io, done, total);

  /* FATs: prefix equals the chain, remainder must be zero */
  {
    int frc = verify_fats(devfd, L, io, &done, total, err, errlen);

    if(frc != 0) {
      rc = frc;
      goto out;
    }
  }

  dir = malloc((size_t)L->spc * F32_BPS);
  if(!dir) {
    snprintf(err, errlen, "out of memory");
    goto out;
  }

  build_root_dir(L, dir);
  if(expect_equal(devfd, L->data_start * F32_BPS, dir,
                  (size_t)L->spc * F32_BPS, err, errlen, "root directory")) {
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  build_ps5_dir(L, dir);
  if(expect_equal(devfd, (L->data_start + L->spc) * F32_BPS, dir,
                  (size_t)L->spc * F32_BPS, err, errlen, "PS5 directory")) {
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  build_upd_dir(L, dir);
  if(expect_equal(devfd, (L->data_start + 2ull * L->spc) * F32_BPS, dir,
                  (size_t)L->spc * F32_BPS, err, errlen, "UPDATE directory")) {
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  /* PUP payload */
  {
    unsigned char *a = malloc(1024 * 1024);
    unsigned char *b = malloc(1024 * 1024);
    uint64_t       cluster_bytes = (uint64_t)L->spc * F32_BPS;
    uint64_t       pad_end =
        L->pup_off + (uint64_t)L->pup_clusters * cluster_bytes;

    if(!a || !b) {
      free(a);
      free(b);
      snprintf(err, errlen, "out of memory");
      goto out;
    }

    if(lseek(pup_fd, 0, SEEK_SET) < 0) {
      snprintf(err, errlen, "cannot seek PUP source");
      free(a);
      free(b);
      goto out;
    }

    uint64_t left = L->pup_size;
    uint64_t off  = L->pup_off;
    while(left) {
      if(io_cancelled(io)) {
        free(a);
        free(b);
        rc = 1;
        goto out;
      }

      size_t want = left > 1024 * 1024 ? 1024 * 1024 : (size_t)left;
      size_t got  = 0;
      while(got < want) {
        ssize_t n = read(pup_fd, a + got, want - got);
        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          snprintf(err, errlen, "short read from PUP source");
          free(a);
          free(b);
          goto out;
        }
        got += (size_t)n;
      }
      /* Reads from the raw device must be sector sized too. */
      size_t rlen = (size_t)align_up_sector(want);
      if(read_at(devfd, off, b, rlen) != 0) {
        snprintf(err, errlen, "PUP read failed (errno %d)", errno);
        free(a);
        free(b);
        goto out;
      }
      if(memcmp(a, b, want) != 0) {
        size_t k = 0;
        while(k < want && a[k] == b[k]) {
          k++;
        }
        snprintf(err, errlen, "PUP content mismatch at offset %llu",
                 (unsigned long long)(off - L->pup_off + k));
        free(a);
        free(b);
        goto out;
      }
      off += want;
      left -= want;
      done += want;
      io_progress(io, done, total);
    }

    /* The rest of the final PUP cluster must be zero. Read whole sectors
     * starting from the sector that holds the first tail byte. */
    while(off < pad_end) {
      if(io_cancelled(io)) {
        free(a);
        free(b);
        rc = 1;
        goto out;
      }

      uint64_t sec  = off & ~(uint64_t)(F32_BPS - 1);
      size_t   pre  = (size_t)(off - sec);
      size_t   span = pad_end - sec > 1024 * 1024
                          ? 1024 * 1024 : (size_t)(pad_end - sec);

      if(read_at(devfd, sec, b, span) != 0) {
        snprintf(err, errlen, "PUP tail read failed (errno %d)", errno);
        free(a);
        free(b);
        goto out;
      }
      for(size_t i = pre; i < span; i++) {
        if(b[i]) {
          snprintf(err, errlen, "PUP cluster tail not zero at offset %llu",
                   (unsigned long long)(sec + i));
          free(a);
          free(b);
          goto out;
        }
      }
      done += span - pre;
      io_progress(io, done, total);
      off = sec + span;
    }
    free(a);
    free(b);
  }

  rc = 0;

out:
  free(dir);
  return rc;
}

/* Verify an empty volume (no MBR, see fat32_verify_recovery). */
int
fat32_verify_empty(int devfd, const fat32_t *L, const fat32_io_t *io,
                   char *err, size_t errlen) {
  unsigned char bs[512], fs[512];
  unsigned char *dir = NULL;
  uint64_t total, done = 0;
  int      rc = -1;

  if(!L->empty) {
    snprintf(err, errlen, "not an empty layout (use fat32_verify_recovery)");
    return -1;
  }

  total = 2048 + 2ull * L->fat_size * F32_BPS + (uint64_t)L->spc * F32_BPS;

  build_boot_sector(L, bs);
  build_fsinfo(L, fs);

  if(expect_equal(devfd, L->part_start_lba * F32_BPS, bs, 512, err, errlen,
                  "boot sector")) {
    goto out;
  }
  done += 512;
  io_progress(io, done, total);

  if(expect_equal(devfd, (L->part_start_lba + F32_FSINFO) * F32_BPS, fs, 512,
                  err, errlen, "FSInfo")) {
    goto out;
  }
  if(expect_equal(devfd, (L->part_start_lba + F32_BKBOOT) * F32_BPS, bs, 512,
                  err, errlen, "backup boot sector")) {
    goto out;
  }
  if(expect_equal(devfd, (L->part_start_lba + F32_BKFSINFO) * F32_BPS, fs, 512,
                  err, errlen, "backup FSInfo")) {
    goto out;
  }
  done += 1536;
  io_progress(io, done, total);

  /* FATs: prefix equals the chain, remainder must be zero */
  {
    int frc = verify_fats(devfd, L, io, &done, total, err, errlen);

    if(frc != 0) {
      rc = frc;
      goto out;
    }
  }

  dir = malloc((size_t)L->spc * F32_BPS);
  if(!dir) {
    snprintf(err, errlen, "out of memory");
    goto out;
  }

  build_root_dir(L, dir);
  if(expect_equal(devfd, L->data_start * F32_BPS, dir,
                  (size_t)L->spc * F32_BPS, err, errlen, "root directory")) {
    goto out;
  }
  done += (uint64_t)L->spc * F32_BPS;
  io_progress(io, done, total);

  rc = 0;

out:
  free(dir);
  return rc;
}
