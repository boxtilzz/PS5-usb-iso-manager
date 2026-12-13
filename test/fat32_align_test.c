/* PS5 Etcher - FAT32 recovery builder regression: sector-aligned raw I/O,
 * PUP write-stream hash, cancellation, MBR and FSInfo layout.
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Run through test/run-sector-align.sh: the sector_guard LD_PRELOAD shim
 * turns every unaligned read/write on the file-backed "device" into a
 * hard failure.
 */
#define _GNU_SOURCE
#include "fat32.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define DEV_BYTES (8u * 1024 * 1024)
#define PUP_BYTES (3u * 1024 * 1024 + 123u) /* unaligned, multi-chunk */

static void
fail(const char *what) {
  fprintf(stderr, "FAIL: %s\n", what);
  exit(1);
}

static void
write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = buf;

  while(len) {
    ssize_t n = write(fd, p, len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      fail("short write setting up fixture");
    }
    p += n;
    len -= (size_t)n;
  }
}

static void
make_device(const char *path) {
  unsigned char block[64 * 1024];
  int           fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);

  if(fd < 0) {
    fail("cannot create device fixture");
  }
  memset(block, 0x41, sizeof(block));
  for(unsigned off = 0; off < DEV_BYTES; off += sizeof(block)) {
    write_all(fd, block, sizeof(block));
  }
  if(close(fd) != 0) {
    fail("cannot close device fixture");
  }
}

static void
make_pup(const char *path) {
  unsigned char block[64 * 1024];
  uint64_t      state = 0x123456789ABCDEFull;
  int           fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0600);

  if(fd < 0) {
    fail("cannot create PUP fixture");
  }
  for(unsigned off = 0; off < PUP_BYTES;) {
    size_t chunk = PUP_BYTES - off > sizeof(block) ? sizeof(block)
                                                   : PUP_BYTES - off;
    for(size_t i = 0; i < chunk; i++) {
      state ^= state << 13;
      state ^= state >> 7;
      state ^= state << 17;
      block[i] = (unsigned char)(state >> 24);
    }
    write_all(fd, block, chunk);
    off += (unsigned)chunk;
  }
  if(close(fd) != 0) {
    fail("cannot close PUP fixture");
  }
}

static void
hash_pup(const char *path, unsigned char out[32]) {
  unsigned char  buf[64 * 1024];
  sha256_ctx_t   c;
  int            fd = open(path, O_RDONLY);
  ssize_t        n;

  if(fd < 0) {
    fail("cannot open PUP for hashing");
  }
  sha256_init(&c);
  while((n = read(fd, buf, sizeof(buf))) > 0) {
    sha256_update(&c, buf, (size_t)n);
  }
  if(n < 0) {
    fail("cannot read PUP for hashing");
  }
  close(fd);
  sha256_final(&c, out);
}

static void
read_sector(int fd, uint64_t off, unsigned char out[512]) {
  size_t got = 0;

  while(got < 512) {
    ssize_t n = pread(fd, out + got, 512 - got, (off_t)(off + got));
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      fail("cannot read device sector");
    }
    got += (size_t)n;
  }
}

typedef struct {
  int calls;
  int limit;
} cancel_ctx_t;

static int
cancel_after(void *ctx) {
  cancel_ctx_t *c = ctx;
  return c->calls >= c->limit;
}

static void
progress_bump(void *ctx, uint64_t done, uint64_t total) {
  cancel_ctx_t *c = ctx;
  (void)done;
  (void)total;
  c->calls++;
}

int
main(void) {
  char          tmp[] = "/tmp/opencode/fat32-align-XXXXXX";
  char          devdir[256], srcdir[256];
  char          devpath[320], dev2path[320], puppath[320];
  unsigned char pup_hash[32], stream_hash[32];
  unsigned char mbr[512];
  fat32_t       L;
  fat32_io_t    io;
  char          err[256];
  int           devfd, dev2fd, pupfd;

  if(!mkdtemp(tmp)) {
    fail("mkdtemp");
  }
  snprintf(devdir, sizeof(devdir), "%s/dev", tmp);
  snprintf(srcdir, sizeof(srcdir), "%s/src", tmp);
  snprintf(devpath, sizeof(devpath), "%s/da0", devdir);
  snprintf(dev2path, sizeof(dev2path), "%s/da1", devdir);
  snprintf(puppath, sizeof(puppath), "%s/PS5UPDATE.PUP", srcdir);

  if(mkdir(devdir, 0700) || mkdir(srcdir, 0700)) {
    fail("mkdir fixture dirs");
  }
  /* From here on every read/write below devdir must be sector aligned. */
  setenv("SECTOR_GUARD_DIR", devdir, 1);

  make_device(devpath);
  make_device(dev2path);
  make_pup(puppath);
  hash_pup(puppath, pup_hash);

  devfd  = open(devpath, O_RDWR);
  dev2fd = open(dev2path, O_RDWR);
  pupfd  = open(puppath, O_RDONLY);
  if(devfd < 0 || dev2fd < 0 || pupfd < 0) {
    fail("cannot open fixtures");
  }

  if(fat32_compute_layout(DEV_BYTES / 512, PUP_BYTES, "PS5", 0, &L, err,
                          sizeof(err)) != 0) {
    fail(err);
  }
  if(L.free_clusters != L.total_clusters - (L.pup_clusters + 3)) {
    fail("free cluster count does not match the allocated clusters");
  }

  /* FAT capacity invariant across layouts: the FATs must have room
   * for every cluster of the (2048-sector-padded) partition.  Pre-fix
   * the size iteration converged on the unpadded need_clusters, then
   * padding raised total_clusters past fat_size*512/4 (fsck.fat:
   * "only space for N FAT entries" for a larger cluster count).
   * Fix: fat32_compute_layout must grow fat_size until it covers the
   * padded cluster count. */
  {
    static const struct {
      uint64_t dev_mb;
      uint64_t pup_bytes;
    } combos[] = {
      {8, 1024ull * 1024 - 300},
      {8, 3ull * 1024 * 1024 + 123},
      {64, 1024ull * 1024},
      {512, 31ull * 1024 * 1024},
      {1024, 5ull * 1024 * 1024},
      {4096, 1000ull * 1024 * 1024},
    };

    for(size_t i = 0; i < sizeof(combos) / sizeof(combos[0]); i++) {
      fat32_t  P;
      uint64_t dev_sectors = combos[i].dev_mb * 1024 * 1024 / 512;

      if(fat32_compute_layout(dev_sectors, combos[i].pup_bytes, "PS5", 0,
                              &P, err, sizeof(err)) != 0) {
        fail(err);
      }
      if((uint64_t)P.fat_size * 512 / 4 < (uint64_t)P.total_clusters + 2) {
        fail("FAT too small for the padded cluster count (fix: "
             "iterate fat_size over the padded total in "
             "fat32_compute_layout)");
      }
      if(P.part_start_lba + P.part_sectors > dev_sectors) {
        fail("partition extends past the device");
      }
      if(P.total_sectors != P.part_sectors) {
        fail("total_sectors field does not match partition size");
      }
    }
    printf("ok: FAT capacity covers padded cluster count in all layouts\n");
  }

  {
    const unsigned char sig[4] = {0x12, 0x34, 0x56, 0x78};
    memcpy(L.volume_serial, sig, 4);

    if(fat32_write_mbr(devfd, &L, sig, 1, DEV_BYTES / 512, err,
                       sizeof(err)) != 0) {
      fail(err);
    }
    if(fat32_verify_mbr(devfd, &L, sig, 1, DEV_BYTES / 512, err,
                        sizeof(err)) != 0) {
      fail(err);
    }

    /* A damaged sector 0 must be reported, not silently accepted. */
    read_sector(devfd, 0, mbr);
    mbr[446 + 4] ^= 0xFF;
    if (pwrite(devfd, mbr, 512, 0) != 512) {
      fail("cannot corrupt MBR fixture");
    }
    if(fat32_verify_mbr(devfd, &L, sig, 1, DEV_BYTES / 512, err,
                        sizeof(err)) == 0) {
      fail("fat32_verify_mbr accepted a corrupted MBR");
    }
    if(fat32_write_mbr(devfd, &L, sig, 1, DEV_BYTES / 512, err,
                       sizeof(err)) != 0) {
      fail(err);
    }
  }

  memset(&io, 0, sizeof(io));
  io.pup_sha256 = stream_hash;
  if(fat32_build_recovery(devfd, &L, pupfd, &io, err, sizeof(err)) != 0) {
    fail(err);
  }
  if(memcmp(stream_hash, pup_hash, 32) != 0) {
    fail("PUP write-stream hash differs from the source hash");
  }

  /* FSInfo must describe the real free space and a valid next-free hint. */
  {
    unsigned char fsinfo[512];
    uint32_t      free_count, next_free, hint;

    read_sector(devfd, (L.part_start_lba + 1) * 512, fsinfo);
    memcpy(&free_count, fsinfo + 488, 4);
    memcpy(&next_free, fsinfo + 492, 4);
    hint = L.pup_start_cluster + L.pup_clusters;
    if(free_count != L.free_clusters) {
      fail("FSInfo free cluster count is wrong");
    }
    if(hint <= L.total_clusters + 1 && next_free != hint) {
      fail("FSInfo next-free hint is wrong");
    }
  }

  memset(&io, 0, sizeof(io));
  if(fat32_verify_recovery(devfd, &L, pupfd, &io, err, sizeof(err)) != 0) {
    fail(err);
  }

  /* Cancellation must stop the builder and be reported distinctly. */
  {
    cancel_ctx_t cc = {0, 2};
    fat32_io_t   cio;

    memset(&cio, 0, sizeof(cio));
    cio.progress     = progress_bump;
    cio.progress_ctx = &cc;
    cio.cancelled    = cancel_after;
    cio.cancel_ctx   = &cc;

    if(fat32_build_recovery(dev2fd, &L, pupfd, &cio, err,
                            sizeof(err)) != 1) {
      fail("cancelled build did not return 1");
    }
    if(cc.calls == 0) {
      fail("progress callback was never invoked");
    }
  }

  close(devfd);
  close(dev2fd);
  close(pupfd);

  unlink(devpath);
  unlink(dev2path);
  unlink(puppath);
  rmdir(devdir);
  rmdir(srcdir);
  rmdir(tmp);

  printf("PASS: fat32 sector-aligned I/O, PUP hash, cancel, MBR, FSInfo\n");
  return 0;
}
