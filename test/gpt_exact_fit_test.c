/* PS5 Etcher - exact-fit GPT ID-rewrite regression (host build only)
 *
 * Builds a small synthetic GPT image in pure C, then drives the public
 * image_build_patches() API with image_size == device_size.  Random and
 * custom UUID modes must still rewrite the GPT disk GUID and every used
 * partition GUID in place (primary and backup), with:
 *   - primary header: MyLBA=1, Alternate=backup LBA, entries at LBA 2
 *   - backup header:  MyLBA=backup LBA, Alternate=1, entries just
 *     before the backup header
 *   - a fresh entries CRC in both headers, and each header CRC valid
 *     (i.e. recomputed after the fields above were set)
 *   - no patch extending past the (exact-fit) image/device end
 *   - no GPT relocation (gpt_grown stays clear)
 * Controls: uuid=keep on an exact fit leaves the GPT untouched, and a
 * larger target still takes the existing grow/relocate path.  An
 * exact-fit MBR image checks the pre-existing MBR signature rewrite.
 *
 * No console, mounts or host partitioning tools are needed.
 *
 * Build & run (from the repository root):
 *   cc -O1 -g -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE \
 *      -Isrc -o /tmp/opencode/gpt_exact_fit_test \
 *      test/gpt_exact_fit_test.c src/image.c src/util.c
 *   /tmp/opencode/gpt_exact_fit_test
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "image.h"

#define SECTOR        512u
#define IMAGE_SECTORS 8192u /* 4 MiB */
#define IMAGE_BYTES   ((uint64_t)IMAGE_SECTORS * SECTOR)
#define ENTRIES_LBA   2u
#define NUM_ENTRIES   128u
#define ENTRY_SIZE    128u
#define ENTRIES_LEN   (NUM_ENTRIES * ENTRY_SIZE) /* 32 sectors */
#define BACKUP_LBA    (IMAGE_SECTORS - 1u)
#define B_ENTRIES_LBA (BACKUP_LBA - 32u)
#define FIRST_USABLE  34u
#define LAST_USABLE   (B_ENTRIES_LBA - 1u)
#define PART_FIRST    2048u
#define PART_LAST     4095u

static int n_pass, n_fail;

static void
check(int cond, const char *msg) {
  if(cond) {
    n_pass++;
    printf("  ok: %s\n", msg);
  } else {
    n_fail++;
    printf("  FAIL: %s\n", msg);
  }
}

/* ------------------------------------------------------------------ */
/* small helpers (independent of src/image.c)                          */
/* ------------------------------------------------------------------ */

static uint32_t
t_crc32(const unsigned char *buf, size_t len) {
  uint32_t c = 0xFFFFFFFFu;

  for(size_t i = 0; i < len; i++) {
    c ^= buf[i];
    for(int k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
  }
  return c ^ 0xFFFFFFFFu;
}

static uint32_t
rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}
static uint64_t
rd64(const unsigned char *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}
static void
wr32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
  p[2] = (unsigned char)(v >> 16);
  p[3] = (unsigned char)(v >> 24);
}
static void
wr64(unsigned char *p, uint64_t v) {
  wr32(p, (uint32_t)v);
  wr32(p + 4, (uint32_t)(v >> 32));
}

static int
hdr_crc_ok(const unsigned char *hdr) {
  uint32_t size = rd32(hdr + 12);
  unsigned char tmp[512];

  if(size < 92 || size > SECTOR) {
    return 0;
  }
  memcpy(tmp, hdr, size);
  wr32(tmp + 16, 0);
  return t_crc32(tmp, size) == rd32(hdr + 16);
}

/* Original on-disk GUID bytes (fixed, distinctive). */
static const unsigned char ORIG_DISK_GUID[16] = {
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33,
    0x44, 0x44, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55};
static const unsigned char ORIG_PART_GUID[16] = {
    0x66, 0x66, 0x66, 0x66, 0x77, 0x77, 0x88, 0x88,
    0x99, 0x99, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa};
/* ESP type GUID, on-disk layout. */
static const unsigned char ESP_TYPE[16] = {
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11,
    0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b};

static void
gpt_header(unsigned char *hdr, uint64_t my, uint64_t alt, uint64_t ents_lba,
           uint32_t ents_crc) {
  memset(hdr, 0, SECTOR);
  memcpy(hdr, "EFI PART", 8);
  wr32(hdr + 8, 0x00010000u);
  wr32(hdr + 12, 92);
  wr64(hdr + 24, my);
  wr64(hdr + 32, alt);
  wr64(hdr + 40, FIRST_USABLE);
  wr64(hdr + 48, LAST_USABLE);
  memcpy(hdr + 56, ORIG_DISK_GUID, 16);
  wr64(hdr + 72, ents_lba);
  wr32(hdr + 80, NUM_ENTRIES);
  wr32(hdr + 84, ENTRY_SIZE);
  wr32(hdr + 88, ents_crc);
  wr32(hdr + 16, t_crc32(hdr, 92)); /* CRC field still zero here */
}

/* Build the synthetic GPT image into buf (IMAGE_BYTES, zero-filled). */
static void
build_gpt_image(unsigned char *buf) {
  unsigned char *ents = calloc(1, ENTRIES_LEN);
  unsigned char *e    = ents; /* entry 0 */
  uint32_t       ecrc;

  memset(buf, 0, (size_t)IMAGE_BYTES);

  /* Protective MBR. */
  buf[440] = 0x78;
  buf[441] = 0x56;
  buf[442] = 0x34;
  buf[443] = 0x12;
  unsigned char *pe = buf + 446;
  pe[1] = 0x02;
  pe[4] = 0xEE;
  pe[5] = 0xFE;
  pe[6] = 0xFF;
  pe[7] = 0xFF;
  wr32(pe + 8, 1);
  wr32(pe + 12, IMAGE_SECTORS - 1);
  buf[510] = 0x55;
  buf[511] = 0xAA;

  memcpy(e, ESP_TYPE, 16);
  memcpy(e + 16, ORIG_PART_GUID, 16);
  wr64(e + 32, PART_FIRST);
  wr64(e + 40, PART_LAST);
  const char *name = "EXACTFIT"; /* UTF-16LE, as GPT requires */
  for(int i = 0; name[i]; i++) {
    e[56 + 2 * i]     = (unsigned char)name[i];
    e[56 + 2 * i + 1] = 0;
  }
  ecrc = t_crc32(ents, ENTRIES_LEN);

  gpt_header(buf + SECTOR, 1, BACKUP_LBA, ENTRIES_LBA, ecrc);
  memcpy(buf + (size_t)ENTRIES_LBA * SECTOR, ents, ENTRIES_LEN);
  gpt_header(buf + (size_t)BACKUP_LBA * SECTOR, BACKUP_LBA, 1,
             B_ENTRIES_LBA, ecrc);
  memcpy(buf + (size_t)B_ENTRIES_LBA * SECTOR, ents, ENTRIES_LEN);

  /* Distinctive payload inside the partition (not a real filesystem). */
  memset(buf + (size_t)PART_FIRST * SECTOR, 0x5A, SECTOR);
  free(ents);
}

static void
build_mbr_image(unsigned char *buf) {
  memset(buf, 0, (size_t)IMAGE_BYTES);
  buf[440] = 0x78;
  buf[441] = 0x56;
  buf[442] = 0x34;
  buf[443] = 0x12;
  unsigned char *pe = buf + 446;
  pe[4]             = 0x0C;
  wr32(pe + 8, PART_FIRST);
  wr32(pe + 12, PART_LAST - PART_FIRST + 1);
  buf[510] = 0x55;
  buf[511] = 0xAA;
}

/* Write img to a fresh temp file, return its fd (or -1). */
static int
temp_image_fd(const unsigned char *img, uint64_t len) {
  char tmpl[64];
  int  fd;

  snprintf(tmpl, sizeof(tmpl), "/tmp/opencode/gpt-exact-fit-XXXXXX");
  fd = mkstemp(tmpl);
  if(fd < 0) {
    snprintf(tmpl, sizeof(tmpl), "/tmp/gpt-exact-fit-XXXXXX");
    fd = mkstemp(tmpl);
  }
  if(fd < 0) {
    return -1;
  }
  unlink(tmpl); /* fd stays valid for lseek/read; name not needed */
  uint64_t left = len;
  const unsigned char *p = img;
  while(left) {
    size_t chunk = left > 65536 ? 65536 : (size_t)left;
    ssize_t n    = write(fd, p, chunk);
    if(n <= 0) {
      close(fd);
      return -1;
    }
    p += n;
    left -= (uint64_t)n;
  }
  return fd;
}

/* Run image_build_patches() over img and apply the resulting patches
 * onto a scratch copy of img.  out must hold out_len bytes; img is
 * copied into its first img_len bytes and the rest zeroed.  Returns 0
 * on success (ps filled, caller frees with image_patchset_free). */
static int
run_case(const unsigned char *img, uint64_t img_len, uint64_t dev_len,
         int uuid_mode, const unsigned char *custom_guid,
         unsigned char *out, uint64_t out_len, image_patchset_t *ps) {
  int           fd = temp_image_fd(img, img_len);
  image_opts_t  opts;
  char          err[128] = "";
  int           rc;

  if(fd < 0) {
    return -1;
  }
  memset(&opts, 0, sizeof(opts));
  /* memset leaves grub_default/timeout at 0, which requests a grub
   * edit and makes the builder refuse every case; production always
   * passes -1 (leave unchanged). */
  opts.grub_default = -1;
  opts.grub_timeout = -1;
  opts.uuid_mode    = uuid_mode;
  if(custom_guid) {
    memcpy(opts.guid, custom_guid, 16);
  }
  rc = image_build_patches(fd, img_len, dev_len, SECTOR, &opts, ps, err,
                           sizeof(err));
  close(fd);
  if(rc != 0) {
    printf("  image_build_patches failed: %s\n", err);
    return -1;
  }
  memset(out, 0, (size_t)out_len);
  memcpy(out, img, (size_t)img_len);
  image_patch_buffer(ps, 0, out, (size_t)out_len);
  return 0;
}

static int
patches_within(const image_patchset_t *ps, uint64_t limit) {
  for(int i = 0; i < ps->count; i++) {
    const image_patch_t *p = &ps->patches[i];
    if(p->off > limit || (uint64_t)p->off + p->len > limit) {
      return 0;
    }
  }
  return 1;
}

/* Validate a primary+backup GPT pair living at the in-image locations
 * (my/alt/entries as in the fixture).  want_disk is NULL for "changed
 * from the original, exact value not prescribed" (random mode);
 * part_rewritten is 0 for the uuid=keep control. */
static void
check_gpt_pair(const unsigned char *out, const unsigned char *disk_guid,
               const char *label, int part_rewritten) {
  char           msg[192];
  const unsigned char *h  = out + SECTOR;
  const unsigned char *bh = out + (size_t)BACKUP_LBA * SECTOR;
  const unsigned char *ents =
      out + (size_t)ENTRIES_LBA * SECTOR;
  const unsigned char *bents =
      out + (size_t)B_ENTRIES_LBA * SECTOR;
  uint32_t ecrc = rd32(h + 88);

  snprintf(msg, sizeof(msg), "%s: primary header (My=1 Alt=backup Entries=%u) + CRC",
           label, ENTRIES_LBA);
  check(!memcmp(h, "EFI PART", 8) && rd64(h + 24) == 1 &&
            rd64(h + 32) == BACKUP_LBA && rd64(h + 72) == ENTRIES_LBA &&
            rd64(h + 40) == FIRST_USABLE && rd64(h + 48) == LAST_USABLE &&
            hdr_crc_ok(h),
        msg);

  snprintf(msg, sizeof(msg), "%s: backup header (My=backup Alt=1 Entries=%u) + CRC",
           label, B_ENTRIES_LBA);
  check(!memcmp(bh, "EFI PART", 8) && rd64(bh + 24) == BACKUP_LBA &&
            rd64(bh + 32) == 1 && rd64(bh + 72) == B_ENTRIES_LBA &&
            rd64(bh + 40) == FIRST_USABLE && rd64(bh + 48) == LAST_USABLE &&
            hdr_crc_ok(bh),
        msg);

  snprintf(msg, sizeof(msg), "%s: entries CRC fresh in both headers", label);
  check(ecrc == t_crc32(ents, ENTRIES_LEN) &&
            ecrc == t_crc32(bents, ENTRIES_LEN) && rd32(bh + 88) == ecrc,
        msg);

  snprintf(msg, sizeof(msg), "%s: backup entries identical to primary", label);
  check(!memcmp(ents, bents, ENTRIES_LEN), msg);

  if(disk_guid) {
    snprintf(msg, sizeof(msg), "%s: disk GUID == expected, primary == backup", label);
    check(!memcmp(h + 56, disk_guid, 16) && !memcmp(bh + 56, disk_guid, 16),
          msg);
  } else {
    snprintf(msg, sizeof(msg), "%s: disk GUID rewritten, primary == backup", label);
    check(memcmp(h + 56, ORIG_DISK_GUID, 16) != 0 &&
              !memcmp(h + 56, bh + 56, 16),
          msg);
  }

  snprintf(msg, sizeof(msg),
           "%s: partition GUID %s + primary==backup, type/span/name kept",
           label, part_rewritten ? "rewritten" : "preserved");
  check((part_rewritten ? memcmp(ents + 16, ORIG_PART_GUID, 16) != 0
                        : !memcmp(ents + 16, ORIG_PART_GUID, 16)) &&
            !memcmp(ents + 16, bents + 16, 16) && !memcmp(ents, ESP_TYPE, 16) &&
            rd64(ents + 32) == PART_FIRST && rd64(ents + 40) == PART_LAST &&
            ents[56] == 'E' && ents[57] == 0,
        msg);

  snprintf(msg, sizeof(msg), "%s: unused entries stay empty", label);
  int unused_ok = 1;
  for(uint32_t i = 1; i < NUM_ENTRIES; i++) {
    if(memcmp(ents + (size_t)i * ENTRY_SIZE, bents + (size_t)i * ENTRY_SIZE,
              ENTRY_SIZE) != 0 ||
       memcmp(ents + (size_t)i * ENTRY_SIZE, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0", 16) != 0) {
      unused_ok = 0;
    }
  }
  check(unused_ok, msg);
}

/* ------------------------------------------------------------------ */

static void
test_exact_fit_random(const unsigned char *img) {
  unsigned char    *out = malloc((size_t)IMAGE_BYTES);
  image_patchset_t  ps;

  printf("exact fit (device == image), uuid=random:\n");
  check(run_case(img, IMAGE_BYTES, IMAGE_BYTES, IMAGE_UUID_RANDOM, NULL,
                 out, IMAGE_BYTES, &ps) == 0,
        "build_patches succeeds");
  check(ps.table_type == 2 && ps.n_parts == 1, "GPT with 1 partition detected");
  check(!ps.gpt_grown, "GPT not relocated/grown on an exact fit");
  check(ps.fs_patched, "IDs reported patched");
  check(patches_within(&ps, IMAGE_BYTES),
        "no patch extends past the exact-fit device end");
  check_gpt_pair(out, NULL, "random", 1);
  check(out[510] == 0x55 && out[511] == 0xAA &&
            out[440] == 0x78 && out[441] == 0x56,
        "protective MBR untouched by in-place GPT rewrite");
  check(out[(size_t)PART_FIRST * SECTOR] == 0x5A,
        "partition payload untouched");
  image_patchset_free(&ps);
  free(out);
}

static void
test_exact_fit_custom(const unsigned char *img) {
  unsigned char    *out = malloc((size_t)IMAGE_BYTES);
  unsigned char     custom[16];
  image_patchset_t  ps;

  printf("exact fit (device == image), uuid=custom:\n");
  check(image_guid_parse("123e4567-e89b-42d3-a456-426614174000", custom) == 0,
        "custom GUID parses");
  check(run_case(img, IMAGE_BYTES, IMAGE_BYTES, IMAGE_UUID_CUSTOM, custom,
                 out, IMAGE_BYTES, &ps) == 0,
        "build_patches succeeds");
  check(!ps.gpt_grown && ps.fs_patched, "custom IDs patched in place, not grown");
  check(patches_within(&ps, IMAGE_BYTES),
        "no patch extends past the exact-fit device end");
  /* disk GUID must be exactly the custom one; partition GUIDs random */
  check_gpt_pair(out, custom, "custom", 1);
  image_patchset_free(&ps);
  free(out);
}

static void
test_exact_fit_keep(const unsigned char *img) {
  unsigned char    *out = malloc((size_t)IMAGE_BYTES);
  image_patchset_t  ps;

  printf("exact fit (device == image), uuid=keep (control):\n");
  check(run_case(img, IMAGE_BYTES, IMAGE_BYTES, IMAGE_UUID_KEEP, NULL, out,
                 IMAGE_BYTES, &ps) == 0,
        "build_patches succeeds");
  check(!ps.gpt_grown && !ps.fs_patched, "nothing patched or grown");
  check(!memcmp(out, img, (size_t)IMAGE_BYTES),
        "output byte-identical to the image (IDs preserved)");
  check_gpt_pair(out, ORIG_DISK_GUID, "keep", 0);
  image_patchset_free(&ps);
  free(out);
}

static void
test_larger_device(const unsigned char *img) {
  uint64_t          dev_bytes = IMAGE_BYTES * 2;
  unsigned char    *out       = malloc((size_t)dev_bytes);
  image_patchset_t  ps;
  uint64_t          dev_last   = dev_bytes / SECTOR - 1;
  uint64_t          b_ents     = dev_last - 32;
  const unsigned char *h  = out + SECTOR;
  const unsigned char *bh = out + (size_t)dev_last * SECTOR;
  const unsigned char *ents = out + (size_t)ENTRIES_LBA * SECTOR;
  const unsigned char *bents = out + (size_t)b_ents * SECTOR;

  printf("larger device (2x image), uuid=random (grow control):\n");
  check(run_case(img, IMAGE_BYTES, dev_bytes, IMAGE_UUID_RANDOM, NULL, out,
                 dev_bytes, &ps) == 0,
        "build_patches succeeds");
  check(ps.gpt_grown, "GPT grown/relocated onto the larger device");
  check(rd64(h + 24) == 1 && rd64(h + 32) == dev_last &&
            rd64(h + 72) == ENTRIES_LBA && hdr_crc_ok(h),
        "primary: Alt at device end, header CRC valid");
  check(rd64(bh + 24) == dev_last && rd64(bh + 32) == 1 &&
            rd64(bh + 72) == b_ents && hdr_crc_ok(bh),
        "backup at device end: My=device-last Alt=1 Entries set, CRC valid");
  check(rd32(h + 88) == t_crc32(ents, ENTRIES_LEN) &&
            rd32(bh + 88) == rd32(h + 88) && !memcmp(ents, bents, ENTRIES_LEN),
        "entries + fresh CRC consistent primary/backup");
  check(memcmp(h + 56, ORIG_DISK_GUID, 16) != 0 &&
            !memcmp(h + 56, bh + 56, 16) &&
            memcmp(ents + 16, ORIG_PART_GUID, 16) != 0,
        "disk + partition GUIDs rewritten on grow path");
  image_patchset_free(&ps);
  free(out);
}

static void
test_exact_fit_mbr(const unsigned char *img) {
  unsigned char    *out = malloc((size_t)IMAGE_BYTES);
  image_patchset_t  ps;

  printf("exact fit (device == image), MBR, uuid=random (control):\n");
  check(run_case(img, IMAGE_BYTES, IMAGE_BYTES, IMAGE_UUID_RANDOM, NULL, out,
                 IMAGE_BYTES, &ps) == 0,
        "build_patches succeeds");
  check(ps.table_type == 1, "MBR detected");
  check(memcmp(out + 440, img + 440, 4) != 0,
        "MBR disk signature rewritten on exact fit");
  check(out[510] == 0x55 && out[511] == 0xAA, "MBR signature bytes intact");
  image_patchset_free(&ps);
  free(out);
}

int
main(void) {
  unsigned char *gpt = malloc((size_t)IMAGE_BYTES);
  unsigned char *mbr = malloc((size_t)IMAGE_BYTES);

  if(!gpt || !mbr) {
    perror("malloc");
    return 2;
  }
  build_gpt_image(gpt);
  build_mbr_image(mbr);

  /* fixture sanity: the image itself must be a valid GPT */
  check(hdr_crc_ok(gpt + SECTOR) &&
            hdr_crc_ok(gpt + (size_t)BACKUP_LBA * SECTOR) &&
            rd32(gpt + SECTOR + 88) ==
                t_crc32(gpt + (size_t)ENTRIES_LBA * SECTOR, ENTRIES_LEN),
        "fixture: primary/backup headers + entries CRC valid");

  test_exact_fit_random(gpt);
  test_exact_fit_custom(gpt);
  test_exact_fit_keep(gpt);
  test_larger_device(gpt);
  test_exact_fit_mbr(mbr);

  free(gpt);
  free(mbr);
  printf("\ngpt-exact-fit: PASS=%d FAIL=%d\n", n_pass, n_fail);
  return n_fail ? 1 : 0;
}
