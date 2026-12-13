/* PS5 Etcher - source format recognition regression (host build only)
 *
 * Builds small regular-file fixtures in /tmp/opencode and checks:
 *   - GPT/MBR/ISO9660/FAT-superfloppy structures are recognized with
 *     defensible bounds/CRC checks;
 *   - known compressed/archive prefixes are rejected by the clean
 *     PC-recovery gate regardless of the file name;
 *   - garbage is rejected by the gate but ordinary custom raw flashing
 *     (image_build_patches) is not blocked;
 *   - uuid=keep leaves a GPT image (including its partition GUID) byte-
 *     identical;
 *   - probing/gating never modifies the fixture.
 *
 * Build & run (from the repository root):
 *   cc -O1 -g -Wall -Wextra -Wno-unused-parameter -D_GNU_SOURCE \
 *      -Isrc -o /tmp/opencode/image_probe_test \
 *      test/image_probe_test.c src/image.c src/util.c
 *   /tmp/opencode/image_probe_test
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "image.h"

#define SECTOR      512u
#define GPT_SECTORS 8192u
#define GPT_BYTES   ((uint64_t)GPT_SECTORS * SECTOR)
#define ENTRIES_LBA 2u
#define NUM_ENTRIES 128u
#define ENTRY_SIZE  128u
#define ENTRIES_LEN (NUM_ENTRIES * ENTRY_SIZE)
#define BACKUP_LBA  (GPT_SECTORS - 1u)
#define B_ENTRIES   (BACKUP_LBA - 32u)
#define LAST_USABLE (B_ENTRIES - 1u)

static int         n_pass, n_fail;
static char        tmpdir[256];
static unsigned char gpt_image[GPT_BYTES];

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

static uint16_t
rd16(const unsigned char *p) {
  return (uint16_t)(p[0] | (p[1] << 8));
}
static void
wr16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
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

static void
gpt_header(unsigned char *h, uint64_t my, uint64_t alt, uint64_t entries_lba,
           uint32_t entries_crc) {
  memset(h, 0, 512);
  memcpy(h, "EFI PART", 8);
  wr32(h + 8, 0x00010000u);
  wr32(h + 12, 92);
  wr64(h + 24, my);
  wr64(h + 32, alt);
  wr64(h + 40, 34);
  wr64(h + 48, LAST_USABLE);
  memcpy(h + 56, "\x11\x11\x11\x11\x22\x22\x33\x33\x44\x44\x55\x55\x55\x55\x55\x55", 16);
  wr64(h + 72, entries_lba);
  wr32(h + 80, NUM_ENTRIES);
  wr32(h + 84, ENTRY_SIZE);
  wr32(h + 88, entries_crc);
  wr32(h + 16, 0);
  wr32(h + 16, t_crc32(h, 92));
}

static void
build_gpt(void) {
  static const unsigned char esp_type[16] = {
      0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
      0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B};
  static const unsigned char part_guid[16] = {
      0x66, 0x66, 0x66, 0x66, 0x77, 0x77, 0x48, 0x88,
      0x89, 0x99, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
  unsigned char *mbr = gpt_image;
  unsigned char *ents = gpt_image + ENTRIES_LBA * SECTOR;
  unsigned char *hdr = gpt_image + SECTOR;
  uint32_t       ecrc;

  memset(gpt_image, 0, sizeof(gpt_image));

  mbr[510] = 0x55;
  mbr[511] = 0xAA;
  mbr[446 + 4] = 0xEE;
  wr32(mbr + 446 + 8, 1);
  wr32(mbr + 446 + 12, GPT_SECTORS - 1);

  memcpy(ents, esp_type, 16);
  memcpy(ents + 16, part_guid, 16);
  wr64(ents + 32, 2048);
  wr64(ents + 40, 4095);
  ecrc = t_crc32(ents, ENTRIES_LEN);

  gpt_header(hdr, 1, BACKUP_LBA, ENTRIES_LBA, ecrc);
  memcpy(gpt_image + B_ENTRIES * SECTOR, ents, ENTRIES_LEN);
  gpt_header(gpt_image + BACKUP_LBA * SECTOR, BACKUP_LBA, 1, B_ENTRIES, ecrc);
}

static void
build_mbr(unsigned char *img, size_t len) {
  unsigned char *e = img + 446;

  memset(img, 0, len);
  img[510] = 0x55;
  img[511] = 0xAA;
  e[0] = 0x80;
  e[4] = 0x83;
  wr32(e + 8, 2048);
  wr32(e + 12, (uint32_t)(len / SECTOR - 2048));
}

static void
build_iso(unsigned char *img, size_t len) {
  unsigned char *pvd = img + 16 * 2048;
  unsigned char *br = img + 17 * 2048;
  unsigned char *cat = img + 20 * 2048;
  uint32_t       total = (uint32_t)(len / 2048);
  uint32_t       sum = 0;

  memset(img, 0, len);
  pvd[0] = 1;
  memcpy(pvd + 1, "CD001", 5);
  pvd[6] = 1;
  wr32(pvd + 80, total);
  wr32(pvd + 84, total);
  wr32(pvd + 128, 2048);
  wr32(pvd + 132, 2048);

  br[0] = 0;
  memcpy(br + 1, "CD001", 5);
  br[6] = 1;
  memcpy(br + 7, "EL TORITO SPECIFICATION", 23);
  wr32(br + 71, 20);

  cat[0] = 1;
  cat[1] = 0;
  cat[30] = 0x55;
  cat[31] = 0xAA;
  for(int i = 0; i < 16; i++) {
    sum += rd16(cat + i * 2);
  }
  wr16(cat + 28, (uint16_t)(0 - sum));
  cat[32] = 0x88;
  cat[36] = 1;
}

static void
build_fat(unsigned char *img, size_t len) {
  unsigned char *bs = img;

  memset(img, 0, len);
  bs[0] = 0xEB;
  bs[1] = 0x3C;
  bs[2] = 0x90;
  memcpy(bs + 3, "MSWIN4.1", 8);
  wr16(bs + 11, 512);
  bs[13] = 1;
  wr16(bs + 14, 32);
  bs[16] = 2;
  wr16(bs + 19, 0);
  bs[21] = 0xF8;
  wr16(bs + 22, 0);
  wr16(bs + 24, 63);
  wr16(bs + 26, 255);
  wr32(bs + 32, (uint32_t)(len / 512));
  wr32(bs + 36, 1);
  bs[64] = 0x80;
  bs[66] = 0x29;
  wr32(bs + 67, 0x12345678);
  memcpy(bs + 71, "NO NAME    ", 11);
  memcpy(bs + 82, "FAT32   ", 8);
  bs[510] = 0x55;
  bs[511] = 0xAA;
}

static int
path_join(char *out, size_t cap, const char *name) {
  int n = snprintf(out, cap, "%s/%s", tmpdir, name);
  return n > 0 && (size_t)n < cap ? 0 : -1;
}

static int
write_file(const char *name, const void *buf, size_t len) {
  char    path[512];
  int     fd;
  size_t  off = 0;

  if(path_join(path, sizeof(path), name) != 0) {
    return -1;
  }
  fd = open(path, O_CREAT | O_TRUNC | O_RDWR, 0600);
  if(fd < 0) {
    return -1;
  }
  while(off < len) {
    ssize_t n = write(fd, (const unsigned char *)buf + off, len - off);
    if(n <= 0) {
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  close(fd);
  return 0;
}

static unsigned char *
read_file(const char *name, size_t *len) {
  char           path[512];
  struct stat    st;
  unsigned char *buf;
  int            fd;
  size_t         off = 0;

  *len = 0;
  if(path_join(path, sizeof(path), name) != 0 || stat(path, &st) != 0 ||
     !S_ISREG(st.st_mode) || st.st_size < 0) {
    return NULL;
  }
  buf = malloc((size_t)st.st_size ? (size_t)st.st_size : 1);
  if(!buf) {
    return NULL;
  }
  fd = open(path, O_RDONLY);
  if(fd < 0) {
    free(buf);
    return NULL;
  }
  while(off < (size_t)st.st_size) {
    ssize_t n = read(fd, buf + off, (size_t)st.st_size - off);
    if(n <= 0) {
      close(fd);
      free(buf);
      return NULL;
    }
    off += (size_t)n;
  }
  close(fd);
  *len = (size_t)st.st_size;
  return buf;
}

static int
same_bytes(const char *a, const char *b) {
  size_t         la = 0, lb = 0;
  unsigned char *ba = read_file(a, &la);
  unsigned char *bb = read_file(b, &lb);
  int            eq = ba && bb && la == lb && !memcmp(ba, bb, la);

  free(ba);
  free(bb);
  return eq;
}

static char *
fx(const char *name) {
  static char p[512];
  path_join(p, sizeof(p), name);
  return p;
}

/* Open a fixture as a regular descriptor, mirroring the flash worker's
 * pinned/staged-fd interface. */
static int
open_fixture(const char *name, struct stat *st) {
  char path[512];
  int  fd;

  if(path_join(path, sizeof(path), name) != 0 ||
     (fd = open(path, O_RDONLY)) < 0) {
    return -1;
  }
  if(fstat(fd, st) != 0 || !S_ISREG(st->st_mode) || st->st_size < 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static int
probe_fixture(const char *name, image_probe_t *out, char *err, size_t errlen) {
  struct stat st;
  int         fd = open_fixture(name, &st);
  int         rc;

  if(fd < 0) {
    snprintf(err, errlen, "cannot open fixture %s", name);
    return -1;
  }
  rc = image_probe_fd(fd, (uint64_t)st.st_size, out, err, errlen);
  close(fd);
  return rc;
}

static int
gate_fixture(const char *name, image_probe_t *out, char *err, size_t errlen) {
  struct stat st;
  int         fd = open_fixture(name, &st);
  int         rc;

  if(fd < 0) {
    snprintf(err, errlen, "cannot open fixture %s", name);
    return IMAGE_RECOVERY_IO;
  }
  rc = image_require_recovery_fd(fd, (uint64_t)st.st_size, out, err, errlen);
  close(fd);
  return rc;
}

static void
test_structures(void) {
  image_probe_t p;
  char          err[256];
  int           rc;
  unsigned char mbr[2 * 1024 * 1024];
  unsigned char iso[256 * 2048];
  unsigned char fat[1024 * 1024];

  printf("structures\n");

  if(write_file("valid-gpt.img", gpt_image, sizeof(gpt_image)) != 0) {
    check(0, "write GPT fixture");
    return;
  }
  rc = probe_fixture("valid-gpt.img", &p, err, sizeof(err));
  check(rc == 0 && (p.structures & IMAGE_STRUCT_GPT) &&
            p.partitions == 1 && (p.boot_evidence & IMAGE_BOOT_GPT_ESP) &&
            !p.boot_validated,
        "valid GPT recognized (1 ESP partition, boot not validated)");
  check(gate_fixture("valid-gpt.img", &p, err, sizeof(err)) == IMAGE_RECOVERY_OK,
        "valid GPT accepted by recovery gate");

  build_mbr(mbr, sizeof(mbr));
  if(write_file("valid-mbr.img", mbr, sizeof(mbr)) != 0) {
    check(0, "write MBR fixture");
    return;
  }
  rc = probe_fixture("valid-mbr.img", &p, err, sizeof(err));
  check(rc == 0 && (p.structures & IMAGE_STRUCT_MBR) && p.partitions == 1 &&
            (p.boot_evidence & IMAGE_BOOT_MBR_ACTIVE),
        "valid active MBR recognized");
  check(gate_fixture("valid-mbr.img", &p, err, sizeof(err)) == IMAGE_RECOVERY_OK,
        "valid MBR accepted by recovery gate");

  /* Partition start LBA 0 is not a defensible MBR entry. */
  memset(mbr, 0, sizeof(mbr));
  mbr[510] = 0x55;
  mbr[511] = 0xAA;
  mbr[446] = 0x80;
  mbr[446 + 4] = 0x83;
  wr32(mbr + 446 + 8, 0);
  wr32(mbr + 446 + 12, 2048);
  if(write_file("mbr-start-zero.img", mbr, sizeof(mbr)) != 0) {
    check(0, "write start-zero MBR fixture");
    return;
  }
  rc = probe_fixture("mbr-start-zero.img", &p, err, sizeof(err));
  check(rc == 0 && p.structures == IMAGE_STRUCT_NONE,
        "MBR partition with start LBA 0 is not recognized");

  /* A protective-only MBR is not an MBR image, and a corrupt GUID header
   * must not fall through to the MBR probe. */
  {
    unsigned char *bad = malloc(sizeof(gpt_image));

    if(!bad) {
      check(0, "allocate corrupt-GPT fixture");
    } else {
      memcpy(bad, gpt_image, sizeof(gpt_image));
      bad[SECTOR + 16] ^= 0x01; /* break the primary header CRC */
      if(write_file("protective-only-bad-gpt.img", bad, sizeof(gpt_image)) !=
         0) {
        check(0, "write corrupt-GPT fixture");
      } else {
        rc = probe_fixture("protective-only-bad-gpt.img", &p, err,
                           sizeof(err));
        check(rc == 0 && p.structures == IMAGE_STRUCT_NONE,
              "invalid protective-only GPT is not accepted as MBR");
        check(gate_fixture("protective-only-bad-gpt.img", &p, err,
                           sizeof(err)) == IMAGE_RECOVERY_UNRECOGNIZED,
              "corrupt protective-only GPT is refused");
      }
      free(bad);
    }
  }

  /* entries_lba overflow: (2 + 2^55) * 512 wraps to ENTRIES_LBA*512
   * (mod 2^64), so a parser that multiplies before bounds-checking
   * accepts this header and reads the real entries at the wrapped
   * offset with passing CRCs.  Why it matters: every later GPT offset
   * (backup, partitions, patches) is derived from these LBAs.  Fix:
   * bounds-check entries_lba against image_size/512 by division in
   * gpt_read (and the backup-header equivalents). */
  {
    unsigned char *bad = malloc(sizeof(gpt_image));

    if(!bad) {
      check(0, "allocate wrapping-entries GPT fixture");
    } else {
      unsigned char *hdr = bad + SECTOR;

      memcpy(bad, gpt_image, sizeof(gpt_image));
      wr64(hdr + 72, (uint64_t)ENTRIES_LBA + (1ull << 55));
      wr32(hdr + 16, 0);
      wr32(hdr + 16, t_crc32(hdr, 92));
      if(write_file("gpt-wrap-entries.img", bad, sizeof(gpt_image)) != 0) {
        check(0, "write wrapping-entries GPT fixture");
      } else {
        rc = probe_fixture("gpt-wrap-entries.img", &p, err, sizeof(err));
        check(rc == 0 && p.structures == IMAGE_STRUCT_NONE,
              "GPT entries_lba wrapping *512 past 2^64 is rejected, not "
              "read at the wrapped offset");
        check(gate_fixture("gpt-wrap-entries.img", &p, err, sizeof(err)) ==
                  IMAGE_RECOVERY_UNRECOGNIZED,
              "wrapping-entries GPT refused by recovery gate");
      }
      free(bad);
    }
  }

  /* Partition first/last both offset by 2^55: s*512 wraps to the real
   * partition offset and (n-s+1)*512 to the real size, so without a
   * bounds check against the image size in sectors a FAT serial patch
   * lands at the wrapped in-image offset.  Fix: skip partitions whose
   * first LBA is outside the image before multiplying (in
   * image_build_patches / image_grub_scan). */
  {
    unsigned char *img = malloc(sizeof(gpt_image));

    if(!img) {
      check(0, "allocate wrapping-partition GPT fixture");
    } else {
      unsigned char *ents = img + ENTRIES_LBA * SECTOR;
      unsigned char *hdr  = img + SECTOR;
      unsigned char *bhdr = img + BACKUP_LBA * SECTOR;
      uint32_t       ecrc;

      memcpy(img, gpt_image, sizeof(gpt_image));
      build_fat(img + 2048 * SECTOR, 2048 * SECTOR);
      wr64(ents + 32, 2048ull + (1ull << 55));
      wr64(ents + 40, 4095ull + (1ull << 55));
      ecrc = t_crc32(ents, ENTRIES_LEN);
      memcpy(img + B_ENTRIES * SECTOR, ents, ENTRIES_LEN);
      wr32(hdr + 88, ecrc);
      wr32(hdr + 16, 0);
      wr32(hdr + 16, t_crc32(hdr, 92));
      wr32(bhdr + 88, ecrc);
      wr32(bhdr + 16, 0);
      wr32(bhdr + 16, t_crc32(bhdr, 92));
      if(write_file("gpt-wrap-part.img", img, sizeof(gpt_image)) != 0) {
        check(0, "write wrapping-partition GPT fixture");
      } else {
        image_opts_t     opts2;
        image_patchset_t ps2;
        int              fd2, rc2, serial_patch = 0;

        memset(&opts2, 0, sizeof(opts2));
        opts2.uuid_mode     = IMAGE_UUID_RANDOM;
        opts2.grub_default  = -1; /* production default: no grub edit */
        opts2.grub_timeout  = -1;
        fd2             = open(fx("gpt-wrap-part.img"), O_RDONLY);
        rc2             = fd2 < 0
                              ? -1
                              : image_build_patches(
                                    fd2, sizeof(gpt_image), sizeof(gpt_image),
                                    SECTOR, &opts2, &ps2, err, sizeof(err));
        if(fd2 >= 0) {
          for(int i = 0; i < ps2.count; i++) {
            if(ps2.patches[i].off == 2048ull * SECTOR) {
              serial_patch = 1;
            }
          }
          image_patchset_free(&ps2);
          close(fd2);
        }
        check(rc2 == 0 && !serial_patch,
              "GPT partition with wrapping first LBA gets no FAT patch "
              "at the wrapped offset");
      }
      free(img);
    }
  }

  build_iso(iso, sizeof(iso));
  if(write_file("valid.iso", iso, sizeof(iso)) != 0) {
    check(0, "write ISO fixture");
    return;
  }
  rc = probe_fixture("valid.iso", &p, err, sizeof(err));
  check(rc == 0 && (p.structures & IMAGE_STRUCT_ISO9660) &&
            (p.boot_evidence & IMAGE_BOOT_ISO_ELTORITO) && !p.boot_validated,
        "valid ISO9660 PVD + El Torito recognized");
  check(gate_fixture("valid.iso", &p, err, sizeof(err)) ==
            IMAGE_RECOVERY_OK,
        "valid ISO accepted by recovery gate");

  build_fat(fat, sizeof(fat));
  if(write_file("valid-fat.img", fat, sizeof(fat)) != 0) {
    check(0, "write FAT fixture");
    return;
  }
  rc = probe_fixture("valid-fat.img", &p, err, sizeof(err));
  check(rc == 0 && (p.structures & IMAGE_STRUCT_FS) &&
            (p.fs_kind & IMAGE_FS_FAT),
        "FAT32 superfloppy recognized");
  check(gate_fixture("valid-fat.img", &p, err, sizeof(err)) == IMAGE_RECOVERY_OK,
        "FAT superfloppy accepted by recovery gate");

  /* The old parser treated any 0x55AA tail as a superfloppy/pure ISO. */
  memset(mbr, 0x55, sizeof(mbr));
  mbr[510] = 0x55;
  mbr[511] = 0xAA;
  if(write_file("garbage.img", mbr, sizeof(mbr)) != 0) {
    check(0, "write garbage fixture");
    return;
  }
  rc = probe_fixture("garbage.img", &p, err, sizeof(err));
  check(rc == 0 && p.structures == IMAGE_STRUCT_NONE && !p.compressed,
        "0x55AA garbage is unrecognized, not superfloppy/ISO");
  check(gate_fixture("garbage.img", &p, err, sizeof(err)) ==
            IMAGE_RECOVERY_UNRECOGNIZED,
        "garbage refused by recovery gate");

  /* A CD001-looking marker with an invalid descriptor must not count. */
  iso[16 * 2048] = 0;
  if(write_file("fake-cd001.iso", iso, sizeof(iso)) != 0) {
    check(0, "write fake-ISO fixture");
    return;
  }
  rc = probe_fixture("fake-cd001.iso", &p, err, sizeof(err));
  check(rc == 0 && p.structures == IMAGE_STRUCT_NONE,
        "bare CD001 marker is not enough");
}

static void
test_compressed(void) {
  static const struct {
    const char   *name;
    const char   *want;
    unsigned char magic[16];
    size_t        mlen;
    size_t        off;
  } cases[] = {
      {"misnamed.iso", "xz", {0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00}, 6, 0},
      {"misnamed.img", "gzip", {0x1F, 0x8B, 0x08}, 3, 0},
      {"data.bin", "bzip2", {'B', 'z', 'h', '9'}, 4, 0},
      {"data.zst", "zstd", {0x28, 0xB5, 0x2F, 0xFD}, 4, 0},
      {"data.zip", "zip", {'P', 'K', 0x03, 0x04}, 4, 0},
      {"data.7z", "7z", {0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C}, 6, 0},
      {"data.tar", "tar", {'u', 's', 't', 'a', 'r'}, 5, 257},
  };
  unsigned char buf[4096];
  image_probe_t p;
  char          err[256];
  int           all_probe = 1, all_gate = 1, all_same = 1;

  printf("compressed/archive rejection\n");
  for(size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    memset(buf, 0x5A, sizeof(buf));
    memcpy(buf + cases[i].off, cases[i].magic, cases[i].mlen);
    if(write_file(cases[i].name, buf, sizeof(buf)) != 0) {
      check(0, "write compressed fixture");
      return;
    }
    if(probe_fixture(cases[i].name, &p, err, sizeof(err)) != 0 ||
       !p.compressed || strcmp(p.compression, cases[i].want) != 0) {
      printf("    %s: compression=%s compressed=%d\n", cases[i].name,
             p.compression, p.compressed);
      all_probe = 0;
    }
    if(gate_fixture(cases[i].name, &p, err, sizeof(err)) !=
       IMAGE_RECOVERY_COMPRESSED) {
      printf("    %s: gate did not report compressed\n", cases[i].name);
      all_gate = 0;
    }
  }
  check(all_probe, "each compressed/archive prefix is identified by bytes");
  check(all_gate, "each compressed/archive input is refused by recovery gate");

  /* The gate must not alter the source file. */
  {
    size_t         before_len, after_len;
    unsigned char *before = read_file("misnamed.iso", &before_len);
    (void)gate_fixture("misnamed.iso", &p, err, sizeof(err));
    unsigned char *after = read_file("misnamed.iso", &after_len);
    int same = before && after && before_len == after_len &&
               !memcmp(before, after, before_len);
    free(before);
    free(after);
    all_same = same;
  }
  check(all_same, "recovery gate leaves the compressed source byte-identical");
}

static void
test_custom_raw_and_preservation(void) {
  image_opts_t  opts;
  image_patchset_t ps;
  char          err[256];
  image_probe_t p;
  unsigned char raw[1024 * 1024];
  size_t        before_len, after_len;
  unsigned char *before, *after;
  int           fd, rc;

  printf("custom raw + installer preservation\n");

  memset(raw, 0x33, sizeof(raw));
  if(write_file("custom.raw", raw, sizeof(raw)) != 0) {
    check(0, "write custom raw fixture");
    return;
  }
  memset(&opts, 0, sizeof(opts));
  opts.uuid_mode    = IMAGE_UUID_KEEP;
  /* memset leaves grub_default/timeout at 0, which requests a grub
   * edit; production always passes -1 (leave).  Without this the
   * builder's grub-refusal path fails these cases spuriously. */
  opts.grub_default = -1;
  opts.grub_timeout = -1;
  fd                = open(fx("custom.raw"), O_RDONLY);
  rc = fd < 0 ? -1
              : image_build_patches(fd, sizeof(raw), sizeof(raw), SECTOR, &opts,
                                    &ps, err, sizeof(err));
  if(fd >= 0) {
    image_patchset_free(&ps);
    close(fd);
  }
  check(rc == 0, "arbitrary custom raw image still accepted by image builder");
  check(gate_fixture("custom.raw", &p, err, sizeof(err)) ==
            IMAGE_RECOVERY_UNRECOGNIZED,
        "the same arbitrary raw image is not accepted as PC recovery");

  /* A compressed name/content is also not blocked on the custom path. */
  fd = open(fx("misnamed.iso"), O_RDONLY);
  rc = fd < 0 ? -1
              : image_build_patches(fd, 4096, 4096, SECTOR, &opts, &ps, err,
                                    sizeof(err));
  if(fd >= 0) {
    image_patchset_free(&ps);
    close(fd);
  }
  check(rc == 0, "custom raw flashing keeps working for a misnamed archive");

  /* uuid=keep must not rewrite a recognized installer image at all. */
  if(write_file("keep-gpt.img", gpt_image, sizeof(gpt_image)) != 0) {
    check(0, "write keep-GPT fixture");
    return;
  }
  fd = open(fx("keep-gpt.img"), O_RDONLY);
  memset(&opts, 0, sizeof(opts));
  opts.uuid_mode    = IMAGE_UUID_KEEP;
  opts.grub_default = -1;
  opts.grub_timeout = -1;
  rc = fd < 0 ? -1
              : image_build_patches(fd, sizeof(gpt_image), sizeof(gpt_image),
                                    SECTOR, &opts, &ps, err, sizeof(err));
  if(fd >= 0) {
    check(rc == 0 && ps.count == 0 && !ps.fs_patched,
          "uuid=keep produces no GPT/FAT ID patches");
    image_patchset_free(&ps);
    close(fd);
  } else {
    check(0, "open keep-GPT fixture");
  }
  check(same_bytes("keep-gpt.img", "valid-gpt.img"),
        "uuid=keep leaves the GPT fixture (and partition GUID) byte-identical");

  /* Apply no patches: the fixture itself is the preservation witness. */
  before = read_file("valid-gpt.img", &before_len);
  after  = read_file("keep-gpt.img", &after_len);
  check(before && after && before_len == after_len &&
            !memcmp(before + ENTRIES_LBA * SECTOR + 16,
                    after + ENTRIES_LBA * SECTOR + 16, 16),
        "partition GUID bytes are preserved by default in the fixture");
  free(before);
  free(after);

  /* Error path: an empty file is not a compressed input, just unknown. */
  if(write_file("empty.img", "", 0) == 0) {
    rc = probe_fixture("empty.img", &p, err, sizeof(err));
    check(rc == 0 && !p.compressed && p.structures == IMAGE_STRUCT_NONE,
          "empty source is unrecognized, not compressed");
  } else {
    check(0, "write empty fixture");
  }

  check(gate_fixture("missing.img", &p, err, sizeof(err)) ==
            IMAGE_RECOVERY_IO,
        "missing source reports an I/O failure");
}

int
main(void) {
  const char *base = "/tmp/opencode";
  char        tmpl[256];

  snprintf(tmpl, sizeof(tmpl), "%s/improbe-XXXXXX", base);
  if(!mkdtemp(tmpl)) {
    snprintf(tmpl, sizeof(tmpl), "/tmp/improbe-XXXXXX");
    if(!mkdtemp(tmpl)) {
      perror("mkdtemp");
      return 1;
    }
  }
  snprintf(tmpdir, sizeof(tmpdir), "%s", tmpl);

  build_gpt();

  test_structures();
  test_compressed();
  test_custom_raw_and_preservation();

  /* Keep the fixtures only for the duration of the run. */
  {
    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmpdir);
    (void)system(cmd);
  }

  printf("\n%d passed, %d failed\n", n_pass, n_fail);
  return n_fail ? 1 : 0;
}
