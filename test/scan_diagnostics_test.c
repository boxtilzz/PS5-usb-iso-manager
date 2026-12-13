/* PS5 Etcher - focused read-only drive diagnosis tests (host build only)
 *
 * These tests exercise the scan/platform recovery-diagnostic layer with
 * ordinary file fixtures only.  They prove:
 *   - scan_drives is strictly read-only (a 0444 fixture still scans when
 *     the process cannot open it for writing) and changes no bytes;
 *   - typed reasons separate mount protection / unknown mount state,
 *     busy, unsupported geometry, metadata corruption, and a positively
 *     reported read-only platform state;
 *   - "recoverable" is preview eligibility with writability untested,
 *     never a claim that an O_RDWR check has passed.
 *
 * No real block device is opened.  ETCHER_DEV_DIR points at a sandbox of
 * regular files; ETCHER_FAKE_MOUNTS is a sandbox mount table.
 *
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "platform.h"
#include "scan.h"

static char sb[512];
static char devdir[640];
static char mounts_file[640];
static int  n_pass, n_fail;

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

static void
dev_path(const char *name, char *out, size_t outsz) {
  snprintf(out, outsz, "%s/%s", devdir, name);
}

static int
make_file(const char *path, uint64_t size) {
  int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);

  if(fd < 0) {
    return -1;
  }
  if(ftruncate(fd, (off_t)size) != 0) {
    close(fd);
    return -1;
  }
  return close(fd);
}

static int
pwrite_all(int fd, const void *buf, size_t len, off_t off) {
  const unsigned char *p = buf;

  while(len) {
    ssize_t n = pwrite(fd, p, len, off);

    if(n <= 0) {
      return -1;
    }
    p += n;
    off += n;
    len -= (size_t)n;
  }
  return 0;
}

static uint32_t
crc32_buf(const unsigned char *buf, size_t len) {
  uint32_t crc = 0xFFFFFFFFu;

  for(size_t i = 0; i < len; i++) {
    crc ^= buf[i];
    for(int k = 0; k < 8; k++) {
      crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
  }
  return ~crc;
}

static void
wr32le(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
  p[2] = (unsigned char)(v >> 16);
  p[3] = (unsigned char)(v >> 24);
}

static void
wr64le(unsigned char *p, uint64_t v) {
  wr32le(p, (uint32_t)v);
  wr32le(p + 4, (uint32_t)(v >> 32));
}

static void
gpt_header(unsigned char h[512], uint64_t my_lba, uint64_t alt_lba,
           uint64_t first_usable, uint64_t last_usable,
           uint64_t entries_lba, uint32_t entries_crc) {
  memset(h, 0, 512);
  memcpy(h, "EFI PART", 8);
  wr32le(h + 8, 0x00010000u);
  wr32le(h + 12, 92);
  wr64le(h + 24, my_lba);
  wr64le(h + 32, alt_lba);
  wr64le(h + 40, first_usable);
  wr64le(h + 48, last_usable);
  memset(h + 56, 0x42, 16);
  wr64le(h + 72, entries_lba);
  wr32le(h + 80, 128);
  wr32le(h + 84, 128);
  wr32le(h + 88, entries_crc);
  wr32le(h + 16, crc32_buf(h, 92));
}

/* A minimal valid empty GPT: primary/backup headers + zero entry arrays.
 * Its only purpose is to prove the metadata probe does not mislabel a
 * valid old table as corrupt. */
static int
build_valid_gpt(const char *path, uint64_t size) {
  const uint64_t sectors = size / 512;
  const uint64_t last = sectors - 1;
  const uint64_t first_usable = 34;
  const uint64_t last_usable = last - 33;
  const uint64_t backup_entries_lba = last - 32;
  unsigned char  entries[128 * 128];
  unsigned char  hdr[512];
  uint32_t       entries_crc;
  int            fd;

  if(size < 512 || size % 512 || sectors < 68) {
    return -1;
  }
  if(make_file(path, size) != 0) {
    return -1;
  }
  fd = open(path, O_RDWR);
  if(fd < 0) {
    return -1;
  }
  memset(entries, 0, sizeof(entries));
  entries_crc = crc32_buf(entries, sizeof(entries));

  if(pwrite_all(fd, entries, sizeof(entries), 2 * 512) != 0 ||
     pwrite_all(fd, entries, sizeof(entries),
                (off_t)backup_entries_lba * 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, 1, last, first_usable, last_usable, 2, entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, last, 1, first_usable, last_usable, backup_entries_lba,
             entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), (off_t)last * 512) != 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

static int
build_corrupt_gpt(const char *path, uint64_t size) {
  unsigned char hdr[512];
  int           fd;

  if(make_file(path, size) != 0) {
    return -1;
  }
  fd = open(path, O_RDWR);
  if(fd < 0) {
    return -1;
  }
  memset(hdr, 0, sizeof(hdr));
  memcpy(hdr, "EFI PART", 8); /* header size/CRC left zero: invalid */
  int rc = pwrite_all(fd, hdr, sizeof(hdr), 512);
  close(fd);
  return rc;
}

static uint64_t
file_hash(const char *path) {
  unsigned char buf[65536];
  uint64_t      h = 1469598103934665603ull;
  ssize_t       n;
  int           fd = open(path, O_RDONLY);

  if(fd < 0) {
    return 0;
  }
  while((n = read(fd, buf, sizeof(buf))) > 0) {
    for(ssize_t i = 0; i < n; i++) {
      h ^= buf[i];
      h *= 1099511628211ull;
    }
  }
  close(fd);
  return h;
}

static void
set_fake_mounts(const char *content) {
  FILE *f = fopen(mounts_file, "w");

  if(f) {
    fputs(content, f);
    fclose(f);
  }
  setenv("ETCHER_FAKE_MOUNTS", mounts_file, 1);
}

static drive_info_t *
find_drive(drive_info_t *drives, int n, const char *name) {
  for(int i = 0; i < n; i++) {
    if(!strcmp(drives[i].name, name)) {
      return &drives[i];
    }
  }
  return NULL;
}

/* Valid GPT whose backup header sits mid-disk (a copied GPT, as
 * after a raw image copy): the tail beyond the backup header is
 * not covered by any structure and must be sampled. */
static int
build_gpt_alt_middle(const char *path, uint64_t size) {
  const uint64_t sectors = size / 512;
  const uint64_t last    = sectors - 1;
  const uint64_t alt     = sectors / 2;
  unsigned char  entries[128 * 128];
  unsigned char  hdr[512];
  uint32_t       entries_crc;
  int            fd;

  if(size < 512 || size % 512 || sectors < 200) {
    return -1;
  }
  if(make_file(path, size) != 0) {
    return -1;
  }
  fd = open(path, O_RDWR);
  if(fd < 0) {
    return -1;
  }
  memset(entries, 0, sizeof(entries));
  entries_crc = crc32_buf(entries, sizeof(entries));
  if(pwrite_all(fd, entries, sizeof(entries), 2 * 512) != 0 ||
     pwrite_all(fd, entries, sizeof(entries),
                (off_t)(alt - 32) * 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, 1, alt, 34, alt - 33, 2, entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, alt, 1, 34, alt - 33, alt - 32, entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), (off_t)alt * 512) != 0) {
    close(fd);
    return -1;
  }
  /* Marker in the uncovered tail, inside the last-16-sectors sample. */
  if(pwrite_all(fd, "TAILMARK", 8, (off_t)(last - 5) * 512) != 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

/* GPT header with a valid CRC but absurd entry geometry
 * (entry_size=8): must be rejected as corrupt geometry, never
 * parsed field-by-field out of neighbouring entries. */
static int
build_gpt_tiny_entries(const char *path, uint64_t size) {
  unsigned char entries[1024];
  unsigned char hdr[512];
  uint32_t      entries_crc;
  int           fd;

  if(make_file(path, size) != 0) {
    return -1;
  }
  fd = open(path, O_RDWR);
  if(fd < 0) {
    return -1;
  }
  memset(entries, 0, sizeof(entries));
  entries_crc = crc32_buf(entries, sizeof(entries));
  if(pwrite_all(fd, entries, sizeof(entries), 2 * 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, 1, size / 512 - 1, 34, size / 512 - 34, 2, entries_crc);
  wr32le(hdr + 84, 8); /* entry_size = 8: below the 56-byte field floor */
  wr32le(hdr + 16, 0);
  wr32le(hdr + 16, crc32_buf(hdr, 92));
  if(pwrite_all(fd, hdr, sizeof(hdr), 512) != 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}


/* Valid GPT with one partition entry whose first LBA (2^60) is far
 * beyond the device.  The entry geometry itself is in range for the
 * header check, so this reaches the leftover scan: its interval must
 * be skipped/clamped to the device, never used as a gap bound whose
 * sampling reads (with lba*512 wrapping) past the end of the drive.
 * Fix: skip/clamp out-of-device intervals in scan_leftover_scan. */
static int
build_gpt_huge_entry(const char *path, uint64_t size) {
  const uint64_t sectors = size / 512;
  const uint64_t last    = sectors - 1;
  unsigned char  entries[128 * 128];
  unsigned char  hdr[512];
  uint32_t       entries_crc;
  int            fd;

  if(build_valid_gpt(path, size) != 0) {
    return -1;
  }
  fd = open(path, O_RDWR);
  if(fd < 0) {
    return -1;
  }
  memset(entries, 0, sizeof(entries));
  memset(entries, 0xAA, 16); /* used entry: nonzero type GUID */
  wr64le(entries + 32, 1ull << 60);
  wr64le(entries + 40, (1ull << 60) + 2047);
  entries_crc = crc32_buf(entries, sizeof(entries));
  if(pwrite_all(fd, entries, sizeof(entries), 2 * 512) != 0 ||
     pwrite_all(fd, entries, sizeof(entries), (off_t)(last - 32) * 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, 1, last, 34, last - 33, 2, entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), 512) != 0) {
    close(fd);
    return -1;
  }
  gpt_header(hdr, last, 1, 34, last - 33, last - 32, entries_crc);
  if(pwrite_all(fd, hdr, sizeof(hdr), (off_t)last * 512) != 0) {
    close(fd);
    return -1;
  }
  close(fd);
  return 0;
}

static void
test_read_only_scan_and_typed_states(void) {
  drive_info_t drives[ETCHER_MAX_DRIVES];
  char         path[PATH_MAX], content[1024];
  uint64_t     da0_hash, da5_hash;
  int          n;

  printf("read-only scan: typed states, no write access, no bytes changed\n");

  dev_path("da0", path, sizeof(path));
  check(make_file(path, 8 * 1024 * 1024) == 0, "da0 fixture (writable file)");
  da0_hash = file_hash(path);

  dev_path("da1", path, sizeof(path));
  check(make_file(path, 67 * 512) == 0, "da1 fixture (too small)");

  dev_path("da2", path, sizeof(path));
  check(make_file(path, 68 * 512 + 1) == 0,
        "da2 fixture (not a whole number of sectors)");

  dev_path("da3", path, sizeof(path));
  check(build_corrupt_gpt(path, 8 * 1024 * 1024) == 0,
        "da3 fixture (corrupt GPT header)");

  dev_path("da4", path, sizeof(path));
  check(build_valid_gpt(path, 8 * 1024 * 1024) == 0,
        "da4 fixture (valid GPT)");

  /* A 0444 file cannot be opened O_RDWR by an unprivileged test user.
   * The scan must still succeed, proving it stayed O_RDONLY. */
  dev_path("da5", path, sizeof(path));
  check(make_file(path, 8 * 1024 * 1024) == 0, "da5 fixture (mode 0444)");
  check(chmod(path, 0444) == 0, "da5 is read-only for normal open(O_RDWR)");

/* da6: valid GPT plus a marker in the unallocated gap (LBA 40). */
  dev_path("da6", path, sizeof(path));
  check(build_valid_gpt(path, 8 * 1024 * 1024) == 0,
        "da6 fixture (valid GPT + leftover marker)");
  {
    int fd = open(path, O_RDWR);

    check(fd >= 0 &&
              pwrite_all(fd, "LEFTOVER", 8, (off_t)40 * 512) == 0,
          "da6 marker written at LBA 40 (gap after GPT entries)");
    if(fd >= 0) {
      close(fd);
    }
  }
  /* da7: backup GPT mid-disk; marker in the uncovered tail. */
  dev_path("da7", path, sizeof(path));
  check(build_gpt_alt_middle(path, 8 * 1024 * 1024) == 0,
        "da7 fixture (mid-disk backup GPT + tail marker)");

  /* da8: valid CRC, absurd entry geometry (entry_size=8). */
  dev_path("da8", path, sizeof(path));
  check(build_gpt_tiny_entries(path, 8 * 1024 * 1024) == 0,
        "da8 fixture (undersized GPT entry geometry)");

  /* da9: valid GPT, one partition entry far beyond the device. */
  dev_path("da9", path, sizeof(path));
  check(build_gpt_huge_entry(path, 8 * 1024 * 1024) == 0,
        "da9 fixture (GPT entry first LBA beyond device)");

  dev_path("da5", path, sizeof(path));
  da5_hash = file_hash(path);

  set_fake_mounts("");
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  check(n >= 6, "scan_drives lists every sandbox disk");

  {
    drive_info_t *d = find_drive(drives, n, "da0");
    check(d && d->diag == DRIVE_DIAG_OK,
          "unmounted writable fixture: diag=ok");
    check(d && d->recoverable == 1,
          "unmounted fixture: recoverable is preview eligibility");
    check(d && d->write_state == DRIVE_WRITE_UNKNOWN,
          "scan never claims writability (write_state=unknown)");
    check(d && d->identity_known && d->geometry_ok && d->size_known,
          "identity/geometry are positively known");
    check(d && d->mounts_known && !d->mounted && !d->protected_,
          "complete empty mount inventory: not mounted/protected");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da1");
    check(d && d->diag == DRIVE_DIAG_UNSUPPORTED_GEOMETRY,
          "67-sector drive: unsupported geometry, not protected");
    check(d && !d->recoverable, "too-small drive is not recoverable");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da2");
    check(d && d->diag == DRIVE_DIAG_UNSUPPORTED_GEOMETRY,
          "unaligned size: unsupported geometry");
    check(d && !d->recoverable, "unaligned drive is not recoverable");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da3");
    check(d && d->diag == DRIVE_DIAG_METADATA_CORRUPT,
          "corrupt old GPT: metadata_corrupt");
    check(d && d->recoverable == 1,
          "metadata corruption alone does not block a full reset preview");
    check(d && !d->metadata_ok && strstr(d->diag_reason, "GPT header") != NULL,
          "reason names the corrupt GPT header");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da4");
    check(d && d->diag == DRIVE_DIAG_OK && d->metadata_ok,
          "valid old GPT: diag=ok, metadata valid");
    check(d && d->recoverable == 1, "valid GPT fixture is recoverable");
    check(d && d->leftover_checked && d->leftover_regions == 0,
          "clean GPT: leftover scan ran, no leftover data");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da6");
    check(d && d->leftover_checked && d->leftover_regions >= 1,
          "marker in gap: leftover data reported");
    check(d && strstr(d->leftover_desc, "LBA") != NULL,
          "leftover description names the region");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da7");
    check(d && d->leftover_checked && d->leftover_regions >= 1 &&
              !d->leftover_unknown,
          "mid-disk backup GPT: tail beyond backup header sampled");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da8");
    check(d && d->diag == DRIVE_DIAG_METADATA_CORRUPT,
          "undersized entry geometry: metadata_corrupt, not parsed");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da9");
    check(d && d->leftover_checked && !d->leftover_unknown &&
              d->leftover_regions == 0,
          "entry beyond device: leftover scan stays known-clean "
          "on-device (out-of-device intervals skipped/clamped)");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da4");
    check(d && !d->leftover_unknown,
          "clean GPT: leftover state is known-clean, not unknown");
  }

  {
    drive_info_t *d = find_drive(drives, n, "da5");
    check(d && d->diag == DRIVE_DIAG_OK && d->accessible,
          "0444 fixture still scans with O_RDONLY");
    check(d && d->write_state == DRIVE_WRITE_UNKNOWN,
          "0444 fixture: writability still reported as untested");
  }

  check(file_hash((dev_path("da0", path, sizeof(path)), path)) == da0_hash,
        "diagnosis left da0 byte-identical");
  check(file_hash((dev_path("da5", path, sizeof(path)), path)) == da5_hash,
        "diagnosis left the 0444 fixture byte-identical");

  printf("mount protection / unknown mount state\n");
  snprintf(content, sizeof(content), "%s/dev/da0s1 /mnt/usb0 vfat rw 0 0\n",
           sb);
  set_fake_mounts(content);
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  {
    drive_info_t *d = find_drive(drives, n, "da0");
    check(d && d->diag == DRIVE_DIAG_MOUNTED_USB,
          "only /mnt/usb0 mount: mounted_usb");
    check(d && d->recoverable == 1 && d->mounted && d->mount_count == 1,
          "allowed removable mount stays preview-recoverable");
  }

  snprintf(content, sizeof(content), "%s/dev/da0s1 /data ext4 rw 0 0\n", sb);
  set_fake_mounts(content);
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  {
    drive_info_t *d = find_drive(drives, n, "da0");
    check(d && d->diag == DRIVE_DIAG_PROTECTED,
          "system/extended-storage mount: protected");
    check(d && d->protected_ && !d->recoverable,
          "protected drive is not recoverable");
    check(d && strstr(d->diag_reason, "/data") != NULL,
          "protected reason names the mountpoint");
  }

  setenv("ETCHER_FAKE_MOUNTS", "/nonexistent/etcher-mounts", 1);
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  {
    drive_info_t *d = find_drive(drives, n, "da0");
    check(d && d->diag == DRIVE_DIAG_MOUNTS_UNKNOWN,
          "unreadable mount inventory: mounts_unknown");
    check(d && d->protected_ && !d->mounts_known && !d->recoverable,
          "unknown mount state fails closed (distinct from protected)");
  }

  printf("positive read-only platform answer\n");
  set_fake_mounts("");
  setenv("ETCHER_MEDIA_READ_ONLY", "1", 1);
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  {
    drive_info_t *d = find_drive(drives, n, "da0");
    check(d && d->diag == DRIVE_DIAG_READ_ONLY,
          "platform read-only query: diag=read_only");
    check(d && d->write_state == DRIVE_WRITE_READ_ONLY && !d->recoverable,
          "known read-only media is not recoverable");
  }
  unsetenv("ETCHER_MEDIA_READ_ONLY");
}

int
main(void) {
  char tmpl[] = "/tmp/opencode/scan-diag-XXXXXX";

  if(!mkdtemp(tmpl)) {
    perror("mkdtemp");
    return 2;
  }
  snprintf(sb, sizeof(sb), "%s", tmpl);
  snprintf(devdir, sizeof(devdir), "%s/dev", sb);
  snprintf(mounts_file, sizeof(mounts_file), "%s/mounts.txt", sb);
  mkdir(devdir, 0755);
  printf("sandbox: %s\n", sb);

  setenv("ETCHER_DEV_DIR", devdir, 1);
  setenv("ETCHER_FAKE_MOUNTS", mounts_file, 1);
  set_fake_mounts("");

  test_read_only_scan_and_typed_states();

  printf("\nscan-diagnostics: PASS=%d FAIL=%d\n", n_pass, n_fail);
  return n_fail ? 1 : 0;
}
