/* PS5 Etcher - dedicated target-safety regressions (host build only)
 *
 * Covers, without needing a console or mount privileges:
 *  - mount enumeration failure/truncation failing closed
 *    (platform_list_mounts, device_protected, scan_drives)
 *  - geometry/identity taken from a pinned descriptor, and same-size
 *    device-node replacement detection (platform + end-to-end)
 *  - unmount failure refusing to write anything
 *  - a protected (non-USB) mount appearing during hashing refusing
 *    the job before any mount is unmounted
 *  - cancellation during the SHA-256 source-hash loop
 *  - PUP mode: overwrite_all forcing a full wipe with fill off
 *
 * Driven through the public platform/scan/flash APIs.  The host
 * platform reads an alternate mounts file from ETCHER_FAKE_MOUNTS
 * and can be told to fail unmounts via ETCHER_UNMOUNT_ERRNO.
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

#include "flash.h"
#include "platform.h"
#include "scan.h"

static char sb[512]; /* sandbox */
static char devdir[640];
static char imgdir[640];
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
write_file(const char *path, unsigned char byte, uint64_t size) {
  unsigned char buf[65536];
  FILE         *f;
  uint64_t      left = size;

  memset(buf, byte, sizeof(buf));
  f = fopen(path, "wb");
  if(!f) {
    return -1;
  }
  while(left) {
    size_t want = left > sizeof(buf) ? sizeof(buf) : (size_t)left;
    if(fwrite(buf, 1, want, f) != want) {
      fclose(f);
      return -1;
    }
    left -= want;
  }
  return fclose(f) == 0 ? 0 : -1;
}

static int
make_sparse(const char *path, uint64_t size) {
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
file_all_byte(const char *path, unsigned char byte) {
  unsigned char buf[65536];
  ssize_t       n;
  int           fd = open(path, O_RDONLY);

  if(fd < 0) {
    return 0;
  }
  while((n = read(fd, buf, sizeof(buf))) > 0) {
    for(ssize_t i = 0; i < n; i++) {
      if(buf[i] != byte) {
        close(fd);
        return 0;
      }
    }
  }
  close(fd);
  return n == 0;
}

/* Number of aligned 512-byte blocks made up entirely of byte. */
static long
sentinel_blocks(const char *path, unsigned char byte) {
  unsigned char buf[512];
  long          count = 0;
  int           fd = open(path, O_RDONLY);

  if(fd < 0) {
    return -1;
  }
  while(read(fd, buf, sizeof(buf)) == (ssize_t)sizeof(buf)) {
    int all = 1;
    for(size_t i = 0; i < sizeof(buf); i++) {
      if(buf[i] != byte) {
        all = 0;
        break;
      }
    }
    if(all) {
      count++;
    }
  }
  close(fd);
  return count;
}

static void
set_fake_mounts(const char *content) {
  FILE *f = fopen(mounts_file, "w");

  if(f) {
    /* Always include the root mount: fd-based source validation
     * (platform_disk_for_fd) matches the source descriptor's st_dev
     * against mountpoints, and sandbox files live on the root fs. */
    fputs("tmpfs / tmpfs rw 0 0\n", f);
    fputs(content, f);
    fclose(f);
  }
}

static int
start_flash(flash_job_t *job, int mode, const char *source,
            const char *device, int fill, int overwrite, char *err,
            size_t errlen) {
  char confirm[64];

  snprintf(confirm, sizeof(confirm), "ERASE %s", path_basename(device));
  return flash_start(job, mode, source, device, 0 /*verify*/, 0 /*dry*/,
                     fill, 0 /*reserve*/, overwrite, IMAGE_UUID_KEEP, NULL,
                     NULL, confirm, err, errlen);
}

/* ------------------------------------------------------------------ */

static void
test_mount_enumeration(void) {
  mount_info_t mounts[8];
  mount_info_t *many;
  drive_info_t  drives[ETCHER_MAX_DRIVES];
  char          why[128];
  char          content[2048];
  char          path[PATH_MAX];
  int           n;

  printf("mount enumeration: truncation/failure fails closed\n");

  snprintf(content, sizeof(content),
           "%s/dev/da0s1 /mnt/usb0 vfat rw 0 0\n"
           "%s/dev/da0s2 /mnt/usb1 vfat rw 0 0\n"
           "tmpfs /data tmpfs rw 0 0\n",
           sb, sb);
  set_fake_mounts(content);

  check(platform_list_mounts(mounts, 2) == -1,
        "list_mounts with too-small buffer reports truncation (-1)");
  n = platform_list_mounts(mounts, 8);
  check(n == 4 && !strcmp(mounts[1].mountpoint, "/mnt/usb0"),
        "list_mounts parses the full fake mounts file (incl. root)");
  check(device_protected("da0", why, sizeof(why)) == 0,
        "da0 on /mnt/usb* is not protected");

  /* Exact allowed-USB policy: /mnt/usb<digits> and nothing else. */
  check(platform_usb_mountpoint("/mnt/usb0") &&
            platform_usb_mountpoint("/mnt/usb12") &&
            !platform_usb_mountpoint("/mnt/usb") &&
            !platform_usb_mountpoint("/mnt/usbx") &&
            !platform_usb_mountpoint("/mnt/usb0x") &&
            !platform_usb_mountpoint("/mnt/usb0/sub") &&
            !platform_usb_mountpoint("/data") &&
            !platform_usb_mountpoint(NULL),
        "allowed USB policy is exactly /mnt/usb<digits>");

  snprintf(content, sizeof(content), "%s/dev/da0s1 /data ext4 rw 0 0\n", sb);
  set_fake_mounts(content);
  check(device_protected("da0", why, sizeof(why)) == 1,
        "da0 mounted outside /mnt/usb* is protected");

  /* More mounts than any caller buffer holds: fail closed. */
  {
    FILE *f = fopen(mounts_file, "w");
    check(f != NULL, "created oversized fake mounts file");
    if(f) {
      for(int i = 0; i < 300; i++) {
        fprintf(f, "tmpfs /mnt/x%d tmpfs rw 0 0\n", i);
      }
      fclose(f);
    }
  }
  many = malloc(256 * sizeof(*many));
  check(many && platform_list_mounts(many, 256) == -1,
        "list_mounts reports truncation instead of a partial list");
  free(many);
  check(device_protected("da0", why, sizeof(why)) == 1,
        "device_protected fails closed when the mount list truncates");

  /* Enumeration failure. */
  setenv("ETCHER_FAKE_MOUNTS", "/nonexistent/etcher-mounts", 1);
  check(platform_list_mounts(mounts, 8) == -1,
        "list_mounts fails when the mounts file is unreadable");
  check(device_protected("da0", why, sizeof(why)) == 1,
        "device_protected fails closed when mounts cannot be listed");

  dev_path("da0", path, sizeof(path));
  if(access(path, F_OK) != 0) {
    write_file(path, 'A', 8 * 1024 * 1024);
  }
  n = scan_drives(drives, ETCHER_MAX_DRIVES);
  {
    int seen = 0, prot = 0;
    for(int i = 0; i < n; i++) {
      if(!strcmp(drives[i].name, "da0")) {
        seen = 1;
        prot = drives[i].protected_;
      }
    }
    check(seen && prot,
          "scan_drives marks drives protected when mounts are unknown");
  }

  setenv("ETCHER_FAKE_MOUNTS", mounts_file, 1);
  set_fake_mounts("");
}

static void
test_pinned_descriptor(void) {
  platform_media_info_t one, two, info;
  char                  path[PATH_MAX];
  uint64_t              size = 0;
  unsigned              sector = 0;
  int                   fd1 = -1, fd2 = -1, dfd;

  printf("pinned descriptor: geometry + same-size replacement\n");

  dev_path("da9", path, sizeof(path));
  check(write_file(path, 'B', 1024 * 1024) == 0, "created da9 fixture");
  check(platform_open_media(path, 1, &fd1, &one) == 0 && fd1 >= 0,
        "opened da9 and took geometry from its descriptor");
  check(one.size == 1024 * 1024 && one.sector == 512,
        "descriptor geometry: size and sector reported");

  /* Replace the node at the same path with a same-size new file. */
  check(unlink(path) == 0 && write_file(path, 'C', 1024 * 1024) == 0,
        "replaced da9 node with a same-size file");
  check(platform_open_media(path, 0, &fd2, &two) == 0 && fd2 >= 0,
        "opened replacement da9");
  check(two.size == one.size, "replacement has the same size");
  check(!platform_media_identity_equal(&one, &two),
        "same-size replacement has a different node identity");
  check(platform_media_identity_equal(&one, &one),
        "a node is identical to itself");

  /* The pinned descriptor still refers to the original (unlinked)
   * node: writing through it must not touch the replacement. */
  check(pwrite(fd1, "Z", 1, 0) == 1, "wrote through the pinned descriptor");
  {
    char c = 0;
    int  fd = open(path, O_RDONLY);
    check(fd >= 0 && pread(fd, &c, 1, 0) == 1 && c == 'C',
          "replacement file is untouched by the pinned write");
    if(fd >= 0) {
      close(fd);
    }
    c = 0;
    check(pread(fd1, &c, 1, 0) == 1 && c == 'Z',
          "pinned descriptor reads back its own (old) node");
  }
  close(fd1);
  close(fd2);

  check(platform_media_size(path, &size, &sector) == 0 &&
            size == 1024 * 1024 && sector == 512,
        "path geometry query still works via a single open");

  dfd = open(sb, O_RDONLY | O_DIRECTORY);
  check(dfd >= 0 && platform_media_info_fd(dfd, &info) != 0,
        "descriptor geometry rejects a directory (no guessed sector)");
  if(dfd >= 0) {
    close(dfd);
  }
  {
    int tfd = -1;
    check(platform_open_media(sb, 0, &tfd, &info) != 0 && tfd < 0,
          "open_media rejects a directory and leaks no descriptor");
  }
}

static void
test_unmount_failure(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX], content[768];
  char             err[256] = "";

  printf("unmount failure: refuse to write\n");

  snprintf(content, sizeof(content), "%s/dev/da0s1 /mnt/usb0 vfat rw 0 0\n",
           sb);
  set_fake_mounts(content);
  setenv("ETCHER_UNMOUNT_ERRNO", "5", 1); /* EIO */

  dev_path("da0", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/small.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel ready");
  check(write_file(source, 0x50, 1024 * 1024) == 0, "small source ready");

  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "flash accepted (unmount failure surfaces in the job)");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR, "job failed when unmount failed");
  check(strstr(snap.error, "unmount") != NULL,
        "job error reports the unmount failure");
  check(file_all_byte(device, 'A'),
        "device was not written after unmount failure");

  unsetenv("ETCHER_UNMOUNT_ERRNO");
}

/* Source-on-target, decided from the pinned source descriptor:
 * A) at acceptance, the source file's filesystem is the target disk
 *    (fake mount maps its real directory to da0s1) -> flash_start
 *    refuses synchronously, nothing is queued or written.
 * B) accepted clean (source on the root fs), then during hashing the
 *    descriptor's mount identity becomes the target disk (remount
 *    mapping $SB/images to da0s1) -> the worker must refuse before
 *    any unmount/wipe, even though the source pathname is unchanged
 *    and the pinned fd still refers to the original file. */
static void
test_source_on_target_fd(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX], ondisk[640];
  char             content[2048];
  char             logpath[PATH_MAX];
  char             err[256] = "";
  struct stat      lst;

  printf("source on target (fd-based): refuse at accept and pre-wipe\n");

  snprintf(ondisk, sizeof(ondisk), "%s/ondisk", sb);
  mkdir(ondisk, 0755);
  snprintf(source, sizeof(source), "%s/src.img", ondisk);
  dev_path("da0", device, sizeof(device));
  check(write_file(source, 'S', 1024 * 1024) == 0, "on-target source ready");
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel ready");

  snprintf(content, sizeof(content), "%s/dev/da0s1 %s vfat rw 0 0\n", sb,
           ondisk);
  set_fake_mounts(content);
  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) != 0 &&
            strstr(err, "lives on the target") != NULL,
        "flash_start refuses a source pinned from the target disk");
  printf("  (err: %s)\n", err);
  check(file_all_byte(device, 'A'), "device untouched after accept refusal");

  /* B: clean accept on the root fs, identity flips during hashing. */
  set_fake_mounts("");
  snprintf(source, sizeof(source), "%s/big.img", imgdir);
  snprintf(logpath, sizeof(logpath), "%s/unmount.log", sb);
  unlink(logpath);
  setenv("ETCHER_UNMOUNT_LOG", logpath, 1);
  check(make_sparse(source, (uint64_t)1024 * 1024 * 1024) == 0,
        "1GiB source ready (long hash window)");

  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "flash accepted with the clean pinned source");

  snprintf(content, sizeof(content), "%s/dev/da0s1 %s vfat rw 0 0\n", sb,
           imgdir);
  set_fake_mounts(content);

  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR,
        "job failed when pinned source identity became the target disk");
  check(strstr(snap.error, "lives on the target") != NULL,
        "job error reports the pinned source is on the target");
  printf("  (error: %s)\n", snap.error);
  check(file_all_byte(device, 'A'),
        "device was not wiped/unmounted when source became on-target");
  check(access(logpath, F_OK) != 0 ||
            (stat(logpath, &lst) == 0 && lst.st_size == 0),
        "no mount was unmounted before the source-on-target refusal");

  unsetenv("ETCHER_UNMOUNT_LOG");
  set_fake_mounts("");
}

static void
test_target_replacement(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX];
  char             err[256] = "";

  printf("target replacement between queue and write: refuse\n");

  set_fake_mounts("");
  dev_path("da1", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/big.img", imgdir);
  check(make_sparse(source, (uint64_t)1024 * 1024 * 1024) == 0,
        "created 1GiB sparse source (long hash window)");
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da1 sentinel ready");

  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "flash accepted against the confirmed da1 node");

  /* Same-size replacement right after queueing, while the source
   * hash is still running.  The descriptor held from confirmation
   * still describes the original (now unlinked) node, so only the
   * pathname revalidation can catch this: the worker must refuse
   * before unmounting or writing anything. */
  unlink(device);
  check(write_file(device, 'R', 8 * 1024 * 1024) == 0,
        "replaced da1 with a same-size new node");

  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR, "job failed after target replacement");
  check(strstr(snap.error, "confirmed device node") ||
            strstr(snap.error, "replaced"),
        "job error reports the pathname no longer matches the held "
        "descriptor");
  printf("  (error: %s)\n", snap.error);
  check(file_all_byte(device, 'R'),
        "replacement device was not written");
}

/* At flash_start only an allowed /mnt/usb0 mount exists for da0.  While
 * the source is being hashed (long window), a second mount of the same
 * disk appears at a protected location (/data), as a system/extended
 * mount would.  The worker must reject the full mount snapshot before
 * unmounting anything - the allowed mount must not be unmounted first
 * (deepest-first selection alone would do exactly that). */
static void
test_protected_mount_during_hash(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX];
  char             content[2048];
  char             logpath[PATH_MAX];
  char             err[256] = "";
  struct stat      lst;

  printf("newly protected mount during hash: refuse, unmount nothing\n");

  snprintf(content, sizeof(content), "%s/dev/da0s1 /mnt/usb0 vfat rw 0 0\n",
           sb);
  set_fake_mounts(content);

  dev_path("da0", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/big.img", imgdir);
  snprintf(logpath, sizeof(logpath), "%s/unmount.log", sb);
  unlink(logpath);
  setenv("ETCHER_UNMOUNT_LOG", logpath, 1);

  check(make_sparse(source, (uint64_t)1024 * 1024 * 1024) == 0,
        "1GiB source ready (long hash window)");
  /* 2GiB sparse device so the source fits and the job reaches the
   * unmount stage; sentinel 'A' blocks at both ends prove no write. */
  {
    unsigned char blk[4096];
    int           dfd;

    memset(blk, 'A', sizeof(blk));
    dfd = open(device, O_RDWR | O_CREAT | O_TRUNC, 0644);
    check(dfd >= 0 &&
              ftruncate(dfd, (off_t)2 * 1024 * 1024 * 1024) == 0 &&
              pwrite(dfd, blk, sizeof(blk), 0) == (ssize_t)sizeof(blk) &&
              pwrite(dfd, blk, sizeof(blk),
                     (off_t)2 * 1024 * 1024 * 1024 - (off_t)sizeof(blk)) ==
                  (ssize_t)sizeof(blk),
          "da0 ready: 2GiB sparse target with sentinel blocks");
    if(dfd >= 0) {
      close(dfd);
    }
  }

  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "flash accepted with only an allowed USB mount present");

  /* The protected mount appears while hashing is still running. */
  snprintf(content, sizeof(content),
           "%s/dev/da0s1 /mnt/usb0 vfat rw 0 0\n"
           "%s/dev/da0s1 /data ext4 rw 0 0\n",
           sb, sb);
  set_fake_mounts(content);

  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR,
        "job failed when a protected mount appeared during hashing");
  check(strstr(snap.error, "protected mount") != NULL,
        "job error reports the protected mount");
  printf("  (error: %s)\n", snap.error);
  {
    char c0 = 0, c1 = 0;
    int  dfd = open(device, O_RDONLY);

    check(dfd >= 0 && pread(dfd, &c0, 1, 0) == 1 && c0 == 'A' &&
              pread(dfd, &c1, 1, (off_t)2 * 1024 * 1024 * 1024 - 1) == 1 &&
              c1 == 'A',
          "device was not written after protected mount appeared");
    if(dfd >= 0) {
      close(dfd);
    }
  }
  check(access(logpath, F_OK) != 0 ||
            (stat(logpath, &lst) == 0 && lst.st_size == 0),
        "no mount was unmounted before the rejection");

  unsetenv("ETCHER_UNMOUNT_LOG");
  set_fake_mounts("");
}

static void
test_hash_cancellation(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX];
  char             err[256] = "";

  printf("SHA-256 hash loop: cancellation is prompt\n");

  set_fake_mounts("");
  dev_path("da0", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/big.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel ready");

  check(start_flash(job, FJ_MODE_IMAGE, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "flash accepted for cancellation test");
  sleep_ms(300); /* safely inside the hash of the 1GiB source */
  flash_cancel(job);
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_CANCELLED,
        "job cancelled out of the hash loop");
  check(file_all_byte(device, 'A'), "device untouched after hash cancel");
}

static void
test_pup_overwrite(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX];
  char             err[256] = "";
  unsigned char    sig[2] = {0, 0};
  int              fd;

  printf("PUP mode: overwrite_all forces a full wipe (fill off)\n");

  set_fake_mounts("");
  dev_path("da0", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/PS5UPDATE.PUP", imgdir);
  {
    FILE *f = fopen(source, "wb");
    check(f != NULL, "created PUP fixture");
    if(f) {
      unsigned char buf[65536];
      memset(buf, 0x50, sizeof(buf));
      memcpy(buf, "PS5UPD", 6);
      for(int i = 0; i < 1024 * 1024 / (int)sizeof(buf); i++) {
        fwrite(buf, 1, sizeof(buf), f);
      }
      fclose(f);
    }
  }

  /* Contrast case: fill off + overwrite off keeps sentinel bytes. */
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel ready");
  check(start_flash(job, FJ_MODE_PUP, source, device, 0, 0, err,
                    sizeof(err)) == 0,
        "PUP flash (fill off, overwrite off) accepted");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE, "contrast PUP job completed");
  check(sentinel_blocks(device, 'A') > 0,
        "contrast: unwiped slack still holds sentinel bytes");

  /* overwrite_all with fill_random still off must wipe everything. */
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel reset");
  check(start_flash(job, FJ_MODE_PUP, source, device, 0, 1, err,
                    sizeof(err)) == 0,
        "PUP flash (fill off, overwrite on) accepted");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE, "overwrite PUP job completed");
  if(snap.state != FJ_DONE) {
    printf("  (error: %s)\n", snap.error);
  }
  check(sentinel_blocks(device, 'A') == 0,
        "overwrite_all wiped every sentinel block despite fill off");

  fd = open(device, O_RDONLY);
  check(fd >= 0 && pread(fd, sig, 2, 510) == 2 && sig[0] == 0x55 &&
            sig[1] == 0xAA,
        "recovery stick MBR was actually written");
  if(fd >= 0) {
    close(fd);
  }
}

/* Hermetic main-suite shape: ETCHER_FAKE_MOUNTS is an empty mock file
 * (nothing mounted) while sources are regular fixture files on a real
 * host mount.  The fd lookup must distinguish that verified case
 * (positively not on a mock daN) from genuine uncertainty: a real
 * PUP flash is accepted and completes, instead of every job being
 * refused as "source lives on the target (or cannot be verified)". */
static void
test_hermetic_empty_mock(flash_job_t *job) {
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX];
  char             disk[16] = "";
  char             err[256] = "";
  FILE            *f;
  int              fd;

  printf("hermetic empty mock mounts: real fixture source flashes\n");

  f = fopen(mounts_file, "w"); /* bypass helper: truly empty mock */
  check(f != NULL, "created empty hermetic mock mounts file");
  if(f) {
    fclose(f);
  }

  dev_path("da0", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/PS5UPDATE.PUP", imgdir);

  fd = open(source, O_RDONLY);
  check(fd >= 0 && platform_disk_for_fd(fd, disk, sizeof(disk)) == -1,
        "empty mock: regular fixture source is positively not on a "
        "mock daN (real-mount fallback)");
  if(fd >= 0) {
    close(fd);
  }

  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da0 sentinel ready");
  check(start_flash(job, FJ_MODE_PUP, source, device, 0, 1, err,
                    sizeof(err)) == 0,
        "flash accepted under hermetic empty mock mounts");
  if(err[0]) {
    printf("  (err: %s)\n", err);
  }
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE, "hermetic-mock PUP job completed");
  if(snap.state != FJ_DONE) {
    printf("  (error: %s)\n", snap.error);
  }
}

/* ------------------------------------------------------------------ */

static void
cleanup_sandbox(void) {
  static const char *devs[] = {"da0", "da1", "da9"};
  static const char *imgs[] = {"small.img", "big.img", "PS5UPDATE.PUP"};
  char               path[PATH_MAX];

  if(getenv("ETCHER_KEEP")) {
    printf("sandbox kept: %s\n", sb);
    return;
  }
  for(size_t i = 0; i < sizeof(devs) / sizeof(devs[0]); i++) {
    dev_path(devs[i], path, sizeof(path));
    unlink(path);
  }
  for(size_t i = 0; i < sizeof(imgs) / sizeof(imgs[0]); i++) {
    snprintf(path, sizeof(path), "%s/%s", imgdir, imgs[i]);
    unlink(path);
  }
  unlink(mounts_file);
  snprintf(path, sizeof(path), "%s/unmount.log", sb);
  unlink(path);
  snprintf(path, sizeof(path), "%s/ondisk/src.img", sb);
  unlink(path);
  snprintf(path, sizeof(path), "%s/ondisk", sb);
  rmdir(path);
  rmdir(devdir);
  rmdir(imgdir);
  rmdir(sb);
}

int
main(void) {
  char tmpl[] = "/tmp/opencode/target-safety-XXXXXX";
  flash_job_t job;

  if(!mkdtemp(tmpl)) {
    perror("mkdtemp");
    return 2;
  }
  snprintf(sb, sizeof(sb), "%s", tmpl);
  snprintf(devdir, sizeof(devdir), "%s/dev", sb);
  snprintf(imgdir, sizeof(imgdir), "%s/images", sb);
  snprintf(mounts_file, sizeof(mounts_file), "%s/mounts.txt", sb);
  mkdir(devdir, 0755);
  mkdir(imgdir, 0755);
  printf("sandbox: %s\n", sb);

  setenv("ETCHER_DEV_DIR", devdir, 1);
  setenv("ETCHER_FAKE_MOUNTS", mounts_file, 1);
  set_fake_mounts("");

  flash_job_init(&job);

  test_mount_enumeration();
  test_pinned_descriptor();
  test_unmount_failure(&job);
  test_source_on_target_fd(&job);
  test_target_replacement(&job);
  test_protected_mount_during_hash(&job);
  test_hash_cancellation(&job);
  test_pup_overwrite(&job);
  test_hermetic_empty_mock(&job);

  printf("\ntarget-safety: PASS=%d FAIL=%d\n", n_pass, n_fail);
  cleanup_sandbox();
  return n_fail ? 1 : 0;
}
