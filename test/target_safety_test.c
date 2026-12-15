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
#include <dirent.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#include "flash.h"
#include "platform.h"
#include "scan.h"

static char sb[512]; /* sandbox */
static char devdir[640];
static char imgdir[640];
static char mounts_file[640];
static char staging_dir[640]; /* default staging dir under the sandbox */
static int  n_pass, n_fail;

/* Tests that point ETCHER_STAGING_DIR at their own subdir restore the
 * sandbox default afterwards (never plain unsetenv: the fallback
 * $TMPDIR//tmp may be a small overlay that cannot stage 1GiB). */
static void
restore_staging_dir(void) {
  if(staging_dir[0]) {
    setenv("ETCHER_STAGING_DIR", staging_dir, 1);
  } else {
    unsetenv("ETCHER_STAGING_DIR");
  }
}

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

static int fixture_write_error, fixture_unmounts;

int __real_platform_open_media(const char *, int, int *, platform_media_info_t *);
int __real_platform_unmount(const char *);

int
__wrap_platform_open_media(const char *path, int writable, int *fd,
                           platform_media_info_t *info) {
  if(writable && fixture_write_error) {
    return -fixture_write_error;
  }
  return __real_platform_open_media(path, writable, fd, info);
}

int
__wrap_platform_unmount(const char *path) {
  int rc = __real_platform_unmount(path);
  if(!rc && fixture_write_error && !strcmp(path, "/mnt/usb0")) {
    fixture_unmounts++;
    if(fixture_write_error == EBUSY) {
      fixture_write_error = 0;
      set_fake_mounts("");
    }
  }
  return rc;
}

static void
test_busy_usb_retry(flash_job_t *job) {
  char path[640], err[256];
  flash_snapshot_t result;
  dev_path("da6", path, sizeof(path));
  check(write_file(path, 'Q', 2 * 1024 * 1024) == 0, "busy USB fixture initialized");
  set_fake_mounts("/dev/da6p1 /mnt/usb0 msdosfs rw 0 0\n");
  fixture_unmounts = 0;
  fixture_write_error = EROFS;
  int rc = flash_start(job, FJ_MODE_RESET, "", path, 1, 0, 0, 0, 1,
                       IMAGE_UUID_KEEP, NULL, NULL, "RESET da6", err, sizeof(err));
  check(rc == 0, "read-only USB recovery request passed initial preview");
  flash_wait(job);
  flash_snapshot(job, &result);
  check(result.state == FJ_ERROR && !result.target_may_be_modified &&
        fixture_unmounts == 0 && file_all_byte(path, 'Q'),
        "write-protected USB remained untouched");

  fixture_write_error = EBUSY;
  rc = flash_start(job, FJ_MODE_RESET, "", path, 1, 0, 0, 0, 1,
                   IMAGE_UUID_KEEP, NULL, NULL, "RESET da6", err, sizeof(err));
  check(rc == 0, "busy USB recovery request accepted");
  flash_wait(job);
  flash_snapshot(job, &result);
  check(result.state == FJ_DONE && result.target_may_be_modified &&
        fixture_unmounts == 1 && !file_all_byte(path, 'Q'),
        "ordinary USB volume unmounted and retry recovered the disk");
  fixture_write_error = 0;
  set_fake_mounts("");
  unlink(path);
}

/* Synchronize on real copy progress instead of a fixed sleep: poll
 * the job snapshot (bounded, 30s) until the staging copy is visibly
 * midway (0 < done < total while PREPARING).  Returns 1 when a
 * midway snapshot was observed, 0 when the job went terminal first
 * (or timed out); *snap_out always holds the last snapshot seen. */
static int
wait_midway_progress(flash_job_t *job, flash_snapshot_t *snap_out) {
  for(int i = 0; i < 15000; i++) {
    flash_snapshot(job, snap_out);
    if(snap_out->state == FJ_PREPARING && snap_out->done > 0 &&
       snap_out->total > 0 && snap_out->done < snap_out->total) {
      return 1;
    }
    if(snap_out->state == FJ_DONE || snap_out->state == FJ_ERROR ||
       snap_out->state == FJ_CANCELLED) {
      return 0;
    }
    sleep_ms(2);
  }
  return 0;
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

  /* platform_disk_path must only ever build a whole-disk path from a
   * plain daN disk name: traversal ("../da0"), partition names
   * ("da0s1") or embedded separators must be rejected, not joined.
   * Fix: validate the name with extract_disk + exact equality in both
   * platform_disk_path implementations before snprintf-joining. */
  {
    char dp[700];

    check(platform_disk_path("da0", dp, sizeof(dp)) == 0 &&
              !strcmp(dp + strlen(dp) - 3, "da0"),
          "disk_path builds <devdir>/da0 for a plain disk name");
    check(platform_disk_path("../da0", dp, sizeof(dp)) != 0,
          "disk_path rejects traversal name ../da0");
    check(platform_disk_path("da0s1", dp, sizeof(dp)) != 0,
          "disk_path rejects partition name da0s1");
    check(platform_disk_path("da0/evil", dp, sizeof(dp)) != 0,
          "disk_path rejects embedded separator da0/evil");
    check(platform_disk_path("", dp, sizeof(dp)) != 0,
          "disk_path rejects empty name");
    check(platform_disk_path(NULL, dp, sizeof(dp)) != 0,
          "disk_path rejects NULL name");
  }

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
      for(int i = 0; i <= PLATFORM_MOUNT_LIMIT; i++) {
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
  /* Synchronize on copy/hash progress, not a fixed sleep: a fast
   * host can finish hashing 1GiB of zeros inside a blind 300ms. */
  int midway = wait_midway_progress(job, &snap);
  printf("  (cancel sync: midway=%d done=%llu total=%llu state=%d)\n",
         midway, (unsigned long long)snap.done,
         (unsigned long long)snap.total, snap.state);
  check(midway,
        "observed midway copy/hash progress before cancelling -- WHY: "
        "a fixed sleep races fast hosts; HOW: poll flash_snapshot "
        "done/total until 0<done<total");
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
/* P0 preview binding + P1 private verified staging regressions       */
/* ------------------------------------------------------------------ */

static long
dir_entry_count(const char *path) {
  DIR           *d = opendir(path);
  struct dirent *dp;
  long           n = 0;

  if(!d) {
    return -1;
  }
  while((dp = readdir(d)) != NULL) {
    if(strcmp(dp->d_name, ".") && strcmp(dp->d_name, "..")) {
      n++;
    }
  }
  closedir(d);
  return n;
}

static int
capture_ok(int mode, const char *source, const char *device, int dry,
           const char *sha, flash_binding_t *b, char *err, size_t errlen) {
  return flash_preview_capture(mode, source, device, 0 /*verify*/, dry,
                               0 /*fill*/, 0 /*reserve*/, 0 /*overwrite*/,
                               IMAGE_UUID_KEEP, NULL, sha, 0, 0, "", -1, -1,
                               "", b, err, errlen);
}

/* P0 core: a same-name/same-size replacement between preview capture
 * and bound submission is rejected synchronously by the descriptor
 * comparison, with the replacement node byte-identical and no job
 * queued.  This is the window the old flash_start() could not close. */
static void
test_preview_target_replacement(flash_job_t *job) {
  flash_binding_t b;
  flash_snapshot_t snap;
  char            device[PATH_MAX], source[PATH_MAX], err[256] = "";
  int             rc;

  printf("preview->bound: same-size target replacement rejected\n");

  set_fake_mounts("");
  dev_path("da2", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/prev.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da2 sentinel ready");
  check(write_file(source, 'P', 1024 * 1024) == 0, "preview source ready");

  rc = capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                  sizeof(err));
  check(rc == 0 && b.valid && b.target.size == 8 * 1024 * 1024 &&
            b.source_id.size == 1024 * 1024 && b.pc_recovery == 0,
        "preview capture snapshots target geometry + source identity");
  if(err[0]) {
    printf("  (err: %s)\n", err);
  }

  unlink(device);
  check(write_file(device, 'R', 8 * 1024 * 1024) == 0,
        "replaced da2 with a same-size new node after preview");

  err[0] = '\0';
  rc = flash_start_bound(job, &b, "ERASE da2", err, sizeof(err));
  check(rc != 0 && strstr(err, "changed since preview") != NULL,
        "bound submission rejects the replaced target");
  printf("  (err: %s)\n", err);
  check(file_all_byte(device, 'R'),
        "replacement target is byte-identical after rejection");
  flash_snapshot(job, &snap);
  check(!snap.busy, "no job was queued for the rejected submission");
}

/* P0/P1 happy path: capture -> bound (confirm=NULL, the server-token
 * shape) stages a private copy, writes from it, and leaves no staging
 * file behind. */
static void
test_preview_bound_staged_write(flash_job_t *job) {
  flash_binding_t  b;
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX], stage[PATH_MAX];
  char             err[256] = "";
  int              fd;
  char             first = 0;

  printf("preview->bound: happy path writes from staged copy\n");

  set_fake_mounts("");
  snprintf(stage, sizeof(stage), "%s/stage", sb);
  mkdir(stage, 0755);
  setenv("ETCHER_STAGING_DIR", stage, 1);

  dev_path("da3", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/prev.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da3 sentinel ready");
  check(write_file(source, 'P', 1024 * 1024) == 0, "bound source ready");

  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture for staged write");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "bound submission accepted (NULL confirm = token consumed)");

  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE, "staged job completed");
  if(snap.state != FJ_DONE) {
    printf("  (error: %s)\n", snap.error);
  }
  check(snap.source_staged == 1 && strlen(snap.sha_src) == 64,
        "snapshot reports the staged, re-hashed source copy");
  check(dir_entry_count(stage) == 0, "no staging file left behind");

  fd = open(device, O_RDONLY);
  check(fd >= 0 && pread(fd, &first, 1, 0) == 1 && first == 'P',
        "device received the staged source bytes");
  if(fd >= 0) {
    close(fd);
  }
  restore_staging_dir();
}

/* Source snapshot binding: an in-place, same-size edit between preview
 * and bound submission is rejected before queueing. */
static void
test_preview_source_changed(flash_job_t *job) {
  flash_binding_t b;
  char            device[PATH_MAX], source[PATH_MAX], err[256] = "";
  int             fd;

  printf("preview->bound: same-size source edit rejected\n");

  set_fake_mounts("");
  dev_path("da3", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/prev.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da3 sentinel ready");
  check(write_file(source, 'P', 1024 * 1024) == 0, "source ready");

  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture before source edit");

  fd = open(source, O_RDWR);
  check(fd >= 0 && pwrite(fd, "Z", 1, 12345) == 1,
        "edited source in place (same size) after preview");
  if(fd >= 0) {
    close(fd);
  }

  err[0] = '\0';
  int rc = flash_start_bound(job, &b, "ERASE da3", err, sizeof(err));
  check(rc != 0 && strstr(err, "source changed since preview") != NULL,
        "same-size edit must invalidate preview; avoid returning a binding "
        "in the source's creation tick");
  if(rc == 0) {
    flash_cancel(job);
    flash_wait(job);
  }
  printf("  (err: %s)\n", err);
  check(file_all_byte(device, 'A'), "device untouched after source rejection");
}

/* P1 core: source modified DURING staging (same size, in place) must
 * discard the staged copy and refuse with the target untouched and
 * still mounted (no unmount attempted).  Raw image path. */
static void
test_source_changed_during_staging(flash_job_t *job) {
  flash_binding_t b;
  flash_snapshot_t snap;
  char            device[PATH_MAX], source[PATH_MAX], logpath[PATH_MAX];
  char            stage[PATH_MAX];
  char            err[256] = "";
  struct stat     lst;
  struct statvfs  sv;
  uint64_t        avail = 0;
  int             fd;

  printf("staging: source edited during copy is discarded\n");

  set_fake_mounts("");
  dev_path("da4", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/big2.img", imgdir);
  snprintf(logpath, sizeof(logpath), "%s/unmount.log", sb);
  unlink(logpath);
  setenv("ETCHER_UNMOUNT_LOG", logpath, 1);
  /* Dedicated short staging subdir of this run's sandbox (REG-12):
   * staging must share the sandbox filesystem whose free space the
   * main() preflight already verified, never a shared /tmp overlay
   * that can refuse with "insufficient space" before the edit. */
  snprintf(stage, sizeof(stage), "%s/stage-torn", sb);
  mkdir(stage, 0755);
  setenv("ETCHER_STAGING_DIR", stage, 1);

  check(make_sparse(source, (uint64_t)1024 * 1024 * 1024) == 0,
        "1GiB sparse source ready (staging window)");
  /* Preflight capacity BEFORE starting the job: if the staging
   * filesystem cannot hold the copy (+64MiB margin), fail here with
   * the reason instead of letting the worker's space refusal mask
   * the torn-source assertion below. */
  memset(&sv, 0, sizeof(sv));
  check(statvfs(stage, &sv) == 0 && sv.f_frsize > 0,
        "statvfs available for the torn-source staging dir");
  if(sv.f_frsize) {
    avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
  }
  printf("  (staging preflight: %llu bytes free in %s, need %llu)\n",
         (unsigned long long)avail, stage,
         (unsigned long long)(1024ULL * 1024 * 1024 + 64 * 1024 * 1024));
  check(avail >= (uint64_t)1024 * 1024 * 1024 + 64 * 1024 * 1024,
        "REG-12 preflight: staging dir can hold the 1GiB copy -- WHY: "
        "a full overlay refuses before the edit check; HOW: run the "
        "sandbox on a roomy fs (ETCHER_TEST_TMPDIR=/workspace/home/.c) "
        "or free space");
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
          "da4 ready: 2GiB sparse target with sentinel blocks");
    if(dfd >= 0) {
      close(dfd);
    }
  }

  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture for staging-edit test");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "bound submission accepted");

  /* Synchronize on copy progress (REG-12): wait until the staging
   * copy is observably midway, then edit the source ahead of the
   * copy position.  A fixed sleep races both fast hosts (copy done
   * before the edit) and slow ones (copy not started). */
  int      midway = wait_midway_progress(job, &snap);
  uint64_t edit_off = snap.done + 16 * 1024 * 1024;

  if(snap.total > 4096 && edit_off >= snap.total - 4096) {
    edit_off = snap.total / 2;
  }
  printf("  (torn sync: midway=%d done=%llu total=%llu edit_off=%llu "
         "state=%d phase=%s)\n",
         midway, (unsigned long long)snap.done,
         (unsigned long long)snap.total, (unsigned long long)edit_off,
         snap.state, snap.phase);
  check(midway,
        "observed midway staging progress before editing -- WHY: "
        "fixed sleeps race the copy; HOW: poll flash_snapshot "
        "done/total until 0<done<total");
  fd = open(source, O_RDWR);
  check(fd >= 0 && pwrite(fd, "Z", 1, (off_t)edit_off) == 1,
        "edited source in place while staging");
  if(fd >= 0) {
    close(fd);
  }

  flash_wait(job);
  flash_snapshot(job, &snap);
  /* Precise refusal: the torn-source diagnosis, NOT a staging-space
   * or other preflight refusal, and the target was never opened for
   * writing (target_may_be_modified stays 0). */
  check(snap.state == FJ_ERROR &&
            strstr(snap.error,
                   "source changed while it was being staged") != NULL &&
            strstr(snap.error, "insufficient space") == NULL,
        "job refused the torn staging copy with the precise "
        "changed-while-staging error");
  printf("  (error: %s)\n", snap.error);
  check(!snap.target_may_be_modified,
        "target_may_be_modified=0 after torn-source refusal");
  check(dir_entry_count(stage) == 0,
        "no torn staging copy left behind");
  {
    char c0 = 0, c1 = 0;
    int  dfd = open(device, O_RDONLY);

    check(dfd >= 0 && pread(dfd, &c0, 1, 0) == 1 && c0 == 'A' &&
              pread(dfd, &c1, 1, (off_t)2 * 1024 * 1024 * 1024 - 1) == 1 &&
              c1 == 'A',
          "device was not written after staging-edit refusal");
    if(dfd >= 0) {
      close(dfd);
    }
  }
  check(access(logpath, F_OK) != 0 ||
            (stat(logpath, &lst) == 0 && lst.st_size == 0),
        "no mount was unmounted before the staging refusal");

  unsetenv("ETCHER_UNMOUNT_LOG");
  restore_staging_dir();
}

/* P1: staged digest mismatch and insufficient staging space both
 * refuse before any writable open/unmount. */
static void
test_staging_digest_and_space(flash_job_t *job) {
  flash_binding_t  b;
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX], stage[PATH_MAX];
  char             err[256] = "";
  char             zeros[65];
  struct statvfs   sv;
  uint64_t         avail = 0, huge;

  printf("staging: digest mismatch + insufficient space refuse\n");

  set_fake_mounts("");
  snprintf(stage, sizeof(stage), "%s/stage", sb);
  mkdir(stage, 0755);
  setenv("ETCHER_STAGING_DIR", stage, 1);
  dev_path("da3", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/prev.img", imgdir);

  memset(zeros, '0', 64);
  zeros[64] = '\0';
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da3 sentinel ready");
  check(write_file(source, 'P', 1024 * 1024) == 0, "source ready");
  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, zeros, &b, err,
                   sizeof(err)) == 0,
        "preview capture with a (wrong) expected digest");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "bound submission accepted for digest test");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR &&
            strstr(snap.error, "SHA-256 mismatch") != NULL &&
            !snap.sha_checked,
        "staged digest mismatch refuses the write");
  printf("  (error: %s)\n", snap.error);
  check(file_all_byte(device, 'A'),
        "device untouched after staged digest mismatch");

  /* Malformed digest is rejected at capture, before any open. */
  err[0] = '\0';
  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, "xyz", &b, err,
                   sizeof(err)) != 0 &&
            strstr(err, "64 hex") != NULL,
        "malformed expected digest rejected at preview capture");

  /* Sparse source larger than the staging filesystem's free space:
   * the statvfs preflight must refuse without copying or writing. */
  check(statvfs(stage, &sv) == 0 && sv.f_frsize > 0,
        "statvfs available for the staging directory");
  avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
  huge  = avail + 64 * 1024 * 1024;
  snprintf(source, sizeof(source), "%s/huge.img", imgdir);
  check(make_sparse(source, huge) == 0,
        "sparse oversize source ready (staging-space preflight)");
  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture for oversize source");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "bound submission accepted for space test");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR &&
            strstr(snap.error, "insufficient space to stage") != NULL,
        "insufficient staging space refuses before copying");
  printf("  (error: %s)\n", snap.error);
  check(file_all_byte(device, 'A'),
        "device untouched after staging-space refusal");
  check(dir_entry_count(stage) == 0, "no staging file left after refusals");

  restore_staging_dir();
}

/* pc_recovery plumbing: capture defaults to 0 (generic, unrestricted);
 * the API sets 1 after capture; bound submission preserves it; the
 * worker refuses a generic-garbage source in pc_recovery mode (staged
 * and dry paths) before writable elevation, while the same source in
 * generic dry mode passes validation untouched. */
static void
test_pc_recovery_flag(flash_job_t *job) {
  flash_binding_t  b, bcopy;
  flash_snapshot_t snap;
  char             device[PATH_MAX], source[PATH_MAX], err[256] = "";

  printf("pc_recovery: flag preserved, validates before elevation\n");

  set_fake_mounts("");
  dev_path("da3", device, sizeof(device));
  snprintf(source, sizeof(source), "%s/prev.img", imgdir);
  check(write_file(device, 'A', 8 * 1024 * 1024) == 0, "da3 sentinel ready");
  check(write_file(source, 'P', 1024 * 1024) == 0, "garbage source ready");

  /* Generic dry run: unrestricted, completes. */
  check(capture_ok(FJ_MODE_IMAGE, source, device, 1, NULL, &b, err,
                   sizeof(err)) == 0 && b.pc_recovery == 0,
        "capture defaults pc_recovery=0 (generic)");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "generic dry submission accepted");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE && snap.pc_recovery == 0,
        "generic dry run completed unrestricted");

  /* Same dry submission with the flag set after capture: refused by
   * image_require_recovery_fd() (the garbage source has no recognized
   * raw structure). */
  check(capture_ok(FJ_MODE_IMAGE, source, device, 1, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture for pc_recovery dry run");
  b.pc_recovery = 1;
  bcopy         = b;
  check(!flash_binding_equal(&b, &bcopy) || bcopy.pc_recovery == 1,
        "binding equality sees the pc_recovery flag");
  bcopy.pc_recovery = 0;
  check(!flash_binding_equal(&b, &bcopy),
        "bindings differing only in pc_recovery are not equal");
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "pc_recovery dry submission accepted (validates in worker)");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR && snap.pc_recovery == 1 &&
            strstr(snap.error, "PC recovery source rejected") != NULL,
        "pc_recovery dry run refused by the format gate");
  printf("  (error: %s)\n", snap.error);
  check(file_all_byte(device, 'A'), "device untouched by pc_recovery dry refusal");

  /* Non-dry pc_recovery: staged garbage is refused before elevation. */
  check(capture_ok(FJ_MODE_IMAGE, source, device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "preview capture for pc_recovery write");
  b.pc_recovery = 1;
  check(flash_start_bound(job, &b, NULL, err, sizeof(err)) == 0,
        "pc_recovery write submission accepted");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_ERROR && snap.source_staged == 1 &&
            strstr(snap.error, "PC recovery source rejected") != NULL,
        "pc_recovery staged source refused before writable open");
  check(file_all_byte(device, 'A'),
        "device untouched by pc_recovery staged refusal");
}

/* Reset completes the same preview->bound flow with no source, and a
 * replacement between preview and bound is rejected there too. */
static void
test_preview_reset(flash_job_t *job) {
  flash_binding_t b;
  flash_snapshot_t snap;
  char            device[PATH_MAX], err[256] = "";
  int             fd;
  unsigned char   tail[2] = {0, 0};

  printf("preview->bound reset: replacement rejected, happy path resets\n");

  set_fake_mounts("");
  dev_path("da5", device, sizeof(device));
  check(write_file(device, 'A', 1024 * 1024) == 0, "da5 sentinel ready");

  check(capture_ok(FJ_MODE_RESET, "", device, 0, NULL, &b, err,
                   sizeof(err)) == 0 && b.source_id.size == 0,
        "reset preview capture (no source snapshot)");
  unlink(device);
  check(write_file(device, 'R', 1024 * 1024) == 0,
        "replaced da5 same-size after reset preview");
  err[0] = '\0';
  check(flash_start_bound(job, &b, "RESET da5", err, sizeof(err)) != 0 &&
            strstr(err, "changed since preview") != NULL,
        "reset bound submission rejects the replacement");
  check(file_all_byte(device, 'R'), "replacement untouched after rejection");

  check(write_file(device, 'A', 1024 * 1024) == 0, "da5 sentinel ready again");
  check(capture_ok(FJ_MODE_RESET, "", device, 0, NULL, &b, err,
                   sizeof(err)) == 0,
        "reset preview capture again");
  check(flash_start_bound(job, &b, "RESET da5", err, sizeof(err)) == 0,
        "reset bound submission accepted");
  flash_wait(job);
  flash_snapshot(job, &snap);
  check(snap.state == FJ_DONE && snap.mode == FJ_MODE_RESET,
        "reset job completed from the bound preview");
  if(snap.state != FJ_DONE) {
    printf("  (error: %s)\n", snap.error);
  }
  fd = open(device, O_RDONLY);
  check(fd >= 0 && pread(fd, tail, 2, 510) == 2 && tail[0] == 0x55 &&
            tail[1] == 0xAA,
        "reset wrote a protective MBR (0x55AA)");
  if(fd >= 0) {
    close(fd);
  }
}

/* ------------------------------------------------------------------ */

static void
cleanup_sandbox(void) {
  static const char *devs[] = {"da0", "da1", "da2", "da3", "da4", "da5", "da9"};
  static const char *imgs[] = {"small.img", "big.img", "big2.img", "huge.img",
                               "prev.img", "PS5UPDATE.PUP"};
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
  snprintf(path, sizeof(path), "%s/stage", sb);
  rmdir(path);
  snprintf(path, sizeof(path), "%s/stage-torn", sb);
  rmdir(path);
  rmdir(staging_dir);
  rmdir(devdir);
  rmdir(imgdir);
  rmdir(sb);
}

/* REG-12 sandbox selection: the 1GiB staging fixtures need a scratch
 * filesystem with real headroom (staging copies are REAL bytes even
 * though the sources are sparse).  A hardcoded /tmp/opencode sandbox
 * on a nearly-full overlay made the worker refuse with
 * "insufficient space" before the assertions under test ran.
 * Candidates, in order: $ETCHER_TEST_TMPDIR (explicit, strict),
 * $TMPDIR, /workspace/home/.c, /tmp/opencode, /tmp.  The first dir
 * that exists, has >= SANDBOX_MIN_FREE_BYTES free, and accepts an
 * mkdtemp wins.  The template stays SHORT (ts-XXXXXX): product
 * device paths are capped at 64 bytes. */
#define SANDBOX_MIN_FREE_BYTES (2ULL * 1024 * 1024 * 1024)

static int
dir_free_at_least(const char *dir, uint64_t need) {
  struct stat    st;
  struct statvfs sv;

  if(!dir || !*dir || stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
    return 0;
  }
  if(statvfs(dir, &sv) != 0 || !sv.f_frsize) {
    return 0;
  }
  return (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize >= need;
}

static int
make_sandbox_in(const char *base, char *out, size_t outsz) {
  char tmpl[PATH_MAX];

  if(snprintf(tmpl, sizeof(tmpl), "%s/ts-XXXXXX", base) >=
     (int)sizeof(tmpl)) {
    return 0;
  }
  if(!mkdtemp(tmpl)) {
    return 0;
  }
  snprintf(out, outsz, "%s", tmpl);
  return 1;
}

int
main(void) {
  flash_job_t         job;
  const char         *explicit_base = getenv("ETCHER_TEST_TMPDIR");
  const char         *candidates[]  = {getenv("TMPDIR"),
                                       "/workspace/home/.c",
                                       "/tmp/opencode",
                                       "/tmp"};
  char                base[PATH_MAX] = "";
  int                 made = 0;

  if(explicit_base && *explicit_base) {
    struct stat st;

    if(stat(explicit_base, &st) != 0) {
      mkdir(explicit_base, 0755);
    }
    if(!dir_free_at_least(explicit_base, SANDBOX_MIN_FREE_BYTES)) {
      fprintf(stderr,
              "FAIL: ETCHER_TEST_TMPDIR=%s needs >= %llu bytes free "
              "for the 1GiB staging fixtures -- WHY: staging copies "
              "are real bytes even when sources are sparse, and a "
              "space refusal masks the assertions under test; HOW: "
              "free space there or point ETCHER_TEST_TMPDIR at a "
              "roomy filesystem (e.g. /workspace/home/.c)\n",
              explicit_base,
              (unsigned long long)SANDBOX_MIN_FREE_BYTES);
      return 2;
    }
    made = make_sandbox_in(explicit_base, sb, sizeof(sb));
    snprintf(base, sizeof(base), "%s", explicit_base);
  } else {
    for(size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]);
        i++) {
      if(dir_free_at_least(candidates[i], SANDBOX_MIN_FREE_BYTES) &&
         make_sandbox_in(candidates[i], sb, sizeof(sb))) {
        snprintf(base, sizeof(base), "%s", candidates[i]);
        made = 1;
        break;
      }
    }
    if(!made) {
      fprintf(stderr,
              "FAIL: no scratch dir with >= %llu bytes free among "
              "$TMPDIR, /workspace/home/.c, /tmp/opencode, /tmp -- "
              "WHY: the 1GiB staging fixtures need real space and a "
              "space refusal masks the assertions under test; HOW: "
              "free space or set ETCHER_TEST_TMPDIR to a roomy "
              "filesystem (e.g. /workspace/home/.c)\n",
              (unsigned long long)SANDBOX_MIN_FREE_BYTES);
      return 2;
    }
  }
  if(!made) {
    fprintf(stderr,
            "FAIL: cannot create sandbox under %s: %s -- HOW: check "
            "the directory is writable (ETCHER_TEST_TMPDIR)\n",
            base, strerror(errno));
    return 2;
  }
  snprintf(devdir, sizeof(devdir), "%s/dev", sb);
  snprintf(imgdir, sizeof(imgdir), "%s/images", sb);
  snprintf(mounts_file, sizeof(mounts_file), "%s/mounts.txt", sb);
  snprintf(staging_dir, sizeof(staging_dir), "%s/staging", sb);
  mkdir(devdir, 0755);
  mkdir(imgdir, 0755);
  mkdir(staging_dir, 0755);
  printf("sandbox: %s (base %s, staging %s)\n", sb, base, staging_dir);

  setenv("ETCHER_DEV_DIR", devdir, 1);
  setenv("ETCHER_FAKE_MOUNTS", mounts_file, 1);
  /* Default staging follows the sandbox filesystem (preflighted
   * above); tests that need their own staging dir override and
   * restore_staging_dir() afterwards. */
  setenv("ETCHER_STAGING_DIR", staging_dir, 1);
  set_fake_mounts("");

  flash_job_init(&job);

  test_mount_enumeration();
  test_pinned_descriptor();
  test_unmount_failure(&job);
  test_busy_usb_retry(&job);
  test_source_on_target_fd(&job);
  test_target_replacement(&job);
  test_protected_mount_during_hash(&job);
  test_hash_cancellation(&job);
  test_pup_overwrite(&job);
  test_hermetic_empty_mock(&job);
  test_preview_target_replacement(&job);
  test_preview_bound_staged_write(&job);
  test_preview_source_changed(&job);
  test_source_changed_during_staging(&job);
  test_staging_digest_and_space(&job);
  test_pc_recovery_flag(&job);
  test_preview_reset(&job);

  printf("\ntarget-safety: PASS=%d FAIL=%d\n", n_pass, n_fail);
  cleanup_sandbox();
  return n_fail ? 1 : 0;
}
