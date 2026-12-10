/* PS5 Etcher - mount-snapshot fixture (host build)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Exercises the exact snapshot algorithm used on PS5
 * (src/mount_snapshot.h, compiled into platform_ps5.c there) with
 * a scripted fake kernel getfsstat: count/fill failures with real
 * errnos, a mount table that grows between count and fill, a
 * permanently unstable table, statfs ABI mismatch (bad f_version,
 * oversized kernel stride writing into the guard canary),
 * unterminated name fields, and capacity refusal.  Every failure
 * must be -1 with errno set, a reason string, and the caller's
 * output buffer untouched (fail closed, never a partial list).
 *
 * Run via test/run-mount-snapshot.sh.
 */
#include "mount_snapshot.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

static int checks_run, checks_failed;

#define CHECK(cond, msg)                                                   \
  do {                                                                     \
    checks_run++;                                                          \
    if(!(cond)) {                                                          \
      checks_failed++;                                                     \
      printf("  FAIL: %s (line %d)\n", (msg), __LINE__);                   \
    }                                                                      \
  } while(0)

enum fake_mode {
  FAKE_NORMAL,
  FAKE_COUNT_FAIL,
  FAKE_FILL_FAIL,
  FAKE_CHURN_GROW_ONCE,
  FAKE_UNSTABLE,
  FAKE_BAD_VERSION,
  FAKE_UNTERMINATED,
  FAKE_GUARD_TRAMPLE,
};

static struct {
  enum fake_mode mode;
  struct platform_statfs_view table[128];
  int                         true_count;
  int                         count_calls;
  int                         fill_calls;
} F;

static void
fake_reset(enum fake_mode mode, int n) {
  memset(&F, 0, sizeof(F));
  F.mode       = mode;
  F.true_count = n;
  for(int i = 0; i < n; i++) {
    char src[32], mp[32];

    memset(&F.table[i], 0, sizeof(F.table[i]));
    F.table[i].f_version = PLATFORM_STATFS_VERSION;
    snprintf(src, sizeof(src), "/dev/da%ds1", i);
    snprintf(mp, sizeof(mp), "/mnt/usb%d", i);
    snprintf(F.table[i].f_mntfromname,
             sizeof(F.table[i].f_mntfromname), "%s", src);
    snprintf(F.table[i].f_mntonname, sizeof(F.table[i].f_mntonname),
             "%s", mp);
    snprintf(F.table[i].f_fstypename, sizeof(F.table[i].f_fstypename),
             "exfat");
  }
  if(n > 0 && mode == FAKE_BAD_VERSION) {
    F.table[1].f_version = 0xdeadbeefu;
  }
  if(n > 0 && mode == FAKE_UNTERMINATED) {
    memset(F.table[1].f_mntfromname, 'x',
           sizeof(F.table[1].f_mntfromname));
  }
}

/* Scripted kernel: mirrors FreeBSD 11 kern_getfsstat, including
 * clamping the return to maxcount when the table does not fit. */
static int
fake_getfsstat(void *ctx, struct platform_statfs_view *buf, long bufsize,
               int *err_out) {
  int cap = bufsize > 0 ? (int)(bufsize / (long)sizeof(*buf)) : 0;

  (void)ctx;
  if(!buf) {
    F.count_calls++;
    switch(F.mode) {
    case FAKE_COUNT_FAIL:
      *err_out = EIO;
      return -1;
    case FAKE_CHURN_GROW_ONCE:
      return F.count_calls == 1 ? 2 : F.true_count;
    case FAKE_UNSTABLE:
      return 16 * F.count_calls;
    default:
      return F.true_count;
    }
  }

  F.fill_calls++;
  if(F.mode == FAKE_FILL_FAIL) {
    *err_out = EFAULT;
    return -1;
  }
  if(F.mode == FAKE_UNSTABLE) {
    for(int i = 0; i < cap; i++) {
      buf[i] = F.table[i % F.true_count];
    }
    return cap; /* never provably complete */
  }

  {
    int n    = F.true_count;
    int copy = n < cap ? n : cap;

    for(int i = 0; i < copy; i++) {
      buf[i] = F.table[i];
    }
    if(F.mode == FAKE_GUARD_TRAMPLE && cap > 0) {
      /* A kernel with a larger statfs stride writing one entry
       * past the advertised capacity. */
      memset(&buf[cap], 0xFF, sizeof(buf[cap]));
    }
    return copy; /* == cap when truncated, per kern_getfsstat */
  }
}

static void
sentinel(mount_info_t *out, int n) {
  memset(out, 'S', (size_t)n * sizeof(*out));
}

static int
sentinel_intact(const mount_info_t *out) {
  return out[0].source[0] == 'S' && out[0].source[1] == 'S';
}

int
main(void) {
  static mount_info_t out[256];
  char                err[256];
  int                 rc;

  printf("mount snapshot fixture\n");

  /* Happy path, including the field-report disk shape. */
  fake_reset(FAKE_NORMAL, 3);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                               sizeof(err));
  CHECK(rc == 3, "happy path returns 3 mounts");
  CHECK(!strcmp(out[1].source, "/dev/da1s1") &&
            !strcmp(out[1].mountpoint, "/mnt/usb1") &&
            !strcmp(out[1].fstype, "exfat"),
        "happy path copies source/mountpoint/fstype");
  CHECK(err[0] == '\0' && errno == 0, "success clears err/errno");

  /* Count failure keeps its errno and a concrete reason. */
  fake_reset(FAKE_COUNT_FAIL, 4);
  sentinel(out, 4);
  errno = 0;
  rc    = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                                  sizeof(err));
  CHECK(rc == -1 && errno == EIO, "count failure: -1/EIO");
  CHECK(strstr(err, "errno 5") && strstr(err, "count"),
        "count failure names errno and phase");
  CHECK(sentinel_intact(out), "count failure leaves out untouched");

  /* Fill failure likewise. */
  fake_reset(FAKE_FILL_FAIL, 4);
  sentinel(out, 4);
  errno = 0;
  rc    = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                                  sizeof(err));
  CHECK(rc == -1 && errno == EFAULT, "fill failure: -1/EFAULT");
  CHECK(strstr(err, "fill") && strstr(err, "errno 14"),
        "fill failure names errno and phase");
  CHECK(sentinel_intact(out), "fill failure leaves out untouched");

  /* Zero mounts from the kernel is an enumeration failure, not an
   * empty (mount-free) list. */
  fake_reset(FAKE_NORMAL, 0);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EIO && strstr(err, "0 mounts"),
        "zero-count is unknown inventory, fail closed");

  /* More mounts than the caller can hold: refuse before copying. */
  fake_reset(FAKE_NORMAL, 3);
  sentinel(out, 2);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 2, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EOVERFLOW &&
            strstr(err, "exceeds caller capacity"),
        "count > capacity fails closed with reason");
  CHECK(sentinel_intact(out), "capacity refusal leaves out untouched");

  /* Exactly-at-capacity cannot be proven complete (kernel clamps
   * a truncated return to the capacity), so it also fails closed. */
  fake_reset(FAKE_NORMAL, 4);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 4, err,
                               sizeof(err));
  CHECK(rc == -1 && strstr(err, "does not fit caller capacity"),
        "exactly-at-capacity fails closed (unprovable snapshot)");

  /* Table grows between count and fill: first fill returns the
   * clamped capacity, the retry recounts and completes. */
  fake_reset(FAKE_CHURN_GROW_ONCE, 18);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 32, err,
                               sizeof(err));
  CHECK(rc == 18 && F.fill_calls == 2,
        "growing table completes on recount/retry");
  CHECK(!strcmp(out[17].mountpoint, "/mnt/usb17"),
        "retried snapshot contains the grown table");

  /* Permanently unstable table: bounded retries, then EAGAIN. */
  fake_reset(FAKE_UNSTABLE, 128);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 256, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EAGAIN &&
            strstr(err, "kept changing"),
        "unstable table fails closed after bounded attempts");
  CHECK(F.fill_calls == PLATFORM_MOUNT_SNAPSHOT_MAX_ATTEMPTS,
        "unstable table attempt count is bounded");

  /* ABI mismatch: wrong f_version rejects the whole snapshot. */
  fake_reset(FAKE_BAD_VERSION, 3);
  sentinel(out, 3);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EINVAL &&
            strstr(err, "ABI mismatch"),
        "bad f_version fails closed as ABI mismatch");
  CHECK(sentinel_intact(out), "ABI mismatch leaves out untouched");

  /* Oversized kernel stride tramples the guard canary. */
  fake_reset(FAKE_GUARD_TRAMPLE, 3);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EINVAL &&
            strstr(err, "wrote past"),
        "guard-canary trample fails closed as ABI mismatch");

  /* Unterminated name field rejects the whole snapshot. */
  fake_reset(FAKE_UNTERMINATED, 3);
  sentinel(out, 3);
  rc = platform_mount_snapshot(fake_getfsstat, NULL, out, 8, err,
                               sizeof(err));
  CHECK(rc == -1 && errno == EINVAL &&
            strstr(err, "unterminated"),
        "unterminated name fails closed");
  CHECK(sentinel_intact(out), "unterminated name leaves out untouched");

  /* Invalid arguments. */
  errno = 0;
  rc    = platform_mount_snapshot(fake_getfsstat, NULL, NULL, 8, err,
                                  sizeof(err));
  CHECK(rc == -1 && errno == EINVAL, "NULL out is EINVAL");

  printf("mount snapshot fixture: %d checks, %d failed\n", checks_run,
         checks_failed);
  return checks_failed ? 1 : 0;
}
