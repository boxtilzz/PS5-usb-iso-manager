/* PS5 Etcher - complete nonblocking mount-table snapshot (PS5/FreeBSD 11)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Why this exists (field report: /dev/da1 57.8 GB shown as
 * "Mount State Unknown", and diagnostics hanging after the drive was
 * removed during an install):
 *
 * The previous code used getmntinfo(&buf, MNT_WAIT).  Per getfsstat(2),
 * MNT_WAIT makes the kernel refresh every filesystem with VFS_STATFS;
 * a removed/dead USB filesystem can block that refresh indefinitely,
 * and kern_getfsstat (FreeBSD 11.4 vfs_syscalls.c) additionally drops
 * any mount whose VFS_STATFS fails, silently omitting it from the
 * list.  getmntinfo() also loses the real errno (returns 0 on any
 * error) and hands back a process-static buffer.
 *
 * This header implements the snapshot directly on getfsstat with
 * MNT_NOWAIT (cached mnt_stat, no per-filesystem refresh, mounts
 * being unmounted are skipped by the kernel), into a heap buffer
 * owned by the caller of this one enumeration - no static storage,
 * no lock held across the syscall, no pointer escapes.
 *
 * Completeness protocol (FreeBSD 11.4 kern_getfsstat):
 *   - Count pass: getfsstat(NULL, 0, MNT_NOWAIT).
 *   - Fill pass into cap entries.  The kernel returns maxcount
 *     (= cap) when the true count is >= cap, so a return of cap is
 *     indistinguishable from truncation/exact fit: grow, recount
 *     and retry (bounded).  Only a return < cap is a complete walk.
 *   - Never trust a count above the caller's capacity: fail closed
 *     before allocating or copying anything.
 *   - Validate every entry before copying any of it to the caller:
 *     f_version must be STATFS_VERSION and all three name fields
 *     must be NUL-terminated inside the kernel ABI widths.  A
 *     mismatch means our struct statfs does not describe the
 *     kernel's, and guessing would corrupt the safety decision.
 *   - Guard entries past the fill capacity are pre-filled with a
 *     canary pattern; if a (hypothetical) kernel with a larger
 *     statfs stride wrote into them, the snapshot fails closed
 *     instead of being trusted.  The buffer is heap we own; we
 *     never rely on overwriting anything to learn the size.
 *
 * The getfsstat operation is injected as a callback so the host
 * fixture (test/mount_snapshot_test.c) exercises exactly this code
 * with a scripted fake kernel.  The PS5 callback in platform_ps5.c
 * issues syscall 395 (SYS_getfsstat) directly with MNT_NOWAIT;
 * see the comment there about the SDK's bare syscall stub, which
 * returns raw rax with no errno translation.
 */
#pragma once

#include "platform.h"

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Mirror of the PS5/FreeBSD 11.4 struct statfs (SDK sys/mount.h,
 * STATFS_VERSION 0x20030518): 472 bytes, MFSNAMELEN 16, MNAMELEN 88.
 * PS5 keeps the FreeBSD 11 MNAMELEN of 88 (mount points of 88+
 * characters fail ENAMETOOLONG on the console); it is not the
 * 1024-byte _MNAMELEN of newer Orbis-style ABIs.  platform_ps5.c
 * static-asserts this mirror against the SDK's struct statfs. */
#define PLATFORM_STATFS_VERSION 0x20030518u
#define PLATFORM_STATFS_FSTYPE_LEN 16
#define PLATFORM_STATFS_NAME_LEN   88

struct platform_statfs_view {
  uint32_t f_version;
  uint32_t f_type;
  uint64_t f_flags;
  uint64_t f_bsize;
  uint64_t f_iosize;
  uint64_t f_blocks;
  uint64_t f_bfree;
  int64_t  f_bavail;
  uint64_t f_files;
  int64_t  f_ffree;
  uint64_t f_syncwrites;
  uint64_t f_asyncwrites;
  uint64_t f_syncreads;
  uint64_t f_asyncreads;
  uint64_t f_spare[10];
  uint32_t f_namemax;
  uint32_t f_owner;
  int32_t  f_fsid[2];
  char     f_charspare[80];
  char     f_fstypename[PLATFORM_STATFS_FSTYPE_LEN];
  char     f_mntfromname[PLATFORM_STATFS_NAME_LEN];
  char     f_mntonname[PLATFORM_STATFS_NAME_LEN];
};

#if defined(__x86_64__) || defined(__aarch64__)
_Static_assert(sizeof(struct platform_statfs_view) == 472,
               "PS5/FreeBSD 11 statfs ABI is 472 bytes");
_Static_assert(offsetof(struct platform_statfs_view, f_fstypename) == 280,
               "statfs f_fstypename offset changed");
_Static_assert(offsetof(struct platform_statfs_view, f_mntfromname) == 296,
               "statfs f_mntfromname offset changed");
_Static_assert(offsetof(struct platform_statfs_view, f_mntonname) == 384,
               "statfs f_mntonname offset changed");
#endif

/* One MNT_NOWAIT getfsstat call.  buf==NULL/bufsize==0 counts only.
 * Returns the entry count (>= 0) or -1 with *err_out set to a
 * positive errno.  Implementations must never use MNT_WAIT. */
typedef int (*platform_getfsstat_fn)(void *ctx,
                                     struct platform_statfs_view *buf,
                                     long bufsize, int *err_out);

#define PLATFORM_MOUNT_SNAPSHOT_MAX_ATTEMPTS 4
#define PLATFORM_MOUNT_SNAPSHOT_SLACK        16
#define PLATFORM_MOUNT_SNAPSHOT_GUARD_ENTRIES 4

static inline int
platform_mount_snapshot_fail(char *err, size_t errlen, int code,
                             const char *fmt, ...) {
  if(err && errlen) {
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
  }
  errno = code;
  return -1;
}

/* Fetch one complete NOWAIT mount snapshot into out[0..max).
 * Returns the mount count (>= 0) or -1 (errno set, err filled when
 * provided).  On failure out is untouched: validation of the whole
 * kernel buffer completes before any entry is copied, so callers
 * can never mistake a partial list for a complete one. */
static inline int
platform_mount_snapshot(platform_getfsstat_fn getfsstat_fn, void *ctx,
                        mount_info_t *out, int max, char *err,
                        size_t errlen) {
  if(err && errlen) {
    err[0] = '\0';
  }
  if(!getfsstat_fn || !out || max <= 0) {
    return platform_mount_snapshot_fail(
        err, errlen, EINVAL,
        "mount snapshot: invalid argument (out=%p max=%d)", (void *)out,
        max);
  }

  for(int attempt = 0; attempt < PLATFORM_MOUNT_SNAPSHOT_MAX_ATTEMPTS;
      attempt++) {
    struct platform_statfs_view *buf;
    int                          n1, n2, e = EIO;
    int                          cap;

    n1 = getfsstat_fn(ctx, NULL, 0, &e);
    if(n1 < 0) {
      if(e <= 0) {
        e = EIO;
      }
      return platform_mount_snapshot_fail(
          err, errlen, e,
          "getfsstat(MNT_NOWAIT) count failed: errno %d", e);
    }
    if(n1 == 0) {
      /* A live system always has a root mount; 0 means the
       * enumeration is hidden/broken, not "no mounts". */
      return platform_mount_snapshot_fail(
          err, errlen, EIO,
          "getfsstat(MNT_NOWAIT) reported 0 mounts; treating the "
          "mount inventory as unknown");
    }
    if(n1 > max) {
      return platform_mount_snapshot_fail(
          err, errlen, EOVERFLOW,
          "mount count %d exceeds caller capacity %d; refusing a "
          "truncated mount list", n1, max);
    }

    cap = n1 + PLATFORM_MOUNT_SNAPSHOT_SLACK;
    if(cap > max) {
      cap = max;
    }

    buf = calloc((size_t)cap + PLATFORM_MOUNT_SNAPSHOT_GUARD_ENTRIES,
                 sizeof(*buf));
    if(!buf) {
      return platform_mount_snapshot_fail(
          err, errlen, ENOMEM,
          "mount snapshot: cannot allocate buffer for %d mounts "
          "(errno %d)", cap, ENOMEM);
    }
    /* Canary past the advertised capacity: a kernel statfs stride
     * larger than ours would write into these heap bytes (ours)
     * and be caught below, instead of silently corrupting the
     * entries we are about to trust. */
    memset(&buf[cap], 0xA5,
           (size_t)PLATFORM_MOUNT_SNAPSHOT_GUARD_ENTRIES * sizeof(*buf));

    e = EIO;
    n2 = getfsstat_fn(ctx, buf, (long)((size_t)cap * sizeof(*buf)), &e);

    {
      const unsigned char *guard =
          (const unsigned char *)&buf[cap];
      size_t guard_len = (size_t)PLATFORM_MOUNT_SNAPSHOT_GUARD_ENTRIES *
                         sizeof(*buf);
      size_t i;

      for(i = 0; i < guard_len && guard[i] == 0xA5; i++) {
        /* canary intact so far */
      }
      if(i != guard_len) {
        free(buf);
        return platform_mount_snapshot_fail(
            err, errlen, EINVAL,
            "statfs ABI mismatch: kernel wrote past %d-entry "
            "buffer (sizeof(struct statfs)=%zu differs); mount "
            "inventory unknown", cap, sizeof(*buf));
      }
    }

    if(n2 < 0) {
      free(buf);
      if(e <= 0) {
        e = EIO;
      }
      return platform_mount_snapshot_fail(
          err, errlen, e,
          "getfsstat(MNT_NOWAIT) fill failed: errno %d", e);
    }

    if(n2 >= cap) {
      /* Kernel returns cap both for an exact fit and for
       * truncation (count > maxcount is clamped to maxcount).
       * Either way this walk cannot be proven complete. */
      free(buf);
      if(cap >= max) {
        return platform_mount_snapshot_fail(
            err, errlen, EOVERFLOW,
            "mount list does not fit caller capacity %d (kernel "
            "count still growing past %d entries); refusing a "
            "truncated mount list", max, cap);
      }
      continue; /* recount and retry with a larger buffer */
    }

    if(n2 == 0) {
      free(buf);
      return platform_mount_snapshot_fail(
          err, errlen, EIO,
          "getfsstat(MNT_NOWAIT) fill reported 0 mounts after "
          "count reported %d; mount inventory unknown", n1);
    }

    /* Pass 1: validate the complete snapshot before copying any
     * of it into caller memory. */
    for(int i = 0; i < n2; i++) {
      if(buf[i].f_version != PLATFORM_STATFS_VERSION) {
        unsigned version = buf[i].f_version;
        free(buf);
        return platform_mount_snapshot_fail(
            err, errlen, EINVAL,
            "statfs ABI mismatch at mount %d: f_version %#x, "
            "expected %#x; mount inventory unknown", i,
            version, PLATFORM_STATFS_VERSION);
      }
      if(strnlen(buf[i].f_mntfromname, sizeof(buf[i].f_mntfromname)) >=
             sizeof(buf[i].f_mntfromname) ||
         strnlen(buf[i].f_mntonname, sizeof(buf[i].f_mntonname)) >=
             sizeof(buf[i].f_mntonname) ||
         strnlen(buf[i].f_fstypename, sizeof(buf[i].f_fstypename)) >=
             sizeof(buf[i].f_fstypename)) {
        free(buf);
        return platform_mount_snapshot_fail(
            err, errlen, EINVAL,
            "unterminated mount name field at mount %d; mount "
            "inventory unknown", i);
      }
      if(strnlen(buf[i].f_mntfromname, sizeof(buf[i].f_mntfromname)) >=
             sizeof(out[i].source) ||
         strnlen(buf[i].f_mntonname, sizeof(buf[i].f_mntonname)) >=
             sizeof(out[i].mountpoint) ||
         strnlen(buf[i].f_fstypename, sizeof(buf[i].f_fstypename)) >=
             sizeof(out[i].fstype)) {
        free(buf);
        return platform_mount_snapshot_fail(
            err, errlen, EINVAL,
            "mount name at mount %d does not fit destination; "
            "mount inventory unknown", i);
      }
    }

    /* Pass 2: copy the validated snapshot. */
    for(int i = 0; i < n2; i++) {
      size_t slen = strnlen(buf[i].f_mntfromname,
                            sizeof(buf[i].f_mntfromname));
      size_t mlen = strnlen(buf[i].f_mntonname,
                            sizeof(buf[i].f_mntonname));
      size_t flen = strnlen(buf[i].f_fstypename,
                            sizeof(buf[i].f_fstypename));

      memcpy(out[i].source, buf[i].f_mntfromname, slen + 1);
      memcpy(out[i].mountpoint, buf[i].f_mntonname, mlen + 1);
      memcpy(out[i].fstype, buf[i].f_fstypename, flen + 1);
    }

    free(buf);
    errno = 0;
    return n2;
  }

  return platform_mount_snapshot_fail(
      err, errlen, EAGAIN,
      "mount list kept changing across %d getfsstat(MNT_NOWAIT) "
      "attempts; mount inventory unknown",
      PLATFORM_MOUNT_SNAPSHOT_MAX_ATTEMPTS);
}
