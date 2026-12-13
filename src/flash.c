/* PS5 Etcher - flash engine (image mode + recovery/PUP mode + reset mode)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include "flash.h"
#include <lzma.h>
#include "log.h"
#include "platform.h"
#include "scan.h"
#include "sha256.h"

#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h> /* getrandom() for reset identifiers */
#include <time.h>
#endif

#define FILL_CHUNK (1024 * 1024)
#define IO_CHUNK   (1024 * 1024)

/* ------------------------------------------------------------------ */
/* low level io                                                        */
/* ------------------------------------------------------------------ */

/* One whole-buffer write attempt sequence: restart the chunk up to
 * three times on EIO/EAGAIN/EBUSY (the FreeBSD da driver already
 * retries each SCSI command, but a USB bridge can still surface a
 * single failed command; rewriting identical bytes is idempotent).
 * errno from the final failure is preserved for the caller. */
static int
write_at_fd(int fd, uint64_t off, const void *buf, size_t len) {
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
      sleep_ms(100u * (unsigned)(attempt + 1));
      continue;
    }
    errno = saved;
    return -1;
  }
}

static int
read_at_fd(int fd, uint64_t off, void *buf, size_t len) {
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
      sleep_ms(100u * (unsigned)(attempt + 1));
      continue;
    }
    errno = saved;
    return -1;
  }
}

static uint64_t
fnv1a64(const unsigned char *data, size_t len, uint64_t h) {
  for(size_t i = 0; i < len; i++) {
    h ^= (uint64_t)data[i];
    h *= 0x100000001B3ull;
  }
  return h;
}

/* ------------------------------------------------------------------ */
/* job state helpers                                                   */
/* ------------------------------------------------------------------ */

static void
set_state(flash_job_t *j, int state, const char *phase, const char *msg) {
  pthread_mutex_lock(&j->lock);
  j->state = state;
  if(phase) {
    snprintf(j->phase, sizeof(j->phase), "%s", phase);
  }
  if(msg) {
    snprintf(j->message, sizeof(j->message), "%s", msg);
  }
  pthread_mutex_unlock(&j->lock);
}

static void
set_error(flash_job_t *j, const char *fmt, ...) {
  va_list ap;
  char    buf[256];

  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  pthread_mutex_lock(&j->lock);
  j->state = FJ_ERROR;
  snprintf(j->error, sizeof(j->error), "%s", buf);
  snprintf(j->message, sizeof(j->message), "Failed");
  pthread_mutex_unlock(&j->lock);

  log_msg("job error: %s", buf);
}

static int
check_cancel(flash_job_t *j) {
  pthread_mutex_lock(&j->lock);
  int c = j->cancel;
  pthread_mutex_unlock(&j->lock);
  return c;
}

/* Record that a write to the target is about to be attempted, so a
 * later failure is reported as partial (target_may_be_modified=1)
 * rather than a clean preflight refusal (still 0). */
static void
note_target_write_attempt(flash_job_t *j) {
  pthread_mutex_lock(&j->lock);
  j->target_may_be_modified = 1;
  pthread_mutex_unlock(&j->lock);
}

static void
set_total(flash_job_t *j, uint64_t total) {
  pthread_mutex_lock(&j->lock);
  j->total = total;
  pthread_mutex_unlock(&j->lock);
}

static void
tick(flash_job_t *j, uint64_t add) {
  pthread_mutex_lock(&j->lock);
  j->done += add;

  uint64_t elapsed = now_ms() - j->started;
  if(elapsed > 500) {
    j->speed = j->done * 1000 / elapsed;
    if(j->speed && j->total > j->done) {
      j->eta = (int)((j->total - j->done) / j->speed);
    } else {
      j->eta = 0;
    }
  }
  pthread_mutex_unlock(&j->lock);
}

static void
note_add(flash_job_t *j, const char *fmt, ...) {
  va_list ap;
  char    buf[IMAGE_NOTE_LEN];

  va_start(ap, fmt);
  vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);

  pthread_mutex_lock(&j->lock);
  if(j->nnotes < IMAGE_MAX_NOTES) {
    snprintf(j->notes[j->nnotes], IMAGE_NOTE_LEN, "%s", buf);
    j->nnotes++;
  }
  pthread_mutex_unlock(&j->lock);
}

static void
copy_notes(flash_job_t *j, const image_patchset_t *ps) {
  pthread_mutex_lock(&j->lock);
  j->nnotes = 0;
  for(int i = 0; i < ps->nnotes && i < IMAGE_MAX_NOTES; i++) {
    snprintf(j->notes[j->nnotes], IMAGE_NOTE_LEN, "%s", ps->notes[i]);
    j->nnotes++;
  }
  pthread_mutex_unlock(&j->lock);
}

static void
store_analysis(flash_job_t *j, const image_patchset_t *ps) {
  sbuf_t b;
  sbuf_init(&b);
  image_patchset_json(ps, &b);
  pthread_mutex_lock(&j->lock);
  snprintf(j->analysis, sizeof(j->analysis), "%s", b.data ? b.data : "{}");
  pthread_mutex_unlock(&j->lock);
  sbuf_free(&b);
}

/* ------------------------------------------------------------------ */
/* random fill (destroys anything hiding outside the written content)  */
/* ------------------------------------------------------------------ */

static void
fill_generate(uint64_t *state, unsigned char *buf, size_t len) {
  uint64_t s = *state;

  for(size_t i = 0; i < len; i += 8) {
    uint64_t x = s;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    s = x;
    uint64_t v = x * 0x2545F4914F6CDD1Dull;
    size_t   n = (len - i < 8) ? (len - i) : 8;
    for(size_t k = 0; k < n; k++) {
      buf[i + k] = (unsigned char)(v >> (8 * k));
    }
  }
  *state = s;
}

static int
random_fill(flash_job_t *j, int devfd, uint64_t start, uint64_t end,
            uint64_t seed) {
  uint64_t       state = seed;
  unsigned char *buf = malloc(FILL_CHUNK);

  if(!buf) {
    set_error(j, "out of memory while erasing");
    return -1;
  }
  if(!state) {
    state = 0x2545F4914F6CDD1Dull;
  }

  for(uint64_t off = start; off < end;) {
    if(check_cancel(j)) {
      free(buf);
      return 1;
    }

    uint64_t left  = end - off;
    size_t   chunk = left > FILL_CHUNK ? FILL_CHUNK : (size_t)left;

    fill_generate(&state, buf, chunk);

    note_target_write_attempt(j);
    if(write_at_fd(devfd, off, buf, chunk) != 0) {
      set_error(j, "erase write failed at +%llu (errno %d)",
                (unsigned long long)off, errno);
      free(buf);
      return -1;
    }

    off += chunk;
    tick(j, chunk);
  }

  free(buf);
  return 0;
}

typedef struct {
  uint64_t from, to;
} fill_range_t;

/* Re-generate the exact same stream and read it back, so the "nothing old
 * survives" claim is actually checked byte-for-byte rather than sampled. */
static int
verify_fill(flash_job_t *j, int devfd, uint64_t start, uint64_t end,
            uint64_t seed, const fill_range_t *ranges, int nranges) {
  uint64_t       state = seed ? seed : 0x2545F4914F6CDD1Dull;
  uint64_t       sect = j->device_sector ? j->device_sector : 512;
  unsigned char *buf = malloc(FILL_CHUNK);
  /* One extra aligned sector-pair: a range can start/end mid-sector. */
  unsigned char *dev = malloc(FILL_CHUNK + 1024);

  if(!buf || !dev) {
    set_error(j, "out of memory while verifying erase");
    free(buf);
    free(dev);
    return -1;
  }

  for(uint64_t off = start; off < end;) {
    if(check_cancel(j)) {
      free(buf);
      free(dev);
      return 1;
    }

    uint64_t left  = end - off;
    size_t   chunk = left > FILL_CHUNK ? FILL_CHUNK : (size_t)left;

    fill_generate(&state, buf, chunk);

    size_t checked = 0;
    for(int r = 0; r < nranges; r++) {
      uint64_t from = ranges[r].from > off ? ranges[r].from : off;
      uint64_t to   = ranges[r].to < off + chunk ? ranges[r].to : off + chunk;

      if(from >= to) {
        continue;
      }
      size_t at = (size_t)(from - off);
      size_t n  = (size_t)(to - from);

      checked += n;

      /* Raw devices only accept sector-aligned reads: read the covering
       * sectors and compare the requested subrange. */
      uint64_t afrom = from & ~(sect - 1);
      uint64_t ato   = (to + sect - 1) & ~(sect - 1);
      size_t   span  = (size_t)(ato - afrom);
      size_t   skip  = (size_t)(from - afrom);

      if(span > FILL_CHUNK + 1024) {
        set_error(j, "internal error: fill verify span too large");
        free(buf);
        free(dev);
        return -1;
      }
      if(read_at_fd(devfd, afrom, dev, span) != 0) {
        set_error(j, "fill verify read failed at +%llu (errno %d)",
                  (unsigned long long)afrom, errno);
        free(buf);
        free(dev);
        return -1;
      }
      if(memcmp(dev + skip, buf + at, n)) {
        for(size_t k = 0; k < n; k++) {
          if(dev[skip + k] != buf[at + k]) {
            set_error(j, "leftover space not erased at +%llu",
                      (unsigned long long)(from + k));
            free(buf);
            free(dev);
            return -1;
          }
        }
      }
    }

    off += chunk;
    tick(j, checked);
  }

  free(buf);
  free(dev);
  return 0;
}

/* Fill only the given ranges with the same stream random_fill /
 * verify_fill use over [start, end): the stream is generated for
 * the whole range (identical chunk alignment and bytes) but only
 * the range-sectors are written.  This avoids writing the image
 * region twice when the fill surrounds an image that is written
 * separately.  Partial sectors at range edges are aligned inward:
 * bytes outside the ranges (image/patch content) are never touched. */
static int
random_fill_gaps(flash_job_t *j, int devfd, uint64_t start, uint64_t end,
                 uint64_t seed, const fill_range_t *ranges, int nranges) {
  uint64_t       state = seed;
  uint64_t       sect  = j->device_sector ? j->device_sector : 512;
  unsigned char *buf   = malloc(FILL_CHUNK);

  if(!buf) {
    set_error(j, "out of memory while erasing");
    return -1;
  }
  if(!state) {
    state = 0x2545F4914F6CDD1Dull;
  }
  for(uint64_t off = start; off < end;) {
    if(check_cancel(j)) {
      free(buf);
      return 1;
    }
    uint64_t left  = end - off;
    size_t   chunk = left > FILL_CHUNK ? FILL_CHUNK : (size_t)left;

    fill_generate(&state, buf, chunk);
    for(int r = 0; r < nranges; r++) {
      uint64_t from = ranges[r].from > off ? ranges[r].from : off;
      uint64_t to = ranges[r].to < off + chunk ? ranges[r].to : off + chunk;

      from = (from + sect - 1) & ~(sect - 1);
      to &= ~(sect - 1);
      if(from >= to) {
        continue;
      }
      note_target_write_attempt(j);
      if(write_at_fd(devfd, from, buf + (size_t)(from - off),
                     (size_t)(to - from)) != 0) {
        set_error(j, "erase write failed at +%llu (errno %d)",
                  (unsigned long long)from, errno);
        free(buf);
        return -1;
      }
    }
    tick(j, chunk);
    off += chunk;
  }
  free(buf);
  return 0;
}

/* ------------------------------------------------------------------ */
/* mount handling                                                      */
/* ------------------------------------------------------------------ */

#define FLASH_UNMOUNT_ATTEMPTS 256

static int
mount_disk(const mount_info_t *m, char *disk, size_t outsz) {
  return extract_disk(m->source, disk, outsz);
}

/* 1 (with *warn filled) if any mount in this snapshot belongs to disk
 * but sits outside the allowed USB mountpoints - the exact shared
 * policy from scan.c (platform_usb_mountpoint).  Such a mount means
 * the disk became a system/extended-storage disk since flash_start
 * checked (e.g. it appeared while the source was being hashed):
 * unmount_target rejects the whole snapshot before unmounting
 * anything, rather than undoing mounts in deepest-first order and
 * only noticing the protected one when its turn comes. */
static int
snapshot_has_protected_mount(const mount_info_t *mounts, int n,
                             const char *disk, char *warn, size_t warnlen) {
  for(int i = 0; i < n; i++) {
    char mdisk[16];

    if(mount_disk(&mounts[i], mdisk, sizeof(mdisk)) != 0 ||
       strcmp(mdisk, disk)) {
      continue;
    }
    if(!platform_usb_mountpoint(mounts[i].mountpoint)) {
      snprintf(warn, warnlen, "protected mount %.180s for %s: "
                              "refusing to unmount",
               mounts[i].mountpoint, disk);
      return 1;
    }
  }
  return 0;
}

/* Unmount every mount belonging to disk, fail closed.  The mount table
 * is re-enumerated from scratch before each unmount (never acted on
 * from a stale snapshot), both snapshots taken per unmount are first
 * checked across ALL mounts for disk against the allowed-USB policy
 * (any protected mount rejects the snapshot before anything is
 * unmounted), the mountpoint chosen is revalidated against the fresh
 * list - same mountpoint, same source, still this disk - and the loop
 * only ends when a fresh complete list shows no mount for disk at
 * all, so mounts that appear mid-loop are handled too.  Any
 * enumeration failure/truncation or unmount errno (EINVAL and ENOENT
 * included: the fresh list just showed the mount present) is an
 * error.  Deepest mountpoints are unmounted first. */
static int
unmount_target(const char *disk, char *warn, size_t warnlen) {
  int rc = -1;

  warn[0] = '\0';

  for(int iter = 0; iter < FLASH_UNMOUNT_ATTEMPTS; iter++) {
    mount_info_t *mounts;
    mount_info_t *again;
    mount_info_t  selected;
    char          mdisk[16];
    int           n, n2, cand = -1;
    size_t        cand_len = 0;
    int           r;

    mounts = platform_read_mounts(&n, NULL, 0);
    if(!mounts) {
      snprintf(warn, warnlen, "cannot enumerate mounts");
      goto out;
    }

    if(snapshot_has_protected_mount(mounts, n, disk, warn, warnlen)) {
      free(mounts);
      goto out;
    }

    for(int i = 0; i < n; i++) {
      size_t len;

      if(mount_disk(&mounts[i], mdisk, sizeof(mdisk)) != 0 ||
         strcmp(mdisk, disk)) {
        continue;
      }
      len = strlen(mounts[i].mountpoint);
      if(cand < 0 || len > cand_len) {
        cand     = i;
        cand_len = len;
      }
    }

    if(cand < 0) {
      free(mounts);
      rc = 0;
      goto out;
    }

    selected = mounts[cand];
    free(mounts);

    /* Revalidate all mounts immediately before unmounting this one:
     * the full second snapshot must also be policy-clean across every
     * mount for disk, not just re-confirm the candidate. */
    again = platform_read_mounts(&n2, NULL, 0);
    if(!again) {
      snprintf(warn, warnlen, "cannot enumerate mounts");
      goto out;
    }

    if(snapshot_has_protected_mount(again, n2, disk, warn, warnlen)) {
      free(again);
      goto out;
    }

    {
      int present = 0, changed = 0;

      for(int i = 0; i < n2; i++) {
        if(strcmp(again[i].mountpoint, selected.mountpoint)) {
          continue;
        }
        present = 1;
        if(strcmp(again[i].source, selected.source) ||
           mount_disk(&again[i], mdisk, sizeof(mdisk)) != 0 ||
           strcmp(mdisk, disk)) {
          changed = 1;
        }
        break;
      }
      free(again);

      if(changed) {
        /* Someone else's filesystem now sits at this mountpoint (or
         * the target's mount changed source): do not unmount it. */
        snprintf(warn, warnlen,
                 "mount at %.180s changed while unmounting %s", selected.mountpoint,
                 disk);
        goto out;
      }
      if(!present) {
        continue; /* unmounted by someone else; re-evaluate afresh */
      }
    }

    r = platform_unmount(selected.mountpoint);
    if(r != 0) {
      snprintf(warn, warnlen, "%.220s(errno %d)", selected.mountpoint, r);
      goto out;
    }
  }

  snprintf(warn, warnlen, "mounts for %s kept appearing while unmounting",
           disk);

out:
  return rc;
}

static int
still_mounted(const char *disk) {
  mount_info_t *mounts;
  int           n;
  int           found = 0;

  mounts = platform_read_mounts(&n, NULL, 0);
  if(!mounts) {
    return -1;
  }

  for(int i = 0; i < n; i++) {
    char mdisk[16];

    if(mount_disk(&mounts[i], mdisk, sizeof(mdisk)) == 0 &&
       !strcmp(mdisk, disk)) {
      found = 1;
      break;
    }
  }

  free(mounts);
  return found;
}

/* 1 if the node currently at path is still the node described by info
 * (dev/inode/rdev/file type, via stat(2) only - geometry and writing
 * always go through the pinned descriptor).  Catches a same-size node
 * replacement that happened after the descriptor was pinned. */
static int
target_path_matches(const char *path, const platform_media_info_t *info) {
  struct stat st;
  return stat(path, &st) == 0 &&
         st.st_rdev == info->device && st.st_dev == info->fsdev &&
         st.st_ino == info->inode &&
         (st.st_mode & S_IFMT) == (info->mode & S_IFMT);
}

/* ------------------------------------------------------------------ */
/* source snapshot + preview helpers                                   */
/* ------------------------------------------------------------------ */

static void
snapshot_from_stat(const struct stat *st, flash_source_snapshot_t *out) {
  memset(out, 0, sizeof(*out));
  out->dev  = st->st_dev;
  out->ino  = st->st_ino;
  out->mode = st->st_mode;
  out->size = st->st_size > 0 ? (uint64_t)st->st_size : 0;
#if defined(__linux__)
  out->mtime_sec  = (int64_t)st->st_mtim.tv_sec;
  out->mtime_nsec = st->st_mtim.tv_nsec;
  out->ctime_sec  = (int64_t)st->st_ctim.tv_sec;
  out->ctime_nsec = st->st_ctim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__) || defined(__APPLE__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
  out->mtime_sec  = (int64_t)st->st_mtimespec.tv_sec;
  out->mtime_nsec = st->st_mtimespec.tv_nsec;
  out->ctime_sec  = (int64_t)st->st_ctimespec.tv_sec;
  out->ctime_nsec = st->st_ctimespec.tv_nsec;
#else
  out->mtime_sec = (int64_t)st->st_mtime;
  out->ctime_sec = (int64_t)st->st_ctime;
#endif
}

static int
source_snapshot_equal(const flash_source_snapshot_t *a,
                      const flash_source_snapshot_t *b) {
  if(!a || !b) {
    return 0;
  }
  return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
         (a->mode & S_IFMT) == (b->mode & S_IFMT) &&
         a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec &&
         a->ctime_sec == b->ctime_sec && a->ctime_nsec == b->ctime_nsec;
}

int
flash_binding_equal(const flash_binding_t *a, const flash_binding_t *b) {
  if(!a || !b || !a->valid || !b->valid) {
    return 0;
  }
  return a->mode == b->mode && !strcmp(a->device, b->device) &&
         !strcmp(a->disk, b->disk) && !strcmp(a->source, b->source) &&
         platform_media_identity_equal(&a->target, &b->target) &&
         a->target.size == b->target.size &&
         a->target.sector == b->target.sector &&
         source_snapshot_equal(&a->source_id, &b->source_id) &&
         a->verify == b->verify && a->dry_run == b->dry_run &&
         a->fill_random == b->fill_random &&
         a->reserve_hidden == b->reserve_hidden &&
         a->reserve_mb == b->reserve_mb && a->remove_fat == b->remove_fat &&
         !strcmp(a->grub_params, b->grub_params) &&
         a->grub_default == b->grub_default &&
         a->grub_timeout == b->grub_timeout &&
         !strcmp(a->grub_entry_params, b->grub_entry_params) &&
         a->overwrite_all == b->overwrite_all &&
         a->uuid_mode == b->uuid_mode &&
         (!!a->pc_recovery) == (!!b->pc_recovery) &&
         (!!a->sanitize) == (!!b->sanitize) &&
         !memcmp(a->custom_guid, b->custom_guid, 16) &&
         !strcmp(a->expected_sha, b->expected_sha);
}

/* Normalize a supplied expected digest: "" stays "", otherwise exactly
 * 64 hex characters (lowercased into out).  Returns 0 on success. */
static int
normalize_expected_sha(const char *sha, char out[65]) {
  out[0] = '\0';
  if(!sha || !sha[0]) {
    return 0;
  }
  if(strlen(sha) != 64) {
    return -1;
  }
  for(size_t i = 0; i < 64; i++) {
    char c = sha[i];

    if(c >= '0' && c <= '9') {
      out[i] = c;
    } else if(c >= 'a' && c <= 'f') {
      out[i] = c;
    } else if(c >= 'A' && c <= 'F') {
      out[i] = (char)(c - 'A' + 'a');
    } else {
      out[0] = '\0';
      return -1;
    }
  }
  out[64] = '\0';
  return 0;
}

static void
set_err(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;

  if(!err || !errlen) {
    return;
  }
  va_start(ap, fmt);
  vsnprintf(err, errlen, fmt, ap);
  va_end(ap);
}

/* Open `source` (canonicalized) O_RDONLY exactly once and snapshot it
 * from that descriptor.  On success caller owns *fd_out.  Read-only. */
static int
open_source_pinned(const char *source, char rp_out[PATH_MAX], int *fd_out,
                   flash_source_snapshot_t *snap_out, char *err,
                   size_t errlen) {
  struct stat st;
  int         fd;

  *fd_out = -1;
  if(!realpath(source, rp_out)) {
    set_err(err, errlen, "source is not a readable file");
    return -1;
  }
  fd = open(rp_out, O_RDONLY);
  if(fd < 0) {
    set_err(err, errlen, "source is not a readable file");
    return -1;
  }
  if(fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(fd);
    set_err(err, errlen, "source is not a regular file");
    return -1;
  }
  if(st.st_size == 0) {
    close(fd);
    set_err(err, errlen, "source file is empty");
    return -1;
  }
  snapshot_from_stat(&st, snap_out);
  *fd_out = fd;
  return 0;
}

/* Open `device` O_RDONLY exactly once; identity/geometry come from
 * that descriptor.  On success caller owns *fd_out. */
static int
open_target_inspect(const char *device, int *fd_out,
                    platform_media_info_t *info_out, char *err,
                    size_t errlen) {
  int rc;

  *fd_out = -1;
  rc = platform_open_media(device, 0, fd_out, info_out);
  if(rc != 0) {
    set_err(err, errlen, "cannot probe target device (errno %d)", -rc);
    return -1;
  }
  return 0;
}

/* FD-based source-on-target refusal (fail closed), shared by preview,
 * bound submission and the worker stages.  Returns 0 when the pinned
 * source descriptor is positively not on `disk`, -1 (err filled, or
 * the job error set via set_error when err is NULL) when refused. */
static int
check_source_not_on_disk(int srcfd, const char *disk, flash_job_t *j,
                         char *err, size_t errlen) {
  char src_disk[16];
  int  rc = platform_disk_for_fd(srcfd, src_disk, sizeof(src_disk));

  if(rc == -2 || (rc == 0 && !strcmp(src_disk, disk))) {
    if(j) {
      set_error(j, "refusing: pinned source file lives on the target "
                   "drive (or its location cannot be verified) - "
                   "target untouched");
    } else {
      set_err(err, errlen,
              "refusing: source file lives on the target drive (or its "
              "location cannot be verified)");
    }
    return -1;
  }
  return 0;
}

int
flash_inspect_target(const char *device, platform_media_info_t *info_out,
                     char *err, size_t errlen) {
  int fd = -1;

  if(!device || !device[0] || !info_out) {
    set_err(err, errlen, "target must be a whole USB disk (/dev/daN)");
    return -1;
  }
  if(open_target_inspect(device, &fd, info_out, err, errlen) != 0) {
    return -1;
  }
  close(fd);
  return 0;
}

int
flash_inspect_source(const char *source, flash_source_snapshot_t *out,
                     char *canon_out, size_t canon_outsz, char *err,
                     size_t errlen) {
  char rp[PATH_MAX];
  int  fd = -1;

  if(!source || !source[0] || !out) {
    set_err(err, errlen, "source is not a readable file");
    return -1;
  }
  if(open_source_pinned(source, rp, &fd, out, err, errlen) != 0) {
    return -1;
  }
  close(fd);
  if(canon_out && canon_outsz) {
    snprintf(canon_out, canon_outsz, "%s", rp);
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* image-mode worker                                                   */
/* ------------------------------------------------------------------ */

static uint64_t
align_down(uint64_t v, uint64_t a) {
  return a ? (v & ~(a - 1)) : v;
}

static uint64_t
align_up(uint64_t v, uint64_t a) {
  return a ? ((v + a - 1) & ~(a - 1)) : v;
}

/* Parts of [start,end) that still hold the random fill: everything not
 * overwritten by an out-of-image patch.  Returns the gap count, or -1 if
 * the caller's array is too small. */
static int
fill_gaps(const image_patchset_t *ps, uint64_t start, uint64_t end,
          fill_range_t *gaps, int maxgaps, uint64_t *bytes) {
  fill_range_t iv[IMAGE_MAX_PATCHES];
  int          n = 0;

  for(int i = 0; i < ps->count; i++) {
    const image_patch_t *p = &ps->patches[i];
    uint64_t from = p->off > start ? p->off : start;
    uint64_t to   = p->off + p->len < end ? p->off + p->len : end;

    if(from < to) {
      iv[n].from = from;
      iv[n].to   = to;
      n++;
    }
  }

  /* insertion sort by start (n <= IMAGE_MAX_PATCHES) */
  for(int i = 1; i < n; i++) {
    fill_range_t k = iv[i];
    int          m = i - 1;
    while(m >= 0 && iv[m].from > k.from) {
      iv[m + 1] = iv[m];
      m--;
    }
    iv[m + 1] = k;
  }

  uint64_t cur = start;
  uint64_t sum = 0;
  int      ng  = 0;

  for(int i = 0; i < n; i++) {
    if(iv[i].from > cur) {
      if(ng >= maxgaps) {
        return -1;
      }
      gaps[ng].from = cur;
      gaps[ng].to   = iv[i].from;
      sum += iv[i].from - cur;
      ng++;
    }
    if(iv[i].to > cur) {
      cur = iv[i].to;
    }
  }
  if(cur < end) {
    if(ng >= maxgaps) {
      return -1;
    }
    gaps[ng].from = cur;
    gaps[ng].to   = end;
    sum += end - cur;
    ng++;
  }
  if(bytes) {
    *bytes = sum;
  }
  return ng;
}

/* P1 staging: private copy of the pinned source, made and verified
 * BEFORE the target is opened for writing or unmounted.  Placement is
 * checked on the directory fd (before mkstemp) and again on the file
 * fd (before copying); space is preflighted with fstatvfs; the copy is
 * fsynced, the source snapshot re-checked, and the staged bytes
 * re-hashed.  Returns 0 (caller owns *fd_out), 1 cancelled, -1 error;
 * failures discard the copy and leave *fd_out at -1.  Directory:
 * "/data" on PS5 (ETCHER_STAGING_DIR ignored there); on the host
 * $ETCHER_STAGING_DIR, else $TMPDIR or "/tmp". */

static int
stage_source_copy(flash_job_t *j, int srcfd,
                  const flash_source_snapshot_t *expected,
                  const char *target_disk, int *fd_out, char sha_hex[65],
                  char staged_hex[65], char *errbuf, size_t errlen,
                  uint64_t out_cap, uint64_t *staged_size_out) {
  const char               *dir;
  char                      tmpl[PATH_MAX];
  struct stat               st0, st1;
  flash_source_snapshot_t   snap0, snap1;
  uint64_t                  size;
  unsigned char            *buf = NULL;
  sha256_ctx_t              sc;
  char                      comp_hex[65] = ""; /* xz: compressed-input hash */
  unsigned char             digest[32];
  int                       fd = -1;
  int                       dirfd = -1;
  int                       rc = -1;

  *fd_out = -1;
  sha_hex[0] = '\0';
  if(staged_hex) {
    staged_hex[0] = '\0';
  }
  errbuf[0] = '\0';

  if(fstat(srcfd, &st0) != 0 || !S_ISREG(st0.st_mode) || st0.st_size <= 0) {
    snprintf(errbuf, errlen, "staged source is not a readable regular file "
                             "- target untouched");
    return -1;
  }
  snapshot_from_stat(&st0, &snap0);
  size = snap0.size;
  if(expected && !source_snapshot_equal(&snap0, expected)) {
    snprintf(errbuf, errlen,
             "source changed since preview - refusing to stage or write");
    return -1;
  }

  if(platform_is_ps5()) {
    dir = "/data"; /* fixed on PS5: env override is host-only */
  } else {
    dir = getenv("ETCHER_STAGING_DIR");
    if(!dir || !*dir) {
      const char *td = getenv("TMPDIR");

      dir = (td && *td) ? td : "/tmp";
    }
  }

  /* Source placement first, so a source that itself became on-target
   * during the copy window is diagnosed as such, not masked by the
   * staging-placement refusals below. */
  {
    char sdisk[16];
    int  src_rc = platform_disk_for_fd(srcfd, sdisk, sizeof(sdisk));

    if(src_rc == -2 || (src_rc == 0 && !strcmp(sdisk, target_disk))) {
      snprintf(errbuf, errlen,
               "refusing: pinned source file lives on the target drive "
               "(or its location cannot be verified) - target untouched");
      return -1;
    }
  }

  /* Placement check on the directory descriptor, before any file is
   * created there: refuse when it positively identifies the target.
   * A -2 here (host mock tables cannot classify directory fds) defers
   * to the fail-closed regular-file check after mkstemp below, which
   * can classify; on PS5 both checks are fstatfs-based. */
  dirfd = open(dir, O_RDONLY | O_DIRECTORY);
  if(dirfd < 0 || fstat(dirfd, &st1) != 0 || !S_ISDIR(st1.st_mode)) {
    snprintf(errbuf, errlen,
             "cannot open staging directory %s (errno %d) - target "
             "untouched",
             dir, errno);
    if(dirfd >= 0) {
      close(dirfd);
    }
    return -1;
  }
  {
    char ddisk[16];
    int  drc = platform_disk_for_fd(dirfd, ddisk, sizeof(ddisk));

    if(drc == 0 && !strcmp(ddisk, target_disk)) {
      snprintf(errbuf, errlen,
               "refusing: staging area is on the target drive - "
               "target untouched");
      close(dirfd);
      return -1;
    }
  }

  /* Insufficient-space preflight before copying a byte. */
  {
    struct statvfs sv;

    if(fstatvfs(dirfd, &sv) == 0 && sv.f_frsize) {
      uint64_t avail;

      if(sv.f_bavail > UINT64_MAX / sv.f_frsize) {
        avail = UINT64_MAX;
      } else {
        avail = (uint64_t)sv.f_bavail * (uint64_t)sv.f_frsize;
      }
      if(avail < size) {
        snprintf(errbuf, errlen,
                 "insufficient space to stage a private copy of the "
                 "source in %s (%llu bytes available, %llu needed) - "
                 "target untouched",
                 dir, (unsigned long long)avail,
                 (unsigned long long)size);
        close(dirfd);
        return -1;
      }
    }
  }

  if(snprintf(tmpl, sizeof(tmpl), "%s/.etcher-stage-XXXXXX", dir) >=
     (int)sizeof(tmpl)) {
    snprintf(errbuf, errlen, "staging directory path too long: %s", dir);
    close(dirfd);
    return -1;
  }
  fd = mkstemp(tmpl); /* O_EXCL, mode 0600 */
  if(fd < 0) {
    snprintf(errbuf, errlen,
             "cannot create private staging file in %s (errno %d) - "
             "target untouched",
             dir, errno);
    close(dirfd);
    return -1;
  }
  /* Require pathname-less privacy: only this descriptor names the
   * copy from here on.  If unlink fails, remove the named file and
   * fail - never proceed with (or leak) a named staging file. */
  if(unlink(tmpl) != 0) {
    snprintf(errbuf, errlen,
             "cannot make staging file private (errno %d) - target "
             "untouched",
             errno);
    close(fd);
    unlink(tmpl);
    close(dirfd);
    return -1;
  }
  if(fchmod(fd, 0600) != 0 || fstat(fd, &st1) != 0 ||
     !S_ISREG(st1.st_mode)) {
    snprintf(errbuf, errlen,
             "private staging file is unusable (errno %d) - target "
             "untouched",
             errno);
    goto fail;
  }
  /* Recheck the created file's placement before bulk copying (the
   * directory check above does not cover a racing mount change);
   * the worker re-checks the staged fd again after staging. */
  {
    char sdisk[16];
    int  src_rc = platform_disk_for_fd(fd, sdisk, sizeof(sdisk));

    if(src_rc == -2 || (src_rc == 0 && !strcmp(sdisk, target_disk))) {
      snprintf(errbuf, errlen,
               "refusing: staging area is on the target drive (or its "
               "location cannot be verified) - target untouched");
      goto fail;
    }
  }
  close(dirfd);
  dirfd = -1;

  buf = malloc(IO_CHUNK);
  if(!buf) {
    snprintf(errbuf, errlen, "out of memory while staging source");
    goto fail;
  }

  set_state(j, FJ_PREPARING, "Staging verified source copy",
            "Copying source to a private staging area");
  set_total(j, size);
  sha256_init(&sc);

  /* .xz sources are decompressed WHILE staging, so every downstream
   * path (write, verify, compare) sees the plain image. The staged
   * copy holds decoded bytes; the reported sha_hex stays the hash of
   * the COMPRESSED input (what preview/reference checksums bind to),
   * and decoded output is capped at the target drive size. */
  {
    static const unsigned char kXzMagic[6] = {0xFD, 0x37, 0x7A,
                                              0x58, 0x5A, 0x00};
    unsigned char               magic[6];
    int                         is_xz = 0;

    if(pread(srcfd, magic, sizeof(magic), 0) == (ssize_t)sizeof(magic) &&
       !memcmp(magic, kXzMagic, sizeof(magic))) {
      is_xz = 1;
    }
    if(is_xz) {
      lzma_stream   strm = LZMA_STREAM_INIT;
      sha256_ctx_t  sc_in;
      unsigned char inbuf[262144];
      unsigned char comp_digest[32];
      uint64_t      decoded = 0;
      int           input_done = 0;

      sha256_init(&sc_in);
      /* LZMA_CONCATENATED: decode concatenated .xz streams to true
       * EOF instead of stopping at the first stream end.  Without it
       * a second stream (and any garbage tail) was silently dropped:
       * the compressed-input hash then covered only the bytes read
       * so far, and the decoded image was silently truncated.  With
       * it, STREAM_END means EOF was reached and garbage tails are a
       * decode error, failing staging before the target is touched. */
      if(lzma_stream_decoder(&strm, UINT64_MAX, LZMA_CONCATENATED) !=
         LZMA_OK) {
        snprintf(errbuf, errlen,
                 "xz decoder initialisation failed - target untouched");
        goto fail;
      }
      set_total(j, out_cap ? out_cap : size);
      set_state(j, FJ_PREPARING, "Staging verified source copy",
                "Decompressing .xz source into the private staging area");
      for(;;) {
        size_t  produced;
        lzma_ret lrc;
        size_t  put = 0;

        if(check_cancel(j)) {
          rc = 1;
          lzma_end(&strm);
          goto fail;
        }
        if(strm.avail_in == 0 && !input_done) {
          ssize_t n = read(srcfd, inbuf, sizeof(inbuf));
          if(n < 0 && errno == EINTR) {
            continue;
          }
          if(n < 0) {
            snprintf(errbuf, errlen,
                     "read while decompressing .xz source failed "
                     "(errno %d) - target untouched",
                     errno);
            lzma_end(&strm);
            goto fail;
          }
          if(n == 0) {
            input_done = 1;
          } else {
            sha256_update(&sc_in, inbuf, (size_t)n);
            strm.next_in  = inbuf;
            strm.avail_in = (size_t)n;
          }
        }
        strm.next_out  = buf;
        strm.avail_out = IO_CHUNK;
        lrc            = lzma_code(&strm, input_done ? LZMA_FINISH
                                                     : LZMA_RUN);
        produced       = IO_CHUNK - strm.avail_out;
        if(produced) {
          if(out_cap && decoded + produced > out_cap) {
            snprintf(errbuf, errlen,
                     "the .xz image decompresses to more than the "
                     "target drive can hold - target untouched");
            lzma_end(&strm);
            goto fail;
          }
          sha256_update(&sc, buf, produced);
          while(put < produced) {
            ssize_t n = pwrite(fd, buf + put, produced - put,
                               (off_t)(decoded + put));
            if(n < 0 && errno == EINTR) {
              continue;
            }
            if(n <= 0) {
              snprintf(errbuf, errlen,
                       "write to staging area failed at +%llu "
                       "(errno %d) - target untouched",
                       (unsigned long long)(decoded + put), errno);
              lzma_end(&strm);
              goto fail;
            }
            put += (size_t)n;
          }
          decoded += produced;
          tick(j, produced);
        }
        if(lrc == LZMA_STREAM_END) {
          break;
        }
        if(lrc != LZMA_OK) {
          snprintf(errbuf, errlen,
                   "xz decompression failed (corrupt or truncated "
                   ".xz file) - target untouched");
          lzma_end(&strm);
          goto fail;
        }
        if(input_done && strm.avail_in == 0 && produced == 0) {
          snprintf(errbuf, errlen,
                   "xz decompression ended early (truncated .xz "
                   "file) - target untouched");
          lzma_end(&strm);
          goto fail;
        }
      }
      lzma_end(&strm);
      sha256_final(&sc_in, comp_digest);
      sha256_hex(comp_digest, comp_hex);
      /* staged bytes are the decoded image from here on; sc (decoded
       * hash) is finalized by the shared path below. */
      size = decoded;
      set_total(j, size);
      goto xz_staged_done;
    }
  }

  for(uint64_t off = 0; off < size;) {
    size_t want = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
    size_t got = 0;
    size_t put = 0;

    if(check_cancel(j)) {
      rc = 1;
      goto fail;
    }
    while(got < want) {
      ssize_t n = pread(srcfd, buf + got, want - got, (off_t)(off + got));

      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        snprintf(errbuf, errlen,
                 "short read while staging source at +%llu (errno %d) - "
                 "target untouched",
                 (unsigned long long)(off + got), errno);
        goto fail;
      }
      got += (size_t)n;
    }
    sha256_update(&sc, buf, want);
    while(put < want) {
      ssize_t n = pwrite(fd, buf + put, want - put, (off_t)(off + put));

      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        snprintf(errbuf, errlen,
                 "write to staging area failed at +%llu (errno %d) - "
                 "target untouched",
                 (unsigned long long)(off + put), errno);
        goto fail;
      }
      put += (size_t)n;
    }
    off += want;
    tick(j, want);
  }
xz_staged_done:
  sha256_final(&sc, digest);

  if(fsync(fd) != 0) {
    snprintf(errbuf, errlen,
             "cannot flush staged source copy (errno %d) - target "
             "untouched",
             errno);
    goto fail;
  }
  if(fstat(fd, &st1) != 0 || (uint64_t)st1.st_size != size) {
    snprintf(errbuf, errlen,
             "staged source copy has the wrong size - discarding it, "
             "target untouched");
    goto fail;
  }

  /* The source must not have changed under the copy. */
  if(fstat(srcfd, &st1) != 0) {
    snprintf(errbuf, errlen, "cannot re-check source after staging "
                             "(errno %d) - target untouched",
             errno);
    goto fail;
  }
  snapshot_from_stat(&st1, &snap1);
  if(!source_snapshot_equal(&snap1, &snap0)) {
    snprintf(errbuf, errlen,
             "source changed while it was being staged - discarding "
             "the staging copy, target untouched");
    goto fail;
  }

  /* Verify the exact bytes to be used: re-hash the staged file. */
  {
    sha256_ctx_t  vc;
    unsigned char vdigest[32];

    sha256_init(&vc);
    for(uint64_t off = 0; off < size;) {
      size_t want = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
      size_t got = 0;

      if(check_cancel(j)) {
        rc = 1;
        goto fail;
      }
      while(got < want) {
        ssize_t n = pread(fd, buf + got, want - got, (off_t)(off + got));

        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          snprintf(errbuf, errlen,
                   "short read verifying staged source at +%llu "
                   "(errno %d) - target untouched",
                   (unsigned long long)(off + got), errno);
          goto fail;
        }
        got += (size_t)n;
      }
      sha256_update(&vc, buf, want);
      off += want;
    }
    sha256_final(&vc, vdigest);
    if(memcmp(vdigest, digest, sizeof(digest))) {
      snprintf(errbuf, errlen,
               "staged source copy does not match the bytes read from "
               "the source - discarding it, target untouched");
      goto fail;
    }
  }

  sha256_hex(digest, sha_hex);
  /* Digest of the staged bytes themselves (decoded for .xz): the
   * write workers re-read the staged copy and must compare against
   * this, not the (possibly compressed-input) sha_hex above. */
  if(staged_hex) {
    sha256_hex(digest, staged_hex);
  }
  if(comp_hex[0]) {
    /* xz: report the compressed-input hash (preview/reference binding);
     * the decoded staged bytes were verified against sc above. */
    snprintf(sha_hex, 65, "%s", comp_hex);
  }
  if(staged_size_out) {
    *staged_size_out = size;
  }
  free(buf);
  *fd_out = fd;
  return 0;

fail:
  free(buf);
  if(fd >= 0) {
    close(fd); /* pathname was unlinked at creation: copy is gone */
  }
  if(dirfd >= 0) {
    close(dirfd);
  }
  return rc;
}

/* Worker gate for binding.pc_recovery: image_require_recovery_fd()
 * (image.h) on `fd` (staged copy, or pinned source for a dry run),
 * BEFORE writable open/unmount.  Generic flash (pc_recovery==0) is
 * unrestricted and never reaches the gate. */
static int
validate_pc_recovery_or_refuse(flash_job_t *j, int fd, uint64_t size,
                               int pc_recovery) {
  char verr[256];

  if(!pc_recovery) {
    return 0;
  }
  verr[0] = '\0';
  if(image_require_recovery_fd(fd, size, NULL, verr, sizeof(verr)) !=
     IMAGE_RECOVERY_OK) {
    set_error(j, "PC recovery source rejected: %s - target untouched",
              verr[0] ? verr : "unrecognized or compressed image format");
    return -1;
  }
  note_add(j, "PC recovery format validated: recognized raw boot image");
  return 0;
}

static void
image_worker(flash_job_t *j, int imgfd, int devfd) {
  uint64_t       size = j->source_size;
  uint64_t       sect = j->device_sector ? j->device_sector : 512;
  uint64_t       written = align_up(size, sect);
  uint64_t       hash_src = 0x3C5A5A5A5A5A5A5Aull;
  uint64_t       hash_out = 0x3C5A5A5A5A5A5A5Aull;
  fill_range_t   gaps[IMAGE_MAX_PATCHES + 1];
  int            ng = 0;
  uint64_t       gap_bytes = 0;
  unsigned char *buf = malloc(IO_CHUNK);
  unsigned char *dev = malloc(IO_CHUNK);

  if(!buf || !dev) {
    set_error(j, "out of memory");
    goto out;
  }

  if(written > j->device_size) {
    char a[32], b[32];
    fmt_bytes(written, a, sizeof(a));
    fmt_bytes(j->device_size, b, sizeof(b));
    set_error(j, "image needs its final sector to be zero-padded to %s, "
                 "which does not fit on the %s drive", a, b);
    goto out;
  }

  /* ---- analyze + build patches ---- */
  {
    image_opts_t opts;
    pthread_mutex_lock(&j->lock);
    opts.uuid_mode      = j->uuid_mode;
    opts.reserve_mb     = j->reserve_mb;
    opts.remove_fat     = j->remove_fat;
    snprintf(opts.grub_params, sizeof(opts.grub_params), "%s",
             j->grub_params);
    opts.grub_default       = j->grub_default;
    opts.grub_timeout       = j->grub_timeout;
    snprintf(opts.grub_entry_params, sizeof(opts.grub_entry_params), "%s",
             j->grub_entry_params);
    opts.fill_random    = j->fill_random;
    opts.reserve_hidden = j->reserve_hidden;
    opts.overwrite_all  = j->overwrite_all;
    memcpy(opts.guid, j->custom_guid, 16);
    pthread_mutex_unlock(&j->lock);

    char err[256] = "";
    if(image_build_patches(imgfd, size, j->device_size, j->device_sector,
                           &opts, &j->patches, err, sizeof(err)) != 0) {
      /* Keep the analysis notes (e.g. why a GRUB edit was refused)
       * visible in the job error instead of discarding them. */
      copy_notes(j, &j->patches);
      set_error(j, "image analysis failed: %s", err[0] ? err : "unknown");
      goto out;
    }
  }

  /* patches must not straddle the end of the image */
  for(int i = 0; i < j->patches.count; i++) {
    const image_patch_t *p = &j->patches.patches[i];
    if(p->off < size && p->off + p->len > size) {
      set_error(j, "internal error: patch straddles image end");
      goto out;
    }
  }

  copy_notes(j, &j->patches);
  store_analysis(j, &j->patches);

  {
    uint64_t outb = 0;
    for(int i = 0; i < j->patches.count; i++) {
      if(j->patches.patches[i].off >= size) {
        outb += j->patches.patches[i].len;
      }
    }

    if(j->fill_end > written) {
      uint64_t fstart = j->fill_start > written ? j->fill_start : written;
      ng = fill_gaps(&j->patches, fstart, j->fill_end, gaps,
                     IMAGE_MAX_PATCHES + 1, &gap_bytes);
      if(ng < 0) {
        set_error(j, "internal error: fill gap table overflow");
        goto out;
      }
    }

    uint64_t fill = j->fill_end > j->fill_start ? j->fill_end - j->fill_start
                                                : 0;
    uint64_t total = fill + written + outb;
    total += (j->verify ? written + outb + gap_bytes : 0);
    set_total(j, total);
  }

  if(j->dry_run) {
    sha256_ctx_t dsc;
    unsigned char dg[32];
    char          dhex[65];

    set_total(j, size);
    sha256_init(&dsc);
    for(uint64_t off = 0; off < size; off += IO_CHUNK) {
      size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
      if(read_at_fd(imgfd, off, buf, chunk) != 0) {
        set_error(j, "read failed at +%llu (errno %d)",
                  (unsigned long long)off, errno);
        goto out;
      }
      sha256_update(&dsc, buf, chunk);
      image_patch_buffer(&j->patches, off, buf, chunk);
      hash_src = fnv1a64(buf, chunk, hash_src);
      tick(j, chunk);
    }
    sha256_final(&dsc, dg);
    sha256_hex(dg, dhex);
    if(j->sha_src[0] && strcmp(dhex, j->sha_src)) {
      set_error(j, "source file changed while it was being read");
      goto out;
    }

    pthread_mutex_lock(&j->lock);
    j->hash_src = hash_src;
    j->hash_out = hash_src;
    snprintf(j->message, sizeof(j->message),
             "Dry run OK: image readable, %d patch(es) planned",
             j->patches.count);
    j->state = FJ_DONE;
    pthread_mutex_unlock(&j->lock);
    goto out;
  }

  /* ---- write image (patched) ---- */
  set_state(j, FJ_WRITING, "Writing image", "Writing image to drive");
  sha256_ctx_t wsc;
  unsigned char wdg[32];
  char          whex[65];

  sha256_init(&wsc);
  for(uint64_t off = 0; off < size; off += IO_CHUNK) {
    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled mid-write - re-flash required");
      goto out;
    }

    size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
    if(read_at_fd(imgfd, off, buf, chunk) != 0) {
      set_error(j, "read failed at +%llu (errno %d)",
                (unsigned long long)off, errno);
      goto out;
    }

    sha256_update(&wsc, buf, chunk);
    image_patch_buffer(&j->patches, off, buf, chunk);
    hash_src = fnv1a64(buf, chunk, hash_src);

    /* Block devices need sector-sized writes: zero-pad the final sector,
     * which also removes any stale bytes past a non-aligned image end. */
    size_t wlen = (size_t)align_up(chunk, sect);
    if(wlen > chunk) {
      memset(buf + chunk, 0, wlen - chunk);
    }

    note_target_write_attempt(j);
    if(write_at_fd(devfd, off, buf, wlen) != 0) {
      set_error(j, "write failed at +%llu (errno %d)",
                (unsigned long long)off, errno);
      goto out;
    }

    tick(j, wlen);
  }

  sha256_final(&wsc, wdg);
  sha256_hex(wdg, whex);
  {
    /* Compare against the staged-bytes digest: for .xz sources
     * sha_src is the compressed file's digest, which can never equal
     * a hash of the decoded stream being written here. */
    const char *want_sha = j->sha_staged[0] ? j->sha_staged : j->sha_src;

    if(want_sha[0] && strcmp(whex, want_sha)) {
      set_error(j, "source file changed while it was being written - "
                   "refusing to trust the result");
      goto out;
    }
  }

  /* ---- erase leftover space ---- */
  /* Done after the image write and only over the gaps outside it:
   * the previous order filled the whole range first and then wrote
   * the image over the prefix, double-writing every image byte.
   * The fill stream (and therefore verify_fill's regeneration) is
   * identical; seal patches below still overwrite their fill. */
  if(ng > 0) {
    set_state(j, FJ_FILLING, "Erasing leftover space",
              "Overwriting space outside the image with random data");
    int rc = random_fill_gaps(j, devfd, j->fill_start, j->fill_end,
                              j->fill_seed, gaps, ng);

    if(rc < 0) {
      goto out;
    }
    if(rc == 1) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during erase - drive state is undefined");
      goto out;
    }
  }

  /* ---- out-of-image patches (relocated GPT backup, seal) ---- */
  set_state(j, FJ_PATCHING, "Sealing drive", "Applying final table updates");

  for(int i = 0; i < j->patches.count; i++) {
    const image_patch_t *p = &j->patches.patches[i];

    if(p->off < size) {
      continue;
    }
    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled before sealing - re-flash required");
      goto out;
    }

    if((p->off % sect) || (p->len % sect)) {
      set_error(j, "internal error: unaligned seal patch at +%llu",
                (unsigned long long)p->off);
      goto out;
    }

    if(p->zero) {
      memset(buf, 0, IO_CHUNK);
      for(uint64_t o = 0; o < p->len; o += IO_CHUNK) {
        size_t c = p->len - o > IO_CHUNK ? IO_CHUNK : (size_t)(p->len - o);
        if(write_at_fd(devfd, p->off + o, buf, c) != 0) {
          set_error(j, "seal write failed at +%llu (errno %d)",
                    (unsigned long long)(p->off + o), errno);
          goto out;
        }
      }
    } else if(p->data) {
      if(write_at_fd(devfd, p->off, p->data, p->len) != 0) {
        set_error(j, "seal write failed at +%llu (errno %d)",
                  (unsigned long long)p->off, errno);
        goto out;
      }
    }
    tick(j, p->len);
  }

  if(fsync(devfd) != 0) {
    set_error(j, "flush failed at end of write (errno %d) - drive may not "
                 "have received all data", errno);
    goto out;
  }

  /* ---- verify ---- */
  if(j->verify) {
    set_state(j, FJ_VERIFYING, "Verifying", "Reading back and comparing");

    for(uint64_t off = 0; off < size; off += IO_CHUNK) {
      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during verify - drive is written");
        goto out;
      }

      size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
      if(read_at_fd(imgfd, off, buf, chunk) != 0) {
        set_error(j, "verify read failed (source) at +%llu",
                  (unsigned long long)off);
        goto out;
      }
      image_patch_buffer(&j->patches, off, buf, chunk);
      hash_out = fnv1a64(buf, chunk, hash_out);

      /* Raw devices only accept sector-aligned reads: the final chunk is
       * read together with the zero padding that follows it. */
      size_t rlen = (size_t)align_up(chunk, sect);
      if(read_at_fd(devfd, off, dev, rlen) != 0) {
        set_error(j, "verify read failed (device) at +%llu",
                  (unsigned long long)off);
        goto out;
      }
      if(memcmp(dev, buf, chunk)) {
        for(size_t k = 0; k < chunk; k++) {
          if(dev[k] != buf[k]) {
            set_error(j, "verification failed at offset %llu",
                      (unsigned long long)(off + k));
            goto out;
          }
        }
      }
      tick(j, chunk);
    }

    /* The final partial sector was zero-padded during the write; make sure
     * no stale bytes survived there (they would be reachable by carving).
     * The padding never spans more than one sector. */
    if(written > size) {
      uint64_t base = align_down(size, sect);
      size_t   span = (size_t)(written - base);
      size_t   skip = (size_t)(size - base);

      if(read_at_fd(devfd, base, dev, span) != 0) {
        set_error(j, "verify read failed (padding) at +%llu",
                  (unsigned long long)base);
        goto out;
      }
      for(size_t k = skip; k < span; k++) {
        if(dev[k]) {
          set_error(j, "padding verify failed at offset %llu",
                    (unsigned long long)(base + k));
          goto out;
        }
      }
      tick(j, written - size);
    }

    for(int i = 0; i < j->patches.count; i++) {
      const image_patch_t *p = &j->patches.patches[i];
      if(p->off < size) {
        continue;
      }
      for(uint64_t o = 0; o < p->len; o += IO_CHUNK) {
        if(check_cancel(j)) {
          set_state(j, FJ_CANCELLED, "Cancelled",
                    "Cancelled during verify - drive is written");
          goto out;
        }
        size_t c = p->len - o > IO_CHUNK ? IO_CHUNK : (size_t)(p->len - o);
        if(read_at_fd(devfd, p->off + o, dev, c) != 0) {
          set_error(j, "verify read failed (seal) at +%llu",
                    (unsigned long long)(p->off + o));
          goto out;
        }
        if(p->zero) {
          for(size_t k = 0; k < c; k++) {
            if(dev[k]) {
              set_error(j, "seal verify failed at +%llu",
                        (unsigned long long)(p->off + o + k));
              goto out;
            }
          }
        } else if(p->data) {
          if(memcmp(dev, p->data + o, c)) {
            set_error(j, "seal verify failed at +%llu",
                      (unsigned long long)(p->off + o));
            goto out;
          }
        }
        tick(j, c);
      }
    }

    /* The fill check skips the out-of-image patches (relocated GPT backup
     * etc.), which legitimately overwrite part of the filled area after
     * the erase pass; gaps[] was built for the progress total above. */
    if(ng) {
      int rc = verify_fill(j, devfd, j->fill_start, j->fill_end,
                           j->fill_seed, gaps, ng);
      if(rc < 0) {
        goto out;
      }
      if(rc == 1) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during verify - drive is written");
        goto out;
      }
    }
  }

  pthread_mutex_lock(&j->lock);
  j->hash_src = hash_src;
  j->hash_out = j->verify ? hash_out : hash_src;
  if(!j->verify) {
    snprintf(j->message, sizeof(j->message), "Write complete (not verified)");
  } else if(gap_bytes) {
    snprintf(j->message, sizeof(j->message),
             "Write verified: image and filler checked");
  } else if(j->fill_end > j->fill_start) {
    snprintf(j->message, sizeof(j->message),
             "Write verified: image checked, filler not re-checked");
  } else {
    snprintf(j->message, sizeof(j->message),
             "Write verified (unused space was left untouched)");
  }
  j->state = FJ_DONE;
  pthread_mutex_unlock(&j->lock);

out:
  free(buf);
  free(dev);
}

/* ------------------------------------------------------------------ */
/* recovery (PUP) worker                                               */
/* ------------------------------------------------------------------ */

static int
job_cancel_cb(void *ctx) {
  return check_cancel((flash_job_t *)ctx);
}

static void
pup_worker(flash_job_t *j, int pupfd, int devfd) {
  char         err[256];
  fill_range_t fr[2];
  int          nf = 0;
  uint64_t     fill_check = 0;
  uint64_t     cluster_bytes, pup_span, meta;

  if(fat32_compute_layout(j->device_size / 512, j->source_size, "PS5", 0,
                          &j->layout, err, sizeof(err)) != 0) {
    set_error(j, "%s", err);
    return;
  }

  {
    char b1[32], b2[32];
    fmt_bytes(j->layout.part_bytes, b1, sizeof(b1));
    fmt_bytes(j->source_size, b2, sizeof(b2));
    note_add(j, "recovery partition: %s for %s PUP", b1, b2);
    note_add(j, "filesystem: FAT32, %u-byte clusters, label \"%s\"",
             j->layout.spc * 512, j->layout.label);
    note_add(j, "file: /PS5/UPDATE/%s", j->layout.long_name);
    if(j->reserve_hidden) {
      note_add(j, "leftover space marked hidden (MBR type 0x27)");
    }
  }

  snprintf(j->analysis, sizeof(j->analysis),
           "{\"table\":\"mbr\",\"filesystems\":[\"FAT32\"],\"pup\":%llu,"
           "\"part_bytes\":%llu,\"ids_patched\":true}",
           (unsigned long long)j->source_size,
           (unsigned long long)j->layout.part_bytes);

  {
    uint64_t fill = j->fill_end > j->fill_start
                        ? j->fill_end - j->fill_start : 0;

    cluster_bytes = (uint64_t)j->layout.spc * 512;
    pup_span      = (uint64_t)j->layout.pup_clusters * cluster_bytes;
    meta          = 2048 + 2ull * j->layout.fat_size * 512 +
                    3ull * j->layout.spc * 512;

    /* The windows that stay random-filled: everything outside the MBR
     * and the filesystem/PUP span. */
    if(j->fill_end > j->fill_start) {
      uint64_t a    = (uint64_t)j->layout.part_start_lba * 512;
      uint64_t from = j->fill_start > 512 ? j->fill_start : 512;
      if(a > from) {
        fr[nf].from = from;
        fr[nf].to   = a;
        fill_check += a - from;
        nf++;
      }
      if(j->layout.fs_end_off < j->fill_end) {
        fr[nf].from = j->layout.fs_end_off;
        fr[nf].to   = j->fill_end;
        fill_check += j->fill_end - j->layout.fs_end_off;
        nf++;
      }
    }

    uint64_t total = fill + 512 + meta + pup_span;
    if(j->verify) {
      total += 512 + meta + pup_span + fill_check;
    }
    set_total(j, total);
  }

  if(j->dry_run) {
    pthread_mutex_lock(&j->lock);
    snprintf(j->message, sizeof(j->message),
             "Dry run OK: recovery stick would use %llu bytes",
             (unsigned long long)j->layout.part_bytes);
    j->state = FJ_DONE;
    pthread_mutex_unlock(&j->lock);
    return;
  }

  /* ---- erase as configured ---- */
  if(j->fill_end > j->fill_start) {
    set_state(j, FJ_FILLING, "Erasing drive",
              "Overwriting the drive with random data");
    int rc = random_fill(j, devfd, j->fill_start, j->fill_end, j->fill_seed);
    if(rc < 0) {
      return;
    }
    if(rc == 1) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during erase - drive state is undefined");
      return;
    }
  }

  /* ---- write recovery filesystem ---- */
  set_state(j, FJ_WRITING, "Writing recovery stick", "Building FAT32 + PUP");

  unsigned char sig[4];
  {
    uint64_t s = now_ms() ^ ((uint64_t)getpid() << 32);
    for(int i = 0; i < 4; i++) {
      s ^= s << 13;
      s ^= s >> 7;
      s ^= s << 17;
      sig[i] = (unsigned char)(s >> (8 * i));
    }
    if(j->uuid_mode == IMAGE_UUID_CUSTOM) {
      memcpy(sig, j->custom_guid, 4);
    }
    memcpy(j->layout.volume_serial, sig, 4);
  }

  note_target_write_attempt(j);
  if(fat32_write_mbr(devfd, &j->layout, sig, j->reserve_hidden,
                     j->device_size / 512, err, sizeof(err)) != 0) {
    set_error(j, "%s", err);
    return;
  }
  tick(j, 512);

  unsigned char pup_digest[32];
  fat32_io_t    io;

  memset(&io, 0, sizeof(io));
  io.cancelled  = job_cancel_cb;
  io.cancel_ctx = j;
  io.pup_sha256 = pup_digest;

  {
    int brc = fat32_build_recovery(devfd, &j->layout, pupfd, &io, err,
                                  sizeof(err));
    if(brc == 1) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during write - drive state is undefined");
      return;
    }
    if(brc != 0) {
      set_error(j, "%s", err);
      return;
    }
  }
  tick(j, meta + pup_span);

  /* SHA-256 of the exact PUP stream written, not a re-read of the source
   * (which may have changed since). */
  {
    char       hhex[65];
    const char *want_sha = j->sha_staged[0] ? j->sha_staged : j->sha_src;

    sha256_hex(pup_digest, hhex);
    if(want_sha[0] && strcmp(hhex, want_sha)) {
      set_error(j, "PUP file changed while it was being written - "
                   "refusing to trust the result");
      return;
    }
  }

  if(fsync(devfd) != 0) {
    set_error(j, "flush failed at end of write (errno %d) - drive may not "
                 "have received all data", errno);
    return;
  }

  if(j->verify) {
    set_state(j, FJ_VERIFYING, "Verifying", "Reading back the recovery stick");

    memset(&io, 0, sizeof(io));
    io.cancelled  = job_cancel_cb;
    io.cancel_ctx = j;

    {
      int vrc = fat32_verify_recovery(devfd, &j->layout, pupfd, &io, err,
                                     sizeof(err));
      if(vrc == 1) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during verify - drive is written");
        return;
      }
      if(vrc != 0) {
        set_error(j, "%s", err);
        return;
      }
    }
    tick(j, meta + pup_span);

    /* Sector 0 is outside every fill/FS window: check it explicitly. */
    if(fat32_verify_mbr(devfd, &j->layout, sig, j->reserve_hidden,
                        j->device_size / 512, err, sizeof(err)) != 0) {
      set_error(j, "%s", err);
      return;
    }
    tick(j, 512);

    /* Verify the untouched random-fill windows byte for byte. */
    if(nf) {
      int rc = verify_fill(j, devfd, j->fill_start, j->fill_end,
                           j->fill_seed, fr, nf);
      if(rc < 0) {
        return;
      }
      if(rc == 1) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during verify - drive is written");
        return;
      }
    }
  }

  pthread_mutex_lock(&j->lock);
  if(!j->verify) {
    snprintf(j->message, sizeof(j->message),
             "Recovery stick written (not verified)");
  } else if(fill_check) {
    snprintf(j->message, sizeof(j->message),
             "Recovery stick verified: PUP, filesystem and filler checked");
  } else {
    snprintf(j->message, sizeof(j->message),
             "Recovery stick verified: /PS5/UPDATE/PS5UPDATE.PUP");
  }
  j->state = FJ_DONE;
  pthread_mutex_unlock(&j->lock);
}

/* ------------------------------------------------------------------ */
/* standalone reset worker                                             */
/* ------------------------------------------------------------------ */

/* Empty-GPT geometry for a 512-byte-sector device: protective MBR
 * (LBA 0), primary header (LBA 1), 128 x 128-byte entries (LBA 2..33),
 * then usable space, then the mirrored backup entries and header at
 * the last LBA.  The smallest valid empty GPT has exactly one usable
 * sector (LBA 34: first usable == last usable), so the minimum is
 * FIRST_USABLE sectors before it (LBA 0..33) + that 1 usable sector
 * + the backup entry sectors + the backup header sector = 68. */
#define RESET_GPT_NUM_ENTRIES     128u
#define RESET_GPT_ENTRY_SIZE      128u
#define RESET_GPT_ENTRIES_BYTES   (RESET_GPT_NUM_ENTRIES * RESET_GPT_ENTRY_SIZE)
#define RESET_GPT_ENTRIES_SECTORS (RESET_GPT_ENTRIES_BYTES / 512u)
#define RESET_GPT_FIRST_USABLE    34u
#define RESET_GPT_MIN_SECTORS                                          \
  (RESET_GPT_FIRST_USABLE + 1u + RESET_GPT_ENTRIES_SECTORS + 1u) /* 68 */
#define RESET_GPT_REBUILD_BYTES                                      \
  (512u + 512u + RESET_GPT_ENTRIES_BYTES + RESET_GPT_ENTRIES_BYTES + \
   512u)

/* CRC32 (poly 0xEDB88320, reflected) for GPT headers/entries.  The
 * identical helper in image.c (crc32_buf) is static to that file, so
 * reset carries this small bitwise copy rather than depending on an
 * export; GPT header/entry arrays are tiny, so no table is needed. */
static uint32_t
reset_crc32(const unsigned char *buf, size_t len) {
  uint32_t c = 0xFFFFFFFFu;

  for(size_t i = 0; i < len; i++) {
    c ^= buf[i];
    for(int k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    }
  }
  return c ^ 0xFFFFFFFFu;
}

static void
reset_wr32le(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
  p[2] = (unsigned char)(v >> 16);
  p[3] = (unsigned char)(v >> 24);
}

static void
reset_wr64le(unsigned char *p, uint64_t v) {
  reset_wr32le(p, (uint32_t)v);
  reset_wr32le(p + 4, (uint32_t)(v >> 32));
}

/* Protective MBR for an empty GPT: boot code all zero, exactly one
 * 0xEE partition entry covering the whole disk (entries 2-4 zero),
 * and the 0x55AA trailer.  The legacy MBR disk signature at offset
 * 440 is zero, as UEFI GPT (2.10 section 5.2.3, Table 5.3: "Unused.
 * Set to zero.") requires for a protective MBR - the fresh GPT disk
 * GUID in the headers is the disk UUID, there is no legacy signature
 * to renew.  Starting CHS is the canonical 0/2/0, ending saturated. */
static void
reset_build_protective_mbr(uint64_t last_lba, unsigned char mbr[512]) {
  unsigned char *e;

  memset(mbr, 0, 512);

  e       = mbr + 446;
  e[1]    = 0x00; /* starting head */
  e[2]    = 0x02; /* starting sector */
  e[3]    = 0x00; /* starting cylinder */
  e[4]    = 0xEE; /* GPT protective entry */
  e[5]    = 0xFF; /* ending head */
  e[6]    = 0xFF; /* ending sector */
  e[7]    = 0xFF; /* ending cylinder */
  reset_wr32le(e + 8, 1);
  reset_wr32le(e + 12, last_lba > 0xFFFFFFFFull ? 0xFFFFFFFFu
                                                 : (uint32_t)last_lba);

  mbr[510] = 0x55;
  mbr[511] = 0xAA;
}

/* One GPT header (primary or backup): signature, revision 1.0, a
 * 92-byte header with its CRC32 computed last over the first 92 bytes
 * with the CRC field zeroed, and the rest of the sector zero.  The
 * caller supplies the side-specific MyLBA/AlternateLBA/entries LBA;
 * everything else - disk GUID and partition-entry-array CRC - is
 * shared, so the two headers are matched. */
static void
reset_build_gpt_header(unsigned char hdr[512], uint64_t my_lba,
                       uint64_t alt_lba, uint64_t first_usable,
                       uint64_t last_usable, const unsigned char guid[16],
                       uint64_t entries_lba, uint32_t entries_crc) {
  memset(hdr, 0, 512);
  memcpy(hdr, "EFI PART", 8);
  reset_wr32le(hdr + 8, 0x00010000u); /* revision 1.0 */
  reset_wr32le(hdr + 12, 92);         /* header size */
  /* offset 16: CRC32, filled in last */
  reset_wr64le(hdr + 24, my_lba);
  reset_wr64le(hdr + 32, alt_lba);
  reset_wr64le(hdr + 40, first_usable);
  reset_wr64le(hdr + 48, last_usable);
  memcpy(hdr + 56, guid, 16);
  reset_wr64le(hdr + 72, entries_lba);
  reset_wr32le(hdr + 80, RESET_GPT_NUM_ENTRIES);
  reset_wr32le(hdr + 84, RESET_GPT_ENTRY_SIZE);
  reset_wr32le(hdr + 88, entries_crc);
  reset_wr32le(hdr + 16, reset_crc32(hdr, 92));
}

/* Copy the part of a rebuilt structure that falls inside the current
 * verify chunk (structures sit at both ends of the device, so a chunk
 * - especially on a minimum-size device - can hold several). */
static void
reset_overlay(unsigned char *buf, size_t chunk, uint64_t chunk_off,
              uint64_t struct_off, const unsigned char *data, size_t len) {
  uint64_t from       = struct_off > chunk_off ? struct_off : chunk_off;
  uint64_t chunk_end  = chunk_off + chunk;
  uint64_t struct_end = struct_off + len;
  uint64_t to         = struct_end < chunk_end ? struct_end : chunk_end;

  if(from < to) {
    memcpy(buf + (from - chunk_off), data + (from - struct_off),
           (size_t)(to - from));
  }
}

/* OS entropy for the fresh GPT disk GUID, independent of any seeded
 * stream.  It is a disk ID, not a secret, so the caller falls back
 * to the seeded generator if no OS source is available - the
 * different-from-old/v4 properties are enforced by construction in
 * the caller either way.  Returns 0 on success, -1 if unavailable. */
static int
reset_csprng(unsigned char *buf, size_t len) {
#if defined(__linux__)
  size_t done = 0;

  while(done < len) {
    ssize_t n = getrandom(buf + done, len - done, 0);
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      break; /* fall through to /dev/urandom (e.g. ENOSYS) */
    }
    if(n == 0) {
      break;
    }
    done += (size_t)n;
  }
  if(done == len) {
    return 0;
  }
#elif defined(__FreeBSD__) || defined(__PROSPERO__) || defined(__APPLE__) || \
    defined(__NetBSD__) || defined(__OpenBSD__)
  arc4random_buf(buf, len);
  return 0;
#endif

  {
    int    fd = open("/dev/urandom", O_RDONLY);
    size_t done = 0;

    if(fd < 0) {
      return -1;
    }
    while(done < len) {
      ssize_t n = read(fd, buf + done, len - done);
      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        close(fd);
        return -1;
      }
      done += (size_t)n;
    }
    close(fd);
    return 0;
  }
}

/* New RFC 4122 version-4 GPT disk GUID, on the GPT wire layout: the
 * first three groups are little-endian on disk, so the version nibble
 * lives in wire byte 7 (the high byte of the third group) and the
 * variant bits in wire byte 8.  Regenerated until it differs from any
 * old GPT disk GUID captured from the primary/backup headers before
 * the zero pass (a version/variant-fixed GUID is never all-zero). */
static void
reset_new_disk_guid(uint64_t seed, const unsigned char old_primary[16],
                    int have_old_primary,
                    const unsigned char old_backup[16],
                    int have_old_backup, unsigned char out[16]) {
  uint64_t s = seed ^ 0x9E3779B97F4A7C15ull;

  if(!s) {
    s = 0x2545F4914F6CDD1Dull;
  }
  for(;;) {
    if(reset_csprng(out, 16) != 0) {
      fill_generate(&s, out, 16);
    }
    out[7] = (unsigned char)((out[7] & 0x0F) | 0x40); /* version 4 */
    out[8] = (unsigned char)((out[8] & 0x3F) | 0x80); /* variant */
    if(have_old_primary && !memcmp(out, old_primary, 16)) {
      continue;
    }
    if(have_old_backup && !memcmp(out, old_backup, 16)) {
      continue;
    }
    break;
  }
}

/* Zero [0, end) of the pinned target.  Returns 0 on success, -1 on
 * cancellation (job state already set), or -2 on a write failure
 * with *fail_off set to the chunk offset that failed and
 * *fail_errno to its errno (job error NOT set: the caller decides
 * whether the failure is salvageable or fatal). */
static int
zero_range(flash_job_t *j, int devfd, unsigned char *zero, uint64_t end,
           uint64_t *fail_off, int *fail_errno) {
  set_state(j, FJ_FILLING, "Erasing drive", "Zeroing every addressable sector");
  memset(zero, 0, IO_CHUNK);
  for(uint64_t off = 0; off < end;) {
    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled", "USB erase cancelled");
      return -1;
    }
    size_t count = end - off > IO_CHUNK ? IO_CHUNK : (size_t)(end - off);

    note_target_write_attempt(j);
    if(write_at_fd(devfd, off, zero, count) != 0) {
      if(fail_off) {
        *fail_off = off;
      }
      if(fail_errno) {
        *fail_errno = errno ? errno : EIO;
      }
      return -2;
    }
    off += count;
    tick(j, count);
  }
  return 0;
}

/* Both source-less erase jobs wipe the complete pinned target. */
static int
zero_target(flash_job_t *j, int devfd, unsigned char *zero) {
  uint64_t fail_off = 0;
  int      fail_errno = EIO;
  int      rc         = zero_range(j, devfd, zero, j->device_size, &fail_off,
                                   &fail_errno);

  if(rc == -2) {
    set_error(j, "USB erase write failed at +%llu: %s",
              (unsigned long long)fail_off, strerror(fail_errno));
    return -1;
  }
  return rc;
}

static int
restore_cancelled(void *ctx) {
  return check_cancel(ctx);
}

/* Can formatting end at `cand` (the start of the chunk/sector that
 * just failed)?  Only when a valid empty FAT32 layout fits entirely
 * before it: the boot/FAT/root metadata region must be on healthy
 * sectors, which the completed zero writes before `cand` plus the
 * read-back below have already proven writable and readable. */
static int
restore_salvage_candidate(uint64_t fail_off, uint64_t usable) {
  fat32_t probe;
  char    err[128];
  uint64_t cand = fail_off & ~(uint64_t)511;

  if(!cand || cand >= usable) {
    return 0;
  }
  if(fat32_compute_empty_layout(cand / 512, "USB", &probe, err,
                                sizeof(err)) != 0) {
    return 0;
  }
  return probe.fs_end_off <= cand;
}

static void
restore_worker(flash_job_t *j, int devfd) {
  unsigned char sig[4];
  unsigned char *zero = malloc(IO_CHUNK);
  unsigned char *readback = malloc(IO_CHUNK);
  uint64_t size = j->device_size;
  uint64_t usable = size;
  char err[256];
  int  salvaged = 0;
  fat32_io_t io = { .cancelled = restore_cancelled, .cancel_ctx = j };

  if(!zero || !readback) {
    set_error(j, "out of memory before restoring FAT32");
    goto out;
  }
  if(reset_csprng(sig, sizeof(sig)) != 0) {
    set_error(j, "could not generate fresh FAT32 volume and MBR identifiers");
    goto out;
  }

  /* One salvage retry: if the erase or its read-back hits a bad
   * sector beyond the FAT32 metadata region, format only the
   * healthy region before it instead of aborting the whole
   * recovery.  A failure inside the metadata region, or a second
   * failure on the salvaged region, aborts exactly as before. */
  for(int attempt = 0; attempt < 2; attempt++) {
    fat32_t  layout;
    uint64_t sectors = usable / 512;
    uint64_t metadata;
    uint64_t fail_off   = 0;
    int      fail_errno = EIO;
    uint64_t salvage_at = 0;
    int      zrc;

    if(fat32_compute_empty_layout(sectors, "USB", &layout, err,
                                  sizeof(err)) != 0) {
      set_error(j, "%s", err);
      goto out;
    }
    if(reset_csprng(layout.volume_serial,
                    sizeof(layout.volume_serial)) != 0) {
      set_error(j, "could not generate fresh FAT32 volume and MBR identifiers");
      goto out;
    }
    metadata = 512 + layout.fs_end_off - layout.part_start_lba * 512;
    pthread_mutex_lock(&j->lock);
    j->fill_start = 0;
    j->fill_end   = usable;
    j->done       = 0;
    pthread_mutex_unlock(&j->lock);
    set_total(j, 2 * usable + 2 * metadata);

    zrc = zero_range(j, devfd, zero, usable, &fail_off, &fail_errno);
    if(zrc == -1) {
      goto out; /* cancelled; state already set */
    }
    if(zrc == -2) {
      if(attempt == 0 &&
         restore_salvage_candidate(fail_off, usable)) {
        salvage_at = fail_off & ~(uint64_t)511;
      } else {
        set_error(j, "USB erase write failed at +%llu: %s",
                  (unsigned long long)fail_off, strerror(fail_errno));
        goto out;
      }
    } else {
      if(fsync(devfd) != 0) {
        set_error(j, "could not flush the USB erase: %s", strerror(errno));
        goto out;
      }

      set_state(j, FJ_VERIFYING, "Checking erase", "Reading every erased sector");
      for(uint64_t off = 0; off < usable;) {
        if(check_cancel(j)) {
          set_state(j, FJ_CANCELLED, "Cancelled", "USB erase check cancelled");
          goto out;
        }
        size_t count = usable - off > IO_CHUNK ? IO_CHUNK : (size_t)(usable - off);

        if(read_at_fd(devfd, off, readback, count) != 0) {
          int e = errno;

          if(attempt == 0 &&
             restore_salvage_candidate(off, usable)) {
            salvage_at = off & ~(uint64_t)511;
            break;
          }
          set_error(j, "USB erase read-back failed at +%llu: %s",
                    (unsigned long long)off, strerror(e));
          goto out;
        }
        if(memcmp(zero, readback, count) != 0) {
          if(attempt == 0 &&
             restore_salvage_candidate(off, usable)) {
            salvage_at = off & ~(uint64_t)511;
            break;
          }
          set_error(j, "USB erase read-back mismatch in range starting at +%llu",
                    (unsigned long long)off);
          goto out;
        }
        off += count;
        tick(j, count);
      }
    }

    if(salvage_at) {
      usable   = salvage_at;
      salvaged = 1;
      pthread_mutex_lock(&j->lock);
      j->salvaged        = 1;
      j->salvaged_bytes  = usable;
      pthread_mutex_unlock(&j->lock);
      note_add(j,
               "bad sector at +%llu: formatting only the healthy %llu "
               "bytes before it; the rest of the stick is left unused",
               (unsigned long long)salvage_at,
               (unsigned long long)usable);
      set_state(j, FJ_PREPARING, "Preparing",
                "Salvaging the healthy region before the bad sector");
      continue;
    }

    set_state(j, FJ_WRITING, "Creating FAT32", "Writing a single empty FAT32 volume");
    int rc = fat32_build_empty(devfd, &layout, &io, err, sizeof(err));

    if(rc == 1 || check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled", "FAT32 formatting cancelled");
      goto out;
    }
    if(rc != 0 || fat32_write_mbr(devfd, &layout, sig, 0, sectors,
                                  err, sizeof(err)) != 0) {
      set_error(j, "%s", err);
      goto out;
    }
    if(fsync(devfd) != 0) {
      set_error(j, "could not flush the FAT32 volume: %s", strerror(errno));
      goto out;
    }
    tick(j, metadata);

    set_state(j, FJ_VERIFYING, "Checking FAT32", "Verifying the new partition and filesystem");
    rc = fat32_verify_empty(devfd, &layout, &io, err, sizeof(err));
    if(rc == 1 || check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled", "FAT32 verification cancelled");
      goto out;
    }
    if(rc != 0 || fat32_verify_mbr(devfd, &layout, sig, 0, sectors,
                                   err, sizeof(err)) != 0) {
      set_error(j, "%s", err);
      goto out;
    }
    tick(j, metadata);
    if(salvaged) {
      note_add(j, "Verified every sector of the salvaged region erased before formatting.");
    } else {
      note_add(j, "Verified every sector erased before formatting.");
    }
    note_add(j, "Verified one empty FAT32 partition and both FAT copies.");
    if(salvaged) {
      char msg[256];

      note_add(j,
               "Formatted only the healthy %llu bytes before the bad "
               "sector; the remainder of the stick was not used.",
               (unsigned long long)usable);
      snprintf(msg, sizeof(msg),
               "Partial recovery: formatted and verified %llu of %llu "
               "bytes; the rest was not erased",
               (unsigned long long)usable, (unsigned long long)size);
      set_state(j, FJ_DONE, "Done", msg);
    } else {
      set_state(j, FJ_DONE, "Done", "USB erased and FAT32 volume verified.");
    }
    goto out;
  }

out:
  free(zero);
  free(readback);
}

static void
reset_worker(flash_job_t *j, int devfd) {
  uint64_t       sect = j->device_sector ? j->device_sector : 512;
  uint64_t       size = j->device_size;
  uint64_t       total_sectors = sect ? size / sect : 0;
  uint64_t       last_lba = total_sectors ? total_sectors - 1 : 0;
  uint64_t       last_usable = 0;
  uint64_t       backup_entries_lba = 0;
  unsigned char *buf     = malloc(IO_CHUNK);
  unsigned char *dev     = malloc(IO_CHUNK);
  unsigned char *entries = calloc(1, RESET_GPT_ENTRIES_BYTES);
  unsigned char  old_primary_guid[16] = {0};
  unsigned char  old_backup_guid[16] = {0};
  unsigned char  new_guid[16] = {0};
  int            have_old_primary_guid = 0;
  int            have_old_backup_guid = 0;
  unsigned char  mbr[512];
  unsigned char  prim_hdr[512];
  unsigned char  backup_hdr[512];
  char           guid_txt[40];

  if(!buf || !dev || !entries) {
    set_error(j, "out of memory");
    goto out;
  }
  if(devfd < 0) {
    set_error(j, "internal error: confirmed target descriptor is "
                 "missing - refusing to reset");
    goto out;
  }
  if(sect != 512) {
    set_error(j, "%s reports %llu-byte logical sectors; only 512-byte "
                 "sectors are supported",
              j->device, (unsigned long long)sect);
    goto out;
  }
  if(size % 512) {
    set_error(j, "%s reports %llu bytes, not a multiple of 512-byte "
                 "sectors - refusing to reset it",
              j->device, (unsigned long long)size);
    goto out;
  }
  if(total_sectors < RESET_GPT_MIN_SECTORS) {
    set_error(j, "%s is too small for an empty GPT: %llu bytes / %llu "
                 "sectors, needs at least %u sectors (%llu bytes) - "
                 "refusing to reset it",
              j->device, (unsigned long long)size,
              (unsigned long long)total_sectors, RESET_GPT_MIN_SECTORS,
              (unsigned long long)RESET_GPT_MIN_SECTORS * 512);
    goto out;
  }
  last_usable         = last_lba - (RESET_GPT_ENTRIES_SECTORS + 1);
  backup_entries_lba  = last_lba - RESET_GPT_ENTRIES_SECTORS;

  pthread_mutex_lock(&j->lock);
  j->fill_start = 0;
  j->fill_end   = size;
  snprintf(j->analysis, sizeof(j->analysis),
           "{\"table\":\"gpt\",\"partitions\":0,\"reset\":true}");
  pthread_mutex_unlock(&j->lock);

  if(j->dry_run) {
    /* Sample the partition metadata areas. A full read of a large USB
     * can take as long as a restore, and belongs to erase verification. */
    size_t span = (RESET_GPT_ENTRIES_SECTORS + 2) * 512;
    set_total(j, 2 * span);
    set_state(j, FJ_PREPARING, "Inspecting USB",
              "Reading beginning and end of the drive; no writes");

    /* No new GUID is generated or claimed in a dry run: the notes
     * only say the legacy MBR signature would be cleared and a new
     * GPT disk GUID would be written by a real reset. */
    note_add(j,
             "dry run: would zero every sector of %s (%llu bytes) and "
             "write a fresh empty GPT with no partitions",
             j->disk, (unsigned long long)size);
    note_add(j,
             "dry run: protective MBR, primary/backup GPT headers and "
             "zero entry arrays would be rebuilt; legacy MBR disk "
             "signature would be cleared and a new GPT disk GUID "
             "would be written");
    note_add(j, "dry run: no bytes written and no mounts unmounted");

    const uint64_t offsets[] = {0, size - span};
    for(int i = 0; i < 2; i++) {
      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during dry run - target untouched");
        goto out;
      }
      if(read_at_fd(devfd, offsets[i], buf, span) != 0) {
        int e = errno;
        set_error(j, "USB inspection read failed at +%llu (errno %d)",
                   (unsigned long long)offsets[i], e);
        goto out;
      }
      tick(j, span);
    }
    note_add(j, "The beginning and end of the drive are readable; this is not a full-drive test.");

    pthread_mutex_lock(&j->lock);
    snprintf(j->message, sizeof(j->message),
             "Dry run OK: reset would zero %llu bytes and write an "
             "empty GPT",
             (unsigned long long)size);
    j->state = FJ_DONE;
    pthread_mutex_unlock(&j->lock);
    goto out;
  }

  if(size > (UINT64_MAX - RESET_GPT_REBUILD_BYTES) / 2) {
    set_error(j, "target %s is too large to reset safely (progress "
                 "range overflow)",
              j->device);
    goto out;
  }

  /* Capture any old GPT disk GUIDs before anything is overwritten,
   * so the fresh GUID can be guaranteed different from them: any
   * present at the primary header (LBA 1) and at the backup header
   * (current last LBA).  (The legacy MBR signature needs no capture:
   * it is cleared to zero in the protective MBR.)  An unreadable old
   * header is metadata damage, not a write failure: record that its
   * GUID could not be compared and proceed - every sector write and
   * the mandatory full read-back below must still succeed, and any
   * real I/O failure there fails the reset as partial. */
  if(read_at_fd(devfd, 512, buf, 512) != 0) {
    int e = errno;

    note_add(j, "old primary GPT header unreadable (errno %d): its disk "
                "GUID could not be compared - proceeding with reset",
             e);
  } else if(!memcmp(buf, "EFI PART", 8)) {
    memcpy(old_primary_guid, buf + 56, 16);
    have_old_primary_guid = 1;
  }

  if(read_at_fd(devfd, last_lba * 512, buf, 512) != 0) {
    int e = errno;

    note_add(j, "old backup GPT header unreadable (errno %d): its disk "
                "GUID could not be compared - proceeding with reset",
             e);
  } else if(!memcmp(buf, "EFI PART", 8)) {
    memcpy(old_backup_guid, buf + 56, 16);
    have_old_backup_guid = 1;
  }

  reset_new_disk_guid(j->fill_seed, old_primary_guid,
                      have_old_primary_guid, old_backup_guid,
                      have_old_backup_guid, new_guid);

  {
    uint32_t entries_crc = reset_crc32(entries, RESET_GPT_ENTRIES_BYTES);

    reset_build_protective_mbr(last_lba, mbr);
    reset_build_gpt_header(prim_hdr, 1, last_lba, RESET_GPT_FIRST_USABLE,
                           last_usable, new_guid, 2, entries_crc);
    reset_build_gpt_header(backup_hdr, last_lba, 1,
                           RESET_GPT_FIRST_USABLE, last_usable, new_guid,
                           backup_entries_lba, entries_crc);
  }

  image_guid_text(new_guid, guid_txt, sizeof(guid_txt));

  pthread_mutex_lock(&j->lock);
  snprintf(j->analysis, sizeof(j->analysis),
           "{\"table\":\"gpt\",\"partitions\":0,\"reset\":true,"
           "\"gpt_disk_guid\":\"%s\"}",
           guid_txt);
  pthread_mutex_unlock(&j->lock);

  note_add(j,
           "reset: zeroing every sector of %s (%llu bytes), including "
           "any old partition tables and unallocated space",
           j->disk, (unsigned long long)size);
  note_add(j,
           "reset: fresh empty GPT (protective MBR + primary/backup "
           "headers, zero entries), no partitions");
  note_add(j,
           "protective MBR: legacy MBR disk signature cleared "
           "(bytes 440-443 set to zero)");
  note_add(j, "GPT disk GUID -> %s", guid_txt);

  /* Progress: zero pass (size) + rebuild writes (protective MBR,
   * both headers, both zero entry arrays) + verify pass (size).
   * Flags such as fill_random/overwrite_all/verify from the request do
   * not narrow this: a reset always covers the whole device. */
  set_total(j, size + RESET_GPT_REBUILD_BYTES + size);

  /* Fail fast on the sectors an empty GPT cannot do without: the
   * protective MBR, the primary header/entries, and the backup
   * entries/header at the very end of the device.  A bad sector in
   * the backup structures would otherwise only surface after the
   * whole-device erase below - potentially hours of writes later.
   * These probe writes are zeroes the erase pass writes anyway;
   * nothing outside the confirmed erase scope is touched. */
  {
    const uint64_t probe_off[] = {0, 512, backup_entries_lba * 512,
                                  last_lba * 512};
    const size_t   nprobe      = sizeof(probe_off) / sizeof(probe_off[0]);
    int            failed      = 0;

    for(size_t i = 0; i < nprobe && !failed; i++) {
      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during reset - drive state is undefined");
        goto out;
      }
      memset(buf, 0, 512);
      note_target_write_attempt(j);
      if(write_at_fd(devfd, probe_off[i], buf, 512) != 0) {
        set_error(j,
                  "reset cannot proceed: critical sector at +%llu is "
                  "not writable (errno %d) - aborting before the erase",
                  (unsigned long long)probe_off[i], errno);
        failed = 1;
      }
    }
    if(failed) {
      goto out;
    }
    if(fsync(devfd) != 0) {
      set_error(j, "reset critical-sector probe flush failed (errno %d)",
                errno);
      goto out;
    }
    for(size_t i = 0; i < nprobe && !failed; i++) {
      memset(buf, 0, 512);
      if(read_at_fd(devfd, probe_off[i], dev, 512) != 0 ||
         memcmp(dev, buf, 512) != 0) {
        set_error(j,
                  "reset cannot proceed: critical sector at +%llu did "
                  "not retain written data - aborting before the erase",
                  (unsigned long long)probe_off[i]);
        failed = 1;
      }
    }
    if(failed) {
      goto out;
    }
  }

  if(zero_target(j, devfd, buf) != 0) {
    goto out;
  }

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }

  /* Rebuild only after the whole-device zero pass has completed, so
   * no old MBR/GPT header, entry, partition or file GUID can survive
   * outside the structures written here.  Every write is a whole
   * number of 512-byte sectors at a sector-aligned offset. */
  set_state(j, FJ_WRITING, "Writing empty GPT",
            "Writing protective MBR and GPT headers");

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }
  if(write_at_fd(devfd, 0, mbr, 512) != 0) {
    int e = errno;
    set_error(j, "reset protective MBR write failed at +0 (errno %d)", e);
    goto out;
  }
  tick(j, 512);

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }
  if(write_at_fd(devfd, 512, prim_hdr, 512) != 0) {
    int e = errno;
    set_error(j, "reset GPT header write failed at +512 (errno %d)", e);
    goto out;
  }
  tick(j, 512);

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }
  if(write_at_fd(devfd, 2 * 512, entries, RESET_GPT_ENTRIES_BYTES) != 0) {
    int e = errno;
    set_error(j, "reset GPT entries write failed at +1024 (errno %d)", e);
    goto out;
  }
  tick(j, RESET_GPT_ENTRIES_BYTES);

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }
  if(write_at_fd(devfd, backup_entries_lba * 512, entries,
                 RESET_GPT_ENTRIES_BYTES) != 0) {
    int e = errno;
    set_error(j, "reset backup GPT entries write failed at +%llu "
                 "(errno %d)",
              (unsigned long long)(backup_entries_lba * 512), e);
    goto out;
  }
  tick(j, RESET_GPT_ENTRIES_BYTES);

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled",
              "Cancelled during reset - drive state is undefined");
    goto out;
  }
  if(write_at_fd(devfd, last_lba * 512, backup_hdr, 512) != 0) {
    int e = errno;
    set_error(j, "reset backup GPT header write failed at +%llu "
                 "(errno %d)",
              (unsigned long long)(last_lba * 512), e);
    goto out;
  }
  tick(j, 512);

  if(fsync(devfd) != 0) {
    int e = errno;
    set_error(j, "flush failed after reset write (errno %d) - drive may "
                 "not have received all data",
              e);
    goto out;
  }

  /* Mandatory verify, even when the caller asked for verify=0: every
   * byte must read back as zero, except the rebuilt structures -
   * protective MBR (LBA 0), primary header (LBA 1), primary entries
   * (LBA 2..33), backup entries and the backup header at the last
   * LBA - which must match the fresh empty GPT byte for byte,
   * header/entry CRCs included. */
  set_state(j, FJ_VERIFYING, "Verifying reset",
            "Reading back and checking every byte");
  for(uint64_t off = 0; off < size;) {
    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during reset verify - drive is written");
      goto out;
    }
    size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);

    memset(buf, 0, chunk);
    reset_overlay(buf, chunk, off, 0, mbr, 512);
    reset_overlay(buf, chunk, off, 512, prim_hdr, 512);
    reset_overlay(buf, chunk, off, 2 * 512, entries,
                  RESET_GPT_ENTRIES_BYTES);
    reset_overlay(buf, chunk, off, backup_entries_lba * 512, entries,
                  RESET_GPT_ENTRIES_BYTES);
    reset_overlay(buf, chunk, off, last_lba * 512, backup_hdr, 512);
    if(read_at_fd(devfd, off, dev, chunk) != 0) {
      int e = errno;
      set_error(j, "reset verify read failed at +%llu (errno %d)",
                (unsigned long long)off, e);
      goto out;
    }
    if(memcmp(dev, buf, chunk)) {
      size_t k = 0;
      while(k < chunk && dev[k] == buf[k]) {
        k++;
      }
      set_error(j, "reset verification failed at offset %llu",
                (unsigned long long)(off + k));
      goto out;
    }
    off += chunk;
    tick(j, chunk);
  }

  pthread_mutex_lock(&j->lock);
  snprintf(j->message, sizeof(j->message),
           "Reset verified: every sector zeroed, empty GPT written");
  j->state = FJ_DONE;
  pthread_mutex_unlock(&j->lock);

out:
  free(buf);
  free(dev);
  free(entries);
}

static int
source_less_mode(int mode) {
  return mode == FJ_MODE_RESET || mode == FJ_MODE_RESTORE;
}

const char *
flash_confirm_verb(int mode) {
  if(mode == FJ_MODE_RESET) {
    return "RESET";
  }
  return mode == FJ_MODE_RESTORE ? "FORMAT" : "ERASE";
}

/* ------------------------------------------------------------------ */
/* thread + control                                                    */
/* ------------------------------------------------------------------ */

static void *
worker(void *arg) {
  flash_job_t  *j = arg;
  int           srcfd = -1, devfd = -1, ownedfd = -1, ownedsrcfd = -1;
  int           stagefd = -1;
  char          warn[256];
  struct stat   st;
  sha256_ctx_t  sc;
  unsigned char digest[32];
  unsigned char *hbuf = malloc(1024 * 1024);
  dev_t         exp_src_dev = 0;
  ino_t         exp_src_ino = 0;
  mode_t        exp_src_mode = 0;
  uint64_t      exp_src_size = 0;
  int           exp_src_valid = 0;
  int           is_reset = 0;
  flash_binding_t binding;
  int             binding_valid = 0;
  int             source_on_target_checked = 0;

  memset(&binding, 0, sizeof(binding));

  /* Take ownership of the descriptors opened read-only at acceptance
   * in flash_start_bound (target inspect fd and pinned source fd).
   * Until the stages below hand them on, they stay in
   * ownedfd/ownedsrcfd and the out: cleanup closes them plainly on
   * any early failure (staging error/cancel) - the target inspect fd
   * is O_RDONLY and the target is never opened for writing, unmounted
   * or written through here. */
  pthread_mutex_lock(&j->lock);
  j->started = now_ms();
  ownedfd    = j->device_fd;
  j->device_fd = -1;
  ownedsrcfd = j->source_fd;
  j->source_fd = -1;
  exp_src_dev = j->source_dev;
  exp_src_ino = j->source_ino;
  exp_src_mode = j->source_mode;
  exp_src_size = j->source_size;
  exp_src_valid = j->source_id_valid;
  binding         = j->binding;
  binding_valid   = j->binding_valid;
  j->source_staged = 0;
  is_reset = source_less_mode(j->mode);
  pthread_mutex_unlock(&j->lock);

  log_msg("job started: %s -> %s", j->source, j->device);

  if(!hbuf) {
    set_error(j, "out of memory");
    goto out;
  }

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled", "Cancelled before start");
    goto out;
  }

  /* Reset mode has no source at all: no pinned source descriptor, no
   * hashing and no reference SHA-256.  Every target-side check below
   * (whole-disk, protected mounts, descriptor pin/recheck, sector
   * geometry, cancellation) is shared with the other modes unchanged.
   * The source stages are skipped wholesale for reset. */
  if(!is_reset) {
  /* The source is read through the descriptor pinned at acceptance,
   * never re-opened by pathname: validate it against the snapshot
   * taken then (identity and size from fstat on this fd) before use. */
  if(ownedsrcfd < 0 || !exp_src_valid) {
    set_error(j, "internal error: confirmed source descriptor is "
                 "missing - refusing to write");
    goto out;
  }
  srcfd      = ownedsrcfd;
  ownedsrcfd = -1;

  if(fstat(srcfd, &st) != 0 || !S_ISREG(st.st_mode) ||
     st.st_dev != exp_src_dev || st.st_ino != exp_src_ino ||
     (st.st_mode & S_IFMT) != (exp_src_mode & S_IFMT)) {
    set_error(j, "source changed since the request was accepted - "
                 "refusing to write");
    goto out;
  }
  if((uint64_t)st.st_size != exp_src_size) {
    set_error(j, "source size changed since the request was accepted "
                 "- refusing to write");
    goto out;
  }
  if(binding_valid) {
    flash_source_snapshot_t now_snap;

    snapshot_from_stat(&st, &now_snap);
    if(!source_snapshot_equal(&now_snap, &binding.source_id)) {
      set_error(j, "source changed since preview (request was accepted) "
                   "- refusing to write");
      goto out;
    }
  }

  pthread_mutex_lock(&j->lock);
  j->source_size = (uint64_t)st.st_size;
  pthread_mutex_unlock(&j->lock);

  if(!j->source_size) {
    set_error(j, "source file is empty");
    goto out;
  }

  if(!j->dry_run) {
    /* ---- P1: stage a private verified copy before any writable
     * open/unmount of the target.  Dry runs keep the original
     * descriptor + hash loop below (nothing is written anyway). ---- */
    char stage_err[256];
    char stage_sha[65];
    char stage_staged_sha[65] = "";
    uint64_t staged_size = 0;
    uint64_t xz_note = 0;

    if(check_source_not_on_disk(srcfd, j->disk, j, NULL, 0) != 0) {
      goto out;
    }
    source_on_target_checked = 1;

    /* Note: the image-fit check stays in the target-revalidation
     * block below (after pathname + source-on-target checks, exactly
     * as before staging existed): a fit refusal here would mask the
     * more specific race diagnoses, and staging an oversize source is
     * merely wasted work, never a write. */
    {
      const flash_source_snapshot_t *exp_snap =
          binding_valid ? &binding.source_id : NULL;
      int src_rc = stage_source_copy(j, srcfd, exp_snap, j->disk, &stagefd,
                                     stage_sha, stage_staged_sha, stage_err,
                                     sizeof(stage_err),
                                     binding_valid ? binding.target.size : 0,
                                     &staged_size);

      if(src_rc == 1) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled while staging the source - target untouched");
        goto out;
      }
      if(src_rc != 0) {
        set_error(j, "%s", stage_err[0] ? stage_err : "staging failed");
        goto out;
      }
    }

    pthread_mutex_lock(&j->lock);
    snprintf(j->sha_src, sizeof(j->sha_src), "%s", stage_sha);
    snprintf(j->sha_staged, sizeof(j->sha_staged), "%s", stage_staged_sha);
    j->sha_checked = 0;
    j->source_staged = 1;
    if(staged_size && staged_size != j->source_size) {
      /* .xz sources stage decompressed: fit checks and the write
       * length must use the decoded size, not the compressed file.
       * (note_add locks j->lock itself: defer the note below.) */
      j->source_size = staged_size;
      xz_note = staged_size;
    }
    /* Staging progress was ticked against its own total; the write
     * workers set their own totals, so restart progress from zero. */
    j->done = 0;
    j->total = 0;
    j->speed = 0;
    j->eta = 0;
    pthread_mutex_unlock(&j->lock);

    if(xz_note) {
      note_add(j, "xz source decompressed while staging -> %llu bytes",
               (unsigned long long)xz_note);
    }
    note_add(j, "source SHA-256: %s", stage_sha);
    note_add(j, "private staging copy verified (fsynced, staged bytes "
                "re-hashed): writing from the staged copy");

    if(j->sha_expected[0]) {
      if(strlen(j->sha_expected) != 64 ||
         strncasecmp(j->sha_expected, stage_sha, 64)) {
        set_error(j,
                  "SHA-256 mismatch: expected %.64s, source is %.64s - "
                  "refusing to write",
                  j->sha_expected, stage_sha);
        goto out;
      }
      pthread_mutex_lock(&j->lock);
      j->sha_checked = 1;
      pthread_mutex_unlock(&j->lock);
      note_add(j, "reference checksum matched");
    } else {
      note_add(j, "no reference checksum provided: image authenticity "
                  "not verified, contents written as-is");
    }

    /* Re-check the ORIGINAL pinned descriptor's disk identity after
     * staging: a mount flip during the copy must still refuse before
     * any unmount/wipe, even though the write now streams from the
     * staged copy. */
    if(check_source_not_on_disk(srcfd, j->disk, j, NULL, 0) != 0) {
      goto out;
    }

    /* The staged copy itself must positively not live on the target
     * disk (it would be destroyed by the unmount/wipe it is about to
     * feed): fd-based, fail closed.  Still before any writable open. */
    {
      char sdisk[16];
      int  src_rc = platform_disk_for_fd(stagefd, sdisk, sizeof(sdisk));

      if(src_rc == -2 || (src_rc == 0 && !strcmp(sdisk, j->disk))) {
        set_error(j, "refusing: staging area is on the target drive "
                     "(or its location cannot be verified) - target "
                     "untouched");
        goto out;
      }
    }

    /* PC recovery only: format-validate the STAGED bytes before the
     * target is opened for writing or unmounted.  Generic custom
     * flash (pc_recovery==0) is unrestricted. */
    if(validate_pc_recovery_or_refuse(j, stagefd, j->source_size,
                                      binding.pc_recovery) != 0) {
      goto out;
    }

    close(srcfd);
    srcfd = -1;
  } else {
  /* ---- integrity (dry run): hash the source before touching the
   * target.  Nothing is staged and nothing is written. ---- */
  set_state(j, FJ_PREPARING, "Verifying image hash",
            "Computing SHA-256 of the source");
  {
    uint64_t left = j->source_size;
    sha256_init(&sc);
    while(left) {
      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled while hashing the source - target untouched");
        goto out;
      }
      size_t want = left > 1024 * 1024 ? 1024 * 1024 : (size_t)left;
      ssize_t n;
      size_t  got = 0;
      while(got < want) {
        n = read(srcfd, hbuf + got, want - got);
        if(n < 0 && errno == EINTR) {
          continue;
        }
        if(n <= 0) {
          set_error(j, "short read while hashing source");
          goto out;
        }
        got += (size_t)n;
      }
      sha256_update(&sc, hbuf, want);
      left -= want;
    }
    sha256_final(&sc, digest);
    pthread_mutex_lock(&j->lock);
    sha256_hex(digest, j->sha_src);
    j->sha_checked = 0;
    pthread_mutex_unlock(&j->lock);

    note_add(j, "source SHA-256: %s", j->sha_src);
  }

  if(j->sha_expected[0]) {
    if(strlen(j->sha_expected) != 64 ||
       strncasecmp(j->sha_expected, j->sha_src, 64)) {
      set_error(j,
                "SHA-256 mismatch: expected %.64s, source is %.64s - "
                "refusing to write",
                j->sha_expected, j->sha_src);
      goto out;
    }
    pthread_mutex_lock(&j->lock);
    j->sha_checked = 1;
    pthread_mutex_unlock(&j->lock);
    note_add(j, "reference checksum matched");
  } else {
    note_add(j, "no reference checksum provided: image authenticity "
                "not verified, contents written as-is");
  }

  /* PC recovery only (dry run): format-validate the PINNED source
   * before dispatch - a dry run must fail here rather than report OK
   * for a compressed/unrecognized input.  Generic flash unrestricted. */
  if(validate_pc_recovery_or_refuse(j, srcfd, j->source_size,
                                    binding.pc_recovery) != 0) {
    goto out;
  }
  } /* else (dry run): hashing, reference SHA-256, format validation */
  } /* if(!is_reset): source pin validation, staging/dry hashing */

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled", "Cancelled before start");
    goto out;
  }

  /* ---- revalidate the held read-only target inspect descriptor ----
   * ownedfd was opened O_RDONLY at bound submission and compared with
   * the preview binding there; it was held while the source was staged
   * (or dry-hashed).  Its geometry/identity must still match the
   * binding, and the pathname must still name that same node (a
   * same-size replacement during staging fails here, which a size
   * check alone cannot catch).  The target is promoted to a single
   * O_RDWR open below - after staging and the protected-mount
   * precheck - and that writable descriptor is compared again before
   * any unmount or write. */
  {
    platform_media_info_t expected;
    platform_media_info_t pinned;
    int                   expected_valid;
    int                   rc;

    pthread_mutex_lock(&j->lock);
    expected       = binding_valid ? binding.target : j->device_info;
    expected_valid = binding_valid ? 1 : j->device_info_valid;
    pthread_mutex_unlock(&j->lock);

    if(ownedfd < 0) {
      set_error(j, "internal error: confirmed target descriptor is "
                   "missing - refusing to write");
      goto out;
    }

    rc = platform_media_info_fd(ownedfd, &pinned);
    if(rc != 0) {
      set_error(j, "cannot confirm geometry of the held target "
                   "descriptor for %s (errno %d)", j->device, -rc);
      goto out;
    }

    if(expected_valid &&
       !platform_media_identity_equal(&pinned, &expected)) {
      set_error(j, "target device node changed since the job was queued "
                   "(replaced or a different device) - refusing to write");
      goto out;
    }
    if(expected_valid &&
       (pinned.size != expected.size || pinned.sector != expected.sector)) {
      set_error(j, "target size or sector size changed since the job was "
                   "queued - refusing to write");
      goto out;
    }
    if(!pinned.size) {
      set_error(j, "%s reports zero size", j->device);
      goto out;
    }
    if(pinned.sector == 0) {
      set_error(j, "%s reports an unknown logical sector size - "
                   "refusing to write", j->device);
      goto out;
    }
    if(pinned.sector != 512) {
      set_error(j, "%s reports %u-byte logical sectors; only 512-byte "
                   "sectors are supported", j->device, pinned.sector);
      goto out;
    }
    /* Reset rebuilds a GPT sector by sector, so its range must be a
     * whole number of sectors and large enough for the layout: both
     * are checked here, before any unmount or write (flash_start
     * already rejected them synchronously; this is the recheck on
     * the pinned descriptor). */
    if(is_reset && (pinned.size % 512)) {
      set_error(j, "%s reports %llu bytes, not a multiple of 512-byte "
                   "sectors - refusing to write",
                j->device, (unsigned long long)pinned.size);
      goto out;
    }
    if(is_reset && pinned.size / 512 < RESET_GPT_MIN_SECTORS) {
      set_error(j, "%s is too small for an empty GPT: %llu bytes, "
                   "needs at least %u sectors (%llu bytes) - "
                   "refusing to write",
                j->device, (unsigned long long)pinned.size,
                RESET_GPT_MIN_SECTORS,
                (unsigned long long)RESET_GPT_MIN_SECTORS * 512);
      goto out;
    }

    pthread_mutex_lock(&j->lock);
    j->device_size       = pinned.size;
    j->device_sector     = pinned.sector;
    j->device_info       = pinned;
    j->device_info_valid = 1;
    j->device_id         = pinned.device;
    j->device_id_valid   = 1;
    pthread_mutex_unlock(&j->lock);

    /* Pathname identity before anything else is decided from this
     * geometry (fit, unmount, write): a node replaced during hashing
     * must be reported as such, not masked by a later check. */
    if(!target_path_matches(j->device, &pinned)) {
      set_error(j, "target pathname no longer points to the confirmed "
                   "device node (replaced since confirmation) - "
                   "refusing to write");
      goto out;
    }

    /* Before any unmount/wipe: the pinned source descriptor must not
     * live on the target disk (fd-based mount identity, fail closed
     * if uncertain).  Replacing the source pathname since acceptance
     * cannot affect this check - it describes the held descriptor -
     * and a mount-identity change during staging is still caught
     * here, before the erase that would destroy the source.  The
     * staged (non-dry) path already re-checked the original fd after
     * staging; dry runs check here, after their hash pass.  Reset has
     * no source descriptor to check. */
    if(!is_reset && !source_on_target_checked &&
       check_source_not_on_disk(srcfd, j->disk, j, NULL, 0) != 0) {
      goto out;
    }

    if(j->mode == FJ_MODE_IMAGE && j->source_size > j->device_size) {
      char a[32], b[32];
      fmt_bytes(j->source_size, a, sizeof(a));
      fmt_bytes(j->device_size, b, sizeof(b));
      set_error(j, "image (%s) does not fit on drive (%s)", a, b);
      goto out;
    }

    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled before writing - target untouched");
      goto out;
    }

    if(j->dry_run) {
      set_state(j, FJ_PREPARING, "Preparing",
                "Dry run: target is not opened for writing");
      /* Reset keeps its O_RDONLY inspect descriptor for the read-only
       * dry scan in reset_worker; the other modes close theirs here
       * because their dry-run paths do not read the target.  Either
       * way a dry run performs no unmount (this branch), no writable
       * open and no write. */
      if(is_reset) {
        devfd   = ownedfd;
        ownedfd = -1;
      } else {
        close(ownedfd);
        ownedfd = -1;
      }
    } else {
      platform_media_info_t now;
      platform_media_info_t winfo;
      int                   sm;

      /* Protected-mount precheck from a read-only enumeration, before
       * the target is opened for writing: any mount of this disk
       * outside the allowed USB mountpoints rejects the whole job
       * here (unmount_target re-checks again under its own fresh
       * snapshots, so a mount appearing in between is still caught
       * before anything is unmounted). */
      {
        mount_info_t *mounts;
        int           n;

        mounts = platform_read_mounts(&n, NULL, 0);
        if(!mounts) {
          set_error(j, "could not unmount %s: cannot enumerate mounts",
                    j->disk);
          goto out;
        }
        if(snapshot_has_protected_mount(mounts, n, j->disk, warn,
                                         sizeof(warn))) {
          free(mounts);
          set_error(j, "could not unmount %s: %s", j->disk, warn);
          goto out;
        }
        free(mounts);
      }

      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled before writing - target untouched");
        goto out;
      }

      /* Promote with BOTH descriptors open: open O_RDWR while the
       * read-only inspect fd (ownedfd, held since bound submission)
       * stays open, re-check that held descriptor (fstat/ioctl
       * geometry) while both are open, then compare writable vs held
       * vs binding and the pathname.  Only after every match is the
       * old inspect fd closed - no close/open reuse window.  (The API
       * likewise holds its own preview O_RDONLY fd through approval.) */
      rc = platform_open_media(j->device, 1, &devfd, &winfo);
      if((rc == -EBUSY || rc == -EPERM) && still_mounted(j->disk) == 0) {
        /* Not mounted, yet the device reports busy/denied: some
         * bridges need a moment after (auto-)unmount before they
         * grant a writable handle.  One delayed retry; identity
         * and geometry are re-validated identically below. */
        sleep_ms(250);
        rc = platform_open_media(j->device, 1, &devfd, &winfo);
      }
      if((rc == -EBUSY || rc == -EPERM) && still_mounted(j->disk) != 0) {
        /* Some USB drivers refuse a writable raw handle while the
         * normal data volume is mounted. The confirmed job may unmount
         * it using the same protected-mount checks, then retry once. */
        if(!target_path_matches(j->device, &pinned) ||
           platform_media_info_fd(ownedfd, &now) != 0 ||
           !platform_media_identity_equal(&now, &pinned) ||
           now.size != pinned.size || now.sector != pinned.sector) {
          set_error(j, "The busy USB changed before it could be unmounted");
          goto out;
        }
        if(unmount_target(j->disk, warn, sizeof(warn)) != 0 ||
           still_mounted(j->disk) != 0) {
          set_error(j, "could not safely unmount busy USB %s%s%s",
                    j->disk, warn[0] ? ": " : "", warn);
          goto out;
        }
        if(check_cancel(j)) {
          set_state(j, FJ_CANCELLED, "Cancelled",
                    "Cancelled before writing - target untouched");
          goto out;
        }
        rc = platform_open_media(j->device, 1, &devfd, &winfo);
      }
      if(rc != 0) {
        devfd = -1;
        const char *why = drive_diag_label(drive_diag_from_errno(-rc));
        const char *cause = "";
        if(-rc == EROFS) {
          cause = ". The disk, or the console's disk driver, reports it as "
                  "write-protected, and writes cannot be forced past that";
        } else if(-rc == EACCES || -rc == EPERM) {
          cause = ". The console refused write access to the raw device";
        }
        set_error(j, "cannot open target %s for writing (%s, errno %d)%s - "
                     "target untouched",
                  j->device, why, -rc, cause);
        goto out;
      }
      {
        platform_media_info_t held_now;

        if(platform_media_info_fd(ownedfd, &held_now) != 0 ||
           !platform_media_identity_equal(&held_now, &pinned) ||
           held_now.size != pinned.size || held_now.sector != pinned.sector) {
          set_error(j, "held target descriptor changed since preview "
                       "(replaced or a different device) - refusing to "
                       "write");
          goto out;
        }
      }
      if(!platform_media_identity_equal(&winfo, &pinned) ||
         winfo.size != pinned.size || winfo.sector != pinned.sector) {
        set_error(j, "target device node changed since preview "
                     "(replaced or a different device) - refusing to "
                     "write");
        goto out;
      }
      if(!target_path_matches(j->device, &winfo)) {
        set_error(j, "target pathname no longer points to the confirmed "
                     "device node (replaced since confirmation) - "
                     "refusing to write");
        goto out;
      }
      close(ownedfd);
      ownedfd = -1;

      if(unmount_target(j->disk, warn, sizeof(warn)) != 0) {
        set_error(j, "could not unmount %s: %s", j->disk, warn);
        goto out;
      }

      sm = still_mounted(j->disk);
      if(sm < 0) {
        set_error(j, "could not verify %s is unmounted - refusing to "
                     "write", j->disk);
        goto out;
      }
      if(sm > 0) {
        set_error(j, "could not unmount %s: still mounted", j->disk);
        goto out;
      }

      /* Unmounting must not have changed (or swapped) the pinned
       * device: revalidate geometry/identity on the descriptor and
       * confirm the path still names that same node. */
      rc = platform_media_info_fd(devfd, &now);
      if(rc != 0 || !platform_media_identity_equal(&now, &pinned) ||
         now.size != pinned.size || now.sector != pinned.sector) {
        set_error(j, "target changed identity or geometry while "
                     "unmounting - refusing to write");
        goto out;
      }
      if(!target_path_matches(j->device, &pinned)) {
        set_error(j, "target device node was replaced while unmounting "
                     "- refusing to write");
        goto out;
      }

      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled before writing - target untouched");
        goto out;
      }

      set_state(j, FJ_PREPARING, "Preparing", "Target unmounted");
    }
  }

  /* ---- seed for the erase / verify stream ---- */
  j->fill_seed = now_ms() ^ ((uint64_t)getpid() << 32) ^
                 ((uint64_t)(uintptr_t)j << 16) ^ 0x9E3779B97F4A7C15ull;
  if(!j->fill_seed) {
    j->fill_seed = 0x2545F4914F6CDD1Dull;
  }
  if(j->sanitize && !j->dry_run) {
    note_add(j,
             "sanitize mode: leftover space after the image is "
             "random-filled and verified byte-for-byte");
  }

  /* ---- decide what gets erased ---- */
  if(j->mode == FJ_MODE_RESTORE) {
    restore_worker(j, devfd);
  } else if(is_reset) {
    /* fill_start/fill_end and the progress total are set by
     * reset_worker itself; the erase options above do not apply to a
     * reset, which always zeroes the whole device. */
    reset_worker(j, devfd);
  } else if(j->mode == FJ_MODE_IMAGE) {
    if(j->overwrite_all) {
      j->fill_start = 0;
      j->fill_end   = j->device_size;
    } else if(j->fill_random) {
      /* Start at the image end (rounded down to a sector) so no stale
       * bytes survive between the image and the first full sector. */
      j->fill_start = align_down(j->source_size, j->device_sector);
      j->fill_end   = j->device_size;
    } else if(j->patches.reserve_used) {
      /* Reserve-only: scramble just the reserved partition so its
       * previous contents cannot be read back or mistaken for data.
       * (The GPT backup header lives beyond the reserved range.) */
      j->fill_start = j->patches.reserve_start;
      j->fill_end   = j->patches.reserve_start + j->patches.reserve_bytes;
      note_add(j, "reserved partition is random-filled (scrambled)");
    } else {
      j->fill_start = j->fill_end = 0;
      note_add(j, "random fill disabled: unused space is left untouched");
    }
    /* Non-dry writes stream from the staged private copy; dry runs
     * read the pinned original (they write nothing). */
    image_worker(j, j->dry_run ? srcfd : stagefd, devfd);
  } else {
    if(j->overwrite_all || j->fill_random) {
      /* overwrite_all forces a full wipe even when fill_random is
       * off: without it, slack clusters and the hidden remainder
       * would keep whatever the stick previously held. */
      j->fill_start = 0;
      j->fill_end   = j->device_size;
      if(j->overwrite_all && !j->fill_random) {
        note_add(j, "overwrite-all forces a full random wipe of the "
                    "drive regardless of the fill setting");
      }
    } else {
      j->fill_start = j->fill_end = 0;
      note_add(j, "random fill disabled: unused clusters may retain "
                  "old data");
    }
    pup_worker(j, j->dry_run ? srcfd : stagefd, devfd);
  }

out:
  if(devfd >= 0) {
    /* Dry-run descriptors are O_RDONLY (never written): no flush. */
    if(!j->dry_run && fsync(devfd) != 0 && j->state != FJ_ERROR) {
      set_error(j, "final flush failed (errno %d)", errno);
    }
    close(devfd);
  }
  if(ownedfd >= 0) {
    /* Authoritative descriptor that never reached the pin stage
     * (early hash error/cancel): close it without touching the
     * device. */
    close(ownedfd);
  }
  if(ownedsrcfd >= 0) {
    /* Pinned source descriptor that never became srcfd (early
     * failure before source validation): close it plainly. */
    close(ownedsrcfd);
  }
  if(srcfd >= 0) {
    close(srcfd);
  }
  if(stagefd >= 0) {
    /* Private staged copy (pathname unlinked at creation). */
    close(stagefd);
  }
  free(hbuf);

  pthread_mutex_lock(&j->lock);
  j->finished = now_ms();
  j->thread_running = 0;
  pthread_mutex_unlock(&j->lock);

  log_msg("job finished: state=%d", j->state);
  return NULL;
}

void
flash_job_init(flash_job_t *j) {
  memset(j, 0, sizeof(*j));
  pthread_mutex_init(&j->lock, NULL);
  j->state = FJ_IDLE;
}

void
flash_job_free(flash_job_t *j) {
  image_patchset_free(&j->patches);
  pthread_mutex_destroy(&j->lock);
}

static int
flash_job_busy(flash_job_t *j) {
  int busy;

  pthread_mutex_lock(&j->lock);
  busy = j->thread_running || j->state == FJ_PREPARING ||
         j->state == FJ_FILLING || j->state == FJ_WRITING ||
         j->state == FJ_PATCHING || j->state == FJ_VERIFYING;
  pthread_mutex_unlock(&j->lock);
  return busy;
}

/* Sector/geometry policy for a target snapshot taken from an actual
 * descriptor (preview inspect fd, bound re-open, or worker inspect
 * fd).  Messages match the established flash_start refusals. */
static int
check_target_geometry(const char *device, int mode,
                      const platform_media_info_t *info, char *err,
                      size_t errlen) {
  if(!info->size) {
    set_err(err, errlen, "target reports zero size");
    return -1;
  }
  if(info->sector == 0) {
    set_err(err, errlen, "%s reports an unknown logical sector size; "
                         "refusing to use it",
            device);
    return -1;
  }
  if(info->sector != 512) {
    set_err(err, errlen, "%s reports %u-byte logical sectors; only "
                         "512-byte sectors are supported",
            device, info->sector);
    return -1;
  }
  if(source_less_mode(mode) && info->size % 512) {
    set_err(err, errlen, "%s reports %llu bytes, not a multiple of "
                         "512-byte sectors; refusing to reset it",
            device, (unsigned long long)info->size);
    return -1;
  }
  if(mode == FJ_MODE_RESTORE) {
    fat32_t layout;
    return fat32_compute_empty_layout(info->size / 512, "USB", &layout,
                                      err, errlen);
  }
  if(mode == FJ_MODE_RESET && info->size / 512 < RESET_GPT_MIN_SECTORS) {
    set_err(err, errlen, "%s is too small for an empty GPT: "
                         "%llu bytes, needs at least %u sectors "
                         "(%llu bytes); refusing to reset it",
            device, (unsigned long long)info->size, RESET_GPT_MIN_SECTORS,
            (unsigned long long)RESET_GPT_MIN_SECTORS * 512);
    return -1;
  }
  return 0;
}

int
flash_preview_capture(int mode, const char *source, const char *device,
                      int verify, int dry_run, int fill_random,
                      int reserve_hidden, int overwrite_all, int uuid_mode,
                      const char *custom_hex, const char *expected_sha,
                      uint64_t reserve_mb, int remove_fat,
                      const char *grub_params, int grub_default,
                      int grub_timeout, const char *grub_entry_params,
                      flash_binding_t *out, char *err, size_t errlen) {
  char                    rp[PATH_MAX] = "";
  char                    disk[16], canon[64];
  char                    norm_sha[65];
  unsigned char           guid[16];
  flash_source_snapshot_t snap;
  platform_media_info_t   probe;
  int                     source_fd = -1, target_fd = -1;
  const int               is_reset = source_less_mode(mode);
  char                    why[128];

  if(!out) {
    set_err(err, errlen, "internal error: missing preview output");
    return -1;
  }
  memset(out, 0, sizeof(*out));
  memset(&snap, 0, sizeof(snap));
  memset(&probe, 0, sizeof(probe));
  memset(guid, 0, sizeof(guid));

  if(mode != FJ_MODE_IMAGE && mode != FJ_MODE_PUP && !is_reset) {
    set_err(err, errlen, "unknown flash mode");
    return -1;
  }
  if(mode == FJ_MODE_RESTORE && dry_run) {
    set_err(err, errlen, "use Inspect only before restoring FAT32");
    return -1;
  }
  if(!device || !device[0]) {
    set_err(err, errlen, "target must be a whole USB disk (/dev/daN)");
    return -1;
  }
  if(!is_reset && (!source || !source[0])) {
    set_err(err, errlen, "source is not a readable file");
    return -1;
  }
  if(!is_reset && uuid_mode == IMAGE_UUID_CUSTOM &&
     image_guid_parse(custom_hex, guid) != 0) {
    set_err(err, errlen, "invalid custom GUID");
    return -1;
  }
  norm_sha[0] = '\0';
  if(!is_reset && normalize_expected_sha(expected_sha, norm_sha) != 0) {
    set_err(err, errlen, "sha256 must be 64 hex characters");
    return -1;
  }

  /* Read-only pins only: source O_RDONLY, target O_RDONLY. */
  if(!is_reset &&
     open_source_pinned(source, rp, &source_fd, &snap, err, errlen) != 0) {
    return -1;
  }
#if defined(__linux__)
  /* Linux can stamp successive writes with the same coarse clock tick.
   * Finish that tick before taking the snapshot we expose to the caller.
   * This is metadata binding, not a substitute for an expected SHA-256. */
  if(!is_reset) {
    struct timespec tick;
    for(int attempt = 0;; ++attempt) {
      if(clock_gettime(CLOCK_REALTIME_COARSE, &tick) != 0 || attempt >= 32) {
        close(source_fd);
        set_err(err, errlen, "cannot establish a stable source timestamp; "
                            "finish copying the file and preview again");
        return -1;
      }
      if(snap.ctime_sec != tick.tv_sec || snap.ctime_nsec != tick.tv_nsec) {
        break;
      }
      sleep_ms(1);
      struct stat st;
      if(fstat(source_fd, &st) != 0) {
        close(source_fd);
        set_err(err, errlen, "source stat failed during preview; retry");
        return -1;
      }
      flash_source_snapshot_t now;
      snapshot_from_stat(&st, &now);
      if(!source_snapshot_equal(&snap, &now)) {
        close(source_fd);
        set_err(err, errlen, "source changed during preview; retry after copying");
        return -1;
      }
    }
  }
#endif
  if(extract_disk(device, disk, sizeof(disk)) != 0) {
    close(source_fd);
    set_err(err, errlen, "target must be a whole USB disk (/dev/daN)");
    return -1;
  }
  if(platform_disk_path(disk, canon, sizeof(canon)) != 0 ||
     strcmp(canon, device)) {
    close(source_fd);
    set_err(err, errlen, "unknown target device");
    return -1;
  }
  if(!is_reset &&
     check_source_not_on_disk(source_fd, disk, NULL, err, errlen) != 0) {
    close(source_fd);
    return -1;
  }
  if(device_protected(disk, why, sizeof(why))) {
    close(source_fd);
    set_err(err, errlen, "%s", why);
    return -1;
  }
  if(open_target_inspect(device, &target_fd, &probe, err, errlen) != 0) {
    close(source_fd);
    return -1;
  }
  if(check_target_geometry(device, mode, &probe, err, errlen) != 0) {
    close(target_fd);
    close(source_fd);
    return -1;
  }

  out->valid     = 1;
  out->mode      = mode;
  out->pc_recovery = 0; /* API sets 1 after capture for PC recovery */
  snprintf(out->device, sizeof(out->device), "%s", device);
  snprintf(out->disk, sizeof(out->disk), "%s", disk);
  snprintf(out->source, sizeof(out->source), "%s", is_reset ? "" : rp);
  out->target    = probe;
  out->source_id = snap;
  out->verify          = !!verify;
  out->dry_run         = !!dry_run;
  out->fill_random     = !!fill_random;
  out->reserve_hidden  = !!reserve_hidden;
  out->overwrite_all   = !!overwrite_all;
  out->uuid_mode       = uuid_mode;
  out->reserve_mb      = reserve_mb;
  out->remove_fat      = !!remove_fat;
  snprintf(out->grub_params, sizeof(out->grub_params), "%s",
           grub_params ? grub_params : "");
  out->grub_default = grub_default;
  out->grub_timeout = grub_timeout;
  snprintf(out->grub_entry_params, sizeof(out->grub_entry_params), "%s",
           grub_entry_params ? grub_entry_params : "");
  memcpy(out->custom_guid, guid, 16);
  snprintf(out->expected_sha, sizeof(out->expected_sha), "%s", norm_sha);

  close(target_fd);
  close(source_fd);
  if(err && errlen) {
    err[0] = '\0';
  }
  return 0;
}

int
flash_start_bound(flash_job_t *j, const flash_binding_t *binding,
                  const char *confirm, char *err, size_t errlen) {
  flash_binding_t         b;
  char                    expect[64], canon[64], disk[16], rp[PATH_MAX];
  char                    norm_sha[65];
  flash_source_snapshot_t snap;
  platform_media_info_t   probe;
  int                     source_fd = -1, target_fd = -1;
  int                     is_reset;
  char                    why[128];

  if(err && errlen) {
    err[0] = '\0';
  }
  if(!j || !binding || !binding->valid) {
    set_err(err, errlen,
            "missing or invalid preview confirmation - refusing to write");
    return -1;
  }
  /* Work on a copy; the caller's pc_recovery (set by the API after
   * capture) is preserved, never recaptured away. */
  b            = *binding;
  b.pc_recovery = b.pc_recovery ? 1 : 0;

  if(flash_job_busy(j)) {
    set_err(err, errlen, "a job is already running");
    return -2;
  }

  is_reset = source_less_mode(b.mode);
  if(b.mode != FJ_MODE_IMAGE && b.mode != FJ_MODE_PUP && !is_reset) {
    set_err(err, errlen, "unknown flash mode");
    return -1;
  }
  if(is_reset) {
    b.pc_recovery = 0; /* reset has no source to validate */
    b.verify = 1;
  }
  if(b.mode == FJ_MODE_RESTORE && b.dry_run) {
    set_err(err, errlen, "use Inspect only before restoring FAT32");
    return -1;
  }
  if(extract_disk(b.device, disk, sizeof(disk)) != 0 ||
     strcmp(disk, b.disk)) {
    set_err(err, errlen, "invalid target in preview confirmation - "
                         "refusing to write");
    return -1;
  }

  if(confirm) {
    snprintf(expect, sizeof(expect), "%s %s",
             flash_confirm_verb(b.mode), b.disk);
    if(strcmp(confirm, expect)) {
      set_err(err, errlen, "confirmation mismatch: expected \"%s\"",
              expect);
      return -1;
    }
  }

  /* Re-open the source read-only and compare the ACTUAL descriptor
   * with the preview snapshot (path, identity, size, mode, times). */
  memset(&snap, 0, sizeof(snap));
  if(!is_reset) {
    if(open_source_pinned(b.source, rp, &source_fd, &snap, err,
                          errlen) != 0) {
      return -1;
    }
    if(strcmp(rp, b.source) ||
       !source_snapshot_equal(&snap, &b.source_id)) {
      close(source_fd);
      set_err(err, errlen,
              "source changed since preview - refusing to write");
      return -1;
    }
  }

  if(platform_disk_path(b.disk, canon, sizeof(canon)) != 0 ||
     strcmp(canon, b.device)) {
    close(source_fd);
    set_err(err, errlen, "unknown target device");
    return -1;
  }
  if(!is_reset &&
     check_source_not_on_disk(source_fd, b.disk, NULL, err, errlen) != 0) {
    close(source_fd);
    return -1;
  }
  if(device_protected(b.disk, why, sizeof(why))) {
    close(source_fd);
    set_err(err, errlen, "%s", why);
    return -1;
  }

  /* Re-open the target read-only and compare the ACTUAL descriptor
   * with the previewed identity/geometry.  This is the P0 rejection
   * point for a same-name/same-size replacement between preview and
   * approval: it fires before any job is queued, any writable open,
   * or any unmount, leaving both nodes byte-identical. */
  if(open_target_inspect(b.device, &target_fd, &probe, err, errlen) != 0) {
    close(source_fd);
    return -1;
  }
  if(check_target_geometry(b.device, b.mode, &probe, err, errlen) != 0) {
    close(target_fd);
    close(source_fd);
    return -1;
  }
  if(!platform_media_identity_equal(&probe, &b.target) ||
     probe.size != b.target.size || probe.sector != b.target.sector) {
    close(target_fd);
    close(source_fd);
    set_err(err, errlen,
            "target changed since preview (replaced or a different "
            "device) - refusing to write");
    return -1;
  }
  if(!target_path_matches(b.device, &probe)) {
    close(target_fd);
    close(source_fd);
    set_err(err, errlen,
            "target pathname no longer points to the confirmed device "
            "node (replaced since confirmation) - refusing to write");
    return -1;
  }

  norm_sha[0] = '\0';
  if(!is_reset && normalize_expected_sha(b.expected_sha, norm_sha) != 0) {
    close(target_fd);
    close(source_fd);
    set_err(err, errlen, "sha256 must be 64 hex characters");
    return -1;
  }
  snprintf(b.expected_sha, sizeof(b.expected_sha), "%s", norm_sha);

  image_patchset_free(&j->patches);

  pthread_mutex_lock(&j->lock);
  memset(j->notes, 0, sizeof(j->notes));
  j->nnotes = 0;
  j->analysis[0] = '\0';
  j->mode = b.mode;
  snprintf(j->source, sizeof(j->source), "%s", b.source);
  snprintf(j->device, sizeof(j->device), "%s", b.device);
  snprintf(j->disk, sizeof(j->disk), "%s", b.disk);
  j->verify          = b.verify;
  j->dry_run         = b.dry_run;
  j->fill_random     = b.fill_random;
  j->reserve_hidden  = b.reserve_hidden;
  j->overwrite_all   = b.overwrite_all;
  j->uuid_mode       = b.uuid_mode;
  j->reserve_mb      = b.reserve_mb;
  j->remove_fat      = b.remove_fat;
  snprintf(j->grub_params, sizeof(j->grub_params), "%s", b.grub_params);
  j->grub_default = b.grub_default;
  j->grub_timeout = b.grub_timeout;
  snprintf(j->grub_entry_params, sizeof(j->grub_entry_params), "%s",
           b.grub_entry_params);
  memcpy(j->custom_guid, b.custom_guid, 16);
  j->sha_src[0] = '\0';
  j->sha_staged[0] = '\0';
  j->sha_checked = 0;
  snprintf(j->sha_expected, sizeof(j->sha_expected), "%s",
           b.expected_sha);
  j->source_size = is_reset ? 0 : snap.size;
  j->source_fd = source_fd;
  j->source_dev = snap.dev;
  j->source_ino = snap.ino;
  j->source_mode = snap.mode;
  j->source_id_valid = is_reset ? 0 : 1;
  j->device_size = probe.size;
  j->device_sector = probe.sector;
  j->device_id = probe.device;
  j->device_id_valid = 1;
  j->device_info = probe;
  j->device_info_valid = 1;
  j->device_fd = target_fd;
  j->binding = b;
  j->binding_valid = 1;
  j->sanitize      = b.sanitize ? 1 : 0;
  j->salvaged      = 0;
  j->salvaged_bytes = 0;
  j->source_staged = 0;
  j->target_may_be_modified = 0;
  j->fill_seed = 0;
  j->fill_start = j->fill_end = 0;
  j->total = 0;
  j->done = 0;
  j->speed = 0;
  j->eta = 0;
  j->hash_src = j->hash_out = 0;
  j->error[0] = '\0';
  snprintf(j->message, sizeof(j->message), "Starting");
  snprintf(j->phase, sizeof(j->phase), "Preparing");
  j->state = FJ_PREPARING;
  j->id    = ++j->next_id;
  j->cancel = 0;

  j->thread_running = 1;
  if(pthread_create(&j->thread, NULL, worker, j) != 0) {
    j->thread_running = 0;
    j->state = FJ_IDLE;
    j->device_fd = -1;
    j->source_fd = -1;
    j->binding_valid = 0;
    close(target_fd);
    close(source_fd);
    pthread_mutex_unlock(&j->lock);
    set_err(err, errlen, "failed to start worker thread");
    return -1;
  }
  pthread_mutex_unlock(&j->lock);
  pthread_detach(j->thread);

  if(err && errlen) {
    err[0] = '\0';
  }
  return 0;
}

int
flash_start(flash_job_t *j, int mode, const char *source, const char *device,
            int verify, int dry_run, int fill_random, int reserve_hidden,
            int overwrite_all, int uuid_mode, const char *custom_hex,
            const char *expected_sha, const char *confirm, char *err,
            size_t errlen) {
  flash_binding_t b;
  char            expect[64];
  int             rc;

  if(!j) {
    set_err(err, errlen, "internal error: missing flash job");
    return -1;
  }
  if(flash_job_busy(j)) {
    set_err(err, errlen, "a job is already running");
    return -2;
  }

  /* Legacy path: capture the binding at submission time (no
   * preview-to-confirmation gap protection of its own - the server
   * token flow uses flash_preview_capture + flash_start_bound). */
  rc = flash_preview_capture(mode, source, device, verify, dry_run,
                             fill_random, reserve_hidden, overwrite_all,
                             uuid_mode, custom_hex, expected_sha, 0, 0, "",
                             -1, -1, "", &b, err, errlen);
  if(rc != 0) {
    return rc;
  }
  if(!confirm) {
    snprintf(expect, sizeof(expect), "%s %s",
             flash_confirm_verb(mode), b.disk);
    set_err(err, errlen, "confirmation mismatch: expected \"%s\"", expect);
    return -1;
  }
  if(err && errlen) {
    err[0] = '\0';
  }
  return flash_start_bound(j, &b, confirm, err, errlen);
}

void
flash_cancel(flash_job_t *j) {
  pthread_mutex_lock(&j->lock);
  if(j->state == FJ_PREPARING || j->state == FJ_FILLING ||
     j->state == FJ_WRITING || j->state == FJ_PATCHING ||
     j->state == FJ_VERIFYING) {
    j->cancel = 1;
  }
  pthread_mutex_unlock(&j->lock);
}

void
flash_snapshot(flash_job_t *j, flash_snapshot_t *s) {
  pthread_mutex_lock(&j->lock);
  memset(s, 0, sizeof(*s));

  s->state = j->state;
  s->mode  = j->mode;
  s->busy  = j->thread_running || j->state == FJ_PREPARING ||
            j->state == FJ_FILLING || j->state == FJ_WRITING ||
            j->state == FJ_PATCHING || j->state == FJ_VERIFYING;
  s->verify = j->verify;
  s->dry_run = j->dry_run;
  s->fill_random = j->fill_random;
  s->reserve_hidden = j->reserve_hidden;
  s->overwrite_all = j->overwrite_all;
  s->uuid_mode = j->uuid_mode;
  snprintf(s->source, sizeof(s->source), "%s", j->source);
  snprintf(s->device, sizeof(s->device), "%s", j->device);
  snprintf(s->disk, sizeof(s->disk), "%s", j->disk);
  snprintf(s->phase, sizeof(s->phase), "%s", j->phase);
  snprintf(s->message, sizeof(s->message), "%s", j->message);
  snprintf(s->error, sizeof(s->error), "%s", j->error);
  s->source_size = j->source_size;
  s->device_size = j->device_size;
  s->fill_start = j->fill_start;
  s->fill_end = j->fill_end;
  s->total = j->total;
  s->done = j->done;
  s->speed = j->speed;
  s->eta = j->eta;
  s->percent = j->total ? (100.0 * (double)j->done / (double)j->total) : 0.0;
  s->nnotes = j->nnotes;
  for(int i = 0; i < j->nnotes && i < IMAGE_MAX_NOTES; i++) {
    snprintf(s->notes[i], IMAGE_NOTE_LEN, "%s", j->notes[i]);
  }
  s->reserve_used = j->patches.reserve_used;
  s->reserve_bytes = j->patches.reserve_bytes;
  s->gpt_relocated = j->patches.gpt_grown;
  s->fs_patched = j->patches.fs_patched;
  s->hash_src = j->hash_src;
  s->hash_out = j->hash_out;
  snprintf(s->sha_src, sizeof(s->sha_src), "%s", j->sha_src);
  snprintf(s->sha_expected, sizeof(s->sha_expected), "%s", j->sha_expected);
  s->sha_checked = j->sha_checked;
  s->source_staged = j->source_staged;
  s->sanitize      = j->sanitize;
  s->salvaged      = j->salvaged;
  s->salvaged_bytes = j->salvaged_bytes;
  s->id            = j->id;
  s->pc_recovery   = j->binding_valid ? (j->binding.pc_recovery ? 1 : 0) : 0;
  s->target_may_be_modified = j->target_may_be_modified;
  snprintf(s->analysis, sizeof(s->analysis), "%s", j->analysis);
  pthread_mutex_unlock(&j->lock);
}

void
flash_wait(flash_job_t *j) {
  for(;;) {
    pthread_mutex_lock(&j->lock);
    int running = j->thread_running;
    pthread_mutex_unlock(&j->lock);
    if(!running) {
      return;
    }
    sleep_ms(50);
  }
}

const char *
flash_state_name(int state) {
  switch(state) {
  case FJ_PREPARING: return "preparing";
  case FJ_FILLING: return "filling";
  case FJ_WRITING: return "writing";
  case FJ_PATCHING: return "sealing";
  case FJ_VERIFYING: return "verifying";
  case FJ_DONE: return "done";
  case FJ_ERROR: return "error";
  case FJ_CANCELLED: return "cancelled";
  default: return "idle";
  }
}

const char *
flash_phase_name(int state) {
  return flash_state_name(state);
}
