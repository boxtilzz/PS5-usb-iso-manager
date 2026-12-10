/* PS5 Etcher - flash engine (image mode + recovery/PUP mode + reset mode)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include "flash.h"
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
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h> /* getrandom() for reset identifiers */
#endif

#define FILL_CHUNK (1024 * 1024)
#define IO_CHUNK   (1024 * 1024)

/* ------------------------------------------------------------------ */
/* low level io                                                        */
/* ------------------------------------------------------------------ */

static int
write_at_fd(int fd, uint64_t off, const void *buf, size_t len) {
  const unsigned char *p = buf;

  if(lseek(fd, (off_t)off, SEEK_SET) < 0) {
    return -1;
  }
  while(len) {
    ssize_t n = write(fd, p, len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int
read_at_fd(int fd, uint64_t off, void *buf, size_t len) {
  unsigned char *p = buf;

  if(lseek(fd, (off_t)off, SEEK_SET) < 0) {
    return -1;
  }
  while(len) {
    ssize_t n = read(fd, p, len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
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

/* ------------------------------------------------------------------ */
/* mount handling                                                      */
/* ------------------------------------------------------------------ */

/* Generous, but checked: if the complete mount list does not fit,
 * platform_list_mounts fails and we refuse to touch the target. */
#define FLASH_MOUNT_MAX 256

static mount_info_t *
list_mounts_checked(int *n_out) {
  mount_info_t *mounts = malloc(FLASH_MOUNT_MAX * sizeof(*mounts));
  int           n;

  if(!mounts) {
    *n_out = -1;
    return NULL;
  }
  n = platform_list_mounts(mounts, FLASH_MOUNT_MAX);
  if(n < 0) {
    free(mounts);
    *n_out = -1;
    return NULL;
  }
  *n_out = n;
  return mounts;
}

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

  for(int iter = 0; iter < FLASH_MOUNT_MAX; iter++) {
    mount_info_t *mounts;
    mount_info_t *again;
    char          cand_mp[512];
    char          cand_src[256];
    char          mdisk[16];
    int           n, n2, cand = -1;
    size_t        cand_len = 0;
    int           r;

    mounts = list_mounts_checked(&n);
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

    snprintf(cand_mp, sizeof(cand_mp), "%s", mounts[cand].mountpoint);
    snprintf(cand_src, sizeof(cand_src), "%s", mounts[cand].source);
    free(mounts);

    /* Revalidate all mounts immediately before unmounting this one:
     * the full second snapshot must also be policy-clean across every
     * mount for disk, not just re-confirm the candidate. */
    again = list_mounts_checked(&n2);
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
        if(strcmp(again[i].mountpoint, cand_mp)) {
          continue;
        }
        present = 1;
        if(strcmp(again[i].source, cand_src) ||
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
                 "mount at %.180s changed while unmounting %s", cand_mp,
                 disk);
        goto out;
      }
      if(!present) {
        continue; /* unmounted by someone else; re-evaluate afresh */
      }
    }

    r = platform_unmount(cand_mp);
    if(r != 0) {
      snprintf(warn, warnlen, "%.220s(errno %d)", cand_mp, r);
      goto out;
    }
  }

  snprintf(warn, warnlen, "mounts for %s kept appearing while unmounting",
           disk);

out:
  platform_sync();
  return rc;
}

static int
still_mounted(const char *disk) {
  mount_info_t *mounts;
  int           n;
  int           found = 0;

  mounts = list_mounts_checked(&n);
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
  platform_media_info_t now;
  struct stat           st;

  if(stat(path, &st) != 0) {
    return 0;
  }
  memset(&now, 0, sizeof(now));
  now.device = st.st_rdev;
  now.fsdev  = st.st_dev;
  now.inode  = st.st_ino;
  now.mode   = st.st_mode;
  return platform_media_identity_equal(&now, info);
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
    opts.fill_random    = j->fill_random;
    opts.reserve_hidden = j->reserve_hidden;
    opts.overwrite_all  = j->overwrite_all;
    memcpy(opts.guid, j->custom_guid, 16);
    pthread_mutex_unlock(&j->lock);

    char err[256] = "";
    if(image_build_patches(imgfd, size, j->device_size, j->device_sector,
                           &opts, &j->patches, err, sizeof(err)) != 0) {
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
             "Dry run OK: image readable, %d change(s) planned", j->nnotes);
    j->state = FJ_DONE;
    pthread_mutex_unlock(&j->lock);
    goto out;
  }

  /* ---- erase leftover space ---- */
  if(j->fill_end > j->fill_start) {
    set_state(j, FJ_FILLING, "Erasing leftover space",
              "Overwriting space outside the image with random data");
    int rc = random_fill(j, devfd, j->fill_start, j->fill_end, j->fill_seed);
    if(rc < 0) {
      goto out;
    }
    if(rc == 1) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during erase - drive state is undefined");
      goto out;
    }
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

    if(write_at_fd(devfd, off, buf, wlen) != 0) {
      set_error(j, "write failed at +%llu (errno %d)",
                (unsigned long long)off, errno);
      goto out;
    }

    tick(j, wlen);
  }

  sha256_final(&wsc, wdg);
  sha256_hex(wdg, whex);
  if(j->sha_src[0] && strcmp(whex, j->sha_src)) {
    set_error(j, "source file changed while it was being written - "
                 "refusing to trust the result");
    goto out;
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
    char hhex[65];
    sha256_hex(pup_digest, hhex);
    if(j->sha_src[0] && strcmp(hhex, j->sha_src)) {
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

/* Zero every byte of the reported device range - every addressable
 * sector, old MBR, old GPT headers/entries (primary and backup),
 * partition gaps and unallocated space alike - then rebuild a fresh,
 * valid, EMPTY GPT: protective MBR with its legacy disk signature
 * cleared to zero, matched primary/backup headers carrying a new
 * version-4 disk GUID (the disk UUID) and valid
 * CRCs, and all-zero partition entry arrays.  No partitions remain,
 * so no partition/file GUIDs survive anywhere.  Devices too small
 * for that layout are rejected before anything is written.
 * There is no source to hash or compare: fsync and a byte-for-byte
 * read-back of the whole device (protective MBR, both headers and
 * both entry arrays included) are mandatory here regardless of the
 * caller's verify flag.  A dry run never reaches the write paths: the
 * caller hands over the O_RDONLY pinned descriptor and this only reads
 * it to prove the range is readable (the caller skipped unmounting),
 * and its notes never claim a new GUID was written. */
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
    set_total(j, size);
    set_state(j, FJ_PREPARING, "Preparing reset",
              "Dry run: target is not opened for writing");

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

    for(uint64_t off = 0; off < size;) {
      if(check_cancel(j)) {
        set_state(j, FJ_CANCELLED, "Cancelled",
                  "Cancelled during dry run - target untouched");
        goto out;
      }
      size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
      if(read_at_fd(devfd, off, buf, chunk) != 0) {
        int e = errno;
        set_error(j, "dry run read failed at +%llu (errno %d)",
                  (unsigned long long)off, e);
        goto out;
      }
      off += chunk;
      tick(j, chunk);
    }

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
   * it is cleared to zero in the protective MBR.)  A read failure
   * here refuses the reset before any write. */
  if(read_at_fd(devfd, 512, buf, 512) != 0) {
    int e = errno;
    set_error(j, "reset read of old GPT header failed at +512 "
                 "(errno %d) - refusing to reset",
              e);
    goto out;
  }
  if(!memcmp(buf, "EFI PART", 8)) {
    memcpy(old_primary_guid, buf + 56, 16);
    have_old_primary_guid = 1;
  }

  if(read_at_fd(devfd, last_lba * 512, buf, 512) != 0) {
    int e = errno;
    set_error(j, "reset read of old backup GPT header failed at "
                 "+%llu (errno %d) - refusing to reset",
              (unsigned long long)(last_lba * 512), e);
    goto out;
  }
  if(!memcmp(buf, "EFI PART", 8)) {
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

  set_state(j, FJ_FILLING, "Resetting drive",
            "Zeroing every sector of the drive");
  memset(buf, 0, IO_CHUNK);
  for(uint64_t off = 0; off < size;) {
    if(check_cancel(j)) {
      set_state(j, FJ_CANCELLED, "Cancelled",
                "Cancelled during reset - drive state is undefined");
      goto out;
    }
    /* Chunks are IO_CHUNK/sector aligned; on a real block device the
     * reported size is a sector multiple, so every write is too. */
    size_t chunk = size - off > IO_CHUNK ? IO_CHUNK : (size_t)(size - off);
    if(write_at_fd(devfd, off, buf, chunk) != 0) {
      int e = errno;
      set_error(j, "reset zero write failed at +%llu (errno %d)",
                (unsigned long long)off, e);
      goto out;
    }
    off += chunk;
    tick(j, chunk);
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

/* ------------------------------------------------------------------ */
/* thread + control                                                    */
/* ------------------------------------------------------------------ */

static void *
worker(void *arg) {
  flash_job_t  *j = arg;
  int           srcfd = -1, devfd = -1, ownedfd = -1, ownedsrcfd = -1;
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

  /* Take ownership of the authoritative descriptors opened at
   * acceptance in flash_start (target and source).  Until the pin
   * stages below hand them to devfd/srcfd, they stay in
   * ownedfd/ownedsrcfd and the out: cleanup closes them plainly on
   * any early failure (hash error/cancel) - nothing was ever written
   * through the target one, or read from a re-opened source path. */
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
  is_reset = (j->mode == FJ_MODE_RESET);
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
  pthread_mutex_lock(&j->lock);
  j->source_size = (uint64_t)st.st_size;
  pthread_mutex_unlock(&j->lock);

  if(!j->source_size) {
    set_error(j, "source file is empty");
    goto out;
  }

  /* ---- integrity: hash the source before touching the target ---- */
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
  } /* if(!is_reset): source pin validation, hashing, reference SHA-256 */

  if(check_cancel(j)) {
    set_state(j, FJ_CANCELLED, "Cancelled", "Cancelled before start");
    goto out;
  }

  /* ---- revalidate the confirmed target descriptor ----
   * The descriptor was opened once, at confirmation in flash_start
   * (O_RDWR, or O_RDONLY for a dry run), and held in the job while
   * the source was hashed.  It now becomes devfd - the descriptor
   * written through unmount and the write; the target is never
   * re-opened by pathname.  Before any unmount or write, its
   * descriptor geometry/identity must still match the snapshot taken
   * at confirmation, and the pathname must still name that same node
   * (a same-size replacement during hashing fails here, which a size
   * check alone cannot catch). */
  {
    platform_media_info_t expected;
    platform_media_info_t pinned;
    int                   expected_valid;
    int                   rc;

    pthread_mutex_lock(&j->lock);
    expected       = j->device_info;
    expected_valid = j->device_info_valid;
    pthread_mutex_unlock(&j->lock);

    if(ownedfd < 0) {
      set_error(j, "internal error: confirmed target descriptor is "
                   "missing - refusing to write");
      goto out;
    }
    devfd   = ownedfd;
    ownedfd = -1;

    rc = platform_media_info_fd(devfd, &pinned);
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
     * and a mount-identity change during hashing is still caught
     * here, before the erase that would destroy the source. */
    {
      char src_disk[16];
      /* Reset has no source descriptor to check (srcfd stays -1). */
      int src_rc =
          is_reset ? -1 : platform_disk_for_fd(srcfd, src_disk, sizeof(src_disk));

      if(src_rc == -2 || (src_rc == 0 && !strcmp(src_disk, j->disk))) {
        set_error(j, "refusing: pinned source file lives on the target "
                     "drive (or its location cannot be verified) - "
                     "target untouched");
        goto out;
      }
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
      /* Reset keeps its O_RDONLY pinned descriptor for the read-only
       * dry scan in reset_worker; the other modes close theirs here
       * because their dry-run paths do not read the target.  Either
       * way a dry run performs no unmount (this branch) and no write. */
      if(!is_reset) {
        close(devfd);
        devfd = -1;
      }
    } else {
      platform_media_info_t now;
      int                   sm;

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

  /* ---- decide what gets erased ---- */
  if(is_reset) {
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
    } else {
      j->fill_start = j->fill_end = 0;
      note_add(j, "random fill disabled: unused space is left untouched");
    }
    image_worker(j, srcfd, devfd);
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
    pup_worker(j, srcfd, devfd);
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

int
flash_start(flash_job_t *j, int mode, const char *source, const char *device,
            int verify, int dry_run, int fill_random, int reserve_hidden,
            int overwrite_all, int uuid_mode, const char *custom_hex,
            const char *expected_sha, const char *confirm, char *err,
            size_t errlen) {
  char        rp[PATH_MAX], disk[16], canon[64], expect[64];
  struct stat st;

  pthread_mutex_lock(&j->lock);
  int busy = j->thread_running || j->state == FJ_PREPARING ||
             j->state == FJ_FILLING || j->state == FJ_WRITING ||
             j->state == FJ_PATCHING || j->state == FJ_VERIFYING;
  pthread_mutex_unlock(&j->lock);

  if(busy) {
    snprintf(err, errlen, "a job is already running");
    return -2;
  }

  /* Reset is a standalone mode with no source (callers pass an empty
   * source, or NULL): it skips the source pin/hash/SHA-256 stages in
   * both this function and the worker, but goes through exactly the
   * same whole-device, confirmation, protected-mount, descriptor-pin
   * and sector-geometry checks as the other modes. */
  const int is_reset = (mode == FJ_MODE_RESET);

  if(mode != FJ_MODE_IMAGE && mode != FJ_MODE_PUP && !is_reset) {
    snprintf(err, errlen, "unknown flash mode");
    return -1;
  }
  if(!device || !device[0]) {
    snprintf(err, errlen, "target must be a whole USB disk (/dev/daN)");
    return -1;
  }
  if(!is_reset && (!source || !source[0])) {
    snprintf(err, errlen, "source is not a readable file");
    return -1;
  }

  /* No worker is running, so no descriptor is held: normalize the
   * fields (flash_job_init memsets them to 0) before storing ours. */
  pthread_mutex_lock(&j->lock);
  j->device_fd = -1;
  j->source_fd = -1;
  pthread_mutex_unlock(&j->lock);

  /* Pin the source descriptor from the accepted request now: the
   * worker hashes and reads through this fd, and every source
   * identity/on-target validation below is made on it (fstat and
   * fd-based mount lookup), so replacing the pathname afterwards -
   * including with a file on the target disk - cannot change the
   * source being flashed from.  All failures close it. */
  int        source_fd = -1;
  uint64_t   snap_src_size = 0;
  dev_t      snap_src_dev = 0;
  ino_t      snap_src_ino = 0;
  mode_t     snap_src_mode = 0;

  if(!is_reset) {
  if(!realpath(source, rp)) {
    snprintf(err, errlen, "source is not a readable file");
    return -1;
  }
  source_fd = open(rp, O_RDONLY);
  if(source_fd < 0) {
    snprintf(err, errlen, "source is not a readable file");
    return -1;
  }
  if(fstat(source_fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    close(source_fd);
    snprintf(err, errlen, "source is not a regular file");
    return -1;
  }
  if(st.st_size == 0) {
    close(source_fd);
    snprintf(err, errlen, "source file is empty");
    return -1;
  }
  snap_src_size = (uint64_t)st.st_size;
  snap_src_dev  = st.st_dev;
  snap_src_ino  = st.st_ino;
  snap_src_mode = st.st_mode;
  } /* if(!is_reset): pin the source descriptor (reset has none) */
  if(extract_disk(device, disk, sizeof(disk)) != 0) {
    close(source_fd);
    snprintf(err, errlen, "target must be a whole USB disk (/dev/daN)");
    return -1;
  }
  if(platform_disk_path(disk, canon, sizeof(canon)) != 0 ||
     strcmp(canon, device)) {
    close(source_fd);
    snprintf(err, errlen, "unknown target device");
    return -1;
  }

  if(!is_reset) {
    /* FD-based on-target validation (fail closed if uncertain): the
     * pinned source descriptor's mount identity, not its pathname.
     * Checked before device_protected so a source that is itself on
     * the target is reported as such, not masked by target-state
     * errors. */
    char src_disk[16];
    int  src_rc = platform_disk_for_fd(source_fd, src_disk, sizeof(src_disk));

    if(src_rc == -2 || (src_rc == 0 && !strcmp(src_disk, disk))) {
      close(source_fd);
      snprintf(err, errlen, "refusing: source file lives on the target "
                             "drive (or its location cannot be verified)");
      return -1;
    }
  }

  char why[128];
  if(device_protected(disk, why, sizeof(why))) {
    close(source_fd);
    snprintf(err, errlen, "%s", why);
    return -1;
  }

  snprintf(expect, sizeof(expect), "%s %s", is_reset ? "RESET" : "ERASE",
           disk);
  if(!confirm || strcmp(confirm, expect)) {
    close(source_fd);
    snprintf(err, errlen, "confirmation mismatch: expected \"%s\"", expect);
    return -1;
  }

  /* Open the authoritative target descriptor at confirmation time -
   * O_RDWR for a real write, O_RDONLY for a dry run - and snapshot its
   * identity + geometry.  The descriptor stays open in the job while
   * the worker hashes the source and is the very descriptor written
   * through afterwards; there is no re-open by pathname.  The worker
   * re-checks this descriptor's geometry and that the pathname still
   * names the same node before unmounting or writing anything, and
   * refuses if either changed (same-size replacement included).
   * Every failure path from here to thread creation closes it. */
  platform_media_info_t probe;
  int                   target_fd = -1;
  {
    int rc = platform_open_media(device, !dry_run, &target_fd, &probe);
    if(rc != 0) {
      close(source_fd);
      snprintf(err, errlen, "cannot probe target device (errno %d)", -rc);
      return -1;
    }
    if(!probe.size) {
      close(target_fd);
      close(source_fd);
      snprintf(err, errlen, "target reports zero size");
      return -1;
    }
    if(probe.sector == 0) {
      close(target_fd);
      close(source_fd);
      snprintf(err, errlen, "%s reports an unknown logical sector size; "
               "refusing to use it", device);
      return -1;
    }
    if(probe.sector != 512) {
      close(target_fd);
      close(source_fd);
      snprintf(err, errlen, "%s reports %u-byte logical sectors; only "
               "512-byte sectors are supported", device, probe.sector);
      return -1;
    }
    if(is_reset && (probe.size % 512)) {
      close(target_fd);
      close(source_fd);
      snprintf(err, errlen, "%s reports %llu bytes, not a multiple of "
               "512-byte sectors; refusing to reset it",
               device, (unsigned long long)probe.size);
      return -1;
    }
    if(is_reset && probe.size / 512 < RESET_GPT_MIN_SECTORS) {
      close(target_fd);
      close(source_fd);
      snprintf(err, errlen, "%s is too small for an empty GPT: "
               "%llu bytes, needs at least %u sectors (%llu bytes); "
               "refusing to reset it",
               device, (unsigned long long)probe.size,
               RESET_GPT_MIN_SECTORS,
               (unsigned long long)RESET_GPT_MIN_SECTORS * 512);
      return -1;
    }
  }

  image_patchset_free(&j->patches);

  if(!is_reset && expected_sha && strlen(expected_sha) > 64) {
    close(target_fd);
    close(source_fd);
    snprintf(err, errlen, "sha256 must be at most 64 characters");
    return -1;
  }

  pthread_mutex_lock(&j->lock);
  memset(j->notes, 0, sizeof(j->notes));
  j->nnotes = 0;
  j->analysis[0] = '\0';
  j->mode = mode;
  snprintf(j->source, sizeof(j->source), "%s", is_reset ? "" : rp);
  snprintf(j->device, sizeof(j->device), "%s", device);
  snprintf(j->disk, sizeof(j->disk), "%s", disk);
  j->verify          = !!verify;
  j->dry_run         = !!dry_run;
  j->fill_random     = !!fill_random;
  j->reserve_hidden  = !!reserve_hidden;
  j->overwrite_all   = !!overwrite_all;
  j->uuid_mode       = uuid_mode;
  memset(j->custom_guid, 0, 16);
  j->sha_src[0] = '\0';
  j->sha_checked = 0;
  snprintf(j->sha_expected, sizeof(j->sha_expected), "%s",
           is_reset || !expected_sha ? "" : expected_sha);
  j->source_size = snap_src_size;
  j->source_fd = source_fd;
  j->source_dev = snap_src_dev;
  j->source_ino = snap_src_ino;
  j->source_mode = snap_src_mode;
  j->source_id_valid = is_reset ? 0 : 1;
  j->device_size = probe.size;
  j->device_sector = probe.sector;
  j->device_id = probe.device;
  j->device_id_valid = 1;
  j->device_info = probe;
  j->device_info_valid = 1;
  j->device_fd = target_fd;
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
  j->cancel = 0;

  if(!is_reset && uuid_mode == IMAGE_UUID_CUSTOM &&
     image_guid_parse(custom_hex, j->custom_guid) != 0) {
    j->state = FJ_IDLE;
    j->device_fd = -1;
    j->source_fd = -1;
    close(target_fd);
    close(source_fd);
    pthread_mutex_unlock(&j->lock);
    snprintf(err, errlen, "invalid custom GUID");
    return -1;
  }

  j->thread_running = 1;
  if(pthread_create(&j->thread, NULL, worker, j) != 0) {
    j->thread_running = 0;
    j->state = FJ_IDLE;
    j->device_fd = -1;
    j->source_fd = -1;
    close(target_fd);
    close(source_fd);
    pthread_mutex_unlock(&j->lock);
    snprintf(err, errlen, "failed to start worker thread");
    return -1;
  }
  pthread_mutex_unlock(&j->lock);
  pthread_detach(j->thread);

  err[0] = '\0';
  return 0;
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
