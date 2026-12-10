/* PS5 Etcher - host platform implementation for tests/demo
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "platform.h"
#include "log.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static const char *
dev_dir(void) {
  const char *dir = getenv("ETCHER_DEV_DIR");
  return dir && *dir ? dir : NULL;
}

/* Test seam (host build only): an alternate mounts file in
 * /proc/self/mounts format, so regressions can exercise mount
 * enumeration failures/truncation deterministically. */
static const char *
mounts_path(void) {
  const char *p = getenv("ETCHER_FAKE_MOUNTS");
  return p && *p ? p : "/proc/self/mounts";
}

int
platform_switch_root(char *msg, size_t msglen) {
  snprintf(msg, msglen, "host build: no root switch needed");
  return 0;
}

static void
unescape_mount(char *s) {
  char *w = s;

  for(char *r = s; *r; r++) {
    if(*r == '\\' && r[1] >= '0' && r[1] <= '7' &&
       r[2] >= '0' && r[2] <= '7' && r[3] >= '0' && r[3] <= '7') {
      *w++ = (char)(((r[1] - '0') << 6) | ((r[2] - '0') << 3) | (r[3] - '0'));
      r += 3;
    } else {
      *w++ = *r;
    }
  }
  *w = '\0';
}

int
platform_list_mounts(mount_info_t *out, int max) {
  FILE *f;
  char *line = NULL;
  size_t cap = 0;
  int   count = 0;

  if(!out || max <= 0) {
    return -1;
  }

  f = fopen(mounts_path(), "r");
  if(!f) {
    return -1;
  }

  while(getline(&line, &cap, f) >= 0) {
    char *save = NULL;
    char *src  = strtok_r(line, " ", &save);
    char *mp   = strtok_r(NULL, " ", &save);
    char *fs   = strtok_r(NULL, " ", &save);

    /* Fail closed on truncation: more entries than fit, or a field
     * that does not fit its buffer, must not look like a complete
     * list that happens to miss the mount the caller cares about. */
    if(!src || !mp || !fs || count >= max ||
       strlen(src) >= sizeof(out[0].source) ||
       strlen(mp) >= sizeof(out[0].mountpoint) ||
       strlen(fs) >= sizeof(out[0].fstype)) {
      count = -1;
      break;
    }

    snprintf(out[count].source, sizeof(out[count].source), "%s", src);
    snprintf(out[count].mountpoint, sizeof(out[count].mountpoint), "%s", mp);
    snprintf(out[count].fstype, sizeof(out[count].fstype), "%s", fs);
    unescape_mount(out[count].source);
    unescape_mount(out[count].mountpoint);
    count++;
  }

  if(ferror(f) || !feof(f)) {
    count = -1;
  }

  free(line);
  fclose(f);
  return count;
}

int
platform_list_disks(char names[][16], int max) {
  const char    *dirpath = dev_dir();
  DIR           *dir;
  struct dirent *dp;
  int            count = 0;

  if(!dirpath || !(dir = opendir(dirpath))) {
    return 0;
  }

  while((dp = readdir(dir)) != NULL && count < max) {
    char disk[16];

    if(extract_disk(dp->d_name, disk, sizeof(disk)) != 0) {
      continue;
    }

    int dup = 0;
    for(int i = 0; i < count; i++) {
      if(!strcmp(names[i], disk)) {
        dup = 1;
        break;
      }
    }
    if(!dup) {
      snprintf(names[count], 16, "%s", disk);
      count++;
    }
  }

  closedir(dir);
  return count;
}

int
platform_disk_path(const char *name, char *out, size_t outsz) {
  const char *dirpath = dev_dir();

  if(!dirpath) {
    return -1;
  }
  if(snprintf(out, outsz, "%s/%s", dirpath, name) >= (int)outsz) {
    return -1;
  }
  return 0;
}

int
platform_media_info_fd(int fd, platform_media_info_t *info) {
  struct stat st;

  if(fd < 0 || !info) {
    return -EINVAL;
  }
  if(fstat(fd, &st) != 0) {
    return -errno;
  }
  if(!S_ISREG(st.st_mode) || st.st_size <= 0) {
    return -EINVAL;
  }

  memset(info, 0, sizeof(*info));
  info->device = st.st_rdev;
  info->fsdev  = st.st_dev;
  info->inode  = st.st_ino;
  info->mode   = st.st_mode;
  info->size   = (uint64_t)st.st_size;
  /* Host devices are regular files emulating 512-byte-sector disks;
   * this is the test build's defined logical sector size. */
  info->sector = 512;
  return 0;
}

int
platform_open_media(const char *path, int writable, int *fd_out,
                    platform_media_info_t *info_out) {
  platform_media_info_t info;
  int                   fd;
  int                   rc;

  if(!path || !fd_out) {
    return -EINVAL;
  }

  fd = open(path, writable ? O_RDWR : O_RDONLY);
  if(fd < 0) {
    return -errno;
  }

  rc = platform_media_info_fd(fd, &info);
  if(rc != 0) {
    close(fd);
    return rc;
  }

  if(info_out) {
    *info_out = info;
  }
  *fd_out = fd;
  return 0;
}

int
platform_media_identity_equal(const platform_media_info_t *a,
                              const platform_media_info_t *b) {
  if(!a || !b) {
    return 0;
  }
  return a->device == b->device && a->fsdev == b->fsdev &&
         a->inode == b->inode &&
         (a->mode & S_IFMT) == (b->mode & S_IFMT);
}

int
platform_media_size(const char *path, uint64_t *size, unsigned *sector) {
  platform_media_info_t info;
  int                   fd;
  int                   rc;

  rc = platform_open_media(path, 0, &fd, &info);
  if(rc != 0) {
    return rc;
  }
  close(fd);

  if(size) {
    *size = info.size;
  }
  if(sector) {
    *sector = info.sector;
  }
  return 0;
}

int
platform_unmount(const char *mountpoint) {
  const char *fail;
  const char *logp;

  /* Test seam (host build only): record each unmount attempt, one
   * mountpoint per line, so regressions can prove that no unmount
   * was attempted (e.g. a protected mount appeared during hashing). */
  logp = getenv("ETCHER_UNMOUNT_LOG");
  if(logp && *logp) {
    FILE *f = fopen(logp, "a");
    if(f) {
      fprintf(f, "%s\n", mountpoint);
      fclose(f);
    }
  }

  /* Test seam (host build only): force an unmount failure errno. */
  fail = getenv("ETCHER_UNMOUNT_ERRNO");
  if(fail && *fail) {
    int e = atoi(fail);
    return e ? e : EIO;
  }
  return 0;
}

void
platform_sync(void) {
  sync();
}

void
platform_notify(const char *msg) {
  fprintf(stderr, "[notify] %s\n", msg);
}

void
platform_log(const char *msg) {
  fprintf(stderr, "[log] %s\n", msg);
}

int
platform_local_ip(char *out, size_t outsz) {
  snprintf(out, outsz, "127.0.0.1");
  return 0;
}

const char *
platform_name(void) {
  return "host";
}

uint32_t
platform_fw_version(void) {
  return 0;
}

int
platform_is_ps5(void) {
  return 0;
}

int
platform_disk_for_path(const char *path, char *disk, size_t outsz) {
  mount_info_t *mounts;
  int           n;
  int           rc;
  size_t        best_len = 0;
  char          best_src[256] = "";

  mounts = malloc(256 * sizeof(*mounts));
  if(!mounts) {
    return -2;
  }

  n = platform_list_mounts(mounts, 256);
  if(n < 0) {
    free(mounts);
    return -2;
  }

  for(int i = 0; i < n; i++) {
    size_t len = strlen(mounts[i].mountpoint);

    if(path_is_within(path, mounts[i].mountpoint) && len >= best_len) {
      best_len = len;
      snprintf(best_src, sizeof(best_src), "%s", mounts[i].source);
    }
  }
  free(mounts);

  if(!best_src[0]) {
    return -1;
  }

  rc = extract_disk(best_src, disk, outsz);
  return rc == 0 ? 0 : -1;
}

/* Real-mount fallback for platform_disk_for_fd: parse the host's own
 * /proc/self/mounts directly (never the ETCHER_FAKE_MOUNTS mock table)
 * and return the disk backing the given st_dev by the same
 * deepest-match rules.  Separate small parser by design: the mock
 * list_mounts above is the fixture-facing enumeration and must not
 * be consulted here, and its getline implementation is untouched. */
static int
real_disk_for_dev(dev_t dev, char *disk, size_t outsz) {
  FILE   *f;
  char   *line = NULL;
  size_t  cap = 0;
  int     matches = 0;
  int     ambiguous = 0;
  int     rc;
  size_t  best_len = 0;
  char    best_src[256] = "";
  char    best_mp[512] = "";

  f = fopen("/proc/self/mounts", "r");
  if(!f) {
    return -2;
  }

  /* getline, not a fixed buffer: real mount lines (e.g. cgroup
   * options) exceed 1 KiB, and a chunked parse must not be trusted. */
  while(getline(&line, &cap, f) >= 0) {
    struct stat mst;
    char       *save = NULL;
    char       *src;
    char       *mp;
    char       *fs;
    char        srcbuf[256];
    char        mpbuf[512];
    size_t      len;

    src = strtok_r(line, " ", &save);
    mp  = strtok_r(NULL, " ", &save);
    fs  = strtok_r(NULL, " ", &save);
    if(!src || !mp || !fs) {
      continue;
    }
    if(strlen(src) >= sizeof(srcbuf) || strlen(mp) >= sizeof(mpbuf)) {
      free(line);
      fclose(f);
      return -2;
    }
    snprintf(srcbuf, sizeof(srcbuf), "%s", src);
    snprintf(mpbuf, sizeof(mpbuf), "%s", mp);
    unescape_mount(mpbuf);

    if(stat(mpbuf, &mst) != 0 || mst.st_dev != dev) {
      continue;
    }
    matches++;
    len = strlen(mpbuf);
    if(len > best_len) {
      best_len  = len;
      ambiguous = 0;
      snprintf(best_src, sizeof(best_src), "%s", srcbuf);
      snprintf(best_mp, sizeof(best_mp), "%s", mpbuf);
    } else if(len == best_len && strcmp(mpbuf, best_mp)) {
      ambiguous = 1;
    }
  }

  if(ferror(f)) {
    free(line);
    fclose(f);
    return -2;
  }
  free(line);
  fclose(f);

  if(!matches || ambiguous) {
    return -2;
  }

  rc = extract_disk(best_src, disk, outsz);
  return rc == 0 ? 0 : -1;
}

int
platform_disk_for_fd(int fd, char *disk, size_t outsz) {
  struct stat   fst;
  mount_info_t *mounts;
  int           n;
  int           rc;
  int           matches = 0;
  int           ambiguous = 0;
  size_t        best_len = 0;
  char          best_src[256] = "";
  char          best_mp[512] = "";

  if(fd < 0 || !disk || !outsz || fstat(fd, &fst) != 0) {
    return -2;
  }

  mounts = malloc(256 * sizeof(*mounts));
  if(!mounts) {
    return -2;
  }

  n = platform_list_mounts(mounts, 256);
  if(n < 0) {
    free(mounts);
    return -2;
  }

  /* The descriptor's filesystem is the (deepest) mount whose
   * mountpoint lives on the same st_dev.  An equal-depth tie between
   * different mountpoints on that device is ambiguous - fail closed
   * rather than guess which disk backs the descriptor. */
  for(int i = 0; i < n; i++) {
    struct stat mst;
    size_t      len;

    if(stat(mounts[i].mountpoint, &mst) != 0 ||
       mst.st_dev != fst.st_dev) {
      continue;
    }
    matches++;
    len = strlen(mounts[i].mountpoint);
    if(len > best_len) {
      best_len = len;
      ambiguous = 0;
      snprintf(best_src, sizeof(best_src), "%s", mounts[i].source);
      snprintf(best_mp, sizeof(best_mp), "%s", mounts[i].mountpoint);
    } else if(len == best_len && strcmp(mounts[i].mountpoint, best_mp)) {
      ambiguous = 1;
    }
  }
  free(mounts);

  if(!matches) {
    /* No mount in the (possibly hermetic mock) table covers this
     * descriptor's filesystem.  A regular-file fixture source on a
     * real host mount whose source is not a daN is positively not on
     * a mock target disk - distinguish that from genuine
     * uncertainty, which still fails closed (-2).  Mock-table daN
     * matches above are unaffected and stay fail-closed. */
    if(S_ISREG(fst.st_mode)) {
      return real_disk_for_dev(fst.st_dev, disk, outsz);
    }
    return -2;
  }
  if(ambiguous) {
    return -2;
  }

  rc = extract_disk(best_src, disk, outsz);
  return rc == 0 ? 0 : -1;
}
