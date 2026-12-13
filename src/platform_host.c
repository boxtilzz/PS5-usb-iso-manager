/* PS5 USB ISO Manager - host platform implementation for tests/demo
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "platform.h"
#include "log.h"
#include "util.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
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
  int   failure = 0;

  if(!out || max <= 0) {
    errno = EINVAL;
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
    if(count >= max) {
      failure = EOVERFLOW;
      break;
    }
    if(!src || !mp || !fs ||
       strlen(src) >= sizeof(out[0].source) ||
       strlen(mp) >= sizeof(out[0].mountpoint) ||
       strlen(fs) >= sizeof(out[0].fstype)) {
      failure = EINVAL;
      break;
    }

    snprintf(out[count].source, sizeof(out[count].source), "%s", src);
    snprintf(out[count].mountpoint, sizeof(out[count].mountpoint), "%s", mp);
    snprintf(out[count].fstype, sizeof(out[count].fstype), "%s", fs);
    unescape_mount(out[count].source);
    unescape_mount(out[count].mountpoint);
    count++;
  }

  if(!failure && (ferror(f) || !feof(f))) {
    failure = errno ? errno : EIO;
  }

  free(line);
  fclose(f);
  if(failure) {
    errno = failure;
    return -1;
  }
  return count;
}

int
platform_list_mounts_ex(mount_info_t *out, int max, char *err, size_t errlen) {
  errno = 0;
  int count = platform_list_mounts(out, max);
  if(count < 0) {
    int failure = errno ? errno : EIO;
    if(err && errlen) {
      snprintf(err, errlen, "Cannot read a complete mount table: %s", strerror(failure));
    }
    errno = failure;
  } else if(err && errlen) {
    err[0] = '\0';
  }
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
  char        disk[16];

  /* Only a plain whole-disk name (daN) may be joined under the dev
   * dir: traversal ("../da0"), partition names ("da0s1") or embedded
   * separators are rejected, never turned into a path. */
  if(!dirpath || !name || !out ||
     extract_disk(name, disk, sizeof(disk)) != 0 || strcmp(disk, name)) {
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
platform_probe_media(const char *path, platform_media_probe_t *out) {
  platform_media_info_t info;
  const char           *ro;
  int                   fd;
  int                   rc;

  if(!path || !out) {
    return -EINVAL;
  }
  memset(out, 0, sizeof(*out));

  /* Strictly O_RDONLY: scanning/inspection must never request write
   * access or alter device state. */
  rc = platform_open_media(path, 0, &fd, &info);
  if(rc != 0) {
    return rc;
  }
  close(fd);

  out->info           = info;
  out->identity_known = 1;
  /* Test seam (host build only): simulate a platform's positive,
   * read-only write-protection query.  Ordinary host files have no such
   * query, so write_state stays UNKNOWN rather than claiming writable. */
  ro = getenv("ETCHER_MEDIA_READ_ONLY");
  out->write_state = (ro && *ro && strcmp(ro, "0"))
                         ? PLATFORM_WRITE_READ_ONLY
                         : PLATFORM_WRITE_UNKNOWN;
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
platform_process_info(char *out, size_t outsz) {
  snprintf(out, outsz, "uid=%u gid=%u (host build: no console credentials)",
           (unsigned)getuid(), (unsigned)getgid());
}

void
platform_set_process_title(const char *title) {
  (void)title; /* no process-manager naming on the host build */
}

void
platform_ensure_app_dirs(void) {
  /* Host runs point ETCHER_* dirs at per-test sandboxes created by
   * the fixtures themselves; nothing to pre-create. */
}

void
platform_wp_detection_state(char *out, size_t outsz) {
  snprintf(out, outsz, "host build: no CAM write-protect detection");
}

void
platform_notify(const char *msg) {
  fprintf(stderr, "[notify] %s\n", msg);
}

int
platform_open_browser(const char *url) {
  /* Headless host build: never spawn a browser (no xdg-open etc.).
   * main() only calls this on PS5 anyway; report unsupported. */
  (void)url;
  return -1;
}

int
platform_install_xmb_tile(char *err, size_t errlen) {
  /* Host stub: home-screen tiles are PS5-only (AppInstUtil).
   * main() only calls this on PS5 anyway; report unsupported. */
  if(err && errlen) {
    snprintf(err, errlen,
             "home-screen tile registration is available only on PS5 "
             "(host build)");
  }
  return -1;
}

int
platform_prepare_update_restart(char *err, size_t errlen) {
  /* Host stub: refuse without connecting anywhere.  A restart via
   * elfldr is PS5-only; the caller keeps serving when this fails. */
  if(err && errlen) {
    snprintf(err, errlen,
             "elfldr restart is available only on PS5 (host build)");
  }
  return -1;
}

/* Bounded loopback connect (5s), shared shape with platform_ps5.c.
 * Returns a blocking socket or -1 with errno preserved from the
 * connect/poll failure. */
static int
elfldr_connect(int loader_port) {
  struct sockaddr_in addr;
  struct pollfd      pfd;
  int                fd;
  int                flags;
  int                rc;

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) {
    return -1;
  }

  memset(&addr, 0, sizeof(addr));
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port        = htons((uint16_t)loader_port);

  flags = fcntl(fd, F_GETFL, 0);
  if(flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
  }

  rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
  if(rc != 0 && errno == EINPROGRESS) {
    pfd.fd      = fd;
    pfd.events  = POLLOUT;
    pfd.revents = 0;
    rc          = poll(&pfd, 1, 5000);
    if(rc == 0) {
      close(fd);
      errno = ETIMEDOUT;
      return -1;
    }
    if(rc < 0) {
      int e = errno;
      close(fd);
      errno = e;
      return -1;
    }
    {
      int soerr = 0;
      socklen_t sl = sizeof(soerr);

      if(getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 ||
         soerr != 0) {
        int e = soerr ? soerr : errno;
        close(fd);
        errno = e;
        return -1;
      }
    }
    rc = 0;
  }
  if(rc != 0) {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
  }

  if(fcntl(fd, F_SETFL, flags) < 0) {
    int e = errno;
    close(fd);
    errno = e;
    return -1;
  }
  return fd;
}

static int
elfldr_send_all(int fd, const char *buf, size_t len) {
  size_t off = 0;

  while(off < len) {
#ifdef MSG_NOSIGNAL
    ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
#else
    ssize_t n = send(fd, buf + off, len - off, 0);
#endif
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(n == 0) {
      return -1;
    }
    off += (size_t)n;
  }
  return 0;
}

/* Wait for elfldr to close after a successful submit.  Returns 0 only
 * on a clean EOF with no bytes received (elfldr sends nothing on
 * success); any error text, socket error or the absolute 5s deadline
 * is -1.  A poll deadline is used rather than relying on SO_RCVTIMEO
 * alone, so EINTR retries cannot stretch the wait. */
static int
elfldr_wait_eof(int fd) {
  struct timespec deadline;

  if(clock_gettime(CLOCK_MONOTONIC, &deadline) != 0) {
    return -1;
  }
  deadline.tv_sec += 5;

  for(;;) {
    struct timespec now;
    struct pollfd   pfd;
    long            remaining_ms;
    char            resp[64];
    ssize_t         n;
    int             rc;

    if(clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
      return -1;
    }
    remaining_ms = (long)(deadline.tv_sec - now.tv_sec) * 1000 +
                   (deadline.tv_nsec - now.tv_nsec) / 1000000;
    if(remaining_ms <= 0) {
      return -1;
    }

    pfd.fd      = fd;
    pfd.events  = POLLIN;
    pfd.revents = 0;
    rc          = poll(&pfd, 1, (int)remaining_ms);
    if(rc == 0) {
      return -1;
    }
    if(rc < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    if(pfd.revents & POLLNVAL) {
      return -1;
    }
    if(pfd.revents & (POLLIN | POLLHUP | POLLERR)) {
      n = recv(fd, resp, sizeof(resp), 0);
      if(n > 0) {
        return -1; /* elfldr error text */
      }
      if(n == 0) {
        return 0;
      }
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
  }
}

int
platform_submit_elfldr_restart(int loader_port, int port, int loopback,
                               int no_browser) {
  /* No prepared socket exists on the host (prepare always refuses), so
   * this always makes a fresh connection.  It is exercised directly by
   * host tests against a fake elfldr; main() never calls it off-PS5. */
  char           uri[512];
  struct timeval tv = {5, 0};
  int            fd;

  if(loader_port <= 0 || loader_port > 65535 ||
     platform_build_elfldr_restart_uri(uri, sizeof(uri), port, loopback,
                                       no_browser) != 0) {
    return -1;
  }

  fd = elfldr_connect(loader_port);
  if(fd < 0) {
    return -1;
  }
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

  if(elfldr_send_all(fd, uri, strlen(uri)) != 0 ||
     elfldr_send_all(fd, "\n", 1) != 0) {
    close(fd);
    return -1;
  }
  shutdown(fd, SHUT_WR);

  /* elfldr sends nothing on success and closes; error text means the
   * URI/file could not be read.  Wait bounded for that EOF. */
  if(elfldr_wait_eof(fd) != 0) {
    close(fd);
    return -1;
  }

  close(fd);
  return 0;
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

  mounts = platform_read_mounts(&n, NULL, 0);
  if(!mounts) {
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

  mounts = platform_read_mounts(&n, NULL, 0);
  if(!mounts) {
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
