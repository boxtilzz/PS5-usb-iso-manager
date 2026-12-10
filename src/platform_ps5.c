/* PS5 USB ISO Manager - PS5 payload platform implementation
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "platform.h"
#include "log.h"
#include "mount_snapshot.h"
#include "util.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sys/socket.h>
#include <stdio.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

/* Official SDK browser-sample prototypes (no SDK header declares these).
 * Link with -lSceSystemService -lSceUserService. */
int sceUserServiceInitialize(void *);
int sceUserServiceTerminate(void);
int sceSystemServiceLaunchWebBrowser(const char *uri, void *);

/* Socket kept by platform_prepare_update_restart() for the later
 * post-listener-close handoff in platform_submit_elfldr_restart(). */
static int g_elfldr_fd = -1;

int
platform_switch_root(char *msg, size_t msglen) {
  intptr_t root;
  pid_t    pid = getpid();

  if(access("/mnt", F_OK) == 0) {
    snprintf(msg, msglen, "filesystem root already visible");
    return 0;
  }

  root = kernel_get_root_vnode();
  if(!root) {
    snprintf(msg, msglen, "kernel root vnode unavailable");
    return -1;
  }

  if(kernel_set_proc_rootdir(pid, root)) {
    snprintf(msg, msglen, "failed to switch process root");
    return -1;
  }

  snprintf(msg, msglen, "switched to real filesystem root");
  return 0;
}

/* The snapshot algorithm (count/fill completeness, truncation
 * retry, ABI and name validation, fail-closed reasons) lives in
 * mount_snapshot.h so the host fixture exercises the same code.
 * Here we only supply the console's getfsstat.
 *
 * The SDK's bare getfsstat stub (libc/syscalls.c) is a naked
 * `syscall; ret` with no errno translation: on the PS5 kernel a
 * failed syscall comes back both as a negative return in rax and
 * with the carry flag set (the convention the SDK's own
 * libc/mount.c __syscall6 decodes), so a plain libc getfsstat()
 * call cannot distinguish "5 mounts" from an error reliably
 * enough to log it.  Issue syscall 395 (SYS_getfsstat) directly,
 * decode both conventions, and always pass MNT_NOWAIT: a removed
 * USB filesystem must never be refreshed synchronously (that is
 * the MNT_WAIT hang), it is reported from the kernel's cached
 * mnt_stat instead.  This needs no privilege beyond the ordinary
 * payload syscall the SDK already exposes. */
#ifndef SYS_getfsstat
#define SYS_getfsstat 395
#endif

_Static_assert(sizeof(struct statfs) ==
                   sizeof(struct platform_statfs_view),
               "SDK struct statfs and snapshot mirror disagree");
_Static_assert(offsetof(struct statfs, f_fstypename) ==
                   offsetof(struct platform_statfs_view, f_fstypename),
               "statfs f_fstypename offset disagrees with mirror");
_Static_assert(offsetof(struct statfs, f_mntfromname) ==
                   offsetof(struct platform_statfs_view, f_mntfromname),
               "statfs f_mntfromname offset disagrees with mirror");
_Static_assert(offsetof(struct statfs, f_mntonname) ==
                   offsetof(struct platform_statfs_view, f_mntonname),
               "statfs f_mntonname offset disagrees with mirror");

static int
ps5_getfsstat_nowait(void *ctx, struct platform_statfs_view *buf,
                     long bufsize, int *err_out) {
  unsigned long ret;
  char          iserror;

  (void)ctx;
  register long r10 __asm__("r10") = 0;
  register long r8  __asm__("r8")  = 0;
  register long r9  __asm__("r9")  = 0;

  __asm__ __volatile__(
      "syscall"
      : "=a"(ret), "=@ccc"(iserror), "+r"(r10), "+r"(r8), "+r"(r9)
      : "a"((long)SYS_getfsstat), "D"((long)buf), "S"(bufsize),
        "d"((long)MNT_NOWAIT)
      : "rcx", "r11", "memory");

  if(iserror) {
    long e = (long)ret;

    if(e < 0) {
      e = -e;
    }
    *err_out = e > 0 ? (int)e : EIO;
    return -1;
  }
  if((long)ret < 0) {
    /* PS5 kernel convention: -errno in rax. */
    *err_out = (int)(-(long)ret);
    return -1;
  }
  return (int)ret;
}

/* Log a mount-snapshot failure once per distinct reason: the
 * install worker polls the mount table, and a removed drive must
 * produce one diagnosable log line, not a flooded ring buffer.
 * The reason is also returned through platform_list_mounts_ex(). */
static pthread_mutex_t g_mount_err_lock = PTHREAD_MUTEX_INITIALIZER;
static char            g_mount_err_last[256];

static void
mount_snapshot_log_failure(const char *reason) {
  int dup;

  pthread_mutex_lock(&g_mount_err_lock);
  dup = !strcmp(g_mount_err_last, reason);
  if(!dup) {
    snprintf(g_mount_err_last, sizeof(g_mount_err_last), "%s", reason);
  }
  pthread_mutex_unlock(&g_mount_err_lock);

  if(!dup) {
    log_msg("mount snapshot failed (failing closed, mount state "
            "unknown): %s",
            reason);
  }
}

int
platform_list_mounts_ex(mount_info_t *out, int max, char *err,
                        size_t errlen) {
  char reason[256];
  int  rc;

  reason[0] = '\0';
  rc        = platform_mount_snapshot(ps5_getfsstat_nowait, NULL, out,
                                      max, reason, sizeof(reason));
  if(rc < 0) {
    int e = errno;

    if(err && errlen) {
      snprintf(err, errlen, "%s", reason[0] ? reason : "unknown error");
    }
    mount_snapshot_log_failure(reason[0] ? reason : "unknown error");
    errno = e ? e : EIO;
    return -1;
  }
  if(err && errlen) {
    err[0] = '\0';
  }
  pthread_mutex_lock(&g_mount_err_lock);
  g_mount_err_last[0] = '\0';
  pthread_mutex_unlock(&g_mount_err_lock);
  return rc;
}

int
platform_list_mounts(mount_info_t *out, int max) {
  return platform_list_mounts_ex(out, max, NULL, 0);
}

int
platform_list_disks(char names[][16], int max) {
  DIR           *dir;
  struct dirent *dp;
  int            count = 0;

  dir = opendir("/dev");
  if(!dir) {
    return 0;
  }

  while((dp = readdir(dir)) != NULL && count < max) {
    char  disk[16];
    const char *p;

    if(strncmp(dp->d_name, "da", 2)) {
      continue;
    }

    p = dp->d_name + 2;
    if(*p < '0' || *p > '9') {
      continue;
    }
    while(*p >= '0' && *p <= '9') {
      p++;
    }
    if(*p != '\0') {
      continue;
    }

    if(extract_disk(dp->d_name, disk, sizeof(disk)) == 0) {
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
  }

  closedir(dir);
  return count;
}

int
platform_disk_path(const char *name, char *out, size_t outsz) {
  if(snprintf(out, outsz, "/dev/%s", name) >= (int)outsz) {
    return -1;
  }
  return 0;
}

int
platform_media_info_fd(int fd, platform_media_info_t *info) {
  struct stat st;
  off_t       media = 0;
  u_int       sec   = 0;

  if(fd < 0 || !info) {
    return -EINVAL;
  }
  if(fstat(fd, &st) != 0) {
    return -errno;
  }
  if(!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode)) {
    return -EINVAL;
  }

  if(ioctl(fd, DIOCGMEDIASIZE, &media) < 0) {
    return -errno;
  }
  /* Unknown sector size is an error, never a guessed 512: writing
   * sector-aligned updates at the wrong granularity corrupts data. */
  if(ioctl(fd, DIOCGSECTORSIZE, &sec) < 0) {
    return -errno;
  }
  if(media <= 0 || sec == 0 || (sec & (sec - 1)) != 0) {
    return -EINVAL;
  }

  memset(info, 0, sizeof(*info));
  info->device = st.st_rdev;
  info->fsdev  = st.st_dev;
  info->inode  = st.st_ino;
  info->mode   = st.st_mode;
  info->size   = (uint64_t)media;
  info->sector = (unsigned)sec;
#ifdef DIOCGIDENT
  char ident[DISK_IDENT_SIZE] = {0};
  if(ioctl(fd, DIOCGIDENT, ident) == 0 &&
     strnlen(ident, sizeof(ident)) < sizeof(ident)) {
    snprintf(info->provider_id, sizeof(info->provider_id), "%s", ident);
  }
#endif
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
         (a->mode & S_IFMT) == (b->mode & S_IFMT) &&
         !strcmp(a->provider_id, b->provider_id);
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
  int                   fd;
  int                   rc;

  if(!path || !out) {
    return -EINVAL;
  }
  memset(out, 0, sizeof(*out));

  /* Strictly O_RDONLY: scanning/inspection never requests write access,
   * never unmounts and never changes device controls. */
  rc = platform_open_media(path, 0, &fd, &info);
  if(rc != 0) {
    return rc;
  }
  close(fd);

  out->info           = info;
  out->identity_known = 1;
  /* FreeBSD exposes no portable "media is write-protected" ioctl that
   * avoids a write-capable open.  Do not guess writability here: the
   * reset worker's O_RDWR open immediately before writing is the
   * authoritative check and reports EROFS/EACCES/etc. */
  out->write_state = PLATFORM_WRITE_UNKNOWN;
  return 0;
}

int
platform_unmount(const char *mountpoint) {
  if(unmount(mountpoint, MNT_FORCE) != 0) {
    return errno;
  }
  return 0;
}

void
platform_sync(void) {
  sync();
}

void
platform_notify(const char *msg) {
  notify_request_t req;

  memset(&req, 0, sizeof(req));
  snprintf(req.message, sizeof(req.message), "%s", msg);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

int
platform_open_browser(const char *url) {
  int rc;

  if(!url || !*url) {
    return -1;
  }
  if(sceUserServiceInitialize(0) != 0) {
    return -1;
  }
  /* Only asks the shell to open the browser; does not wait for a
   * renderer.  The caller is main() before the serve loop, and the
   * listen backlog queues the browser's first connection meanwhile. */
  rc = sceSystemServiceLaunchWebBrowser(url, 0);
  sceUserServiceTerminate();
  return rc == 0 ? 0 : -1;
}

/* Bounded loopback connect (5s).  Returns a blocking socket or -1 with
 * errno preserved from the connect/poll failure.  Same shape as the
 * host test implementation; the URI encoding itself is shared in
 * platform.h so the protocol string cannot drift. */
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
      int       soerr = 0;
      socklen_t sl    = sizeof(soerr);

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
platform_prepare_update_restart(char *err, size_t errlen) {
  struct timeval tv = {5, 0};
  int            fd;

  if(err && errlen) {
    err[0] = '\0';
  }
  if(g_elfldr_fd >= 0) {
    return 0; /* already prepared: keep the held socket */
  }

  fd = elfldr_connect(PLATFORM_ELFLDR_PORT);
  if(fd < 0) {
    int e = errno;

    /* Nothing has been sent and nothing is shut down: the caller can
     * refuse the restart (keep the UI alive) and retry later. */
    if(err && errlen) {
      snprintf(err, errlen,
               "cannot reach elfldr on 127.0.0.1:%d (errno %d); start a "
               "compatible sender/websrv with elfldr on port 9021 first",
               PLATFORM_ELFLDR_PORT, e);
    }
    errno = e;
    return -1;
  }

  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  g_elfldr_fd = fd;
  return 0;
}

int
platform_submit_elfldr_restart(int loader_port, int port, int loopback,
                               int no_browser) {
  char           uri[512];
  struct timeval tv = {5, 0};
  int            fd;

  if(loader_port <= 0 || loader_port > 65535 ||
     platform_build_elfldr_restart_uri(uri, sizeof(uri), port, loopback,
                                       no_browser) != 0) {
    return -1;
  }

  fd = g_elfldr_fd;
  g_elfldr_fd = -1; /* consumed by this call, whatever happens next */
  if(fd >= 0 && loader_port != PLATFORM_ELFLDR_PORT) {
    close(fd); /* prepared for a different loader port: do not reuse */
    fd = -1;
  }
  if(fd < 0) {
    fd = elfldr_connect(loader_port);
    if(fd < 0) {
      return -1;
    }
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  }

  /* Handoff point: main() calls this only after the HTTP response was
   * sent and http_serve_forever() has closed the listener, so the new
   * instance can bind the Etcher port.  Send exactly one URI line. */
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
  klog_printf("[ps5_iso_manager] %s\n", msg);
}

int
platform_local_ip(char *out, size_t outsz) {
  struct ifaddrs *ifp = NULL;
  char            best[64] = "";
  char            fallback[64] = "";

  if(getifaddrs(&ifp) != 0) {
    return -1;
  }

  for(struct ifaddrs *ifa = ifp; ifa; ifa = ifa->ifa_next) {
    char buf[64];

    if(!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) {
      continue;
    }
    if(ifa->ifa_flags & IFF_LOOPBACK) {
      continue;
    }
    if(!inet_ntop(AF_INET, &((struct sockaddr_in *)ifa->ifa_addr)->sin_addr,
                  buf, sizeof(buf))) {
      continue;
    }

    if(!fallback[0]) {
      snprintf(fallback, sizeof(fallback), "%s", buf);
    }

    /* Prefer a LAN address over a link-local one. */
    if(strncmp(buf, "169.254.", 8)) {
      snprintf(best, sizeof(best), "%s", buf);
      break;
    }
  }

  freeifaddrs(ifp);

  if(!best[0] && !fallback[0]) {
    return -1;
  }

  snprintf(out, outsz, "%s", best[0] ? best : fallback);
  return 0;
}

const char *
platform_name(void) {
  return "ps5";
}

uint32_t
platform_fw_version(void) {
  return kernel_get_fw_version();
}

int
platform_is_ps5(void) {
  return 1;
}

/* A single-filesystem statfs has no NOWAIT variant in the
 * FreeBSD 11 API, so these two lookups keep using statfs/fstatfs;
 * they still fail closed (-2) on any error.  What they must not do
 * is trust the name field blindly: verify the ABI version and
 * NUL-termination before extract_disk() walks the string. */
static int
statfs_disk_checked(const struct statfs *st, char *disk, size_t outsz) {
  if(st->f_version != STATFS_VERSION ||
     strnlen(st->f_mntfromname, sizeof(st->f_mntfromname)) >=
         sizeof(st->f_mntfromname)) {
    return -2;
  }
  return extract_disk(st->f_mntfromname, disk, outsz) == 0 ? 0 : -1;
}

int
platform_disk_for_path(const char *path, char *disk, size_t outsz) {
  struct statfs st;

  memset(&st, 0, sizeof(st));
  if(statfs(path, &st) != 0) {
    return -2;
  }

  return statfs_disk_checked(&st, disk, outsz);
}

int
platform_disk_for_fd(int fd, char *disk, size_t outsz) {
  struct statfs st;

  if(fd < 0 || !disk || !outsz) {
    return -2;
  }
  /* fstatfs on the held descriptor: describes the filesystem the
   * descriptor actually belongs to, whatever its pathname does now. */
  memset(&st, 0, sizeof(st));
  if(fstatfs(fd, &st) != 0) {
    return -2;
  }

  return statfs_disk_checked(&st, disk, outsz);
}
