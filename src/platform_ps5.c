/* PS5 USB ISO Manager - PS5 payload platform implementation
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "platform.h"
#include "download.h"
#include "log.h"
#include "mount_snapshot.h"
#include "tile_install.h"
#include "update.h"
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
#include <sys/sysctl.h>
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
int sceUserServiceGetInitialUser(int *);
int sceUserServiceGetForegroundUser(int *);
int sceUserServiceTerminate(void);
int sceSystemServiceLaunchWebBrowser(const char *uri);

/* Process naming for the console process manager. */
int sceKernelSetProcessName(const char *name);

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
    if(e != EOVERFLOW || max == PLATFORM_MOUNT_LIMIT) {
      mount_snapshot_log_failure(reason[0] ? reason : "unknown error");
    }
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
    static int last_err;

    if(errno != last_err) {
      last_err = errno;
      log_msg("cannot list /dev for USB disks (errno %d); no drives "
              "will be shown until this clears",
              errno);
    }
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
  char disk[16];

  /* Only a plain whole-disk name (daN) may be joined under /dev:
   * traversal ("../da0"), partition names ("da0s1") or embedded
   * separators are rejected, never turned into a path.  Mirrors the
   * host implementation (host-tested there; this file is PS5-only). */
  if(!name || !out ||
     extract_disk(name, disk, sizeof(disk)) != 0 || strcmp(disk, name)) {
    return -1;
  }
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

/* Bounded privilege window for a writable raw-device open.
 *
 * On some firmware/loader credential contexts the payload runs as
 * uid=1 with a restricted authid/caps set, so open(O_RDWR) on
 * /dev/daN returns EPERM even for a healthy, unprotected stick
 * (observed on hardware: authid 0x480000001000000e, mounted USB).
 * Elevation is tried weakest-first, only around the open() itself,
 * and the original credentials are ALWAYS restored afterwards
 * (the opened descriptor keeps its access; the process identity
 * does not stay elevated). Candidates, from SDK/BFpilot practice:
 *   1. SDK test_privileges sample authid 0x4800000000010003
 *   2. #1 plus all-ones caps (SDK sample pattern)
 *   3. firmware install identity (shellcore <11 / system-install
 *      >=11, BFpilot pkg-worker pattern) + caps + uid/gid 0
 * Any failure leaves credentials exactly as found and the caller
 * sees the original errno.  Credential saves are checked before any
 * elevation (if the saved caps cannot be read, elevation is refused
 * outright rather than restoring garbage), every restore setter's
 * result is checked, and the authid is verified restored; a restore
 * that still fails is logged loudly, the just-opened descriptor is
 * discarded, and further elevated opens are refused for the rest of
 * the process run (the process identity may still be elevated, so
 * compounding the window again would be worse than failing closed). */
static int
open_media_elevated(const char *path) {
  static const uint64_t kTestAuthid = UINT64_C(0x4800000000010003);
  static int            creds_poisoned;
  pid_t                 pid = getpid();
  uint64_t              saved_authid;
  uint8_t               saved_caps[16];
  uid_t                 saved_ruid, saved_svuid;
  gid_t                 saved_rgid, saved_svgid;
  uint64_t              fw_authid;
  unsigned              fw_major;
  int                   i;

  if(pid <= 0 || creds_poisoned) {
    return -1;
  }
  saved_authid = kernel_get_ucred_authid(pid);
  if(saved_authid == 0) {
    return -1;
  }
  if(kernel_get_ucred_caps(pid, saved_caps) != 0) {
    log_msg("elevated open refused: cannot save process caps; "
            "not elevating");
    return -1;
  }
  saved_ruid  = kernel_get_ucred_ruid(pid);
  saved_svuid = kernel_get_ucred_svuid(pid);
  saved_rgid  = kernel_get_ucred_rgid(pid);
  saved_svgid = kernel_get_ucred_svgid(pid);
  fw_major    = (unsigned)((kernel_get_fw_version() >> 24) & 0xff);
  fw_authid   = fw_major >= 11 ? UINT64_C(0x4801000000000013)
                               : UINT64_C(0x3800000000000010);

  for(i = 0; i < 3; i++) {
    uint64_t target = (i < 2) ? kTestAuthid : fw_authid;
    int      fd     = -1;
    int      creds_ok = 1;
    int      restored = 0;

    if(kernel_set_ucred_authid(pid, target) != 0 ||
       kernel_get_ucred_authid(pid) != target) {
      /* Nothing else was changed this iteration; put the authid back
       * before trying the next candidate. */
      (void)kernel_set_ucred_authid(pid, saved_authid);
      continue;
    }
    if(i >= 1) {
      uint8_t allcaps[16];
      memset(allcaps, 0xff, sizeof(allcaps));
      if(kernel_set_ucred_caps(pid, allcaps) != 0) {
        creds_ok = 0;
      }
    }
    if(creds_ok && i >= 2) {
      if(kernel_set_ucred_ruid(pid, 0) != 0 ||
         kernel_set_ucred_svuid(pid, 0) != 0 ||
         kernel_set_ucred_rgid(pid, 0) != 0 ||
         kernel_set_ucred_svgid(pid, 0) != 0) {
        creds_ok = 0;
      }
    }
    if(creds_ok) {
      fd = open(path, O_RDWR);
    }
    /* Always restore the loader identity before returning.  Every
     * setter is attempted even if an earlier one fails (no
     * short-circuit), then the restore is verified; one bounded
     * retry of the whole sequence is allowed. */
    for(int attempt = 0; attempt < 2 && !restored; attempt++) {
      int r_caps   = kernel_set_ucred_caps(pid, saved_caps) == 0;
      int r_ruid   = kernel_set_ucred_ruid(pid, saved_ruid) == 0;
      int r_svuid  = kernel_set_ucred_svuid(pid, saved_svuid) == 0;
      int r_rgid   = kernel_set_ucred_rgid(pid, saved_rgid) == 0;
      int r_svgid  = kernel_set_ucred_svgid(pid, saved_svgid) == 0;
      int r_authid = kernel_set_ucred_authid(pid, saved_authid) == 0;

      restored = r_caps && r_ruid && r_svuid && r_rgid && r_svgid &&
                 r_authid &&
                 kernel_get_ucred_authid(pid) == saved_authid;
    }
    if(!restored) {
      creds_poisoned = 1;
      log_msg("FATAL: process credentials could not be restored after "
              "elevated open of %s; discarding descriptor and refusing "
              "further elevated opens this run",
              path);
      if(fd >= 0) {
        close(fd);
      }
      return -1;
    }
    if(fd >= 0) {
      return fd;
    }
  }
  return -1;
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
  if(fd < 0 && writable && (errno == EPERM || errno == EACCES)) {
    int saved_errno = errno;
    fd              = open_media_elevated(path);
    if(fd < 0) {
      return -saved_errno;
    }
  }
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
platform_process_info(char *out, size_t outsz) {
  uint8_t  caps[16];
  uint64_t authid;
  char     hex[33];
  int      known;

  memset(caps, 0, sizeof(caps));
  known  = kernel_get_ucred_caps(getpid(), caps) == 0;
  authid = kernel_get_ucred_authid(getpid());
  for(int i = 0; i < 16; i++) {
    snprintf(hex + 2 * i, 3, "%02x", caps[i]);
  }
  snprintf(out, outsz, "uid=%u gid=%u authid=0x%016llx caps=%s%s",
           (unsigned)getuid(), (unsigned)getgid(), (unsigned long long)authid,
           hex, known ? "" : " (unconfirmed)");
}

void
platform_set_process_title(const char *title) {
  if(!title || !*title) {
    return;
  }
  /* Best effort: failure to name never blocks startup. */
  (void)sceKernelSetProcessName(title);
}

void
platform_ensure_app_dirs(void) {
  static const struct {
    const char *path;
    const char *what;
  } dirs[] = {
    {DOWNLOAD_PS5_DIR, "download folder"},
    {DOWNLOAD_PS5_DIR_ALT, "shared download folder"},
    {UPDATE_INSTALL_DIR, "install folder"},
    {XMB_TILE_APP_DIR, "tile folder"},
    {XMB_TILE_APP_DIR "/sce_sys", "tile sce_sys folder"},
  };

  for(size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
    if(port_mkdir_p(dirs[i].path, 0777) != 0) {
      log_msg("cannot create %s %s: %s (continuing; operations will retry)",
              dirs[i].what, dirs[i].path, strerror(errno));
    }
  }
}

void
platform_wp_detection_state(char *out, size_t outsz) {
  int    value = 0;
  size_t len   = sizeof(value);

  if(sysctlbyname("kern.cam.da.disable_wp_detection", &value, &len, NULL,
                  0) == 0 &&
     len == sizeof(value)) {
    snprintf(out, outsz, "kern.cam.da.disable_wp_detection=%d (%s)", value,
             value ? "write-protect detection disabled"
                   : "write-protect detection enabled");
  } else {
    snprintf(out, outsz,
             "kern.cam.da.disable_wp_detection unavailable (errno %d)",
             errno);
  }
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

typedef struct {
  unsigned int size;
  uint32_t     user_id;
} shellui_launch_param_t;

int
platform_open_browser(const char *url) {
  static int us_initialized = 0;
  static int shellui_tried = 0;
  static int (*shellui_launch)(const char *, shellui_launch_param_t *) = NULL;
  int rc;

  if(!url || !*url) {
    return -1;
  }
  if(!us_initialized) {
    int prio = 256;
    if(sceUserServiceInitialize(&prio) != 0) {
      return -1;
    }
    us_initialized = 1;
  }
  /* Preferred: SceShellUIUtilLaunchByUri (pldmgr/etaHEN mechanism) —
   * reliably brings the browser forward even when another app is
   * foreground. UserService stays initialized for process lifetime
   * (terminating right after launch drops it). */
  if(!shellui_tried) {
    uint32_t handle = 0;
    shellui_tried = 1;
    if(kernel_dynlib_handle(-1, "libSceShellUIUtil.sprx", &handle) == 0) {
      intptr_t init_sym = kernel_dynlib_dlsym(-1, handle,
                                              "sceShellUIUtilInitialize");
      intptr_t launch_sym = kernel_dynlib_dlsym(
          -1, handle, "sceShellUIUtilLaunchByUri");
      if(init_sym && launch_sym) {
        ((int (*)(void))init_sym)();
        shellui_launch =
            (int (*)(const char *, shellui_launch_param_t *))launch_sym;
      }
    }
  }
  if(shellui_launch) {
    shellui_launch_param_t param;
    int uid = -1;
    memset(&param, 0, sizeof(param));
    param.size = sizeof(param);
    if(sceUserServiceGetForegroundUser(&uid) != 0 || uid == 0 || uid == -1) {
      (void)sceUserServiceGetInitialUser(&uid);
    }
    param.user_id = (uint32_t)uid;
    rc = shellui_launch(url, &param);
    if(rc == 0) {
      log_msg("browser: ShellUIUtilLaunchByUri %s ok (user %d)", url, uid);
      return 0;
    }
    log_msg("browser: ShellUIUtilLaunchByUri %s failed: 0x%08x — falling "
            "back to LaunchWebBrowser",
            url, (unsigned)rc);
  }
  /* Only asks the shell to open the browser; does not wait for a
   * renderer.  The caller is main() before the serve loop, and the
   * listen backlog queues the browser's first connection meanwhile. */
  rc = sceSystemServiceLaunchWebBrowser(url);
  log_msg("browser: LaunchWebBrowser %s rc=%d", url, rc);
  return rc == 0 ? 0 : -1;
}

/* ------------------------------------------------------------------ */
/* Home-screen tile (first launch)                                     */
/* ------------------------------------------------------------------ */
/* The tile page launches the canonical installed eboot, so that file
 * must exist before a tile is worth registering: after Quit the
 * loader-sent copy that is running now is gone, and argv[0] is not a
 * file on the console we may copy (loaders pass a bare name/pipe).
 * Embedding this binary into itself is likewise impossible, so the
 * manager path (payload=NULL in tile_install.c) never copies the
 * running process.  Instead, when the canonical file is proven
 * absent (ENOENT only), it asks update.c - via
 * update_install_running_if_missing() - to download and
 * metadata-verify the exact running official release and install it
 * at the canonical path with its atomic no-replace commit, polls
 * update_status() (starting no second job: an already-running
 * update/check is awaited, never duplicated), and registers the
 * tile only once a plausible canonical ELF is present afterwards.
 * The standalone install-xmb.elf covers the no-network case with
 * its own embedded manager copy as payload.elf.
 *
 * The check below is presence/shape only (regular file, plausible
 * size, ELF magic/class/machine): it does not authenticate which
 * manager build the file is.  That is deliberate - the verified
 * update flow in update.c is what installs authenticated-by-digest
 * bytes at this path, and a tile launch simply runs whatever
 * canonical manager is installed then, handled by the same
 * duplicate-launch logic as any other relaunch. */
#define TILE_CANONICAL_MAX_BYTES (16ull * 1024 * 1024) /* mirrors UPDATE_MAX_BYTES */

/* 0 = present and plausible; -1 = failure with err set.  *absent_out
 * (when non-NULL) is set only for a proven ENOENT on open: the one
 * case where asking the updater to install-if-missing is legitimate.
 * A present-but-implausible file, or any other error, is a plain
 * failure - nothing may be replaced on speculation. */
static int
tile_canonical_eboot_ok(char *err, size_t errlen, int *absent_out) {
  unsigned char eh[64];
  struct stat   st;
  ssize_t       n;
  size_t        have;
  int           fd, e, attempts, read_err;

  if(absent_out) {
    *absent_out = 0;
  }
  fd = open(PLATFORM_ETCHER_INSTALLED_PATH, O_RDONLY | O_NOFOLLOW);
  if(fd < 0) {
    e = errno;
    if(e == ENOENT && absent_out) {
      *absent_out = 1;
    }
    if(err && errlen) {
      snprintf(err, errlen,
               "canonical eboot not installed: open %s failed: %s "
               "(errno %d)",
               PLATFORM_ETCHER_INSTALLED_PATH, strerror(e), e);
    }
    return -1;
  }
  if(fstat(fd, &st) != 0) {
    e = errno;
    close(fd);
    if(err && errlen) {
      snprintf(err, errlen, "stat %s failed: %s (errno %d); tile not "
               "registered",
               PLATFORM_ETCHER_INSTALLED_PATH, strerror(e), e);
    }
    return -1;
  }
  if(!S_ISREG(st.st_mode) || st.st_size < (off_t)sizeof(eh) ||
     (uint64_t)st.st_size > TILE_CANONICAL_MAX_BYTES) {
    close(fd);
    if(err && errlen) {
      snprintf(err, errlen,
               "%s is not a plausible manager ELF (regular-file size "
               "%lld, expected %zu..%llu bytes); tile not registered; "
               "reinstall the websrv package",
               PLATFORM_ETCHER_INSTALLED_PATH, (long long)st.st_size,
               sizeof(eh), (unsigned long long)TILE_CANONICAL_MAX_BYTES);
    }
    return -1;
  }
  /* Bounded full read: a single read() may return short or EINTR on
   * a perfectly valid ELF, which used to refuse the tile. Retry
   * EINTR at most 32 times; EOF before 64 bytes is a short header. */
  have = 0;
  attempts = 0;
  read_err = 0;
  while(have < sizeof(eh)) {
    n = read(fd, eh + have, sizeof(eh) - have);
    if(n < 0) {
      if(errno == EINTR && ++attempts <= 32) {
        continue;
      }
      read_err = errno;
      break;
    }
    if(n == 0) {
      break;
    }
    have += (size_t)n;
  }
  close(fd);
  if(have != sizeof(eh)) {
    if(err && errlen) {
      snprintf(err, errlen, "read %s header failed: %s (errno %d); tile "
               "not registered",
               PLATFORM_ETCHER_INSTALLED_PATH,
               read_err ? strerror(read_err) : "short read",
               read_err ? read_err : EIO);
    }
    return -1;
  }
  if(eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F' ||
     eh[4] != 2 /* ELFCLASS64 */ || eh[5] != 1 /* ELFDATA2LSB */ ||
     (eh[16] | (eh[17] << 8)) != 3 /* ET_DYN */ ||
     (eh[18] | (eh[19] << 8)) != 62 /* EM_X86_64 */) {
    if(err && errlen) {
      snprintf(err, errlen,
               "%s is not an x86-64 little-endian ELF payload; tile "
               "not registered; reinstall the websrv package",
               PLATFORM_ETCHER_INSTALLED_PATH);
    }
    return -1;
  }
  return 0;
}

/* Bounded wait for the updater job this tile attempt kicked off (or
 * found already running).  Runs only on main()'s detached tile
 * thread, so blocking here delays nothing but the tile itself.
 * At most ~5 minutes of polling; a still-running job at the bound
 * is reported exactly as deferred, and the next launch re-enters
 * this path and awaits the same job (-2) instead of starting one. */
#define TILE_UPDATE_POLL_SECONDS 300

static int
tile_install_canonical_via_updater(char *err, size_t errlen) {
  update_status_t st;
  char            uerr[256] = "";
  char            cerr[384] = "";
  int             absent = 0, arc, waited;

  arc = update_install_running_if_missing(uerr, sizeof(uerr));
  if(arc < 0 && arc != -2) {
    /* Refused up front (e.g. a file appeared at the canonical path
     * after our check, so the updater correctly refuses to replace
     * it).  If a plausible canonical ELF is present now, tile
     * registration may legitimately proceed on that file; the tile
     * claim must not credit the updater for it. */
    if(tile_canonical_eboot_ok(cerr, sizeof(cerr), &absent) == 0) {
      return 0;
    }
    if(err && errlen) {
      snprintf(err, errlen,
               "canonical eboot absent and verified install of the "
               "running release was refused: %s "
               "(update_install_running_if_missing: %s); tile not "
               "registered; install the websrv package into "
               "/data/homebrew/PS5ISOManager or use Payload updates, "
               "then relaunch",
               cerr, uerr[0] ? uerr : "no reason given");
    }
    return -1;
  }

  /* arc == 0: accepted.  arc == -2: a job this process already
   * started (UI update/check, or an earlier tile attempt this
   * launch) is running - await that one job, never start another. */
  memset(&st, 0, sizeof(st));
  for(waited = 0;; waited++) {
    update_status(&st);
    if(!st.busy) {
      break;
    }
    if(waited >= TILE_UPDATE_POLL_SECONDS) {
      if(err && errlen) {
        snprintf(err, errlen,
                 "canonical eboot still being installed after %ds "
                 "(update state %s, version %s); tile not yet "
                 "registered; relaunch later to finish - the running "
                 "job will be awaited, not duplicated",
                 TILE_UPDATE_POLL_SECONDS, st.state ? st.state : "?",
                 st.version[0] ? st.version : "(checking)");
      }
      return -1;
    }
    sleep_ms(1000);
  }

  /* Terminal outcome: register only on a actually-present plausible
   * canonical ELF, whatever job installed it.  "done" is the
   * verified install-if-missing outcome; "error"/"unverified" (and
   * any other state leaving the file absent) fail exactly with the
   * updater's own reason, never a fabricated success. */
  if(tile_canonical_eboot_ok(cerr, sizeof(cerr), &absent) == 0) {
    return 0;
  }
  if(err && errlen) {
    snprintf(err, errlen,
             "canonical eboot still absent/unusable after the "
             "verified install attempt (update state %s%s%s%s): %s; "
             "tile not registered; install the websrv package into "
             "/data/homebrew/PS5ISOManager or retry via Payload "
             "updates, then relaunch",
             st.state ? st.state : "?",
             st.version[0] ? ", version " : "", st.version,
             st.error[0] ? ": " : "", st.error[0] ? st.error : cerr);
  }
  return -1;
}

int
platform_install_xmb_tile(char *err, size_t errlen) {
  char absent_err[384] = "";
  int  absent = 0;

  if(err && errlen) {
    err[0] = '\0';
  }
  if(tile_canonical_eboot_ok(absent_err, sizeof(absent_err), &absent) != 0) {
    if(!absent) {
      /* Present but implausible, or unstatable: report exactly,
       * replace nothing, and do not ask the updater to install
       * over a file whose state is not proven absence. */
      if(err && errlen) {
        snprintf(err, errlen, "%s; tile not registered; reinstall the "
                 "websrv package into "
                 "/data/homebrew/PS5ISOManager",
                 absent_err);
      }
      return -1;
    }
    /* Proven absent: persist the exact running official release
     * first (metadata-verified, no-replace), then re-check. */
    if(tile_install_canonical_via_updater(err, errlen) != 0) {
      return -1;
    }
    if(tile_canonical_eboot_ok(absent_err, sizeof(absent_err), &absent) !=
       0) {
      if(err && errlen) {
        snprintf(err, errlen, "%s; tile not registered", absent_err);
      }
      return -1;
    }
  }
  /* No payload.elf copy: the tile page's canonical launch is the
   * mechanism, and update.c keeps that one file current. */
  return xmb_tile_install(NULL, err, errlen);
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
