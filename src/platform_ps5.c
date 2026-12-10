/* PS5 Etcher - PS5 payload platform implementation
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "platform.h"
#include "log.h"
#include "util.h"

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdio.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/klog.h>

typedef struct notify_request {
  char useless1[45];
  char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *, size_t, int);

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

int
platform_list_mounts(mount_info_t *out, int max) {
  struct statfs *buf = NULL;
  int            n;

  if(!out || max <= 0) {
    return -1;
  }

  n = getmntinfo(&buf, MNT_WAIT);
  /* A live system always has at least one mount, so 0 (like -1 or a
   * missing buffer) is a failed enumeration, not an empty list:
   * returning 0 here would tell callers "no mount protects this
   * disk" and fail open. */
  if(n <= 0 || !buf) {
    return -1;
  }

  /* Fail closed on truncation: more mounts than fit, or a field that
   * does not fit its buffer, must not look like a complete list. */
  if(n > max) {
    return -1;
  }

  for(int i = 0; i < n; i++) {
    if(strlen(buf[i].f_mntfromname) >= sizeof(out[i].source) ||
       strlen(buf[i].f_mntonname) >= sizeof(out[i].mountpoint) ||
       strlen(buf[i].f_fstypename) >= sizeof(out[i].fstype)) {
      return -1;
    }
    snprintf(out[i].source, sizeof(out[i].source), "%s",
             buf[i].f_mntfromname);
    snprintf(out[i].mountpoint, sizeof(out[i].mountpoint), "%s",
             buf[i].f_mntonname);
    snprintf(out[i].fstype, sizeof(out[i].fstype), "%s",
             buf[i].f_fstypename);
  }

  return n;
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

void
platform_log(const char *msg) {
  klog_printf("[ps5-etcher] %s\n", msg);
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

int
platform_disk_for_path(const char *path, char *disk, size_t outsz) {
  struct statfs st;

  if(statfs(path, &st) != 0) {
    return -2;
  }

  return extract_disk(st.f_mntfromname, disk, outsz) == 0 ? 0 : -1;
}

int
platform_disk_for_fd(int fd, char *disk, size_t outsz) {
  struct statfs st;

  if(fd < 0 || !disk || !outsz) {
    return -2;
  }
  /* fstatfs on the held descriptor: describes the filesystem the
   * descriptor actually belongs to, whatever its pathname does now. */
  if(fstatfs(fd, &st) != 0) {
    return -2;
  }

  return extract_disk(st.f_mntfromname, disk, outsz) == 0 ? 0 : -1;
}
