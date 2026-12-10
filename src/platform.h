/* PS5 Etcher - platform abstraction (PS5 payload / host test build)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

typedef struct {
  char source[256];
  char mountpoint[512];
  char fstype[64];
} mount_info_t;

/* The single allowed-USB-mountpoint policy, shared by scan.c
 * (device_protected) and flash.c (unmount_target) so the two can
 * never drift: exactly /mnt/usb<digits> (e.g. /mnt/usb0) is ordinary
 * removable-media mounting that flashing may undo; a target-disk
 * mount anywhere else - /mnt/usb with no digits, /mnt/usbx,
 * /mnt/usb0x, /data, ... - means a system/extended-storage disk and
 * must be rejected.  Keep this definition in one place only. */
static inline int
platform_usb_mountpoint(const char *mountpoint) {
  const char *p;

  if(!mountpoint || strncmp(mountpoint, "/mnt/usb", 8)) {
    return 0;
  }
  p = mountpoint + 8;
  if(*p < '0' || *p > '9') {
    return 0;
  }
  while(*p >= '0' && *p <= '9') {
    p++;
  }
  return *p == '\0';
}

/* Identity + geometry of a target device node, always obtained from an
 * open file descriptor (fstat/ioctl on that descriptor), never by
 * combining a stat() of the path with a separate open() of the path:
 * those lookups can race a node replacement and describe different
 * devices.  size/sector are the geometry reported by the descriptor;
 * sector is never guessed - an unknown sector size is an error. */
typedef struct {
  dev_t    device; /* st_rdev: device number (block device on PS5) */
  dev_t    fsdev;  /* st_dev: filesystem holding the node */
  ino_t    inode;  /* st_ino: node identity within fsdev */
  mode_t   mode;   /* st_mode */
  uint64_t size;
  unsigned sector;
} platform_media_info_t;

/* Expose the real filesystem root (payloads may start chrooted). */
int platform_switch_root(char *msg, size_t msglen);

/* Returns the number of mounts, or -1 on any failure.  -1 also covers
 * truncation: if the complete list does not fit in max entries (or a
 * field does not fit its buffer) the caller must not treat a partial
 * list as complete, so this fails closed instead. */
int platform_list_mounts(mount_info_t *out, int max);
int platform_list_disks(char names[][16], int max);
int platform_disk_path(const char *name, char *out, size_t outsz);

/* Fill *info from an already-open descriptor.  Returns 0 on success,
 * negative errno on failure (including an unknown sector size). */
int platform_media_info_fd(int fd, platform_media_info_t *info);

/* Open path exactly once (O_RDWR if writable, else O_RDONLY) and fill
 * *info (if non-NULL) from that descriptor, so size, sector and node
 * identity all describe the same opened device.  Returns 0 and stores
 * the descriptor in *fd_out on success; negative errno on failure, in
 * which case no descriptor is leaked.  The caller owns *fd_out and
 * should keep it pinned through any write to the device. */
int platform_open_media(const char *path, int writable, int *fd_out,
                        platform_media_info_t *info_out);

/* 1 if both snapshots name the same device node (device/fsdev/inode and
 * file type; geometry is compared separately by the caller), else 0.
 * Detects a same-size replacement of the node at a path, which a size
 * comparison alone cannot. */
int platform_media_identity_equal(const platform_media_info_t *a,
                                  const platform_media_info_t *b);

/* Returns 0 on success and fills size/sector. Negative errno on failure.
 * Implemented via a single open + descriptor geometry query. */
int platform_media_size(const char *path, uint64_t *size, unsigned *sector);

/* Returns 0 on success, errno on failure. */
int platform_unmount(const char *mountpoint);
void platform_sync(void);

void platform_notify(const char *msg);
void platform_log(const char *msg);

int platform_local_ip(char *out, size_t outsz);
const char *platform_name(void);
uint32_t platform_fw_version(void);
int platform_is_ps5(void);

/* Disk ("da0") that backs a path.  Returns 0 and fills disk if the path
 * is on a da* device, -1 if it is positively not on one, and -2 if that
 * cannot be determined (mount enumeration/statfs failure) - callers
 * that must fail closed treat -2 differently from "not on a disk". */
int platform_disk_for_path(const char *path, char *disk, size_t outsz);

/* Disk ("da0") backing an open file descriptor, determined from the
 * descriptor itself (fstatfs/fstat on fd, matched against the mount
 * table) - never from a pathname, so a replacement of the path after
 * the descriptor was opened cannot change the answer.  Same return
 * convention: 0 on a da* device, -1 positively not on one, -2 if it
 * cannot be determined (lookup failure or ambiguity - fail closed). */
int platform_disk_for_fd(int fd, char *disk, size_t outsz);
