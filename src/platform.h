/* PS5 USB ISO Manager - platform abstraction (PS5 payload / host test build)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* PS5/FreeBSD 11 uses MNAMELEN (88) and MFSNAMELEN (16). Keep the
 * larger host destination for Linux paths without inflating thousands
 * of PS5 mount entries. */
#ifdef __PROSPERO__
#define PLATFORM_MOUNT_FIELD_MAX 88
#define PLATFORM_MOUNT_TYPE_MAX 16
#else
#define PLATFORM_MOUNT_FIELD_MAX 1024
#define PLATFORM_MOUNT_TYPE_MAX 64
#endif

typedef struct {
  char source[PLATFORM_MOUNT_FIELD_MAX];
  char mountpoint[PLATFORM_MOUNT_FIELD_MAX];
  char fstype[PLATFORM_MOUNT_TYPE_MAX];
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
  char     provider_id[256]; /* optional PS5 GEOM identifier */
} platform_media_info_t;

/* Expose the real filesystem root (payloads may start chrooted). */
int platform_switch_root(char *msg, size_t msglen);

/* Returns the number of mounts, or -1 on any failure.  -1 also covers
 * truncation: if the complete list does not fit in max entries (or a
 * field does not fit its buffer) the caller must not treat a partial
 * list as complete, so this fails closed instead.  On PS5 the
 * snapshot is a direct getfsstat(MNT_NOWAIT) walk (never MNT_WAIT,
 * which can block forever refreshing a removed USB filesystem);
 * on failure errno is set to the positive kernel errno when one
 * exists and the failure is logged with its reason. */
int platform_list_mounts(mount_info_t *out, int max);

/* Same snapshot as platform_list_mounts, plus a human-readable
 * failure reason in err[0..errlen) on -1 (e.g. the getfsstat errno,
 * a capacity/truncation refusal, or a statfs ABI mismatch) so
 * diagnostics can show *why* the mount state is unknown instead of
 * a bare "unknown".  errno is likewise set on failure.  A NULL/empty
 * err buffer is allowed and behaves exactly like
 * platform_list_mounts. */
int platform_list_mounts_ex(mount_info_t *out, int max, char *err,
                            size_t errlen);

#define PLATFORM_MOUNT_LIMIT 8192

/* Obtain one complete snapshot. EOVERFLOW means the caller's buffer
 * was too small, so retry with more entries.  Plausibly transient
 * enumeration failures (EAGAIN/EINTR/EIO/EBUSY - e.g. the table
 * changing while a USB device is mounted/unmounted/rescanned) are
 * retried a few times at the same capacity before failing closed;
 * every other error fails closed immediately with its reason kept.
 * A successful retry returns a complete snapshot exactly like a
 * first-try success: completeness is never traded for availability. */
static inline mount_info_t *
platform_read_mounts(int *count, char *err, size_t errlen) {
  *count = -1;
  for(int cap = 256; cap <= PLATFORM_MOUNT_LIMIT; cap *= 2) {
    mount_info_t *mounts = malloc((size_t)cap * sizeof(*mounts));
    int           failure = EOVERFLOW;

    if(!mounts) {
      if(err && errlen) {
        snprintf(err, errlen, "Not enough memory for the mount table");
      }
      errno = ENOMEM;
      return NULL;
    }
    for(int attempt = 0; attempt < 3; attempt++) {
      int n = platform_list_mounts_ex(mounts, cap, err, errlen);

      if(n >= 0) {
        *count = n;
        return mounts;
      }
      failure = errno;
      if(failure == EOVERFLOW) {
        break; /* grow the buffer */
      }
      if(failure != EAGAIN && failure != EINTR && failure != EIO &&
         failure != EBUSY) {
        free(mounts);
        errno = failure;
        return NULL;
      }
      if(attempt < 2) {
        usleep(50 * 1000);
      }
    }
    free(mounts);
    if(failure != EOVERFLOW) {
      errno = failure;
      return NULL;
    }
    if(cap == PLATFORM_MOUNT_LIMIT) {
      errno = EOVERFLOW;
      return NULL;
    }
  }
  errno = EOVERFLOW;
  return NULL;
}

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

/* 1 if both snapshots name the same device node (device/fsdev/inode,
 * file type and any available provider ID; geometry is compared
 * separately by the caller), else 0.
 * Detects a same-size replacement of the node at a path, which a size
 * comparison alone cannot. */
int platform_media_identity_equal(const platform_media_info_t *a,
                                  const platform_media_info_t *b);

/* Returns 0 on success and fills size/sector. Negative errno on failure.
 * Implemented via a single open + descriptor geometry query. */
int platform_media_size(const char *path, uint64_t *size, unsigned *sector);

/* Strictly read-only media probe used by the diagnostic scan and any
 * Inspect-only path.
 *
 * It opens the node O_RDONLY exactly once, takes identity/geometry from
 * that descriptor, and closes it.  It never opens O_RDWR and never
 * writes, unmounts, chmods or otherwise changes permissions/device
 * state.  A successful probe therefore does NOT certify writability.
 *
 * write_state is PLATFORM_WRITE_UNKNOWN unless a platform can answer a
 * read-only write-protection question without a write-capable open.  It
 * is never set to a guessed "writable" value.  The destructive worker's
 * O_RDWR open immediately before reset is the authoritative check.
 *
 * Returns 0 when identity/geometry were obtained, or a negative errno if
 * the read-only probe itself failed. */
#define PLATFORM_WRITE_UNKNOWN   0
#define PLATFORM_WRITE_READ_ONLY 1

typedef struct {
  platform_media_info_t info;
  int identity_known; /* geometry came from a descriptor for this path */
  int write_state;    /* UNKNOWN, or positively READ_ONLY; never guessed RW */
} platform_media_probe_t;

int platform_probe_media(const char *path, platform_media_probe_t *out);

/* Returns 0 on success, errno on failure. */
int platform_unmount(const char *mountpoint);
void platform_sync(void);

/* Describe the credentials this process holds when it opens a disk
 * (read-only; changes nothing).  Diagnostics uses it to tell a console
 * permission refusal apart from media that reports itself
 * write-protected. */
void platform_process_info(char *out, size_t outsz);

/* Name this process for the console process manager (best effort;
 * host build is a no-op). */
void platform_set_process_title(const char *title);

/* Idempotently create the manager's own folders (download root,
 * canonical install dir, tile directory) on the PS5.  Existing
 * directories are left in place (and chmod-migrated to shared
 * access where owned by this process).  Failures are logged and
 * never block startup: later operations re-ensure their own paths. */
void platform_ensure_app_dirs(void);

/* Report the FreeBSD CAM write-protect detection knob
 * (kern.cam.da.disable_wp_detection) read-only: present/enabled/
 * disabled/unavailable.  Diagnostics uses it to explain an EROFS
 * write refusal; nothing here changes the setting. */
void platform_wp_detection_state(char *out, size_t outsz);

void platform_notify(const char *msg);
void platform_log(const char *msg);

/* Open url in the console browser.  PS5: sceUserServiceInitialize(0),
 * sceSystemServiceLaunchWebBrowser(url, 0), then terminate - the pair is
 * scoped to this call only.  Returns 0 on success, -1 on failure.  The
 * host build is headless: it launches nothing and always returns -1. */
int platform_open_browser(const char *url);

/* Home-screen (XMB) tile, single-title AppInstUtil registration (see
 * tools/xmb-installer/tile_install.h for the mechanism and limits).
 * PS5: requires the canonical installed eboot
 * (PLATFORM_ETCHER_INSTALLED_PATH below) to exist as a plausible ELF
 * by registration time (or installs the verified running release
 * there first, below) - a tile pointing at argv[0] would be dead
 * after Quit because loaders do not reliably back argv[0] by a real
 * file - then registers title ISOM00001 exactly once via the
 * documented single-title call.
 * Idempotent (already-registered is a no-op), never unregisters or
 * overwrites an existing title/file, changes no credentials, and is
 * meant to be called in the background: main() runs it on a detached
 * thread after the listeners are bound so it can neither delay nor
 * fail startup.  When the canonical eboot is absent (proven ENOENT)
 * the PS5 implementation first asks the updater, via
 * update_install_running_if_missing(), to fetch + metadata-verify
 * the exact running release into that path (accepted/already-running
 * are polled via update_status() to a bounded terminal outcome; no
 * second job is ever started) and registers the tile only once a
 * plausible canonical ELF is actually present afterwards.  Returns
 * PLATFORM_XMB_TILE_INSTALLED (registered by this call, verified in
 * appmeta), PLATFORM_XMB_TILE_ALREADY (registered previously,
 * nothing changed), PLATFORM_XMB_TILE_PENDING (submitted, appmeta
 * not yet visible), or -1 with err holding the exact failure
 * (failing call/path/errno/SCE code/update state).  Host build:
 * always -1, "PS5 only" (main() does not call it there). */
#define PLATFORM_XMB_TILE_INSTALLED 0
#define PLATFORM_XMB_TILE_ALREADY   1
/* Registration submitted successfully but appmeta was not visible
 * within the bounded verification poll: submitted, NOT verified
 * installed.  The next launch verifies via the already-registered
 * check; callers must not report this as installed. */
#define PLATFORM_XMB_TILE_PENDING   2
int platform_install_xmb_tile(char *err, size_t errlen);

/* Fixed self-restart target: the installed homebrew eboot and the
 * ps5-payload-elfldr socket-server port (see PLATFORM_ELFLDR_PORT). */
#define PLATFORM_ETCHER_INSTALLED_PATH "/data/homebrew/PS5ISOManager/eboot.elf"
#define PLATFORM_ELFLDR_PORT           9021

/* Build the single elfldr restart URI this payload may ever submit:
 *   file:///data/homebrew/PS5ISOManager/eboot.elf?pipe=0&args=<encoded>
 * Protocol (upstream ps5-payload-elfldr socksrv.c): one URI line is read
 * (payload_readuri), file:/ content is loaded (uri_get_content), and the
 * pipe/args query values are percent-decoded (uri_get_param) before args
 * is split on spaces (args_split).  pipe=0 spawns the payload with no
 * stdio/file-descriptor pipe back to the loader connection.  The args
 * value is percent-encoded so its spaces cannot be mistaken for URI
 * syntax.  Only the validated effective --port, the effective --bind
 * (localhost|all) and --no-browser (only when it was used) are encoded;
 * the access key is never sent to the loader.  Returns 0 on success and
 * -1 on an invalid port or a too-small output buffer (out is emptied). */
static inline int
platform_build_elfldr_restart_uri(char *out, size_t outsz, int port,
                                  int loopback, int no_browser) {
  static const char hex[] = "0123456789ABCDEF";
  char            args[128];
  char            enc[384];
  size_t          enclen = 0;
  int             n;

  if(out && outsz) {
    out[0] = '\0';
  }
  if(!out || !outsz || port <= 0 || port > 65535) {
    return -1;
  }

  n = snprintf(args, sizeof(args), "--port %d --bind %s%s", port,
               loopback ? "localhost" : "all",
               no_browser ? " --no-browser" : "");
  if(n < 0 || n >= (int)sizeof(args)) {
    return -1;
  }

  for(size_t i = 0; args[i]; i++) {
    unsigned char c = (unsigned char)args[i];
    int unreserved  = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                      (c >= '0' && c <= '9') || c == '-' || c == '.' ||
                      c == '_' || c == '~';

    if(unreserved) {
      enc[enclen++] = (char)c;
    } else {
      if(enclen + 3 >= sizeof(enc)) {
        return -1;
      }
      enc[enclen++] = '%';
      enc[enclen++] = hex[(c >> 4) & 0xf];
      enc[enclen++] = hex[c & 0xf];
    }
  }
  enc[enclen] = '\0';

  n = snprintf(out, outsz, "file://%s?pipe=0&args=%s",
               PLATFORM_ETCHER_INSTALLED_PATH, enc);
  if(n < 0 || n >= (int)outsz) {
    out[0] = '\0'; /* cleared, not a truncated URI, on failure */
    return -1;
  }
  return 0;
}

/* Prepare a controlled self-restart, before the HTTP reply/shutdown that
 * will trigger it.  PS5: make a bounded (5s) loopback connection to
 * elfldr on 127.0.0.1:9021 and KEEP the successful socket inside the
 * platform layer; nothing is sent yet.  The send is deliberately
 * deferred to platform_submit_elfldr_restart(): this signature carries
 * no port/bind/no-browser args to encode, and sending in prepare would
 * let elfldr read and spawn the new payload while this process still
 * holds the Etcher listening port (the new instance would then fail to
 * bind).  Holding the socket open proves a loader is reachable before
 * the caller commits to replying/shutting down, so on failure the
 * caller can refuse the restart and keep serving.  On failure returns
 * -1 and, when err/errlen allow, explains why (e.g. no compatible
 * loader listening).  Safe to call again while a prepared socket is
 * held: it returns 0 and keeps that socket.  Host build: always
 * refuses (-1, PS5-only) and connects to nothing. */
int platform_prepare_update_restart(char *err, size_t errlen);

/* Submit (handoff) the fixed restart URI on the prepared socket (or a
 * fresh bounded loopback connection to loader_port if none is held).
 * Sends one URI line, waits (bounded) for the loader to finish and
 * close: any error bytes from elfldr, a send/connect failure or a
 * timeout are -1, a clean EOF with no bytes is 0 (with pipe=0 a later
 * spawn failure inside elfldr is not reported back - that blind spot
 * is inherent to pipe=0).  The prepared socket, if any, is always
 * consumed/closed by this call, so it stays open only until the
 * handoff completes.  Callers must call this only after the HTTP
 * listener has closed. */
int platform_submit_elfldr_restart(int loader_port, int port, int loopback,
                                   int no_browser);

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
