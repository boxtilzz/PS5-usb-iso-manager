/* PS5 Etcher - image/drive discovery
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "scan.h"
#include "download.h"
#include "platform.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define SCAN_MAX_DEPTH 3
#define SCAN_MAX_FILES 4096

const char *
image_kind_name(int kind) {
  switch(kind) {
  case IMG_KIND_PUP: return "pup";
  case IMG_KIND_IMG: return "img";
  default: return "iso";
  }
}

static int
kind_for_name(const char *name) {
  const char *ext = strrchr(name, '.');
  size_t      namelen = strlen(name);

  if(!ext) {
    return -1;
  }
  ext++;

  /* Compressed images: classify by the inner name ("disk.img.xz"
   * flashes as IMG; the xz magic is verified by the probe). */
  if(!strcasecmp(ext, "xz")) {
    const char *inner_ext = NULL;
    size_t      i;
    for(i = 0; i + 1 < namelen - 2; i++) {
      if(name[i] == '.') {
        inner_ext = name + i + 1;
      }
    }
    if(!inner_ext) {
      return IMG_KIND_IMG; /* bare "disk.xz": probe decides */
    }
    /* classify by inner extension below (ext := inner) */
    ext = inner_ext;
    if(!strcasecmp(ext, "iso")) {
      return IMG_KIND_ISO;
    }
    if(!strcasecmp(ext, "img") || !strcasecmp(ext, "dmg") ||
       !strcasecmp(ext, "raw") || !strcasecmp(ext, "bin")) {
      return IMG_KIND_IMG;
    }
    return IMG_KIND_IMG; /* unknown inner ext: probe by magic decides */
  }

  if(!strcasecmp(ext, "pup")) {
    return IMG_KIND_PUP;
  }
  if(!strcasecmp(ext, "iso")) {
    return IMG_KIND_ISO;
  }
  if(!strcasecmp(ext, "img") || !strcasecmp(ext, "dmg") ||
     !strcasecmp(ext, "raw")) {
    return IMG_KIND_IMG;
  }
  return -1;
}

static int
cmp_image(const void *a, const void *b) {
  const image_info_t *x = a, *y = b;
  int rc = strcmp(path_basename(x->name), path_basename(y->name));
  return rc ? rc : strcmp(x->path, y->path);
}

static void
add_image(image_info_t *out, int *count, int max, const char *path,
          const struct stat *st, int kind) {
  if(*count >= max) {
    return;
  }
  for(int i = 0; i < *count; i++) {
    if(!strcmp(out[i].path, path)) {
      return;
    }
  }

  snprintf(out[*count].path, sizeof(out[*count].path), "%s", path);
  snprintf(out[*count].name, sizeof(out[*count].name), "%s",
           path_basename(path));
  out[*count].size = (uint64_t)st->st_size;
  out[*count].kind = kind;
  out[*count].dev  = (uint64_t)st->st_dev;
  out[*count].ino  = (uint64_t)st->st_ino;
#if defined(__linux__)
  out[*count].mtime_sec  = (int64_t)st->st_mtim.tv_sec;
  out[*count].mtime_nsec = (long)st->st_mtim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__)
  out[*count].mtime_sec  = (int64_t)st->st_mtimespec.tv_sec;
  out[*count].mtime_nsec = (long)st->st_mtimespec.tv_nsec;
#else
  out[*count].mtime_sec  = (int64_t)st->st_mtime;
  out[*count].mtime_nsec = 0;
#endif
  (*count)++;
}

struct scan_ctx {
  image_info_t *out;
  int          *count;
  int           max;
  int           depth;
};

static void
scan_dir(struct scan_ctx *s, const char *base) {
  DIR           *dir;
  struct dirent *dp;
  struct stat    st;
  char           path[512];

  if(s->depth > SCAN_MAX_DEPTH) {
    return;
  }

  dir = opendir(base);
  if(!dir) {
    return;
  }

  while(*s->count < s->max && (dp = readdir(dir))) {
    if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..") ||
       dp->d_name[0] == '.') {
      continue;
    }

    if(snprintf(path, sizeof(path), "%s/%s", base, dp->d_name) >= (int)sizeof(path)) {
      continue;
    }

    if(lstat(path, &st) != 0) {
      continue;
    }
    if(S_ISLNK(st.st_mode)) {
      continue;
    }

    if(S_ISDIR(st.st_mode)) {
      s->depth++;
      scan_dir(s, path);
      s->depth--;
      continue;
    }

    if(!S_ISREG(st.st_mode)) {
      continue;
    }

    int kind = kind_for_name(dp->d_name);
    if(kind >= 0 && st.st_size > 0) {
      add_image(s->out, s->count, s->max, path, &st, kind);
    }
  }

  closedir(dir);
}

int
scan_images(image_info_t *out, int max, char *err, size_t errlen) {
  (void)errlen;
  const char *roots_env = platform_is_ps5() ? NULL : getenv("ETCHER_ROOTS");
  struct scan_ctx s = {out, NULL, max, 0};
  int    count = 0;
  int    nroots = 0;
  char   roots_copy[1024];
  const char *roots[32];
  mount_info_t *mounts = NULL;

  s.count = &count;

  if(roots_env && *roots_env) {
    snprintf(roots_copy, sizeof(roots_copy), "%s", roots_env);
    char *save = NULL;
    for(char *tok = strtok_r(roots_copy, ":", &save);
        tok && nroots < 32; tok = strtok_r(NULL, ":", &save)) {
      roots[nroots++] = tok;
    }
  } else {
    const char *downloads = DOWNLOAD_PS5_DIR;
    if(!platform_is_ps5()) {
      downloads = getenv("ETCHER_DOWNLOAD_DIR");
      if(!downloads || !*downloads) {
        downloads = "downloads";
      }
    }
    roots[nroots++] = downloads;
    if(platform_is_ps5() && nroots < 32) {
      /* Alternate shared root used when the primary directory is
       * owned by another payload credential context. */
      roots[nroots++] = DOWNLOAD_PS5_DIR_ALT;
    }
    if(platform_is_ps5()) {
      int nmounts;
      mounts = platform_read_mounts(&nmounts, NULL, 0);
      for(int i = 0; i < nmounts && nroots < 32; i++) {
        char disk[16];
        if(platform_usb_mountpoint(mounts[i].mountpoint) &&
           extract_disk(mounts[i].source, disk, sizeof(disk)) == 0) {
          roots[nroots++] = mounts[i].mountpoint;
        }
      }
    }
  }

  for(int i = 0; i < nroots; i++) {
    struct stat st;

    if(stat(roots[i], &st) != 0 || !S_ISDIR(st.st_mode)) {
      continue;
    }
    s.depth = 0;
    scan_dir(&s, roots[i]);
  }

  if(count > 1) {
    qsort(out, (size_t)count, sizeof(image_info_t), cmp_image);
  }
  free(mounts);

  err[0] = '\0';
  return count;
}

/* ------------------------------------------------------------------ */
/* app download roots, staging sweep (BFpilot private-staging pattern) */
/* ------------------------------------------------------------------ */

/* The app's own download roots (never USB mounts): primary + shared
 * alternate on PS5; ETCHER_ROOTS / ETCHER_DOWNLOAD_DIR on host builds.
 * `copy` backs the ETCHER_ROOTS tokenisation. */
static int
collect_app_roots(const char **roots, int max, char *copy, size_t copylen) {
  int n = 0;
  const char *roots_env = platform_is_ps5() ? NULL : getenv("ETCHER_ROOTS");

  if(roots_env && *roots_env && max > 0) {
    snprintf(copy, copylen, "%s", roots_env);
    char *save = NULL;
    for(char *tok = strtok_r(copy, ":", &save);
        tok && n < max; tok = strtok_r(NULL, ":", &save)) {
      roots[n++] = tok;
    }
    return n;
  }
  if(platform_is_ps5()) {
    roots[n++] = DOWNLOAD_PS5_DIR;
    if(n < max) {
      roots[n++] = DOWNLOAD_PS5_DIR_ALT;
    }
  } else {
    const char *d = getenv("ETCHER_DOWNLOAD_DIR");

    roots[n++] = (d && *d) ? d : "downloads";
  }
  return n;
}

int
scan_image_in_app_roots(const char *path) {
  const char *roots[8];
  char        copy[1024];
  int         n;

  if(!path) {
    return 0;
  }
  n = collect_app_roots(roots, 8, copy, sizeof(copy));
  for(int i = 0; i < n; i++) {
    size_t rl = strlen(roots[i]);

    while(rl > 1 && roots[i][rl - 1] == '/') {
      rl--;
    }
    if(!strncmp(path, roots[i], rl) && path[rl] == '/') {
      return 1;
    }
  }
  return 0;
}

/* Download staging dirs are created by mkdtemp(".download-XXXXXX")
 * inside a download root and hold a single "image.part" (HTTP) or
 * "payload.part" (torrent) file.  A crash mid-download orphans them;
 * scan already skips dot-names, but the bytes stay on disk.  The
 * sweep removes only exact-template dirs containing only known
 * staging payload files; anything else is left untouched. */
static int
staging_dir_name(const char *name) {
  if(strncmp(name, ".download-", 10) != 0 || strlen(name) != 16) {
    return 0;
  }
  for(int i = 10; i < 16; i++) {
    unsigned char c = (unsigned char)name[i];

    if(!isalnum(c) && c != '_' && c != '-') {
      return 0;
    }
  }
  return 1;
}

static int
sweep_one_staging_dir(int rootfd, const char *name) {
  struct stat st;
  char        entries[8][32];
  int         nentries = 0;
  int         subfd;

  if(port_fstatat(rootfd, name, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
     !S_ISDIR(st.st_mode)) {
    return 0;
  }
  subfd = openat(rootfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(subfd < 0) {
    return 0;
  }
  {
    int   dfd = dup(subfd);
    DIR  *dir = dfd >= 0 ? fdopendir(dfd) : NULL;
    struct dirent *dp;

    if(!dir) {
      if(dfd >= 0) {
        close(dfd);
      }
      close(subfd);
      return 0;
    }
    while((dp = readdir(dir)) != NULL) {
      if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..")) {
        continue;
      }
      if(strcmp(dp->d_name, "image.part") &&
         strcmp(dp->d_name, "payload.part")) {
        closedir(dir);
        close(subfd);
        return 0; /* unknown content: never delete recursively */
      }
      if(nentries >= 8) {
        closedir(dir);
        close(subfd);
        return 0;
      }
      snprintf(entries[nentries++], sizeof(entries[0]), "%s", dp->d_name);
    }
    closedir(dir);
  }
  for(int i = 0; i < nentries; i++) {
    if(port_fstatat(subfd, entries[i], &st, AT_SYMLINK_NOFOLLOW) != 0 ||
       !S_ISREG(st.st_mode) ||
       port_unlinkat(subfd, entries[i], 0) != 0) {
      close(subfd);
      return 0;
    }
  }
  close(subfd);
  return port_unlinkat(rootfd, name, AT_REMOVEDIR) == 0;
}

int
scan_sweep_staging(void) {
  const char *roots[8];
  char        copy[1024];
  char        names[256][20];
  int         swept = 0;
  int         nroots = collect_app_roots(roots, 8, copy, sizeof(copy));

  for(int i = 0; i < nroots; i++) {
    int rootfd = open(roots[i],
                      O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int nnames = 0;

    if(rootfd < 0) {
      continue;
    }
    {
      int dfd = dup(rootfd);
      DIR *dir = dfd >= 0 ? fdopendir(dfd) : NULL;
      struct dirent *dp;

      if(!dir) {
        if(dfd >= 0) {
          close(dfd);
        }
        close(rootfd);
        continue;
      }
      while((dp = readdir(dir)) != NULL && nnames < 256) {
        if(staging_dir_name(dp->d_name)) {
          snprintf(names[nnames++], sizeof(names[0]), "%s", dp->d_name);
        }
      }
      closedir(dir);
    }
    for(int k = 0; k < nnames; k++) {
      if(sweep_one_staging_dir(rootfd, names[k])) {
        swept++;
      }
    }
    close(rootfd);
  }
  return swept;
}

/* ------------------------------------------------------------------ */
/* typed diagnosis                                                     */
/* ------------------------------------------------------------------ */

const char *
drive_diag_name(int diag) {
  switch(diag) {
  case DRIVE_DIAG_OK: return "ok";
  case DRIVE_DIAG_MOUNTED_USB: return "mounted_usb";
  case DRIVE_DIAG_METADATA_CORRUPT: return "metadata_corrupt";
  case DRIVE_DIAG_METADATA_UNREADABLE: return "metadata_unreadable";
  case DRIVE_DIAG_BUSY: return "busy";
  case DRIVE_DIAG_UNSUPPORTED_GEOMETRY: return "unsupported_geometry";
  case DRIVE_DIAG_READ_ONLY: return "read_only";
  case DRIVE_DIAG_ACCESS_DENIED: return "access_denied";
  case DRIVE_DIAG_IO_ERROR: return "io_error";
  case DRIVE_DIAG_UNKNOWN_IDENTITY: return "unknown_identity";
  case DRIVE_DIAG_PROTECTED: return "protected";
  case DRIVE_DIAG_MOUNTS_UNKNOWN: return "mounts_unknown";
  default: return "unknown";
  }
}

const char *
drive_diag_label(int diag) {
  switch(diag) {
  case DRIVE_DIAG_OK: return "Ready to recover";
  case DRIVE_DIAG_MOUNTED_USB: return "Mounted removable media";
  case DRIVE_DIAG_METADATA_CORRUPT: return "Old metadata corrupt";
  case DRIVE_DIAG_METADATA_UNREADABLE:
    return "Old metadata unreadable (GUIDs can still be rebuilt)";
  case DRIVE_DIAG_BUSY: return "Drive busy - rescan";
  case DRIVE_DIAG_UNSUPPORTED_GEOMETRY: return "Unsupported geometry";
  case DRIVE_DIAG_READ_ONLY: return "Write-protected media";
  case DRIVE_DIAG_ACCESS_DENIED: return "Write access denied";
  case DRIVE_DIAG_IO_ERROR: return "Media I/O failure";
  case DRIVE_DIAG_UNKNOWN_IDENTITY: return "Unknown device identity";
  case DRIVE_DIAG_PROTECTED: return "System/extended-storage disk";
  case DRIVE_DIAG_MOUNTS_UNKNOWN: return "Mount state unknown";
  default: return "Unknown state";
  }
}

int
drive_diag_allows_recover(int diag) {
  return diag == DRIVE_DIAG_OK || diag == DRIVE_DIAG_MOUNTED_USB ||
         diag == DRIVE_DIAG_METADATA_CORRUPT ||
         diag == DRIVE_DIAG_METADATA_UNREADABLE;
}

int
drive_diag_from_errno(int err) {
  if(err < 0) {
    err = -err;
  }
  switch(err) {
  case EBUSY:
  case EAGAIN:
    return DRIVE_DIAG_BUSY;
  case EROFS:
    return DRIVE_DIAG_READ_ONLY;
  case EACCES:
  case EPERM:
    return DRIVE_DIAG_ACCESS_DENIED;
  case EINVAL:
  case ENOTTY:
  case ENODEV:
  case ENXIO:
  case EOVERFLOW:
    return DRIVE_DIAG_UNSUPPORTED_GEOMETRY;
  default:
    return DRIVE_DIAG_IO_ERROR;
  }
}

/* Classify the complete mount snapshot for one whole disk.  This is the
 * single place that decides whether a mount is ordinary removable media
 * (platform_usb_mountpoint) or a system/extended-storage mount, and it
 * never treats an unknown/truncated snapshot as mount-free. */
static int
diag_mounts(const mount_info_t *mounts, int n, const char *disk,
            int *mount_count_out, int *mounted_out,
            char *reason, size_t reasonlen,
            char *action, size_t actionlen) {
  int  count = 0;
  int  protected_ = 0;
  char first_usb[256] = "";
  char first_protected[256] = "";

  if(reason && reasonlen) {
    reason[0] = '\0';
  }
  if(action && actionlen) {
    action[0] = '\0';
  }
  if(mount_count_out) {
    *mount_count_out = 0;
  }
  if(mounted_out) {
    *mounted_out = 0;
  }

  if(!mounts || n < 0) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "mount inventory could not be read completely; the mount "
               "state of %s is unknown", disk);
    }
    if(action && actionlen) {
      snprintf(action, actionlen,
               "Eject and reconnect the drive, then rescan. Recovery stays "
               "blocked until the mount state can be verified.");
    }
    return DRIVE_DIAG_MOUNTS_UNKNOWN;
  }

  for(int i = 0; i < n; i++) {
    char mdisk[16];

    if(extract_disk(mounts[i].source, mdisk, sizeof(mdisk)) != 0 ||
       strcmp(mdisk, disk)) {
      continue;
    }

    count++;
    if(!platform_usb_mountpoint(mounts[i].mountpoint)) {
      if(!protected_ && reason && reasonlen) {
        snprintf(first_protected, sizeof(first_protected),
                 "%s has a system/extended-storage mount at %s (%s); "
                 "recovery would destroy non-removable data", disk,
                 mounts[i].mountpoint, mounts[i].fstype);
      }
      protected_ = 1;
    } else if(!first_usb[0]) {
      snprintf(first_usb, sizeof(first_usb), "%s", mounts[i].mountpoint);
    }
  }

  if(mount_count_out) {
    *mount_count_out = count;
  }
  if(mounted_out) {
    *mounted_out = count > 0;
  }

  if(protected_) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen, "%s", first_protected);
    }
    if(action && actionlen) {
      snprintf(action, actionlen,
               "Use a different USB stick. Internal/extended-storage disks "
               "stay blocked; this tool will not override that policy.");
    }
    return DRIVE_DIAG_PROTECTED;
  }

  if(count > 0) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "%s has %d removable-media mount%s (first: %s); recovery "
               "will unmount it%s before writing", disk, count,
               count == 1 ? "" : "s", first_usb, count == 1 ? "" : "s");
    }
    if(action && actionlen) {
      snprintf(action, actionlen,
               "Keep the drive connected. Recover USB still verifies and "
               "unmounts only /mnt/usb<digits> mounts before writing, then "
               "rechecks that the disk is unmounted.");
    }
    return DRIVE_DIAG_MOUNTED_USB;
  }

  return DRIVE_DIAG_OK;
}

static uint32_t
scan_rd32le(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
scan_rd64le(const unsigned char *p) {
  return (uint64_t)scan_rd32le(p) | ((uint64_t)scan_rd32le(p + 4) << 32);
}

static uint32_t
scan_crc32(const unsigned char *buf, size_t len) {
  uint32_t crc = 0xFFFFFFFFu;

  for(size_t i = 0; i < len; i++) {
    crc ^= buf[i];
    for(int k = 0; k < 8; k++) {
      crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)-(int32_t)(crc & 1u));
    }
  }
  return ~crc;
}

/* Validate one GPT header without touching partition contents.  Used
 * only to label old metadata as corrupt; recovery does not depend on
 * this passing. */
static int
scan_gpt_header_ok(const unsigned char *h, uint64_t my_lba, uint64_t sectors,
                   char *why, size_t whylen) {
  unsigned char tmp[512];
  uint32_t      hsz;
  uint64_t      alt, entries_lba;
  uint32_t      nentries, entry_size;
  uint64_t      entries_bytes;

  if(memcmp(h, "EFI PART", 8)) {
    snprintf(why, whylen, "missing EFI PART signature");
    return 0;
  }
  hsz = scan_rd32le(h + 12);
  if(hsz < 92 || hsz > 512) {
    snprintf(why, whylen, "invalid header size %u", hsz);
    return 0;
  }
  memcpy(tmp, h, hsz);
  memset(tmp + 16, 0, 4);
  if(scan_crc32(tmp, hsz) != scan_rd32le(h + 16)) {
    snprintf(why, whylen, "header CRC mismatch");
    return 0;
  }
  if(scan_rd64le(h + 24) != my_lba) {
    snprintf(why, whylen, "MyLBA %llu does not match LBA %llu",
             (unsigned long long)scan_rd64le(h + 24),
             (unsigned long long)my_lba);
    return 0;
  }
  alt = scan_rd64le(h + 32);
  if(alt >= sectors || alt == my_lba) {
    snprintf(why, whylen, "AlternateLBA %llu is out of range",
             (unsigned long long)alt);
    return 0;
  }
  entries_lba = scan_rd64le(h + 72);
  nentries    = scan_rd32le(h + 80);
  entry_size  = scan_rd32le(h + 84);
  entries_bytes = (uint64_t)nentries * entry_size;
  /* Bound disk-supplied geometry before any allocation based on
   * it: real GPTs use 128-byte entries and <=128 entries; the
   * field reads below need entry_size >= 56 (fields end at 48). */
  if(nentries == 0 || nentries > 16384 ||
     entry_size < 56 || entry_size > 4096 ||
     entries_bytes > 16 * 1024 * 1024 ||
     entries_lba >= sectors || entries_bytes > (sectors - entries_lba) * 512) {
    snprintf(why, whylen, "partition entry geometry out of range");
    return 0;
  }
  return 1;
}

#define SCAN_MD_OK        0
#define SCAN_MD_CORRUPT   1
#define SCAN_MD_UNREADABLE 2

/* --- leftover-region scan -------------------------------------------
 * Regions outside the partition layout (pre-partition gap,
 * inter-partition free space, tail, stale GPT backup area) are
 * sampled read-only: any nonzero byte means old data survives
 * there — the classic "reflashing over an old install leaves the
 * old world intact in the gaps" failure the user hit.  Sampling
 * is bounded (first 8 KiB + last sector of each gap); it proves
 * presence, not absence beyond the samples. */

struct scan_interval {
  uint64_t lo, hi; /* inclusive LBA range */
};

/* Returns 1 = nonzero found, 0 = all sampled bytes zero,
 * -1 = read error (unknown; must not be reported as clean). */
static int
scan_sample_nonzero(int fd, uint64_t lba, uint64_t nbytes) {
  unsigned char buf[8192];
  uint64_t      total = 0;
  ssize_t       n;

  if(nbytes > sizeof(buf)) {
    nbytes = sizeof(buf);
  }
  while(total < nbytes) {
    size_t want = (size_t)(nbytes - total);

    if(want > sizeof(buf)) {
      want = sizeof(buf);
    }
    n = pread(fd, buf, want, (off_t)(lba * 512 + total));
    if(n <= 0) {
      return -1;
    }
    for(ssize_t i = 0; i < n; i++) {
      if(buf[i] != 0) {
        return 1;
      }
    }
    total += (uint64_t)n;
  }
  return 0;
}

static void
scan_leftover_scan(int fd, const unsigned char *mbr,
                   const unsigned char *hdr, uint64_t sectors,
                   drive_info_t *d) {
  struct scan_interval iv[40];
  int                  niv = 0;
  uint64_t             last_lba = sectors - 1;
  char                 why[128];
  int                  gpt_ok = 0;

  d->leftover_checked = 1;
  d->leftover_regions = 0;
  d->leftover_unknown = 0;
  d->leftover_desc[0] = '\0';

  if(scan_gpt_header_ok(hdr, 1, sectors, why, sizeof(why))) {
    uint64_t entries_lba = scan_rd64le(hdr + 72);
    uint32_t nentries    = scan_rd32le(hdr + 80);
    uint32_t entry_size  = scan_rd32le(hdr + 84);
    uint64_t alt         = scan_rd64le(hdr + 32);
    uint64_t ent_bytes   = (uint64_t)nentries * entry_size;
    uint64_t ent_sectors = (ent_bytes + 511) / 512;

    gpt_ok = 1;
    if(niv < 40) {
      uint64_t ent_hi = entries_lba + ent_sectors - 1;

      if(ent_hi > last_lba) {
        ent_hi = last_lba;
      }
      iv[niv].lo = 0;
      iv[niv].hi = ent_hi;
      niv++;
    }
    {
      unsigned char *entries = malloc(ent_bytes ? ent_bytes : 512);
      int            entries_read = 0;

      if(entries && pread(fd, entries, (size_t)ent_bytes,
                          (off_t)(entries_lba * 512)) == (ssize_t)ent_bytes) {
        entries_read = 1;
      }
      if(!entries_read) {
        /* Without the partition layout every "gap" would be a
         * guess. Report unknown instead of sampling blind. */
        free(entries);
        d->leftover_unknown = 1;
        snprintf(d->leftover_desc, sizeof(d->leftover_desc),
                 "leftover check incomplete (partition entries unreadable)");
        return;
      }
      {
        for(uint32_t i = 0; i < nentries && niv < 38; i++) {
          const unsigned char *e = entries + (size_t)i * entry_size;
          uint64_t             first = scan_rd64le(e + 32);
          uint64_t             last  = scan_rd64le(e + 40);

          if(first == 0 && last == 0) {
            continue;
          }
          /* Skip out-of-device or inverted entries: an unclamped
           * huge first LBA would become a gap bound past the end of
           * the drive, and the sampler's lba * 512 wraps on overflow,
           * silently sampling the wrong sector as "clean".  The
           * region those bytes occupy is still sampled as gap. */
          if(first >= sectors || last < first) {
            continue;
          }
          if(last >= sectors) {
            last = last_lba;
          }
          iv[niv].lo = first;
          iv[niv].hi = last;
          niv++;
        }
      }
      free(entries);
    }
    if(alt < sectors && alt > ent_sectors && niv < 40) {
      /* Covered: backup entry array + backup header only. The
       * tail beyond alt is NOT covered (a copied GPT whose
       * backup sits mid-disk must not hide the tail). */
      iv[niv].lo = alt - ent_sectors;
      iv[niv].hi = alt;
      niv++;
    }
  }

  if(!gpt_ok) {
    /* MBR layout: sector 0 covered, partitions from the entries. */
    if(niv < 40) {
      iv[niv].lo = 0;
      iv[niv].hi = 0;
      niv++;
    }
    for(int k = 0; k < 4 && niv < 40; k++) {
      const unsigned char *e = mbr + 446 + 16 * k;
      uint32_t             type = e[4];
      uint32_t             lba  = scan_rd32le(e + 8);
      uint32_t             count = scan_rd32le(e + 12);

      if(type == 0 || count == 0) {
        continue;
      }
      iv[niv].lo = lba;
      iv[niv].hi = (uint64_t)lba + count - 1;
      if(iv[niv].hi > last_lba) {
        iv[niv].hi = last_lba;
      }
      niv++;
    }
  }

  /* sort intervals by lo (insertion sort, tiny n) */
  for(int i = 1; i < niv; i++) {
    struct scan_interval tmp = iv[i];
    int                  j   = i - 1;

    while(j >= 0 && iv[j].lo > tmp.lo) {
      iv[j + 1] = iv[j];
      j--;
    }
    iv[j + 1] = tmp;
  }

  {
    uint64_t cursor = 0;
    int      gap_index = 0;

    for(int i = 0; i <= niv; i++) {
      uint64_t gap_lo, gap_hi;
      int      is_tail = 0;

      if(i < niv) {
        if(iv[i].lo <= cursor) {
          if(iv[i].hi >= cursor) {
            cursor = iv[i].hi + 1;
          }
          continue;
        }
        gap_lo = cursor;
        gap_hi = iv[i].lo - 1;
      } else {
        if(cursor > last_lba) {
          break;
        }
        gap_lo  = cursor;
        gap_hi  = last_lba;
        is_tail = 1;
      }
      if(gap_hi < gap_lo) {
        continue;
      }
      {
        uint64_t gap_sectors = gap_hi - gap_lo + 1;
        int      sr          = scan_sample_nonzero(fd, gap_lo, 8192);
        int      nonzero     = (sr > 0);

        if(sr < 0) {
          d->leftover_unknown = 1;
        }
        if(sr == 0 && gap_sectors > 16) {
          /* Last 16 sectors of THIS gap, clamped to the gap:
           * start+size ends exactly at gap_hi, never spilling
           * into the following partition. */
          uint64_t tail_start = gap_hi - 15;
          int      sr2        = scan_sample_nonzero(fd, tail_start, 8192);

          if(sr2 > 0) {
            nonzero = 1;
          } else if(sr2 < 0) {
            d->leftover_unknown = 1;
          }
        }
        if(nonzero) {
          char        where[64];
          unsigned char tailsec[512];
          int           stale_gpt = 0;

          if(is_tail &&
             pread(fd, tailsec, sizeof(tailsec),
                   (off_t)(last_lba * 512)) == (ssize_t)sizeof(tailsec) &&
             !memcmp(tailsec, "EFI PART", 8)) {
            stale_gpt = 1;
          }
          if(gap_lo == 0 || (gap_index == 0 && gap_lo <= 2048 && gpt_ok)) {
            snprintf(where, sizeof(where), "pre-partition gap");
          } else if(is_tail) {
            snprintf(where, sizeof(where), "tail after last partition");
          } else {
            snprintf(where, sizeof(where), "free space");
          }
          if(d->leftover_regions == 0) {
            snprintf(d->leftover_desc, sizeof(d->leftover_desc),
                     "%s LBA %llu-%llu has data", where,
                     (unsigned long long)gap_lo,
                     (unsigned long long)gap_hi);
          } else if(strlen(d->leftover_desc) < 200) {
            size_t used = strlen(d->leftover_desc);

            snprintf(d->leftover_desc + used,
                     sizeof(d->leftover_desc) - used, "; %s LBA %llu-%llu",
                     where, (unsigned long long)gap_lo,
                     (unsigned long long)gap_hi);
          }
          if(stale_gpt &&
             strlen(d->leftover_desc) < 220) {
            size_t used = strlen(d->leftover_desc);

            snprintf(d->leftover_desc + used,
                     sizeof(d->leftover_desc) - used,
                     "; stale GPT backup header at last LBA");
          }
          d->leftover_regions++;
        }
      }
      gap_index++;
      if(i < niv) {
        cursor = iv[i].hi + 1;
      }
    }
  }
}

/* Read-only look at the old MBR/GPT.  A blank or MBR-only drive is fine;
 * a recognisable GPT that fails validation (or cannot be read) is
 * reported, but is not itself a reason to refuse a full reset. */
static int
scan_probe_metadata(const char *path, uint64_t size, unsigned sector,
                    char *reason, size_t reasonlen, drive_info_t *d) {
  unsigned char mbr[512];
  unsigned char hdr[512];
  unsigned char backup[512];
  uint64_t      sectors, last_lba, last_off;
  int           fd = -1;
  int           rc;
  int           primary_gpt, backup_gpt, protective_mbr = 0;
  char          why[128];

  if(reason && reasonlen) {
    reason[0] = '\0';
  }
  if(sector != 512 || size < 512) {
    return SCAN_MD_OK; /* geometry classification handles this */
  }
  sectors = size / 512;
  last_lba = sectors - 1;
  last_off = last_lba * 512;

  rc = platform_open_media(path, 0, &fd, NULL);
  if(rc != 0) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "old metadata could not be opened read-only (errno %d)",
               -rc);
    }
    return SCAN_MD_UNREADABLE;
  }

  if(pread(fd, mbr, sizeof(mbr), 0) != (ssize_t)sizeof(mbr)) {
    int e = errno;
    close(fd);
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "old MBR at LBA 0 could not be read (errno %d)", e);
    }
    return SCAN_MD_UNREADABLE;
  }
  if(pread(fd, hdr, sizeof(hdr), 512) != (ssize_t)sizeof(hdr)) {
    int e = errno;
    close(fd);
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "old primary GPT header at LBA 1 could not be read (errno %d)",
               e);
    }
    return SCAN_MD_UNREADABLE;
  }
  if(last_off != 512) {
    if(pread(fd, backup, sizeof(backup), (off_t)last_off) !=
       (ssize_t)sizeof(backup)) {
      int e = errno;
      close(fd);
      if(reason && reasonlen) {
        snprintf(reason, reasonlen,
                 "old backup GPT header at LBA %llu could not be read "
                 "(errno %d)", (unsigned long long)last_lba, e);
      }
      return SCAN_MD_UNREADABLE;
    }
  } else {
    memset(backup, 0, sizeof(backup));
  }
  if(d) {
    scan_leftover_scan(fd, mbr, hdr, sectors, d);
  }
  close(fd);

  primary_gpt = !memcmp(hdr, "EFI PART", 8);
  backup_gpt  = !memcmp(backup, "EFI PART", 8);

  /* Protective MBR is 0xEE in any of the four legacy entries. */
  for(int k = 0; k < 4; k++) {
    if(mbr[446 + 16 * k + 4] == 0xEE) {
      protective_mbr = 1;
      break;
    }
  }

  if(!primary_gpt && !backup_gpt) {
    if(protective_mbr) {
      if(reason && reasonlen) {
        snprintf(reason, reasonlen,
                 "protective MBR is present but the primary GPT header is "
                 "missing");
      }
      return SCAN_MD_CORRUPT;
    }
    return SCAN_MD_OK; /* blank, MBR-only or unrecognised: no promise made */
  }

  if(primary_gpt &&
     !scan_gpt_header_ok(hdr, 1, sectors, why, sizeof(why))) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen, "old primary GPT header is invalid: %s",
               why);
    }
    return SCAN_MD_CORRUPT;
  }
  if(primary_gpt && !backup_gpt) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen,
               "old primary GPT header exists but the backup header at LBA "
               "%llu is missing", (unsigned long long)last_lba);
    }
    return SCAN_MD_CORRUPT;
  }
  if(backup_gpt &&
     !scan_gpt_header_ok(backup, last_lba, sectors, why, sizeof(why))) {
    if(reason && reasonlen) {
      snprintf(reason, reasonlen, "old backup GPT header is invalid: %s", why);
    }
    return SCAN_MD_CORRUPT;
  }
  return SCAN_MD_OK;
}

/* Fill typed fields for a media probe errno.  The error is described as
 * what it actually is; only mount-policy failures are called protected.
 * This is a read-only probe failure, not a writability verdict. */
static void
diag_media_errno(drive_info_t *d, int e) {
  int diag;

  if(e <= 0) {
    e = EIO;
  }
  diag = drive_diag_from_errno(e);
  d->diag = diag;
  snprintf(d->diag_reason, sizeof(d->diag_reason), "%s: read-only probe "
           "failed with errno %d", d->path, e);

  switch(diag) {
  case DRIVE_DIAG_BUSY:
    snprintf(d->diag_action, sizeof(d->diag_action),
             "The drive is busy or being rescanned. Wait a moment, then "
             "rescan; do not retry a write until it settles.");
    break;
  case DRIVE_DIAG_READ_ONLY:
    snprintf(d->diag_action, sizeof(d->diag_action),
             "The platform reports write protection. Remove the physical "
             "lock or use a writable stick; this tool does not bypass it.");
    break;
  case DRIVE_DIAG_ACCESS_DENIED:
    snprintf(d->diag_action, sizeof(d->diag_action),
             "The OS denied access. Fix permissions/privileges outside this "
             "tool; it never bypasses them.");
    break;
  case DRIVE_DIAG_UNSUPPORTED_GEOMETRY:
    snprintf(d->diag_action, sizeof(d->diag_action),
             "Use a USB stick with 512-byte logical sectors and enough "
             "capacity; no write was attempted.");
    break;
  default:
    if(e == ENOENT) {
      snprintf(d->diag_action, sizeof(d->diag_action),
               "The device disappeared during the scan. Reconnect it and "
               "rescan; no write was attempted.");
    } else {
      snprintf(d->diag_action, sizeof(d->diag_action),
               "Rescan or replace the media. Do not retry a write until the "
               "I/O error clears.");
    }
    break;
  }
}

int
device_protected(const char *disk, char *why, size_t whylen) {
  mount_info_t *mounts;
  int           n;
  int           verdict;
  int           count, mounted;
  char          reason[192];
  char          action[192];

  if(why && whylen) {
    why[0] = '\0';
  }

  mounts = platform_read_mounts(&n, NULL, 0);
  if(!mounts) {
    if(why && whylen) {
      snprintf(why, whylen, "cannot enumerate mounts: refusing to touch %s",
               disk);
    }
    return 1;
  }

  verdict = diag_mounts(mounts, n, disk, &count, &mounted, reason,
                        sizeof(reason), action, sizeof(action));
  free(mounts);

  if(verdict == DRIVE_DIAG_PROTECTED ||
     verdict == DRIVE_DIAG_MOUNTS_UNKNOWN) {
    if(why && whylen) {
      snprintf(why, whylen, "%s", reason);
    }
    return 1;
  }
  return 0;
}

int
image_on_disk(const char *path, const char *disk) {
  char mdisk[16];
  int  rc = platform_disk_for_path(path, mdisk, sizeof(mdisk));

  if(rc == -2) {
    /* Cannot tell which disk the source lives on: fail closed. */
    return 1;
  }
  if(rc != 0) {
    return 0;
  }
  return !strcmp(mdisk, disk);
}

int
scan_drives(drive_info_t *out, int max) {
  int nmounts;
  mount_info_t *mounts = platform_read_mounts(&nmounts, NULL, 0);
  int count = scan_drives_snapshot(out, max, mounts, nmounts, 1);
  free(mounts);
  return count;
}

int
scan_drives_snapshot(drive_info_t *out, int max, const mount_info_t *mounts,
                      int nmounts, int probe_metadata) {
  char          disks[ETCHER_MAX_DRIVES][16];
  int           ndisks  = platform_list_disks(disks, ETCHER_MAX_DRIVES);
  int           count   = 0;

  if(nmounts < 0) {
    mounts = NULL;
  }

  for(int i = 0; i < ndisks && count < max; i++) {
    int dup = 0;
    for(int j = 0; j < count; j++) {
      if(!strcmp(out[j].name, disks[i])) {
        dup = 1;
        break;
      }
    }
    if(dup) {
      continue;
    }

    drive_info_t *d = &out[count];
    memset(d, 0, sizeof(*d));
    memcpy(d->name, disks[i], 15); d->name[15] = 0;
    if(platform_disk_path(disks[i], d->path, sizeof(d->path)) != 0) {
      continue;
    }

    /* Mount state first: the same complete snapshot is used for every
     * drive, so a drive cannot be shown mount-free just because a later
     * enumeration failed. */
    char mount_reason[256];
    char mount_action[256];
    int  mount_total = 0;
    int  mount_diag = diag_mounts(mounts, mounts ? nmounts : -1, disks[i],
                                  &mount_total, &d->mounted, mount_reason,
                                  sizeof(mount_reason), mount_action,
                                  sizeof(mount_action));
    d->mounts_known = mounts != NULL;
    if(mount_diag == DRIVE_DIAG_MOUNTS_UNKNOWN ||
       mount_diag == DRIVE_DIAG_PROTECTED) {
      d->protected_ = 1;
    }

    /* Only the first four mountpoints fit in drive_info_t; the count in
     * the typed reason above still reflects the complete snapshot. */
    if(mounts) {
      for(int m = 0; m < nmounts && d->mount_count < 4; m++) {
        char mdisk[16];
        if(extract_disk(mounts[m].source, mdisk, sizeof(mdisk)) == 0 &&
           !strcmp(mdisk, disks[i])) {
          snprintf(d->mounts[d->mount_count], sizeof(d->mounts[0]), "%s",
                   mounts[m].mountpoint);
          d->mount_count++;
        }
      }
    }
    (void)mount_total;

    /* Strictly read-only geometry/identity probe.  Writability is not
     * tested here; Inspect must never request write access. */
    platform_media_probe_t probe;
    int                    rc = platform_probe_media(d->path, &probe);

    if(rc != 0 && (-rc == EIO || -rc == EBUSY || -rc == EAGAIN)) {
      /* One immediate re-probe: a stick still settling after being
       * plugged in can fail its first geometry read.  Still strictly
       * read-only; a second failure below is reported as-is. */
      usleep(100 * 1000);
      rc = platform_probe_media(d->path, &probe);
    }
    int                    media_diag = DRIVE_DIAG_OK;

    if(rc != 0) {
      d->accessible     = 0;
      d->size_known     = 0;
      d->identity_known = 0;
      snprintf(d->access_error, sizeof(d->access_error), "errno %d", -rc);
      diag_media_errno(d, -rc);
      media_diag = d->diag;
    } else {
      d->accessible     = 1;
      d->size_known     = 1;
      d->identity_known = probe.identity_known;
      d->size           = probe.info.size;
      d->sector         = probe.info.sector;
      d->dev_id         = (uint64_t)probe.info.device;
      d->fsdev          = (uint64_t)probe.info.fsdev;
      d->ino            = (uint64_t)probe.info.inode;
      d->write_state    = probe.write_state;

      if(!probe.identity_known) {
        media_diag = DRIVE_DIAG_UNKNOWN_IDENTITY;
        snprintf(d->diag_reason, sizeof(d->diag_reason),
                 "%s: device identity could not be established", d->path);
        snprintf(d->diag_action, sizeof(d->diag_action),
                 "Eject and reconnect the drive, then rescan. No write is "
                 "allowed without a verified identity.");
      } else if(probe.info.sector != 512) {
        media_diag = DRIVE_DIAG_UNSUPPORTED_GEOMETRY;
        snprintf(d->diag_reason, sizeof(d->diag_reason),
                 "%s reports %u-byte logical sectors; recovery requires 512",
                 d->path, probe.info.sector);
        snprintf(d->diag_action, sizeof(d->diag_action),
                 "Use a USB stick with 512-byte logical sectors; no write was "
                 "attempted.");
      } else if(probe.info.size == 0 || probe.info.size % 512) {
        media_diag = DRIVE_DIAG_UNSUPPORTED_GEOMETRY;
        snprintf(d->diag_reason, sizeof(d->diag_reason),
                 "%s reports %llu bytes, not a whole number of 512-byte "
                 "sectors", d->path, (unsigned long long)probe.info.size);
        snprintf(d->diag_action, sizeof(d->diag_action),
                 "Use a USB stick whose size is a multiple of 512 bytes; no "
                 "write was attempted.");
      } else if(probe.info.size / 512 < SCAN_RECOVER_MIN_SECTORS) {
        media_diag = DRIVE_DIAG_UNSUPPORTED_GEOMETRY;
        snprintf(d->diag_reason, sizeof(d->diag_reason),
                 "%s is too small for an empty GPT: %llu sectors, needs at "
                 "least %u", d->path,
                 (unsigned long long)(probe.info.size / 512),
                 SCAN_RECOVER_MIN_SECTORS);
        snprintf(d->diag_action, sizeof(d->diag_action),
                 "Use a larger USB stick; no write was attempted.");
      } else {
        d->geometry_ok = 1;
      }

      if(media_diag == DRIVE_DIAG_OK &&
         probe.write_state == PLATFORM_WRITE_READ_ONLY) {
        media_diag = DRIVE_DIAG_READ_ONLY;
        snprintf(d->diag_reason, sizeof(d->diag_reason),
                 "%s: the platform reports the media is write-protected",
                 d->path);
        snprintf(d->diag_action, sizeof(d->diag_action),
                 "Remove the physical write-protection lock or use a "
                 "writable stick. The tool does not bypass it.");
      }

      if(probe_metadata && !d->protected_ && media_diag == DRIVE_DIAG_OK) {
        char md_reason[192];
        int  md = scan_probe_metadata(d->path, probe.info.size,
                                      probe.info.sector, md_reason,
                                      sizeof(md_reason), d);
        if(md == SCAN_MD_OK) {
          d->metadata_ok = 1;
        } else {
          d->metadata_ok = 0;
          if(md == SCAN_MD_UNREADABLE) {
            media_diag = DRIVE_DIAG_METADATA_UNREADABLE;
            snprintf(d->diag_reason, sizeof(d->diag_reason), "%s: %s",
                     d->path, md_reason);
            snprintf(d->diag_action, sizeof(d->diag_action),
                     "Recover USB can rebuild the drive, but it cannot "
                     "compare the new GUID against the old one. Rescan if the "
                     "read error was transient.");
          } else {
            media_diag = DRIVE_DIAG_METADATA_CORRUPT;
            snprintf(d->diag_reason, sizeof(d->diag_reason), "%s: %s",
                     d->path, md_reason);
            snprintf(d->diag_action, sizeof(d->diag_action),
                     "Recover USB can rebuild the partition table, but old "
                     "GUIDs cannot be trusted or compared. Back up anything "
                     "still readable first.");
          }
        }
      }
    }

    /* Hard mount-policy failures win; otherwise use the actual media
     * diagnosis (so a failed geometry check is never mislabelled as
     * "protected"). */
    if(mount_diag == DRIVE_DIAG_MOUNTS_UNKNOWN ||
       mount_diag == DRIVE_DIAG_PROTECTED) {
      d->diag = mount_diag;
      snprintf(d->protect_reason, sizeof(d->protect_reason), "%s",
               mount_reason);
      snprintf(d->diag_reason, sizeof(d->diag_reason), "%s", mount_reason);
      snprintf(d->diag_action, sizeof(d->diag_action), "%s", mount_action);
    } else if(media_diag != DRIVE_DIAG_OK) {
      d->diag = media_diag;
    } else if(mount_diag == DRIVE_DIAG_MOUNTED_USB) {
      d->diag = DRIVE_DIAG_MOUNTED_USB;
      snprintf(d->diag_reason, sizeof(d->diag_reason), "%s", mount_reason);
      snprintf(d->diag_action, sizeof(d->diag_action), "%s", mount_action);
    } else {
      d->diag = DRIVE_DIAG_OK;
      snprintf(d->diag_reason, sizeof(d->diag_reason),
               "%s is unmounted with known 512-byte geometry; writability "
               "has not been tested by this read-only scan", d->path);
      snprintf(d->diag_action, sizeof(d->diag_action),
               "Recover USB is available for preview. The reset worker tests "
               "O_RDWR access and rechecks confirmation, identity and unmount "
               "state before writing.");
    }

    /* Preview eligibility only: writability is deliberately not required
     * (and never guessed).  The destructive worker's O_RDWR open is the
     * authoritative writable check; a known read-only answer blocks now. */
    d->recoverable =
        drive_diag_allows_recover(d->diag) && d->identity_known &&
        d->geometry_ok && d->write_state != DRIVE_WRITE_READ_ONLY &&
        d->mounts_known && !d->protected_;

    count++;
  }

  return count;
}
