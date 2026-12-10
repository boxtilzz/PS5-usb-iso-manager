/* PS5 Etcher - image/drive discovery
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "scan.h"
#include "download.h"
#include "platform.h"
#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>

#define SCAN_MAX_DEPTH 3
#define SCAN_MAX_FILES 4096

static const char *default_roots[] = {
    "/mnt/usb0", "/mnt/usb1", "/mnt/usb2", "/mnt/usb3",
    "/mnt/usb4", "/mnt/usb5", "/mnt/usb6", "/mnt/usb7",
    "/mnt/ext0", "/mnt/ext1", "/mnt/ext2", "/mnt/ext3",
    "/data", "/user/data", "/user/homebrew", NULL};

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

  if(!ext) {
    return -1;
  }
  ext++;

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
          uint64_t size, int kind) {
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
  out[*count].size = size;
  out[*count].kind = kind;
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

  while((dp = readdir(dir))) {
    if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..") ||
       dp->d_name[0] == '.') {
      continue;
    }

    snprintf(path, sizeof(path), "%s/%s", base, dp->d_name);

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
      add_image(s->out, s->count, s->max, path, (uint64_t)st.st_size, kind);
    }
  }

  closedir(dir);
}

int
scan_images(image_info_t *out, int max, char *err, size_t errlen) {
  (void)errlen;
  const char *roots_env = getenv("ETCHER_ROOTS");
  struct scan_ctx s = {out, NULL, max, 0};
  int    count = 0;
  int    nroots = 0;
  char   roots_copy[1024];
  char  *roots[32];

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
    roots[nroots++] = (char *)downloads;
    for(int i = 0; default_roots[i] && nroots < 32; i++) {
      roots[nroots++] = (char *)default_roots[i];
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

  err[0] = '\0';
  return count;
}

/* Large enough that truncation is implausible, but checked: if the
 * mount list still does not fit, platform_list_mounts reports -1 and
 * every caller below fails closed rather than trusting a partial list. */
#define SCAN_MOUNT_MAX 256

static mount_info_t *
list_mounts_checked(int *n_out) {
  mount_info_t *mounts = malloc(SCAN_MOUNT_MAX * sizeof(*mounts));
  int           n;

  if(!mounts) {
    *n_out = -1;
    return NULL;
  }
  n = platform_list_mounts(mounts, SCAN_MOUNT_MAX);
  if(n < 0) {
    free(mounts);
    *n_out = -1;
    return NULL;
  }
  *n_out = n;
  return mounts;
}

int
device_protected(const char *disk, char *why, size_t whylen) {
  mount_info_t *mounts;
  int           n;
  int           protected_ = 0;
  char          mdisk[16];

  if(whylen) {
    why[0] = '\0';
  }

  mounts = list_mounts_checked(&n);
  if(!mounts) {
    snprintf(why, whylen, "cannot enumerate mounts: refusing to touch %s",
             disk);
    return 1;
  }

  for(int i = 0; i < n; i++) {
    if(extract_disk(mounts[i].source, mdisk, sizeof(mdisk)) != 0) {
      continue;
    }
    if(strcmp(mdisk, disk)) {
      continue;
    }

    const char *mp = mounts[i].mountpoint;

    if(platform_usb_mountpoint(mp)) {
      continue;
    }

    snprintf(why, whylen, "%s is a system/extended-storage disk (%s on %s)",
             disk, mounts[i].fstype, mp);
    protected_ = 1;
    break;
  }

  free(mounts);
  return protected_;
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
  mount_info_t *mounts;
  char          disks[ETCHER_MAX_DRIVES][16];
  int           nmounts;
  int           ndisks  = platform_list_disks(disks, ETCHER_MAX_DRIVES);
  int           count   = 0;

  mounts = list_mounts_checked(&nmounts);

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

    for(int m = 0; m < nmounts && d->mount_count < 4; m++) {
      char mdisk[16];
      if(extract_disk(mounts[m].source, mdisk, sizeof(mdisk)) == 0 &&
         !strcmp(mdisk, disks[i])) {
        snprintf(d->mounts[d->mount_count], sizeof(d->mounts[0]), "%s",
                 mounts[m].mountpoint);
        d->mount_count++;
      }
    }

    if(!mounts) {
      /* Mount enumeration failed or was truncated: show the drive as
       * protected rather than mount-free. */
      d->protected_ = 1;
      snprintf(d->protect_reason, sizeof(d->protect_reason),
               "cannot enumerate mounts: refusing to touch %s", d->name);
    } else if(device_protected(d->name, d->protect_reason,
                               sizeof(d->protect_reason))) {
      d->protected_ = 1;
    }

    int rc = platform_media_size(d->path, &d->size, NULL);
    if(rc == 0) {
      d->accessible = 1;
      d->size_known = 1;
    } else {
      d->accessible = 0;
      snprintf(d->access_error, sizeof(d->access_error), "errno %d", -rc);
    }

    count++;
  }

  free(mounts);
  return count;
}
