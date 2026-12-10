/* PS5 Etcher - image/drive discovery
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include "util.h"

#define IMG_KIND_ISO 0
#define IMG_KIND_IMG 1
#define IMG_KIND_PUP 2

typedef struct {
  char     path[512];
  char     name[256];
  uint64_t size;
  int      kind;
} image_info_t;

typedef struct {
  char     name[16];   /* da0 */
  char     path[64];   /* /dev/da0 */
  uint64_t size;
  int      size_known;
  int      accessible;
  char     access_error[64];
  int      protected_;
  char     protect_reason[128];
  int      mount_count;
  char     mounts[4][256];
} drive_info_t;

int scan_images(image_info_t *out, int max, char *err, size_t errlen);
int scan_drives(drive_info_t *out, int max);
int device_protected(const char *disk, char *why, size_t whylen);
int image_on_disk(const char *path, const char *disk);
const char *image_kind_name(int kind);
