/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define DOWNLOAD_MAX_URL 4096
#define DOWNLOAD_MAX_NAME 128
#define DOWNLOAD_PS5_DIR "/data/PS5ISOManagerDownloads"

typedef struct {
  const char *state;
  int busy, torrents, sha_checked;
  uint64_t bytes, total;
  char path[512], sha256[65], error[256];
} download_status_t;

/* Returns -2 for a busy worker, -1 for invalid input, 0 for accepted. */
int download_start(const char *url, const char *name, const char *sha256,
                   int torrent, char *err, size_t errlen);
void download_cancel(void);
void download_shutdown(void);
void download_status(download_status_t *status);
