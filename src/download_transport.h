/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Return nonzero from a progress callback to stop. Total 0 means unknown. */
typedef int (*download_progress_fn)(void *context, uint64_t bytes, uint64_t total);

/* Transports return 0 on success, 1 on cancellation, -1 on error. */
int download_http(const char *url, int out_fd, download_progress_fn progress,
                  void *context, char *err, size_t errlen);
int download_torrent(const char *source, const char *directory, const char *name,
                     int out_fd, download_progress_fn progress, void *context,
                     char *err, size_t errlen);
