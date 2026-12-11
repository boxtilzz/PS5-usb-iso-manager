/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Return nonzero from a progress callback to stop. Total 0 means unknown. */
typedef int (*download_progress_fn)(void *context, uint64_t bytes, uint64_t total);

/* Bring up whatever a name lookup needs on this platform before the
 * first transfer (idempotent, safe from any thread).  On the PS5 the
 * C library resolves host names through libSceNet's resolver, which
 * needs the library and a memory pool; plain BSD sockets do not
 * provide either.  Returns 0 when the platform network stack is
 * ready, -1 when initialisation failed.  download_net_init_state()
 * describes the outcome (including which step failed) for
 * Diagnostics; a failure result is never overwritten by a later
 * success.  Callers may still attempt a transfer after -1 (the C
 * library resolver creates its own pool per lookup on the PS5), but
 * Diagnostics must show the failure honestly. */
int download_platform_net_init(void);
const char *download_net_init_state(void);

/* Transports return 0 on success, 1 on cancellation, -1 on error. */
int download_http(const char *url, int out_fd, download_progress_fn progress,
                  void *context, char *err, size_t errlen);

/* Opt-in JSON metadata fetch, for callers that explicitly expect a
 * JSON document (currently only the updater's fixed-repo GitHub
 * release metadata).  Unlike download_http(), whose image-oriented
 * content filter rejects application/json bodies, this requires:
 * an https:// URL (redirects stay https), a present
 * application/json Content-Type header (parameters such as
 * "; charset=utf-8" are allowed), and a body of at most max_bytes
 * (enforced against Content-Length when known and against the
 * running byte count otherwise; max_bytes must be non-zero).  The
 * default download_http() filtering for disk images is unchanged.
 * Same return convention and progress/cancel contract. */
int download_http_json(const char *url, int out_fd, uint64_t max_bytes,
                       download_progress_fn progress, void *context,
                       char *err, size_t errlen);
int download_torrent(const char *source, const char *directory, const char *name,
                     int out_fd, download_progress_fn progress, void *context,
                     char *err, size_t errlen);
