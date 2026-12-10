/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Test driver for download_range_http(): downloads `url` to a fresh
 * file with the given trusted size/digest and prints the transport
 * result.  Driven by test/run-range-download.py against a loopback
 * mirror; not part of the payload builds.
 *
 * Usage: driver <url> <out> <expected_size> <sha256hex> <cancel_after>
 * cancel_after is a byte count at which progress() asks to stop
 * (0 = never). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "download_range.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

typedef struct {
  uint64_t cancel_after;
  uint64_t last_bytes;
  int      calls;
  int      monotone;
} driver_ctx_t;

static int
driver_progress(void *context, uint64_t bytes, uint64_t total) {
  driver_ctx_t *ctx = (driver_ctx_t *)context;

  (void)total;
  ctx->calls++;
  if(bytes < ctx->last_bytes) {
    ctx->monotone = 0;
  }
  ctx->last_bytes = bytes;
  return ctx->cancel_after && bytes >= ctx->cancel_after;
}

int
main(int argc, char **argv) {
  driver_ctx_t ctx = {0};
  char         err[256] = "";
  struct stat  st;
  int          fd, rc;

  if(argc != 6) {
    fprintf(stderr, "usage: %s <url> <out> <size> <sha256> <cancel_after>\n",
            argv[0]);
    return 2;
  }
  ctx.cancel_after = strtoull(argv[5], NULL, 10);
  ctx.monotone = 1;
  fd = open(argv[2], O_RDWR | O_CREAT | O_TRUNC, 0600);
  if(fd < 0) {
    perror("open");
    return 2;
  }
  rc = download_range_http(argv[1], fd, strtoull(argv[3], NULL, 10), argv[4],
                           driver_progress, &ctx, err, sizeof(err));
  if(fstat(fd, &st) != 0) {
    perror("fstat");
    return 2;
  }
  printf("rc=%d size=%lld calls=%d last=%llu monotone=%d err=%s\n", rc,
         (long long)st.st_size, ctx.calls, (unsigned long long)ctx.last_bytes,
         ctx.monotone, err);
  close(fd);
  return 0;
}
