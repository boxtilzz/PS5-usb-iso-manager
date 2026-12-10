/* PS5 Etcher - torrent backend test driver (host)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Usage: torrent-test <source> <staging-dir> <name> <out-file> [cancel-after]
 * Exit: 0 success, 2 cancelled, 1 error.
 */
#include "download_transport.h"

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
  uint64_t cancel_after;
  uint64_t last;
} test_ctx;

static int
progress(void *context, uint64_t bytes, uint64_t total) {
  test_ctx *t = context;

  t->last = bytes;
  if(getenv("TORRENT_TEST_VERBOSE")) {
    fprintf(stderr, "progress %llu/%llu\n", (unsigned long long)bytes,
            (unsigned long long)total);
  }
  if(t->cancel_after && bytes >= t->cancel_after) {
    return 1;
  }
  return 0;
}

int
main(int argc, char **argv) {
  test_ctx t;
  char err[512] = "";
  int out;
  int rc;

  if(argc < 5) {
    fprintf(stderr,
            "usage: %s <source> <staging-dir> <name> <out-file> "
            "[cancel-after]\n",
            argv[0]);
    return 1;
  }
  memset(&t, 0, sizeof(t));
  if(argc > 5) {
    t.cancel_after = strtoull(argv[5], NULL, 10);
  }
  out = open(argv[4], O_RDWR | O_CREAT | O_TRUNC, 0600);
  if(out < 0) {
    perror("open output");
    return 1;
  }
  rc = download_torrent(argv[1], argv[2], argv[3], out, progress, &t, err,
                        sizeof(err));
  close(out);
  fprintf(stderr, "rc=%d err=%s\n", rc, err);
  return rc == 0 ? 0 : (rc == 1 ? 2 : 1);
}
