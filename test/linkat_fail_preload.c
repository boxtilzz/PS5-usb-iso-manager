/* SPDX-License-Identifier: GPL-3.0-or-later */
/* PS5 Etcher - test double for filesystems without hard links.
 *
 * LD_PRELOADed by test/run-download-preset.sh in a second pass over
 * download_preset_test: every linkat() fails with EOPNOTSUPP, as on
 * a console storage mount that does not support hard links.  The
 * download worker must then publish via its openat(O_EXCL) claim +
 * renameat fallback (still never overwriting), which the suite's
 * success and mid-download-race cases verify identically. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>

int
linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath,
       int flags) {
  (void)olddirfd;
  (void)oldpath;
  (void)newdirfd;
  (void)newpath;
  (void)flags;
  errno = EOPNOTSUPP;
  return -1;
}
