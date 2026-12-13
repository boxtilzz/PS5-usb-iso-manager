/* SPDX-License-Identifier: GPL-3.0-or-later */
/* PS5 Etcher - fault-injection preload for bad-sector tests.
 *
 * LD_PRELOADed by test/run-usb-reset.py for one fixture pass: every
 * write() to the descriptor opened on $BADSECTOR_TARGET whose file
 * offset lies in [$BADSECTOR_START, $BADSECTOR_END) fails with EIO,
 * simulating a permanently bad region in the middle of a stick.
 * File offsets are tracked per descriptor from lseek()/write() so
 * the erase worker's sequential lseek+write pattern is modelled.
 * Everything else passes through to the real functions. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define MAX_TRACKED_FD 1024

static long long bad_start = -1;
static long long bad_end   = -1;
static char      target[512];
static int       init_done;
static off_t     tracked_pos[MAX_TRACKED_FD];
static char      tracked[MAX_TRACKED_FD];

static void
bs_init(void) {
  const char *s;

  if(init_done) {
    return;
  }
  init_done = 1;
  s         = getenv("BADSECTOR_START");
  if(s) {
    bad_start = atoll(s);
  }
  s = getenv("BADSECTOR_END");
  if(s) {
    bad_end = atoll(s);
  }
  s = getenv("BADSECTOR_TARGET");
  if(s) {
    snprintf(target, sizeof(target), "%s", s);
  }
}

int
open(const char *path, int flags, ...) {
  static int (*real_open)(const char *, int, ...) = NULL;
  mode_t mode = 0;
  va_list  ap;
  int      fd;

  if(!real_open) {
    real_open = (int (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
  }
  if(flags & O_CREAT) {
    va_start(ap, flags);
    mode = va_arg(ap, mode_t);
    va_end(ap);
  }
  fd = real_open(path, flags, mode);
  bs_init();
  if(fd >= 0 && fd < MAX_TRACKED_FD && target[0] && path &&
     !strcmp(path, target)) {
    tracked[fd]     = 1;
    tracked_pos[fd] = 0;
  }
  return fd;
}

off_t
lseek(int fd, off_t offset, int whence) {
  static off_t (*real_lseek)(int, off_t, int) = NULL;
  off_t r;

  if(!real_lseek) {
    real_lseek = (off_t (*)(int, off_t, int))dlsym(RTLD_NEXT, "lseek");
  }
  r = real_lseek(fd, offset, whence);
  if(r >= 0 && fd >= 0 && fd < MAX_TRACKED_FD && tracked[fd]) {
    tracked_pos[fd] = r;
  }
  return r;
}

ssize_t
write(int fd, const void *buf, size_t count) {
  static ssize_t (*real_write)(int, const void *, size_t) = NULL;
  ssize_t n;

  if(!real_write) {
    real_write = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT,
                                                              "write");
  }
  bs_init();
  if(fd >= 0 && fd < MAX_TRACKED_FD && tracked[fd] && bad_start >= 0 &&
     tracked_pos[fd] >= (off_t)bad_start &&
     tracked_pos[fd] < (off_t)bad_end) {
    errno = EIO;
    return -1;
  }
  n = real_write(fd, buf, count);
  if(n > 0 && fd >= 0 && fd < MAX_TRACKED_FD && tracked[fd]) {
    tracked_pos[fd] += n;
  }
  return n;
}
