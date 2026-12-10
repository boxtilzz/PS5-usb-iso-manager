/* PS5 Etcher - LD_PRELOAD guard that enforces sector-aligned raw I/O
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Every read/write on a file below SECTOR_GUARD_DIR (or ETCHER_DEV_DIR)
 * must have a 512-byte aligned offset and length, like a real block
 * device.  A violation prints the offending operation and exits 97 so
 * a regression cannot silently pass on a file-backed "drive".
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

#define SECTOR 512

static int
guarded_dir(char *out, size_t outsz) {
  const char *dir = getenv("SECTOR_GUARD_DIR");

  if(!dir || !*dir) {
    dir = getenv("ETCHER_DEV_DIR");
  }
  if(!dir || !*dir || strlen(dir) >= outsz) {
    return 0;
  }
  snprintf(out, outsz, "%s", dir);
  return 1;
}

static int
fd_guarded(int fd) {
  char    dir[PATH_MAX];
  char    link[64];
  char    path[PATH_MAX];
  ssize_t n;
  size_t  dlen;

  if(fd < 0 || !guarded_dir(dir, sizeof(dir))) {
    return 0;
  }
  snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
  n = readlink(link, path, sizeof(path) - 1);
  if(n <= 0) {
    return 0;
  }
  path[n] = '\0';
  dlen = strlen(dir);
  if(strncmp(path, dir, dlen) != 0) {
    return 0;
  }
  if(path[dlen] != '/' && path[dlen] != '\0') {
    return 0;
  }

  /* Only descriptors that can be used for raw device I/O are checked;
   * the test harness's own read-only inspection of the backing file is
   * allowed to use ordinary file-sized reads. */
  {
    int flags = fcntl(fd, F_GETFL);
    if(flags < 0 || (flags & O_ACCMODE) == O_RDONLY) {
      return 0;
    }
  }
  return 1;
}

static void
enforce(uint64_t off, size_t len, const char *op) {
  if(((off | (uint64_t)len) & (SECTOR - 1)) == 0) {
    return;
  }
  fprintf(stderr, "sector-guard: unaligned %s offset=%llu length=%zu\n",
          op, (unsigned long long)off, len);
  fflush(stderr);
  _exit(97);
}

typedef ssize_t (*read_fn)(int, void *, size_t);
typedef ssize_t (*write_fn)(int, const void *, size_t);
typedef ssize_t (*pread_fn)(int, void *, size_t, off_t);
typedef ssize_t (*pwrite_fn)(int, const void *, size_t, off_t);
typedef off_t (*lseek_fn)(int, off_t, int);

static read_fn   real_read;
static write_fn  real_write;
static pread_fn  real_pread;
static pwrite_fn real_pwrite;
static lseek_fn  real_lseek;

static void
resolve(void) {
  if(!real_read)   real_read   = (read_fn)dlsym(RTLD_NEXT, "read");
  if(!real_write)  real_write  = (write_fn)dlsym(RTLD_NEXT, "write");
  if(!real_pread)  real_pread  = (pread_fn)dlsym(RTLD_NEXT, "pread");
  if(!real_pwrite) real_pwrite = (pwrite_fn)dlsym(RTLD_NEXT, "pwrite");
  if(!real_lseek)  real_lseek  = (lseek_fn)dlsym(RTLD_NEXT, "lseek");
}

static off_t
current_offset(int fd) {
  resolve();
  return real_lseek ? real_lseek(fd, 0, SEEK_CUR) : (off_t)-1;
}

ssize_t
read(int fd, void *buf, size_t len) {
  resolve();
  if(fd_guarded(fd)) {
    off_t off = current_offset(fd);
    if(off >= 0) {
      enforce((uint64_t)off, len, "read");
    }
  }
  return real_read(fd, buf, len);
}

ssize_t
write(int fd, const void *buf, size_t len) {
  resolve();
  if(fd_guarded(fd)) {
    off_t off = current_offset(fd);
    if(off >= 0) {
      enforce((uint64_t)off, len, "write");
    }
  }
  return real_write(fd, buf, len);
}

ssize_t
pread(int fd, void *buf, size_t len, off_t off) {
  resolve();
  if(fd_guarded(fd)) {
    enforce((uint64_t)off, len, "pread");
  }
  return real_pread(fd, buf, len, off);
}

ssize_t
pwrite(int fd, const void *buf, size_t len, off_t off) {
  resolve();
  if(fd_guarded(fd)) {
    enforce((uint64_t)off, len, "pwrite");
  }
  return real_pwrite(fd, buf, len, off);
}
