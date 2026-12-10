/* PS5 Etcher - payload self-update regression tests
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Hermetic host test for src/update.c: the transport is a local mock
 * download_http() that serves fixture files from disk (no network, no
 * real GitHub), platform_is_ps5() is stubbed to 0, and the install
 * directory is redirected with ETCHER_UPDATE_DIR into a mkdtemp
 * sandbox.  Run through test/run-update.sh.
 *
 * Covered: start-time validation (version format, same/older than the
 * running version, exact 64-hex SHA), busy rejection, cancellation via
 * update_shutdown(), transport failure, the 16 MiB cap, SHA-256
 * mismatch, malformed ELF shapes, preservation of the previously
 * installed eboot.elf on every failure, no leftover temporary files,
 * the hardcoded official release URL, the loopback mock-URL seam, and
 * a successful verified install (including restart-ready semantics).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "update.h"

#include "download_transport.h"
#include "platform.h"
#include "sha256.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int checks, failures;

static void
check(int cond, const char *label) {
  checks++;
  if(cond) {
    printf("  ok: %s\n", label);
  } else {
    failures++;
    printf("  FAIL: %s\n", label);
  }
}

/* ------------------------------------------------------------------ */
/*-test doubles                                                       */
/* ------------------------------------------------------------------ */

int
platform_is_ps5(void) {
  return 0; /* host test build */
}

enum mock_mode {
  MOCK_SERVE = 0,
  MOCK_FAIL,
  MOCK_SLOW,
  MOCK_OVERSIZE
};

static enum mock_mode mock_mode = MOCK_SERVE;
static char           mock_fixture[512] = "";
static char           mock_last_url[1024] = "";

static void
mock_write_all(int fd, const void *buf, size_t len) {
  const unsigned char *p = (const unsigned char *)buf;

  while(len) {
    ssize_t n = write(fd, p, len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    p += (size_t)n;
    len -= (size_t)n;
  }
}

/* Local transport mock: copies the fixture file to out_fd, honouring
 * the progress/cancel contract of download_http(). */
int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  int           fd;
  struct stat   st;
  unsigned char buf[8192];
  uint64_t      bytes = 0;

  snprintf(mock_last_url, sizeof(mock_last_url), "%s", url ? url : "");
  if(err && errlen) {
    err[0] = '\0';
  }
  if(mock_mode == MOCK_FAIL) {
    snprintf(err, errlen, "mock transport failure");
    return -1;
  }
  if(mock_mode == MOCK_SLOW) {
    int i;

    for(i = 0; i < 200; i++) {
      if(progress && progress(context, 0, 0)) {
        return 1;
      }
      usleep(10000);
    }
  }
  if(mock_mode == MOCK_OVERSIZE) {
    static unsigned char zeros[65536];
    uint64_t             done = 0;

    while(done <= UPDATE_MAX_BYTES) {
      mock_write_all(out_fd, zeros, sizeof(zeros));
      done += sizeof(zeros);
      if(progress && progress(context, done, 0)) {
        return 1;
      }
    }
    return 0;
  }
  fd = open(mock_fixture, O_RDONLY);
  if(fd < 0) {
    snprintf(err, errlen, "mock fixture missing");
    return -1;
  }
  if(fstat(fd, &st) != 0) {
    close(fd);
    snprintf(err, errlen, "mock fixture stat failed");
    return -1;
  }
  if(progress && progress(context, 0, (uint64_t)st.st_size)) {
    close(fd);
    return 1;
  }
  for(;;) {
    ssize_t n = read(fd, buf, sizeof(buf));

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    mock_write_all(out_fd, buf, (size_t)n);
    bytes += (uint64_t)n;
    if(progress && progress(context, bytes, (uint64_t)st.st_size)) {
      close(fd);
      return 1;
    }
  }
  close(fd);
  return 0;
}

/* ------------------------------------------------------------------ */
/* fixtures                                                            */
/* ------------------------------------------------------------------ */

static void
wr16(unsigned char *p, uint16_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
}

static void
wr32(unsigned char *p, uint32_t v) {
  p[0] = (unsigned char)v;
  p[1] = (unsigned char)(v >> 8);
  p[2] = (unsigned char)(v >> 16);
  p[3] = (unsigned char)(v >> 24);
}

static void
wr64(unsigned char *p, uint64_t v) {
  wr32(p, (uint32_t)v);
  wr32(p + 4, (uint32_t)(v >> 32));
}

enum elf_mutant {
  ELF_GOOD = 0,
  ELF_BAD_CLASS,
  ELF_BAD_MACHINE,
  ELF_BAD_TYPE,
  ELF_BAD_PHNUM,
  ELF_NO_DYNAMIC,
  ELF_BAD_ENTRY
};

/* A minimal but structurally PS5-shaped ELF64: ET_DYN x86-64, one
 * executable PT_LOAD covering the file, one PT_DYNAMIC. */
static int
build_elf(const char *path, size_t total_size, enum elf_mutant mutant) {
  unsigned char *buf = (unsigned char *)calloc(1, total_size);
  unsigned char *ph0, *ph1;
  int            fd;

  if(!buf) {
    return -1;
  }
  buf[0] = 0x7f;
  memcpy(buf + 1, "ELF", 3);
  buf[4] = 2; /* 64-bit */
  buf[5] = 1; /* little-endian */
  buf[6] = 1; /* version */
  wr16(buf + 16, 3);      /* ET_DYN */
  wr16(buf + 18, 62);     /* EM_X86_64 */
  wr32(buf + 20, 1);      /* e_version */
  wr64(buf + 24, 0x80);   /* e_entry, inside the LOAD below */
  wr64(buf + 32, 64);     /* e_phoff */
  wr16(buf + 52, 64);     /* e_ehsize */
  wr16(buf + 54, 56);     /* e_phentsize */
  wr16(buf + 56, 2);      /* e_phnum */
  ph0 = buf + 64;
  wr32(ph0, 1);           /* PT_LOAD */
  wr32(ph0 + 4, 5);       /* R+X */
  wr64(ph0 + 8, 0);       /* offset */
  wr64(ph0 + 16, 0);      /* vaddr */
  wr64(ph0 + 32, total_size);
  wr64(ph0 + 40, total_size);
  wr64(ph0 + 48, 0x1000);
  ph1 = buf + 64 + 56;
  wr32(ph1, 2);           /* PT_DYNAMIC */
  wr32(ph1 + 4, 6);       /* R+W */
  wr64(ph1 + 8, 0x2000);
  wr64(ph1 + 16, 0x2000);
  wr64(ph1 + 32, 32);
  wr64(ph1 + 40, 32);
  wr64(ph1 + 48, 8);
  buf[0x80] = 0xc3; /* ret */
  memcpy(buf + 0x100, "PS5ETCHERTEST", 13);

  switch(mutant) {
  case ELF_GOOD:
    break;
  case ELF_BAD_CLASS:
    buf[4] = 1;
    break;
  case ELF_BAD_MACHINE:
    wr16(buf + 18, 183); /* AArch64, not x86-64 */
    break;
  case ELF_BAD_TYPE:
    wr16(buf + 16, 2); /* ET_EXEC, not ET_DYN */
    break;
  case ELF_BAD_PHNUM:
    wr16(buf + 56, 100); /* table runs past end of file */
    break;
  case ELF_NO_DYNAMIC:
    wr32(ph1, 0); /* PT_NULL instead of PT_DYNAMIC */
    break;
  case ELF_BAD_ENTRY:
    wr64(buf + 24, 0x9000); /* outside every segment */
    break;
  }

  fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if(fd < 0) {
    free(buf);
    return -1;
  }
  mock_write_all(fd, buf, total_size);
  free(buf);
  return close(fd);
}

static int
write_text(const char *path, const char *text) {
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

  if(fd < 0) {
    return -1;
  }
  mock_write_all(fd, text, strlen(text));
  return close(fd);
}

static int
hash_file(const char *path, char out[65]) {
  unsigned char buf[8192], digest[32];
  sha256_ctx_t  hash;
  int           fd = open(path, O_RDONLY);

  if(fd < 0) {
    return -1;
  }
  sha256_init(&hash);
  for(;;) {
    ssize_t n = read(fd, buf, sizeof(buf));

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    sha256_update(&hash, buf, (size_t)n);
  }
  close(fd);
  sha256_final(&hash, digest);
  sha256_hex(digest, out);
  return 0;
}

static int
files_equal(const char *a, const char *b) {
  int           fa = open(a, O_RDONLY), fb = open(b, O_RDONLY);
  unsigned char ba[8192], bb[8192];

  if(fa < 0 || fb < 0) {
    if(fa >= 0) close(fa);
    if(fb >= 0) close(fb);
    return 0;
  }
  for(;;) {
    ssize_t na = read(fa, ba, sizeof(ba));
    ssize_t nb = read(fb, bb, sizeof(bb));

    if(na < 0 || nb < 0 || na != nb || (na > 0 && memcmp(ba, bb, (size_t)na))) {
      close(fa);
      close(fb);
      return 0;
    }
    if(na == 0) {
      break;
    }
  }
  close(fa);
  close(fb);
  return 1;
}

static int
file_equals_text(const char *path, const char *text) {
  char    buf[256];
  int     fd = open(path, O_RDONLY);
  ssize_t n;

  if(fd < 0) {
    return 0;
  }
  n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if(n < 0) {
    return 0;
  }
  buf[n] = '\0';
  return (size_t)n == strlen(text) && !strcmp(buf, text);
}

/* The install directory must contain exactly the one eboot.elf: a
 * leftover ".eboot.elf.update-*" temporary would mean a failed update
 * did not clean up after itself. */
static int
dir_has_only_eboot(const char *dir) {
  DIR           *d = opendir(dir);
  struct dirent *dp;
  int            count = 0, saw_eboot = 0;

  if(!d) {
    return 0;
  }
  while((dp = readdir(d)) != NULL) {
    if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..")) {
      continue;
    }
    count++;
    if(!strcmp(dp->d_name, "eboot.elf")) {
      saw_eboot = 1;
    }
  }
  closedir(d);
  return count == 1 && saw_eboot;
}

static int
wait_idle(void) {
  int i;

  for(i = 0; i < 1000; i++) {
    update_status_t st;

    update_status(&st);
    if(!st.busy) {
      return 0;
    }
    usleep(5000);
  }
  return -1;
}

static update_status_t
status_now(void) {
  update_status_t st;

  update_status(&st);
  return st;
}

static void
expect_rejected(const char *version, const char *sha, const char *label) {
  char err[256] = "";
  int  rc = update_start(version, sha, err, sizeof(err));

  checks++;
  if(rc == -1 && err[0]) {
    printf("  ok: rejected %s (%s)\n", label, err);
  } else {
    failures++;
    printf("  FAIL: %s -> rc=%d err=%s\n", label, rc, err);
  }
}

static int
run_and_wait(const char *version, const char *sha) {
  char err[256] = "";

  if(update_start(version, sha, err, sizeof(err)) != 0) {
    printf("  start failed: %s\n", err);
    return -1;
  }
  return wait_idle();
}

/* ------------------------------------------------------------------ */

int
main(void) {
  char          tmpl[] = "/tmp/etcher-update-test-XXXXXX";
  char         *sb;
  char          install_dir[256], installed[512];
  char          good[512], good2[512], badtext[512], mutant[512];
  char          good_sha[65], good2_sha[65], upper_sha[65];
  char          valid_sha[65];
  /* Versions are derived from the running ETCHER_VERSION so this test
   * keeps working when the payload version is bumped. */
  char          ver_next[24], ver_next_v[25], ver_next2[24], ver_next3[24];
  char          ver_same_v[25], ver_older[24], want_url[256];
  unsigned      vmaj = 0, vmin = 0, vpat = 0;
  struct stat   st;
  update_status_t s;
  size_t        i;
  int           k;

  sb = mkdtemp(tmpl);
  if(!sb) {
    fprintf(stderr, "FAIL: cannot create sandbox: %s\n", strerror(errno));
    return 1;
  }
  printf("update_test sandbox: %s\n", sb);
  snprintf(install_dir, sizeof(install_dir), "%s/install", sb);
  snprintf(installed, sizeof(installed), "%s/eboot.elf", install_dir);
  if(mkdir(install_dir, 0755) != 0) {
    fprintf(stderr, "FAIL: cannot create install dir\n");
    return 1;
  }
  setenv("ETCHER_UPDATE_DIR", install_dir, 1);
  unsetenv("ETCHER_UPDATE_MOCK_URL");

  if(sscanf(ETCHER_VERSION, "%u.%u.%u", &vmaj, &vmin, &vpat) != 3) {
    fprintf(stderr, "FAIL: ETCHER_VERSION is not X.Y.Z\n");
    return 1;
  }
  snprintf(ver_next, sizeof(ver_next), "%u.%u.0", vmaj, vmin + 1);
  snprintf(ver_next_v, sizeof(ver_next_v), "v%s", ver_next);
  snprintf(ver_next2, sizeof(ver_next2), "%u.%u.0", vmaj, vmin + 2);
  snprintf(ver_next3, sizeof(ver_next3), "%u.%u.0", vmaj, vmin + 3);
  snprintf(ver_same_v, sizeof(ver_same_v), "v%s", ETCHER_VERSION);
  if(vpat > 0) {
    snprintf(ver_older, sizeof(ver_older), "%u.%u.%u", vmaj, vmin, vpat - 1);
  } else if(vmin > 0) {
    snprintf(ver_older, sizeof(ver_older), "%u.%u.0", vmaj, vmin - 1);
  } else {
    snprintf(ver_older, sizeof(ver_older), "%u.0.0", vmaj - 1);
  }
  snprintf(want_url, sizeof(want_url),
           "https://github.com/boxtilzz/PS5-usb-iso-manager/releases/"
           "download/v%s/ps5_iso_manager.elf",
           ver_next);
  printf("running version %s; testing updates to %s / %s / %s\n",
         ETCHER_VERSION, ver_next, ver_next2, ver_next3);

  snprintf(good, sizeof(good), "%s/good.elf", sb);
  snprintf(good2, sizeof(good2), "%s/good2.elf", sb);
  snprintf(badtext, sizeof(badtext), "%s/badtext", sb);
  snprintf(mutant, sizeof(mutant), "%s/mutant.elf", sb);
  if(build_elf(good, 0x3000, ELF_GOOD) != 0 ||
     build_elf(good2, 0x3001, ELF_GOOD) != 0 ||
     write_text(badtext, "this is not an ELF at all, just text padding....") != 0 ||
     hash_file(good, good_sha) != 0 || hash_file(good2, good2_sha) != 0) {
    fprintf(stderr, "FAIL: fixture setup\n");
    return 1;
  }
  for(i = 0; i < 64; i++) {
    valid_sha[i] = 'a';
    upper_sha[i] = (char)toupper((unsigned char)good_sha[i]);
  }
  valid_sha[64] = '\0';
  upper_sha[64] = '\0';

  /* The "currently installed" payload every failure must preserve. */
  if(write_text(installed, "OLD-EBOOT") != 0) {
    fprintf(stderr, "FAIL: sentinel setup\n");
    return 1;
  }
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);

  printf("== initial state ==\n");
  check(!strcmp(UPDATE_RELEASE_REPO, "boxtilzz/PS5-usb-iso-manager") &&
            !strcmp(UPDATE_ASSET_NAME, "ps5_iso_manager.elf") &&
            !strcmp(UPDATE_INSTALL_DIR, "/data/homebrew/PS5ISOManager") &&
            !strcmp(UPDATE_INSTALL_PATH,
                    "/data/homebrew/PS5ISOManager/eboot.elf"),
        "fixed repo, release asset and install path are the renamed ones");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "idle") && s.version[0] == '\0' &&
            s.error[0] == '\0',
        "starts idle, empty version/error");
  check(update_restart_ready() == 0, "restart not ready initially");
  update_status(NULL); /* must be a safe no-op */
  check(1, "update_status(NULL) is safe");

  printf("== start-time validation ==\n");
  expect_rejected(NULL, valid_sha, "NULL version");
  expect_rejected(ver_next, NULL, "NULL sha");
  expect_rejected("", valid_sha, "empty version");
  expect_rejected(ver_next, "", "empty sha");
  expect_rejected("v1", valid_sha, "two-component version");
  expect_rejected("1.0", valid_sha, "missing patch component");
  expect_rejected("v1.0.0.0", valid_sha, "four-component version");
  expect_rejected("v01.0.0", valid_sha, "leading-zero component");
  expect_rejected("v1.0.0-rc1", valid_sha, "pre-release suffix");
  expect_rejected("v1.0.0/../x", valid_sha, "path traversal in version");
  expect_rejected("v1.0.0 ", valid_sha, "trailing space in version");
  expect_rejected("vx.y.z", valid_sha, "non-numeric version");
  expect_rejected(ETCHER_VERSION, valid_sha, "same version as running");
  expect_rejected(ver_same_v, valid_sha, "same version with v prefix");
  expect_rejected(ver_older, valid_sha, "older version");
  expect_rejected(ver_next, "abcd", "short sha");
  {
    char sha63[64], sha65[66], shag[65];

    memset(sha63, 'a', 63);
    sha63[63] = '\0';
    memset(sha65, 'a', 65);
    sha65[65] = '\0';
    memset(shag, 'g', 64);
    shag[64] = '\0';
    expect_rejected(ver_next, sha63, "63-hex sha");
    expect_rejected(ver_next, sha65, "65-hex sha");
    expect_rejected(ver_next, shag, "non-hex sha");
    expect_rejected(ver_next,
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ",
                    "sha with trailing space");
  }
  s = status_now();
  check(!s.busy && !strcmp(s.state, "idle"),
        "rejections started no worker and left status idle");
  check(update_restart_ready() == 0, "rejections did not mark restart ready");
  check(file_equals_text(installed, "OLD-EBOOT"), "rejections preserved payload");
  check(dir_has_only_eboot(install_dir), "rejections left no temp files");

  printf("== busy + cancellation via update_shutdown() ==\n");
  {
    char err[256] = "";

    mock_mode = MOCK_SLOW;
    check(update_start(ver_next, good_sha, err, sizeof(err)) == 0,
          "slow update accepted");
    check(update_start(ver_next2, good_sha, err, sizeof(err)) == -2 && err[0],
          "second concurrent update -> -2 busy");
    update_shutdown(); /* cancels and waits */
    mock_mode       = MOCK_SERVE;
    s               = status_now();
    check(!s.busy && !strcmp(s.state, "error"),
          "cancelled update ends in error state, not busy");
    check(strstr(s.error, "cancel") != NULL, "cancelled update reports cancellation");
    check(update_restart_ready() == 0, "cancellation did not mark restart ready");
    check(file_equals_text(installed, "OLD-EBOOT"),
          "cancellation preserved installed payload");
    check(dir_has_only_eboot(install_dir), "cancellation removed temp file");
  }

  printf("== SHA-256 mismatch preserves installed payload ==\n");
  {
    char zeros[65];

    memset(zeros, '0', 64);
    zeros[64] = '\0';
    snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);
    check(run_and_wait(ver_next_v, zeros) == 0, "wrong-sha update ran to completion");
    s = status_now();
    check(!strcmp(s.state, "error") && strstr(s.error, "SHA-256 mismatch"),
          "wrong sha -> error state with mismatch");
    check(!strcmp(mock_last_url, want_url),
          "transport used the hardcoded official GitHub release URL");
    if(strcmp(mock_last_url, want_url)) {
      printf("    got URL: %s\n", mock_last_url);
    }
    check(update_restart_ready() == 0, "mismatch did not mark restart ready");
    check(file_equals_text(installed, "OLD-EBOOT"), "mismatch preserved payload");
    check(dir_has_only_eboot(install_dir), "mismatch removed temp file");
  }

  printf("== transport failure preserves installed payload ==\n");
  mock_mode = MOCK_FAIL;
  check(run_and_wait(ver_next, good_sha) == 0, "failing transport update finished");
  mock_mode = MOCK_SERVE;
  s         = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "mock transport failure"),
        "transport error surfaces in status");
  check(file_equals_text(installed, "OLD-EBOOT"), "transport failure preserved payload");
  check(dir_has_only_eboot(install_dir), "transport failure removed temp file");

  printf("== oversize payload is refused ==\n");
  mock_mode = MOCK_OVERSIZE;
  check(run_and_wait(ver_next, good_sha) == 0, "oversize update finished");
  mock_mode = MOCK_SERVE;
  s         = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "16 MiB"),
        "oversize -> error mentioning the 16 MiB cap");
  check(file_equals_text(installed, "OLD-EBOOT"), "oversize preserved payload");
  check(dir_has_only_eboot(install_dir), "oversize removed temp file");

  printf("== malformed ELF shapes are refused ==\n");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", badtext);
  {
    char sha[65];

    if(hash_file(badtext, sha) != 0 ||
       run_and_wait(ver_next, sha) != 0) {
      check(0, "text payload update ran");
    } else {
      s = status_now();
      check(!strcmp(s.state, "error") && s.error[0],
            "non-ELF payload (with its correct sha) -> error");
    }
    check(file_equals_text(installed, "OLD-EBOOT"), "non-ELF preserved payload");
  }
  {
    static const enum elf_mutant mutants[] = {
        ELF_BAD_CLASS, ELF_BAD_MACHINE, ELF_BAD_TYPE,
        ELF_BAD_PHNUM, ELF_NO_DYNAMIC,  ELF_BAD_ENTRY};
    static const char *names[] = {"32-bit class",   "non-x86-64 machine",
                                  "ET_EXEC type",   "program table past EOF",
                                  "no PT_DYNAMIC",  "entry outside segments"};

    for(k = 0; k < (int)(sizeof(mutants) / sizeof(mutants[0])); k++) {
      char sha[65];

      /* The past-EOF case needs a file smaller than the claimed
       * 100-entry program table (64 + 100*56 bytes). */
      if(build_elf(mutant, mutants[k] == ELF_BAD_PHNUM ? 1024 : 0x3000,
                   mutants[k]) != 0 ||
         hash_file(mutant, sha) != 0) {
        check(0, "mutant fixture built");
        continue;
      }
      snprintf(mock_fixture, sizeof(mock_fixture), "%s", mutant);
      if(run_and_wait(ver_next, sha) != 0) {
        check(0, names[k]);
        continue;
      }
      s = status_now();
      checks++;
      if(!strcmp(s.state, "error") && s.error[0]) {
        printf("  ok: ELF mutant rejected: %s (%s)\n", names[k], s.error);
      } else {
        failures++;
        printf("  FAIL: ELF mutant accepted: %s\n", names[k]);
      }
      check(file_equals_text(installed, "OLD-EBOOT"), "mutant preserved payload");
      check(dir_has_only_eboot(install_dir), "mutant removed temp file");
    }
  }
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);
  check(update_restart_ready() == 0, "no failure path marked restart ready");

  printf("== verified install ==\n");
  /* Upper-case digest and "v" prefix must both be accepted. */
  check(run_and_wait(ver_next_v, upper_sha) == 0, "good update ran to completion");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "done") && s.error[0] == '\0',
        "good update ends done with no error");
  check(!strcmp(s.version, ver_next), "status version is canonical X.Y.Z");
  check(stat(good, &st) == 0 && s.bytes == (uint64_t)st.st_size &&
            s.total == (uint64_t)st.st_size,
        "status bytes/total reflect the installed payload size");
  check(update_restart_ready() == 1, "verified install marks restart ready");
  check(files_equal(installed, good), "installed eboot.elf matches the payload");
  check(stat(installed, &st) == 0 && (st.st_mode & 0777) == 0755,
        "installed eboot.elf is 0755 like a distributed payload");
  check(dir_has_only_eboot(install_dir), "install left no temp files");

  printf("== loopback mock-URL seam (host only) ==\n");
  setenv("ETCHER_UPDATE_MOCK_URL",
         "http://127.0.0.1:18080/releases/ps5_iso_manager.elf", 1);
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good2);
  check(run_and_wait(ver_next2, good2_sha) == 0, "mock-URL update ran");
  s = status_now();
  check(!strcmp(s.state, "done"), "mock-URL update succeeded");
  check(!strcmp(mock_last_url,
                 "http://127.0.0.1:18080/releases/ps5_iso_manager.elf"),
        "transport received the loopback mock URL");
  check(files_equal(installed, good2), "mock-URL update replaced eboot.elf");
  unsetenv("ETCHER_UPDATE_MOCK_URL");

  setenv("ETCHER_UPDATE_MOCK_URL", "https://example.com/ps5_iso_manager.elf", 1);
  expect_rejected(ver_next3, good2_sha, "non-loopback mock URL");
  unsetenv("ETCHER_UPDATE_MOCK_URL");
  s = status_now();
  check(!strcmp(s.state, "done") && !strcmp(s.version, ver_next2),
        "rejected mock URL left previous done status untouched");

  printf("== failure after success preserves the verified install ==\n");
  {
    char zeros[65];

    memset(zeros, '0', 64);
    zeros[64] = '\0';
    snprintf(mock_fixture, sizeof(mock_fixture), "%s", good2);
    check(run_and_wait(ver_next3, zeros) == 0, "post-success wrong-sha update ran");
    s = status_now();
    check(!strcmp(s.state, "error"), "post-success mismatch -> error");
    check(files_equal(installed, good2),
          "post-success mismatch preserved verified eboot.elf");
    check(update_restart_ready() == 1,
          "restart stays ready (verified file still installed)");
    check(dir_has_only_eboot(install_dir), "post-success failure removed temp file");
  }

  /* update_shutdown() with no worker must return promptly, twice. */
  update_shutdown();
  update_shutdown();
  check(1, "update_shutdown() is idempotent when idle");

  printf("sandbox kept (for inspection on failure): %s\n", sb);
  printf("\n%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks,
         failures);
  return failures != 0;
}
