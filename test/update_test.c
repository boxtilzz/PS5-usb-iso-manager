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
 *
 * GitHub metadata coverage (via the mock download_http_json()):
 * the mock transport also serves fixed-repo api.github.com release
 * metadata JSON generated from the fixture (real hash/size/tag), with
 * per-case corruptions -- digest/tag/draft/duplicate/missing/malformed
 * metadata and asset-size mismatch must all fail closed before commit.
 *
 * One-click latest coverage (update_start_latest): the mock also
 * serves the fixed api.github.com .../releases/latest document for a
 * chosen tag; a newer stable tag must download from the rebuilt fixed
 * URL, verify the staged ELF against exactly the metadata digest and
 * size, and install/bind like a manual update, while the running (or
 * a newer) version must end "up-to-date" / "Already up to date" with
 * no payload request and no write, and every corrupted-metadata case
 * must fail closed before commit.
 *
 * P2 durability coverage: ETCHER_UPDATE_FAULT injection at the install
 * rename, the directory flushes around it, installed-file
 * verification, rollback, and post-install backup cleanup, asserting
 * the exact on-disk artifact (previous payload, new payload, or the
 * retained .eboot.elf.previous), the UI state ("done" / "error" /
 * "unverified") and the restart binding (verified_version /
 * verified_sha256 / update_restart_ready()) after each fault.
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

enum mock_meta_mode {
  META_NORMAL = 0,
  META_DIGEST_MISMATCH,
  META_MISSING_ASSET,
  META_DUPLICATE,
  META_NO_DIGEST,
  META_BAD_DIGEST,
  META_TAG_MISMATCH,
  META_DRAFT,
  META_URL_MISMATCH,
  META_SIZE_MISMATCH,
  META_FAIL,
  META_OVERSIZE,
  META_PRERELEASE
};

static enum mock_meta_mode mock_meta_mode = META_NORMAL;
/* Tag the mock /releases/latest document presents ("vX.Y.Z"); empty
 * means the running version.  Manual-mode metadata ignores this. */
static char mock_latest_tag[64] = "";
/* One-shot race hook: when set, serving a payload first creates this
 * path with sentinel text (simulating another actor installing an
 * eboot.elf while the download is in flight), then clears itself. */
static char mock_create_payload_dest[512] = "";
static int  mock_meta_requests;
static int  mock_payload_requests;
static char mock_last_meta_url[1024] = "";

static int hash_file(const char *path, char out[65]); /* defined below */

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

/* Serve a generated api.github.com release-metadata document: for a
 * /releases/tags/<tag> URL the tag comes from the URL, for the fixed
 * /releases/latest URL it is mock_latest_tag.  Derived from the
 * current fixture's real hash and size (field order and nested
 * objects mimic GitHub's, including braces inside a string value),
 * with mock_meta_mode corruptions applied.  Honours the
 * progress/cancel contract like the payload path. */
static int
mock_serve_metadata(const char *url, int out_fd,
                    download_progress_fn progress, void *context, char *err,
                    size_t errlen) {
  char         tag[64], sha[65], digest[80], asset_url[512], name[64];
  char         draft[8], prerelease[8], tag_name[64], asset[2048], json[4096];
  char         padbuf[8192];
  const char  *slash = strrchr(url, '/');
  const char   latest_suffix[] = "/releases/latest";
  size_t       url_len = strlen(url);
  int          is_latest = url_len >= strlen(latest_suffix) &&
              !strcmp(url + url_len - strlen(latest_suffix), latest_suffix);
  struct stat  st;
  uint64_t     size, total, done;
  int          n, pad = 0;

  if(is_latest) {
    if(mock_latest_tag[0] &&
       snprintf(tag, sizeof(tag), "%s", mock_latest_tag) >= (int)sizeof(tag)) {
      snprintf(err, errlen, "mock metadata fixture unavailable");
      return -1;
    }
    if(!mock_latest_tag[0]) {
      snprintf(tag, sizeof(tag), "v%s", ETCHER_VERSION);
    }
  } else if(!slash || !slash[1] ||
            snprintf(tag, sizeof(tag), "%s", slash + 1) >= (int)sizeof(tag)) {
    snprintf(err, errlen, "mock metadata fixture unavailable");
    return -1;
  }
  if(hash_file(mock_fixture, sha) != 0 || stat(mock_fixture, &st) != 0) {
    snprintf(err, errlen, "mock metadata fixture unavailable");
    return -1;
  }
  snprintf(digest, sizeof(digest), "sha256:%s", sha);
  snprintf(name, sizeof(name), "%s", UPDATE_ASSET_NAME);
  snprintf(asset_url, sizeof(asset_url),
           "https://github.com/" UPDATE_RELEASE_REPO
           "/releases/download/%s/" UPDATE_ASSET_NAME,
           tag);
  snprintf(draft, sizeof(draft), "false");
  snprintf(prerelease, sizeof(prerelease), "false");
  snprintf(tag_name, sizeof(tag_name), "%s", tag);
  size = (uint64_t)st.st_size;
  switch(mock_meta_mode) {
  case META_DIGEST_MISMATCH:
    memset(digest + 7, '0', 64);
    break;
  case META_BAD_DIGEST:
    snprintf(digest, sizeof(digest), "sha256:xyz");
    break;
  case META_MISSING_ASSET:
    snprintf(name, sizeof(name), "other.elf");
    break;
  case META_URL_MISMATCH:
    snprintf(asset_url, sizeof(asset_url),
             "https://github.com/evil/example/releases/download/%s/"
             UPDATE_ASSET_NAME,
             tag);
    break;
  case META_SIZE_MISMATCH:
    size += 1;
    break;
  case META_DRAFT:
    snprintf(draft, sizeof(draft), "true");
    break;
  case META_PRERELEASE:
    snprintf(prerelease, sizeof(prerelease), "true");
    break;
  case META_TAG_MISMATCH:
    /* Manual: a different well-formed tag.  Latest: a tag that is not
     * exactly "vX.Y.Z" (missing the "v"), which its parser rejects. */
    snprintf(tag_name, sizeof(tag_name), "%s", is_latest ? "9.9.9" : "v9.9.9");
    break;
  case META_OVERSIZE:
    pad = 300000;
    break;
  default:
    break;
  }
  if(mock_meta_mode == META_NO_DIGEST) {
    n = snprintf(asset, sizeof(asset),
                 "{\"name\":\"%s\",\"label\":\"\",\"uploader\":{\"login\":"
                 "\"boxtilzz\",\"id\":296670867},\"content_type\":"
                 "\"application/octet-stream\",\"state\":\"uploaded\","
                 "\"size\":%llu,\"browser_download_url\":\"%s\"}",
                 name, (unsigned long long)size, asset_url);
  } else {
    n = snprintf(asset, sizeof(asset),
                 "{\"name\":\"%s\",\"label\":\"\",\"uploader\":{\"login\":"
                 "\"boxtilzz\",\"id\":296670867},\"content_type\":"
                 "\"application/octet-stream\",\"state\":\"uploaded\","
                 "\"size\":%llu,\"digest\":\"%s\","
                 "\"browser_download_url\":\"%s\"}",
                 name, (unsigned long long)size, digest, asset_url);
  }
  if(n < 0 || n >= (int)sizeof(asset)) {
    snprintf(err, errlen, "mock metadata asset too large");
    return -1;
  }
  if(mock_meta_mode == META_DUPLICATE) {
    n = snprintf(json, sizeof(json),
                 "{\"tag_name\":\"%s\",\"draft\":%s,\"prerelease\":%s,"
                 "\"assets\":[%s,%s],\"body\":\"notes with } brace and "
                 "{ brace\",\"tarball_url\":\"https://api.github.com/x\"}",
                 tag_name, draft, prerelease, asset, asset);
  } else {
    n = snprintf(json, sizeof(json),
                 "{\"tag_name\":\"%s\",\"draft\":%s,\"prerelease\":%s,"
                 "\"assets\":[%s],\"body\":\"notes with } brace and "
                 "{ brace\",\"tarball_url\":\"https://api.github.com/x\"}",
                 tag_name, draft, prerelease, asset);
  }
  if(n < 0 || n >= (int)sizeof(json)) {
    snprintf(err, errlen, "mock metadata too large");
    return -1;
  }
  total = (uint64_t)n + (uint64_t)pad;
  if(progress && progress(context, 0, total)) {
    return 1;
  }
  mock_write_all(out_fd, json, (size_t)n);
  done = (uint64_t)n;
  if(progress && progress(context, done, total)) {
    return 1;
  }
  memset(padbuf, ' ', sizeof(padbuf));
  while(pad > 0) {
    int chunk = pad > (int)sizeof(padbuf) ? (int)sizeof(padbuf) : pad;

    mock_write_all(out_fd, padbuf, (size_t)chunk);
    done += (uint64_t)chunk;
    pad -= chunk;
    if(progress && progress(context, done, total)) {
      return 1;
    }
  }
  return 0;
}

/* Local transport mock: copies the fixture file to out_fd, honouring
 * the progress/cancel contract of download_http().  Release-metadata
 * URLs (…/releases/tags/… and the fixed …/releases/latest) are served
 * generated JSON instead. */
static int
mock_download(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen, int json_mode) {
  int           fd;
  struct stat   st;
  unsigned char buf[8192];
  uint64_t      bytes = 0;
  int           is_meta;

  snprintf(mock_last_url, sizeof(mock_last_url), "%s", url ? url : "");
  if(err && errlen) {
    err[0] = '\0';
  }
  is_meta = url && (strstr(url, "/releases/tags/") != NULL ||
                    strstr(url, "/releases/latest") != NULL);
  if(is_meta) {
    mock_meta_requests++;
    snprintf(mock_last_meta_url, sizeof(mock_last_meta_url), "%s", url);
  } else {
    mock_payload_requests++;
  }
  if(mock_mode == MOCK_FAIL) {
    snprintf(err, errlen, "mock transport failure");
    return -1;
  }
  if(is_meta && mock_meta_mode == META_FAIL) {
    snprintf(err, errlen, "mock metadata failure");
    return -1;
  }
  if(json_mode && !is_meta) {
    /* The JSON purpose is only ever used for release metadata here;
     * anything else would be an updater bug. */
    snprintf(err, errlen, "mock json purpose for non-metadata URL");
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
  if(is_meta) {
    return mock_serve_metadata(url, out_fd, progress, context, err, errlen);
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
  if(mock_create_payload_dest[0]) {
    char create_path[512];
    int  cfd;

    snprintf(create_path, sizeof(create_path), "%s", mock_create_payload_dest);
    mock_create_payload_dest[0] = '\0';
    cfd = open(create_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if(cfd >= 0) {
      mock_write_all(cfd, "APPEARED-EBOOT", strlen("APPEARED-EBOOT"));
      close(cfd);
    }
  }
  return 0;
}

int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  return mock_download(url, out_fd, progress, context, err, errlen, 0);
}

/* JSON-purpose entry point (see download_transport.h): HTTPS only,
 * like the real transport.  The byte bound is enforced by the
 * updater's metadata progress callback in this mock; the real
 * transports enforce it themselves as well. */
int
download_http_json(const char *url, int out_fd, uint64_t max_bytes,
                   download_progress_fn progress, void *context, char *err,
                   size_t errlen) {
  (void)max_bytes;
  if(!url || strncmp(url, "https://", 8) != 0) {
    snprintf(err, errlen, "mock json purpose requires https");
    return -1;
  }
  return mock_download(url, out_fd, progress, context, err, errlen, 1);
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

/* Exactly eboot.elf plus the retained previous payload: the state a
 * failed rollback (durability unknown) must leave behind. */
static int
dir_has_eboot_and_backup(const char *dir) {
  DIR           *d = opendir(dir);
  struct dirent *dp;
  int            count = 0, saw_eboot = 0, saw_backup = 0;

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
    if(!strcmp(dp->d_name, UPDATE_BACKUP_NAME)) {
      saw_backup = 1;
    }
  }
  closedir(d);
  return count == 2 && saw_eboot && saw_backup;
}

/* No entries at all: the state install-if-missing must return to
 * after a refused/rolled-back attempt that started from "absent". */
static int
dir_is_empty(const char *dir) {
  DIR           *d = opendir(dir);
  struct dirent *dp;
  int            count = 0;

  if(!d) {
    return 0;
  }
  while((dp = readdir(d)) != NULL) {
    if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..")) {
      continue;
    }
    count++;
  }
  closedir(d);
  return count == 0;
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

/* Arm (spec != NULL) or clear (spec == NULL) commit fault injection
 * for the next update attempt.  Read by the worker thread at each
 * commit point, so it must stay set until wait_idle() returns. */
static void
set_update_fault(const char *spec) {
  if(spec && *spec) {
    setenv("ETCHER_UPDATE_FAULT", spec, 1);
  } else {
    unsetenv("ETCHER_UPDATE_FAULT");
  }
}

/* Restart readiness must be bound to exactly this verified artifact:
 * snapshot fields and the getter must agree. */
static void
expect_bound(const char *sha, const char *ver, const char *label) {
  update_status_t st;

  update_status(&st);
  checks++;
  if(st.restart_ready == 1 && update_restart_ready() == 1 &&
     !strcmp(st.verified_sha256, sha) && !strcmp(st.verified_version, ver) &&
     st.github_digest_match == 1 && !strcmp(st.github_sha256, sha)) {
    printf("  ok: bound to %s (%s): %s\n", ver, sha, label);
  } else {
    failures++;
    printf("  FAIL: bound to %s (%s): %s -> ready=%d/%d ver=%s sha=%s "
           "github=%s match=%d\n",
           ver, sha, label, st.restart_ready, update_restart_ready(),
           st.verified_version, st.verified_sha256, st.github_sha256,
           st.github_digest_match);
  }
}

static void
expect_no_bound(const char *label) {
  update_status_t st;

  update_status(&st);
  checks++;
  if(st.restart_ready == 0 && update_restart_ready() == 0 &&
     st.verified_sha256[0] == '\0' && st.verified_version[0] == '\0' &&
     st.github_sha256[0] == '\0' && st.github_digest_match == 0) {
    printf("  ok: no restart binding: %s\n", label);
  } else {
    failures++;
    printf("  FAIL: no restart binding: %s -> ready=%d/%d ver=%s sha=%s "
           "github=%s match=%d\n",
           label, st.restart_ready, update_restart_ready(),
           st.verified_version, st.verified_sha256, st.github_sha256,
           st.github_digest_match);
  }
}

/* A metadata rejection must surface as state "error" (not changed)
 * whose message names the metadata problem. */
static void
expect_meta_rejected(const char *substr, const char *label) {
  update_status_t st;

  update_status(&st);
  checks++;
  if(!strcmp(st.state, "error") && strstr(st.error, substr)) {
    printf("  ok: metadata rejected (%s): %s\n", label, st.error);
  } else {
    failures++;
    printf("  FAIL: metadata rejected (%s): state=%s error=%s\n", label,
           st.state, st.error);
  }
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

static int
run_latest_and_wait(void) {
  char err[256] = "";

  if(update_start_latest(err, sizeof(err)) != 0) {
    printf("  latest start failed: %s\n", err);
    return -1;
  }
  return wait_idle();
}

static int
run_running_and_wait(void) {
  char err[256] = "";

  if(update_install_running_if_missing(err, sizeof(err)) != 0) {
    printf("  running-if-missing start failed: %s\n", err);
    return -1;
  }
  return wait_idle();
}

static void
reset_mock_counts(void) {
  mock_meta_requests    = 0;
  mock_payload_requests = 0;
  mock_last_url[0]      = '\0';
  mock_last_meta_url[0] = '\0';
}

/* One corrupted-latest-metadata attempt against the OLD-EBOOT
 * sentinel: must fail closed with the named error, fetch no payload,
 * and leave sentinel/binding untouched. */
static void
latest_meta_reject_case(enum mock_meta_mode mode, const char *latest_tag,
                        const char *substr, const char *label,
                        const char *installed, const char *install_dir,
                        const char *want_latest_url) {
  mock_meta_mode = mode;
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, label);
  mock_meta_mode = META_NORMAL;
  expect_meta_rejected(substr, label);
  check(mock_meta_requests == 1 && mock_payload_requests == 0 &&
            !strcmp(mock_last_meta_url, want_latest_url),
        label);
  check(file_equals_text(installed, "OLD-EBOOT"), label);
  check(dir_has_only_eboot(install_dir), label);
  expect_no_bound(label);
}

/* One corrupted-metadata attempt against the OLD-EBOOT sentinel: must
 * fail closed with the named metadata error, sentinel intact, no
 * temp/backup left, and no restart binding. */
static void
meta_reject_case(enum mock_meta_mode mode, const char *version,
                 const char *sha, const char *substr, const char *label,
                 const char *installed, const char *install_dir) {
  mock_meta_mode = mode;
  check(run_and_wait(version, sha) == 0, label);
  mock_meta_mode = META_NORMAL;
  expect_meta_rejected(substr, label);
  check(file_equals_text(installed, "OLD-EBOOT"), label);
  check(dir_has_only_eboot(install_dir), label);
  expect_no_bound(label);
}

/* ------------------------------------------------------------------ */

int
main(void) {
  char          tmpl[] = "/tmp/etcher-update-test-XXXXXX";
  char         *sb;
  char          install_dir[256], installed[512], backup[512], other[512];
  char          good[512], good2[512], badtext[512], mutant[512];
  char          good_sha[65], good2_sha[65], upper_sha[65];
  char          valid_sha[65];
  /* Versions are derived from the running ETCHER_VERSION so this test
   * keeps working when the payload version is bumped. */
  char          ver_next[24], ver_next_v[25], ver_next2[24], ver_next3[24];
  char          ver_same_v[25], ver_older[24], want_url[256], want_meta_url[256];
  char          latest_tag_next[32], latest_tag_next2[32], latest_tag_older[32];
  char          want_latest_url[256], want_url2[256];
  char          want_running_url[256], want_running_meta_url[256];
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
  snprintf(backup, sizeof(backup), "%s/" UPDATE_BACKUP_NAME, install_dir);
  snprintf(other, sizeof(other), "%s/other-payload", sb);
  if(mkdir(install_dir, 0755) != 0) {
    fprintf(stderr, "FAIL: cannot create install dir\n");
    return 1;
  }
  setenv("ETCHER_UPDATE_DIR", install_dir, 1);
  unsetenv("ETCHER_UPDATE_MOCK_URL");
  unsetenv("ETCHER_UPDATE_FAULT");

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
  snprintf(want_meta_url, sizeof(want_meta_url),
           "https://api.github.com/repos/boxtilzz/PS5-usb-iso-manager/"
           "releases/tags/v%s",
           ver_next);
  snprintf(latest_tag_next, sizeof(latest_tag_next), "v%s", ver_next);
  snprintf(latest_tag_next2, sizeof(latest_tag_next2), "v%s", ver_next2);
  snprintf(latest_tag_older, sizeof(latest_tag_older), "v%s", ver_older);
  snprintf(want_latest_url, sizeof(want_latest_url),
           "https://api.github.com/repos/boxtilzz/PS5-usb-iso-manager/"
           "releases/latest");
  snprintf(want_url2, sizeof(want_url2),
           "https://github.com/boxtilzz/PS5-usb-iso-manager/releases/"
           "download/v%s/ps5_iso_manager.elf",
           ver_next2);
  snprintf(want_running_url, sizeof(want_running_url),
           "https://github.com/boxtilzz/PS5-usb-iso-manager/releases/"
           "download/v%s/ps5_iso_manager.elf",
           ETCHER_VERSION);
  snprintf(want_running_meta_url, sizeof(want_running_meta_url),
           "https://api.github.com/repos/boxtilzz/PS5-usb-iso-manager/"
           "releases/tags/v%s",
           ETCHER_VERSION);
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
  check(s.restart_ready == 0 && s.verified_version[0] == '\0' &&
            s.verified_sha256[0] == '\0' && s.backup_retained == 0 &&
            s.github_sha256[0] == '\0' && s.github_digest_match == 0,
        "no restart binding, GitHub digest or retained backup initially");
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
    /* The supplied digest is cross-checked against the fixed repo's
     * GitHub API metadata before any payload bytes are fetched, so
     * the metadata URL must be the last (only) request made. */
    check(!strcmp(mock_last_url, want_meta_url),
          "supplied sha rejected against fixed-repo GitHub metadata first");
    if(strcmp(mock_last_url, want_meta_url)) {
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
  check(!strcmp(mock_last_url, want_meta_url),
        "transport failure hit the metadata fetch first");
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

  /* Fault injection at each commit point.  Entry state: the sentinel
   * "OLD-EBOOT" is installed, nothing is restart-bound, and no
   * backup is retained.  `error` must mean not-changed on disk,
   * `unverified` must mean replaced-but-durability-unknown with no
   * binding to restart into. */
  printf("== fault injection: rename fails ==\n");
  set_update_fault("rename_install");
  check(run_and_wait(ver_next, good_sha) == 0, "rename-fault update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "Cannot install update") &&
            strstr(s.error, "unchanged"),
        "rename failure -> error/not-changed");
  check(file_equals_text(installed, "OLD-EBOOT"),
        "rename failure preserved payload");
  check(dir_has_only_eboot(install_dir), "rename failure left no backup/temp");
  check(s.backup_retained == 0, "rename failure retained no backup");
  expect_no_bound("rename failure");

  printf("== fault injection: backup directory flush fails ==\n");
  set_update_fault("dirfsync_backup");
  check(run_and_wait(ver_next, good_sha) == 0, "backup-flush update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "flush previous payload backup") &&
            strstr(s.error, "unchanged"),
        "backup flush failure -> error/not-changed before rename");
  check(file_equals_text(installed, "OLD-EBOOT"),
        "backup flush failure preserved payload");
  check(dir_has_only_eboot(install_dir), "backup flush failure cleaned backup/temp");
  expect_no_bound("backup flush failure");

  printf("== fault injection: installed verification fails ==\n");
  set_update_fault("verify_installed");
  check(run_and_wait(ver_next, good_sha) == 0, "verify-fault update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "rolled back"),
        "installed verification failure -> error after rollback");
  check(file_equals_text(installed, "OLD-EBOOT"),
        "verification failure restored previous payload");
  check(dir_has_only_eboot(install_dir), "verification failure left no backup/temp");
  expect_no_bound("verification failure rolled back");

  printf("== fault injection: directory flush after rename fails ==\n");
  set_update_fault("dirfsync_install");
  check(run_and_wait(ver_next, good_sha) == 0, "dir-flush update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "Cannot commit update directory") &&
            strstr(s.error, "rolled back"),
        "install flush failure -> error/not-changed after rollback");
  check(file_equals_text(installed, "OLD-EBOOT"),
        "install flush failure restored previous payload on disk");
  check(dir_has_only_eboot(install_dir), "install flush rollback left no backup/temp");
  expect_no_bound("install flush failure rolled back");

  printf("== fault injection: install flush + rollback rename fail ==\n");
  set_update_fault("dirfsync_install,rename_rollback");
  check(run_and_wait(ver_next, good_sha) == 0, "unverified-replace update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "unverified") &&
            strstr(s.error, "durability is unknown") &&
            strstr(s.error, "do not restart"),
        "failed rollback -> unverified (replaced, durability unknown)");
  check(files_equal(installed, good),
        "unverified: new payload is the file now at eboot.elf");
  check(file_equals_text(backup, "OLD-EBOOT"),
        "unverified: previous payload retained at backup path");
  check(dir_has_eboot_and_backup(install_dir),
        "unverified: exactly eboot.elf + retained backup");
  check(s.backup_retained == 1, "unverified reports backup retained");
  expect_no_bound("unverified replacement must not be restartable");

  printf("== fault injection: install flush + rollback flush fail ==\n");
  /* Fixture reset only: put the sentinel back at eboot.elf.  The
   * retained backup from the case above is still in place and the
   * next attempt must discard that stale copy itself. */
  check(write_text(installed, "OLD-EBOOT") == 0, "sentinel reset for rollback-flush fault");
  set_update_fault("dirfsync_install,dirfsync_rollback");
  check(run_and_wait(ver_next, good_sha) == 0, "rollback-flush update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "unverified") &&
            strstr(s.error, "durability is unknown"),
        "rollback flush failure -> unverified, not error/not-changed");
  check(file_equals_text(installed, "OLD-EBOOT"),
        "rollback flush failure: previous bytes are back in memory");
  check(dir_has_only_eboot(install_dir),
        "rollback flush failure consumed backup and left no temp");
  check(s.backup_retained == 0, "rollback flush failure: no backup remains");
  expect_no_bound("rollback flush failure");

  printf("== fault injection: hardlink unavailable (copy fallback) ==\n");
  set_update_fault("link_backup");
  check(run_and_wait(ver_next, good_sha) == 0, "copy-fallback update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "done") && s.error[0] == '\0',
        "copy-fallback preservation installs cleanly");
  check(files_equal(installed, good), "copy-fallback installed payload matches");
  check(dir_has_only_eboot(install_dir), "copy-fallback left no backup/temp");
  expect_bound(good_sha, ver_next, "copy-fallback verified install");

  printf("== fault injection: copy fallback + install flush fails ==\n");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good2);
  set_update_fault("link_backup,dirfsync_install");
  check(run_and_wait(ver_next2, good2_sha) == 0, "copy-rollback update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "rolled back"),
        "copy-fallback rollback -> error/not-changed");
  check(files_equal(installed, good),
        "copy-fallback rollback restored previous payload bytes");
  check(dir_has_only_eboot(install_dir), "copy-fallback rollback left no backup/temp");
  /* The binding must point back at the exact earlier verified
   * artifact (good/ver_next), not at the rolled-back attempt. */
  expect_bound(good_sha, ver_next, "rollback rebinds previous verified artifact");

  printf("== fault injection: post-install backup cleanup fails ==\n");
  set_update_fault("unlink_backup_cleanup");
  check(run_and_wait(ver_next2, good2_sha) == 0, "cleanup-fault update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "done") &&
            strstr(s.error, "removing the previous payload failed"),
        "cleanup unlink failure -> done with warning (install itself verified)");
  check(files_equal(installed, good2), "cleanup failure kept installed new payload");
  check(files_equal(backup, good), "cleanup failure retained previous payload");
  check(dir_has_eboot_and_backup(install_dir), "cleanup failure left eboot + backup");
  check(s.backup_retained == 1, "cleanup failure reports backup retained");
  expect_bound(good2_sha, ver_next2, "cleanup failure keeps new artifact bound");

  printf("== fault injection: cleanup directory flush fails ==\n");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);
  set_update_fault("dirfsync_cleanup");
  check(run_and_wait(ver_next, good_sha) == 0, "cleanup-flush update ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "done") &&
            strstr(s.error, "flushing removal of the previous payload failed"),
        "cleanup flush failure -> done with warning");
  check(files_equal(installed, good), "cleanup flush failure kept installed payload");
  check(dir_has_only_eboot(install_dir),
        "cleanup flush failure: backup gone in memory, no temp");
  check(s.backup_retained == 0, "cleanup flush failure retained no backup");
  expect_bound(good_sha, ver_next, "cleanup flush failure keeps artifact bound");

  printf("== restart binding drops when install path is replaced ==\n");
  check(write_text(other, "SOMEONE-ELSE") == 0 && rename(other, installed) == 0,
        "fixture replaces eboot.elf externally");
  check(file_equals_text(installed, "SOMEONE-ELSE"), "external replacement in place");
  expect_no_bound("external replacement of bound artifact");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);

  printf("== GitHub release metadata cross-check ==\n");
  check(write_text(installed, "OLD-EBOOT") == 0, "sentinel reset for metadata cases");
  meta_reject_case(META_DIGEST_MISMATCH, ver_next, good_sha,
                   "GitHub release metadata SHA-256 mismatch",
                   "metadata digest != supplied sha", installed, install_dir);
  check(!strcmp(mock_last_url, want_meta_url),
        "digest mismatch rejected before payload fetch");
  meta_reject_case(META_MISSING_ASSET, ver_next, good_sha,
                   "no ps5_iso_manager.elf asset",
                   "metadata has no matching asset", installed, install_dir);
  meta_reject_case(META_DUPLICATE, ver_next, good_sha, "duplicate",
                   "metadata has duplicate assets", installed, install_dir);
  meta_reject_case(META_NO_DIGEST, ver_next, good_sha,
                   "has no SHA-256 digest", "metadata asset has no digest",
                   installed, install_dir);
  meta_reject_case(META_BAD_DIGEST, ver_next, good_sha,
                   "malformed SHA-256 digest", "metadata digest malformed",
                   installed, install_dir);
  meta_reject_case(META_TAG_MISMATCH, ver_next, good_sha, "tag mismatch",
                   "metadata tag mismatch", installed, install_dir);
  meta_reject_case(META_DRAFT, ver_next, good_sha, "draft release",
                   "metadata is a draft", installed, install_dir);
  meta_reject_case(META_URL_MISMATCH, ver_next, good_sha,
                   "asset URL mismatch", "metadata asset URL mismatch",
                   installed, install_dir);
  meta_reject_case(META_FAIL, ver_next, good_sha, "mock metadata failure",
                   "metadata fetch failure", installed, install_dir);
  check(!strcmp(mock_last_url, want_meta_url),
        "metadata failure happened before payload fetch");
  meta_reject_case(META_OVERSIZE, ver_next, good_sha,
                   "exceeds the size limit", "metadata oversize",
                   installed, install_dir);
  meta_reject_case(META_SIZE_MISMATCH, ver_next, good_sha,
                   "does not match GitHub release metadata",
                   "asset size mismatch", installed, install_dir);
  check(!strcmp(mock_last_url, want_url),
        "size mismatch detected after payload fetch, before commit");
  /* Matching metadata: installs and binds the GitHub digest. */
  check(run_and_wait(ver_next, good_sha) == 0, "matching-metadata update ran");
  s = status_now();
  check(!strcmp(s.state, "done") && s.error[0] == '\0',
        "matching metadata installs cleanly");
  check(files_equal(installed, good), "matching metadata installed payload");
  expect_bound(good_sha, ver_next, "matching metadata binds GitHub digest");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);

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
  check(!strcmp(s.verified_sha256, good_sha) &&
            !strcmp(s.verified_version, ver_next) && s.restart_ready == 1 &&
            s.backup_retained == 0,
        "verified install binds restart to its version+digest, backup cleaned");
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
    /* status.version names the failed attempt; the binding must
     * still name the artifact actually installed (good2). */
    expect_bound(good2_sha, ver_next2,
                 "failed later attempt does not steal the binding");
    check(dir_has_only_eboot(install_dir), "post-success failure removed temp file");
  }

  printf("== one-click latest update ==\n");
  check(write_text(installed, "OLD-EBOOT") == 0, "sentinel reset for latest cases");
  expect_no_bound("latest sentinel reset drops previous binding");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag_next);
  mock_meta_mode = META_NORMAL;

  printf("== latest busy + cancellation via update_shutdown() ==\n");
  {
    char err[256] = "";

    mock_mode = MOCK_SLOW;
    check(update_start_latest(err, sizeof(err)) == 0, "slow latest accepted");
    check(update_start_latest(NULL, 0) == -2,
          "second concurrent latest -> -2 busy (NULL err safe)");
    check(update_start(ver_next2, good_sha, err, sizeof(err)) == -2,
          "manual start while latest checking -> -2 busy");
    update_shutdown(); /* cancels and waits */
    mock_mode       = MOCK_SERVE;
    s               = status_now();
    check(!s.busy && !strcmp(s.state, "error"),
          "cancelled latest ends in error state, not busy");
    check(strstr(s.error, "cancel") != NULL, "cancelled latest reports cancellation");
    check(file_equals_text(installed, "OLD-EBOOT"),
          "cancelled latest preserved installed payload");
    check(dir_has_only_eboot(install_dir), "cancelled latest left no temp files");
    expect_no_bound("cancelled latest");
  }

  printf("== latest already up to date (same version) ==\n");
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", ver_same_v);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "same-version latest check ran");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "up-to-date") &&
            strstr(s.error, "Already up to date") != NULL &&
            !strcmp(s.version, ETCHER_VERSION) && s.bytes == 0,
        "same version -> clear up-to-date state/message/version");
  check(stat(good, &st) == 0 && s.total == (uint64_t)st.st_size,
        "up-to-date status total is the latest metadata asset size");
  check(mock_meta_requests == 1 && mock_payload_requests == 0 &&
            !strcmp(mock_last_meta_url, want_latest_url) &&
            !strcmp(mock_last_url, want_latest_url),
        "up-to-date fetched only the fixed /releases/latest metadata");
  check(file_equals_text(installed, "OLD-EBOOT"), "up-to-date wrote no payload");
  check(dir_has_only_eboot(install_dir), "up-to-date left no temp/backup files");
  expect_no_bound("up-to-date fabricates no restart binding");

  printf("== latest already up to date (older latest) ==\n");
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag_older);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "older-latest check ran");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "up-to-date") &&
            strstr(s.error, "Already up to date") != NULL &&
            !strcmp(s.version, ver_older),
        "older latest -> up-to-date (never a downgrade)");
  check(mock_meta_requests == 1 && mock_payload_requests == 0,
        "older latest fetched no payload");
  check(file_equals_text(installed, "OLD-EBOOT"), "older latest preserved payload");
  check(dir_has_only_eboot(install_dir), "older latest left no temp/backup files");

  printf("== latest up-to-date creates nothing when install dir is missing ==\n");
  {
    char missing_dir[512];

    snprintf(missing_dir, sizeof(missing_dir), "%s/missing-install", sb);
    setenv("ETCHER_UPDATE_DIR", missing_dir, 1);
    snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", ver_same_v);
    reset_mock_counts();
    check(run_latest_and_wait() == 0, "missing-dir up-to-date check ran");
    s = status_now();
    check(!strcmp(s.state, "up-to-date") && mock_payload_requests == 0,
          "missing-dir up-to-date fetched no payload");
    check(stat(missing_dir, &st) != 0 && errno == ENOENT,
          "up-to-date did not even create the install directory");
    setenv("ETCHER_UPDATE_DIR", install_dir, 1);
  }

  printf("== latest newer release installs ==\n");
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag_next);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "newer latest update ran");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "done") && s.error[0] == '\0' &&
            !strcmp(s.version, ver_next),
        "newer latest ends done at the discovered version");
  check(stat(good, &st) == 0 && s.bytes == (uint64_t)st.st_size &&
            s.total == (uint64_t)st.st_size,
        "latest done status bytes/total reflect the installed payload");
  check(mock_meta_requests == 1 && mock_payload_requests == 1 &&
            !strcmp(mock_last_meta_url, want_latest_url) &&
            !strcmp(mock_last_url, want_url),
        "latest fetched fixed metadata then the rebuilt fixed payload URL");
  check(files_equal(installed, good), "latest installed the payload");
  check(dir_has_only_eboot(install_dir), "latest install left no temp files");
  expect_bound(good_sha, ver_next, "latest binds GitHub metadata digest");

  printf("== latest metadata cross-check (fail closed, no payload) ==\n");
  check(write_text(installed, "OLD-EBOOT") == 0,
        "sentinel reset for latest metadata cases");
  latest_meta_reject_case(META_FAIL, latest_tag_next, "mock metadata failure",
                          "latest metadata fetch failure", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_DRAFT, latest_tag_next, "draft release",
                          "latest metadata is a draft", installed, install_dir,
                          want_latest_url);
  latest_meta_reject_case(META_PRERELEASE, latest_tag_next, "prerelease",
                          "latest metadata is a prerelease", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_TAG_MISMATCH, latest_tag_next, "tag mismatch",
                          "latest metadata tag is not exactly vX.Y.Z", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_MISSING_ASSET, latest_tag_next,
                          "no ps5_iso_manager.elf asset",
                          "latest metadata has no matching asset", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_DUPLICATE, latest_tag_next, "duplicate",
                          "latest metadata has duplicate assets", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_NO_DIGEST, latest_tag_next,
                          "has no SHA-256 digest",
                          "latest metadata asset has no digest", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_BAD_DIGEST, latest_tag_next,
                          "malformed SHA-256 digest",
                          "latest metadata digest malformed", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_URL_MISMATCH, latest_tag_next,
                          "asset URL mismatch",
                          "latest metadata asset URL mismatch", installed,
                          install_dir, want_latest_url);
  latest_meta_reject_case(META_OVERSIZE, latest_tag_next,
                          "exceeds the size limit", "latest metadata oversize",
                          installed, install_dir, want_latest_url);

  printf("== latest payload digest/size must match GitHub metadata ==\n");
  mock_meta_mode = META_DIGEST_MISMATCH;
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag_next);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "latest digest-mismatch update ran");
  mock_meta_mode = META_NORMAL;
  s            = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "SHA-256 mismatch"),
        "payload != GitHub metadata digest -> error");
  check(mock_meta_requests == 1 && mock_payload_requests == 1 &&
            !strcmp(mock_last_meta_url, want_latest_url) &&
            !strcmp(mock_last_url, want_url),
        "digest mismatch detected on the staged payload, before commit");
  check(file_equals_text(installed, "OLD-EBOOT"), "digest mismatch preserved payload");
  check(dir_has_only_eboot(install_dir), "digest mismatch removed temp file");
  expect_no_bound("latest digest mismatch");

  mock_meta_mode = META_SIZE_MISMATCH;
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "latest size-mismatch update ran");
  mock_meta_mode = META_NORMAL;
  expect_meta_rejected("does not match GitHub release metadata",
                       "latest asset size mismatch");
  check(mock_payload_requests == 1, "size mismatch detected after payload fetch");
  check(file_equals_text(installed, "OLD-EBOOT"), "size mismatch preserved payload");
  check(dir_has_only_eboot(install_dir), "size mismatch removed temp file");
  expect_no_bound("latest size mismatch");

  printf("== latest with loopback mock-URL seam (host only) ==\n");
  setenv("ETCHER_UPDATE_MOCK_URL",
         "http://127.0.0.1:18080/releases/ps5_iso_manager.elf", 1);
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good2);
  snprintf(mock_latest_tag, sizeof(mock_latest_tag), "%s", latest_tag_next2);
  reset_mock_counts();
  check(run_latest_and_wait() == 0, "mock-URL latest update ran");
  s = status_now();
  check(!strcmp(s.state, "done") && !strcmp(s.version, ver_next2),
        "mock-URL latest succeeded at the discovered version");
  check(mock_meta_requests == 1 && mock_payload_requests == 1 &&
            !strcmp(mock_last_meta_url, want_latest_url) &&
            !strcmp(mock_last_url,
                    "http://127.0.0.1:18080/releases/ps5_iso_manager.elf"),
        "latest metadata stayed fixed, payload used the loopback seam");
  check(files_equal(installed, good2), "mock-URL latest replaced eboot.elf");
  unsetenv("ETCHER_UPDATE_MOCK_URL");

  setenv("ETCHER_UPDATE_MOCK_URL", "https://example.com/ps5_iso_manager.elf", 1);
  reset_mock_counts();
  {
    char err[256] = "";
    int  rc = update_start_latest(err, sizeof(err));

    check(rc == -1 && strstr(err, "Update URL is unavailable") != NULL,
          "non-loopback mock URL latest rejected synchronously");
  }
  unsetenv("ETCHER_UPDATE_MOCK_URL");
  s = status_now();
  check(!strcmp(s.state, "done") && !strcmp(s.version, ver_next2) &&
            mock_meta_requests == 0 && mock_payload_requests == 0,
        "rejected latest mock URL left previous done status untouched");
  expect_bound(good2_sha, ver_next2, "rejected latest mock URL");
  mock_latest_tag[0] = '\0';

  printf("== install running version only if missing ==\n");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good);
  check(unlink(installed) == 0, "fixture removes eboot.elf for if-missing cases");
  expect_no_bound("absent eboot.elf drops the stale binding");
  check(dir_is_empty(install_dir), "install dir empty before if-missing cases");

  printf("== running-if-missing busy + cancellation ==\n");
  {
    char err[256] = "";

    mock_mode = MOCK_SLOW;
    check(update_install_running_if_missing(err, sizeof(err)) == 0,
          "slow running-if-missing accepted");
    check(update_install_running_if_missing(NULL, 0) == -2,
          "second concurrent running-if-missing -> -2 busy (NULL err safe)");
    check(update_start_latest(err, sizeof(err)) == -2,
          "latest start while running-if-missing checking -> -2 busy");
    update_shutdown(); /* cancels and waits */
    mock_mode       = MOCK_SERVE;
    s               = status_now();
    check(!s.busy && !strcmp(s.state, "error") &&
              strstr(s.error, "cancel") != NULL,
          "cancelled running-if-missing ends in error with cancellation");
    check(stat(installed, &st) != 0 && errno == ENOENT,
          "cancelled running-if-missing installed nothing");
    check(dir_is_empty(install_dir), "cancelled running-if-missing left no temp files");
    expect_no_bound("cancelled running-if-missing");
  }

  printf("== running-if-missing absent installs exactly the running release ==\n");
  reset_mock_counts();
  check(run_running_and_wait() == 0, "running-if-missing update ran");
  s = status_now();
  check(!s.busy && !strcmp(s.state, "done") && s.error[0] == '\0' &&
            !strcmp(s.version, ETCHER_VERSION),
        "absent eboot -> done at the exact running version");
  check(stat(good, &st) == 0 && s.bytes == (uint64_t)st.st_size &&
            s.total == (uint64_t)st.st_size,
        "running-if-missing status reflects the installed payload size");
  check(mock_meta_requests == 1 && mock_payload_requests == 1 &&
            !strcmp(mock_last_meta_url, want_running_meta_url) &&
            !strcmp(mock_last_url, want_running_url),
        "fetched exact running-tag metadata then its rebuilt fixed URL");
  check(files_equal(installed, good), "running-if-missing installed the payload");
  check(stat(installed, &st) == 0 && (st.st_mode & 0777) == 0755,
        "running-if-missing installed eboot.elf is 0755");
  check(dir_has_only_eboot(install_dir),
        "running-if-missing left no staging name or backup");
  expect_bound(good_sha, ETCHER_VERSION, "running-if-missing binds metadata digest");

  printf("== running-if-missing already present refuses synchronously ==\n");
  reset_mock_counts();
  {
    char err[256] = "";
    int  rc = update_install_running_if_missing(err, sizeof(err));

    check(rc == -1 && strstr(err, "already present") != NULL,
          "present eboot -> -1 already-present refusal");
  }
  s = status_now();
  check(!strcmp(s.state, "done") && !strcmp(s.version, ETCHER_VERSION) &&
            mock_meta_requests == 0 && mock_payload_requests == 0,
        "sync refusal fetched nothing and left done status untouched");
  check(files_equal(installed, good), "sync refusal preserved installed payload");
  expect_bound(good_sha, ETCHER_VERSION, "running-if-missing sync refusal");

  printf("== running-if-missing: eboot appears mid-download, never replaced ==\n");
  check(unlink(installed) == 0, "fixture removes eboot.elf for race case");
  snprintf(mock_create_payload_dest, sizeof(mock_create_payload_dest), "%s",
           installed);
  reset_mock_counts();
  check(run_running_and_wait() == 0, "race-case running-if-missing ran");
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "already present") != NULL &&
            strstr(s.error, "not replaced") != NULL,
        "appeared eboot -> refused, not replaced");
  check(mock_create_payload_dest[0] == '\0' && mock_meta_requests == 1 &&
            mock_payload_requests == 1,
        "race happened during the payload download, as simulated");
  check(file_equals_text(installed, "APPEARED-EBOOT"),
        "appeared payload left byte-for-byte untouched");
  check(dir_has_only_eboot(install_dir), "race refusal removed staging file");
  expect_no_bound("race refusal");

  printf("== running-if-missing fault injection: atomic link fails (copy fallback) ==\n");
  check(unlink(installed) == 0, "fixture removes appeared eboot.elf");
  set_update_fault("link_install");
  reset_mock_counts();
  check(run_running_and_wait() == 0, "link-fault running-if-missing ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "done") && s.error[0] == '\0',
        "link failure falls back to exclusive copy and installs");
  check(files_equal(installed, good),
        "copy fallback installed the payload byte-for-byte");
  check(stat(installed, &st) == 0 && (st.st_mode & 0777) == 0755,
        "copy fallback installed eboot.elf is 0755");
  check(dir_has_only_eboot(install_dir),
        "copy fallback left no staging name or backup");
  expect_bound(good_sha, ETCHER_VERSION, "copy fallback binds metadata digest");
  check(unlink(installed) == 0, "fixture removes copy-fallback eboot.elf");

  printf("== running-if-missing fault injection: flush after link fails ==\n");
  set_update_fault("dirfsync_install");
  check(run_running_and_wait() == 0, "flush-fault running-if-missing ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "Cannot commit update directory") != NULL &&
            strstr(s.error, "no payload installed") != NULL,
        "install flush failure -> error after unlink rollback");
  check(stat(installed, &st) != 0 && errno == ENOENT,
        "flush failure rolled back to absent");
  check(dir_is_empty(install_dir), "flush failure left no staging/backup");
  expect_no_bound("install flush failure");

  printf("== running-if-missing fault injection: installed verification fails ==\n");
  set_update_fault("verify_installed");
  check(run_running_and_wait() == 0, "verify-fault running-if-missing ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "error") &&
            strstr(s.error, "failed verification and was rolled back") != NULL,
        "verification failure -> error after unlink rollback");
  check(stat(installed, &st) != 0 && errno == ENOENT,
        "verification failure rolled back to absent");
  check(dir_is_empty(install_dir), "verification failure left no staging/backup");
  expect_no_bound("verification failure");

  printf("== running-if-missing fault injection: flush + rollback flush fail ==\n");
  set_update_fault("dirfsync_install,dirfsync_rollback");
  check(run_running_and_wait() == 0, "unverified running-if-missing ran");
  set_update_fault(NULL);
  s = status_now();
  check(!strcmp(s.state, "unverified") &&
            strstr(s.error, "durability is unknown") != NULL &&
            strstr(s.error, "do not restart") != NULL,
        "rollback flush failure -> unverified, do not restart");
  /* The rollback unlink landed in this directory view, but its flush
   * could not be proven -- that unknown is exactly the unverified
   * state above; no staging name or backup remains either way. */
  check(stat(installed, &st) != 0 && errno == ENOENT,
        "in-memory name was unlinked (only its durability is unknown)");
  check(dir_is_empty(install_dir), "unverified case left no staging/backup");
  expect_no_bound("unverified running-if-missing");

  printf("== running-if-missing exact-tag metadata is strict ==\n");
  mock_meta_mode = META_DRAFT;
  reset_mock_counts();
  check(run_running_and_wait() == 0, "draft running-tag update ran");
  mock_meta_mode = META_NORMAL;
  expect_meta_rejected("draft release", "running-tag metadata is a draft");
  check(mock_meta_requests == 1 && mock_payload_requests == 0 &&
            !strcmp(mock_last_meta_url, want_running_meta_url),
        "draft running-tag rejected before any payload fetch");
  check(stat(installed, &st) != 0 && errno == ENOENT && dir_is_empty(install_dir),
        "draft running-tag wrote nothing");

  mock_meta_mode = META_DIGEST_MISMATCH;
  reset_mock_counts();
  check(run_running_and_wait() == 0, "digest-mismatch running-if-missing ran");
  mock_meta_mode = META_NORMAL;
  s            = status_now();
  check(!strcmp(s.state, "error") && strstr(s.error, "SHA-256 mismatch"),
        "staged payload != running-tag metadata digest -> error");
  check(mock_meta_requests == 1 && mock_payload_requests == 1 && dir_is_empty(install_dir),
        "digest mismatch detected on staged bytes, before any link");
  expect_no_bound("running-if-missing digest mismatch");

  printf("== running-if-missing recovers and installs ==\n");
  snprintf(mock_fixture, sizeof(mock_fixture), "%s", good2);
  reset_mock_counts();
  check(run_running_and_wait() == 0, "recovery running-if-missing ran");
  s = status_now();
  check(!strcmp(s.state, "done") && !strcmp(s.version, ETCHER_VERSION),
        "recovery installs at the exact running version");
  check(files_equal(installed, good2), "recovery installed the payload");
  check(dir_has_only_eboot(install_dir), "recovery left no staging/backup");
  expect_bound(good2_sha, ETCHER_VERSION, "recovery running-if-missing");
  mock_create_payload_dest[0] = '\0';

  /* update_shutdown() with no worker must return promptly, twice. */
  update_shutdown();
  update_shutdown();
  check(1, "update_shutdown() is idempotent when idle");

  printf("sandbox kept (for inspection on failure): %s\n", sb);
  printf("\n%s: %d checks, %d failures\n", failures ? "FAIL" : "PASS", checks,
         failures);
  return failures != 0;
}
