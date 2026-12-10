/* PS5 Etcher - payload self-update
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Downloads one pinned release asset (never a caller-supplied URL, see
 * update.h) through the shared download_http() transport into a secure
 * temporary file in the install directory, enforces a 16 MiB cap, the
 * exact SHA-256 from the release notes and the PS5 ELF shape, fsyncs,
 * and only then atomically renames over the fixed eboot.elf path.  Any
 * failure or cancellation removes the temporary file and leaves the
 * previously installed payload byte-for-byte intact.  Nothing here
 * launches or restarts the new payload: update_restart_ready() merely
 * reports that a verified install happened in this process.
 *
 * Host-test seams (both ignored entirely on a real PS5, where
 * platform_is_ps5() is true): ETCHER_UPDATE_DIR overrides the install
 * directory, and ETCHER_UPDATE_MOCK_URL may point the transport at a
 * loopback http:// URL ending in /ps5_iso_manager.elf so host tests can
 * serve a fixture locally.  Production builds always construct the
 * hardcoded official GitHub release URL and always install to
 * UPDATE_INSTALL_PATH. */
#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif
#include "update.h"

#include "download_transport.h"
#include "platform.h"
#include "sha256.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define UPDATE_DIR_MAX  512
#define UPDATE_PATH_MAX 768
#define UPDATE_URL_MAX  1024
#define UPDATE_MAX_PHNUM 128

/* ELF constants, spelled out instead of <elf.h>: the PS5 SDK headers do
 * not provide a portable elf.h, and the verifier only needs these. */
#define ELF_ET_DYN      3
#define ELF_EM_X86_64   62
#define ELF_PT_LOAD     1
#define ELF_PT_DYNAMIC  2
#define ELF_PF_X        1

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  finished = PTHREAD_COND_INITIALIZER;
static update_status_t status = {.state = "idle"};
static struct {
  char version[24];
  char sha256[65];
  char url[UPDATE_URL_MAX];
} request;
static int cancelled;
static int restart_ready;

typedef struct {
  int exceeded;
} transfer_limits_t;

static void
set_err(char *err, size_t errlen, const char *msg) {
  if(err && errlen) {
    snprintf(err, errlen, "%s", msg);
  }
}

static int
was_cancelled(void) {
  int stop;

  pthread_mutex_lock(&lock);
  stop = cancelled;
  pthread_mutex_unlock(&lock);
  return stop;
}

/* ------------------------------------------------------------------ */
/* version handling                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  unsigned long major, minor, patch;
} semver_t;

static int
parse_component(const char **pp, unsigned long *out) {
  const char   *p = *pp;
  unsigned long v = 0;

  if(*p < '0' || *p > '9') {
    return -1;
  }
  /* Semantic versions have no leading zeros (except the number 0). */
  if(p[0] == '0' && p[1] >= '0' && p[1] <= '9') {
    return -1;
  }
  while(*p >= '0' && *p <= '9') {
    /* Reject before the multiply can overflow (cap is 999,999,999). */
    if(v > 99999999ul) {
      return -1;
    }
    v = v * 10ul + (unsigned long)(*p - '0');
    p++;
  }
  *pp  = p;
  *out = v;
  return 0;
}

/* Accept exactly X.Y.Z with an optional leading "v"/"V".  On success
 * *out holds the components and canonical the same version without the
 * prefix (bounded by the caller's 24-byte status field). */
static int
parse_semver(const char *s, semver_t *out, char canonical[24]) {
  const char *p;
  int         n;

  if(!s || !*s) {
    return -1;
  }
  p = s;
  if(*p == 'v' || *p == 'V') {
    p++;
  }
  if(parse_component(&p, &out->major) != 0 || *p != '.') {
    return -1;
  }
  p++;
  if(parse_component(&p, &out->minor) != 0 || *p != '.') {
    return -1;
  }
  p++;
  if(parse_component(&p, &out->patch) != 0 || *p != '\0') {
    return -1;
  }
  n = snprintf(canonical, 24, "%lu.%lu.%lu", out->major, out->minor,
               out->patch);
  if(n < 0 || n >= 24) {
    return -1;
  }
  return 0;
}

static int
semver_cmp(const semver_t *a, const semver_t *b) {
  if(a->major != b->major) {
    return a->major < b->major ? -1 : 1;
  }
  if(a->minor != b->minor) {
    return a->minor < b->minor ? -1 : 1;
  }
  if(a->patch != b->patch) {
    return a->patch < b->patch ? -1 : 1;
  }
  return 0;
}

/* Exactly 64 hex characters are required (the SHA-256 from the release
 * notes); anything else -- including empty -- is invalid.  The digest
 * is normalized to lower case. */
static int
normalize_sha(const char *sha, char out[65]) {
  size_t i;

  if(!sha || strlen(sha) != 64) {
    return -1;
  }
  for(i = 0; i < 64; i++) {
    char c = sha[i];

    if(c >= '0' && c <= '9') {
      out[i] = c;
    } else if(c >= 'a' && c <= 'f') {
      out[i] = c;
    } else if(c >= 'A' && c <= 'F') {
      out[i] = (char)(c - 'A' + 'a');
    } else {
      return -1;
    }
  }
  out[64] = '\0';
  return 0;
}

/* ------------------------------------------------------------------ */
/* URL / directory selection                                           */
/* ------------------------------------------------------------------ */

/* The loopback-only mock transport seam for host tests.  Anything that
 * is not a plain http://127.0.0.1[:port]/.../ps5_iso_manager.elf (or the
 * localhost spelling) is refused outright rather than trusted. */
static int
mock_url_is_loopback(const char *url) {
  const char *auth;
  const char *slash;
  const char *path;
  size_t      len;
  size_t      auth_len;
  size_t      host_len;
  const char *p;

  if(!url || !*url || strlen(url) >= UPDATE_URL_MAX) {
    return 0;
  }
  for(p = url; *p; p++) {
    unsigned char c = (unsigned char)*p;

    if(c <= 0x20 || c == 0x7f || c == '#' || c == '\\') {
      return 0;
    }
  }
  if(strncasecmp(url, "http://", 7) != 0) {
    return 0;
  }
  auth     = url + 7;
  slash    = strchr(auth, '/');
  auth_len = slash ? (size_t)(slash - auth) : strlen(auth);
  if(auth_len == 0 || memchr(auth, '@', auth_len)) {
    return 0;
  }
  host_len = auth_len;
  p        = memchr(auth, ':', auth_len);
  if(p) {
    const char *q;
    unsigned    port = 0;

    host_len = (size_t)(p - auth);
    if(p + 1 >= auth + auth_len) {
      return 0;
    }
    for(q = p + 1; q < auth + auth_len; q++) {
      if(*q < '0' || *q > '9') {
        return 0;
      }
      port = port * 10u + (unsigned)(*q - '0');
      if(port > 65535u) {
        return 0;
      }
    }
  }
  if(!((host_len == 9 && !strncmp(auth, "127.0.0.1", 9)) ||
       (host_len == 9 && !strncasecmp(auth, "localhost", 9)))) {
    return 0;
  }
  if(!slash) {
    return 0;
  }
  path = slash;
  len  = strlen(path);
  /* Must serve the release asset itself, with no query/fragment tricks
   * (control bytes, '#' and '\\' were rejected above; a '?' can only
   * hide after the asset name, which the suffix check excludes). */
  if(len < strlen("/" UPDATE_ASSET_NAME) ||
     strcmp(path + len - strlen("/" UPDATE_ASSET_NAME),
            "/" UPDATE_ASSET_NAME) != 0) {
    return 0;
  }
  return 1;
}

static int
build_url(const char *canonical_version, char *out, size_t outsz) {
  int         n;
  const char *mock;

  n = snprintf(out, outsz,
               "https://github.com/" UPDATE_RELEASE_REPO
               "/releases/download/v%s/" UPDATE_ASSET_NAME,
               canonical_version);
  if(n < 0 || (size_t)n >= outsz) {
    return -1;
  }
  /* Host-test seam only: ignored on PS5 (platform_is_ps5() is 1 there),
   * and even on the host restricted to loopback http URLs. */
  if(!platform_is_ps5()) {
    mock = getenv("ETCHER_UPDATE_MOCK_URL");
    if(mock && *mock) {
      if(!mock_url_is_loopback(mock) ||
         snprintf(out, outsz, "%s", mock) >= (int)outsz) {
        return -1;
      }
    }
  }
  return 0;
}

static int
install_dir(char *out, size_t outsz) {
  const char *dir = UPDATE_INSTALL_DIR;

  if(!platform_is_ps5()) {
    const char *env = getenv("ETCHER_UPDATE_DIR");

    if(env && *env) {
      dir = env;
    }
  }
  if(snprintf(out, outsz, "%s", dir) >= (int)outsz) {
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* download / verification                                             */
/* ------------------------------------------------------------------ */

static int
progress(void *ctx, uint64_t bytes, uint64_t total) {
  transfer_limits_t *limits = (transfer_limits_t *)ctx;
  int                stop;

  pthread_mutex_lock(&lock);
  status.bytes = bytes;
  status.total = total;
  stop         = cancelled;
  pthread_mutex_unlock(&lock);
  if(bytes > UPDATE_MAX_BYTES || (total != 0 && total > UPDATE_MAX_BYTES)) {
    if(limits) {
      limits->exceeded = 1;
    }
    return 1;
  }
  return stop;
}

static int
read_exact_at(int fd, uint64_t off, void *buf, size_t len) {
  unsigned char *p = (unsigned char *)buf;

  while(len > 0) {
    ssize_t n = pread(fd, p, len, (off_t)off);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      return -1;
    }
    p += (size_t)n;
    off += (uint64_t)n;
    len -= (size_t)n;
  }
  return 0;
}

static uint16_t
rd16(const unsigned char *p) {
  return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
rd32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[3] << 24);
}

static uint64_t
rd64(const unsigned char *p) {
  return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* Verify the downloaded bytes have the shape of a PS5 payload ELF:
 * 64-bit little-endian, ET_DYN, x86-64, a sane program-header table
 * inside the file, at least one PT_LOAD and one PT_DYNAMIC segment with
 * in-file bounds, and an entry point inside an executable PT_LOAD.
 * Returns 0 on success, 1 when cancelled, -1 on any mismatch. */
static int
verify_elf(int fd, uint64_t size, char *err, size_t errlen) {
  unsigned char eh[64];
  uint64_t      entry;
  uint64_t      phoff;
  unsigned      phnum;
  unsigned      i;
  int           has_load = 0, has_dynamic = 0, entry_ok = 0;

  if(size < sizeof(eh)) {
    snprintf(err, errlen, "Downloaded payload is too small to be a PS5 ELF");
    return -1;
  }
  if(read_exact_at(fd, 0, eh, sizeof(eh)) != 0) {
    snprintf(err, errlen, "Cannot read downloaded payload: %s",
             strerror(errno));
    return -1;
  }
  if(eh[0] != 0x7f || eh[1] != 'E' || eh[2] != 'L' || eh[3] != 'F' ||
     eh[4] != 2 /* ELFCLASS64 */ || eh[5] != 1 /* ELFDATA2LSB */ ||
     eh[6] != 1 /* EV_CURRENT */) {
    snprintf(err, errlen,
             "Downloaded payload is not a 64-bit little-endian ELF");
    return -1;
  }
  if(rd16(eh + 16) != ELF_ET_DYN || rd16(eh + 18) != ELF_EM_X86_64 ||
     rd32(eh + 20) != 1 || rd16(eh + 52) != 64 || rd16(eh + 54) != 56) {
    snprintf(err, errlen,
             "Downloaded payload is not an x86-64 dynamic PS5 ELF");
    return -1;
  }
  entry = rd64(eh + 24);
  phoff = rd64(eh + 32);
  phnum = rd16(eh + 56);
  if(phnum == 0 || phnum > UPDATE_MAX_PHNUM || phoff < sizeof(eh) ||
     phoff > size || (uint64_t)phnum * 56 > size - phoff) {
    snprintf(err, errlen, "Downloaded payload has an invalid PS5 program table");
    return -1;
  }
  for(i = 0; i < phnum; i++) {
    unsigned char ph[56];
    uint32_t      type, flags;
    uint64_t      off, vaddr, filesz, memsz, align;

    if(was_cancelled()) {
      snprintf(err, errlen, "Update cancelled");
      return 1;
    }
    if(read_exact_at(fd, phoff + (uint64_t)i * 56, ph, sizeof(ph)) != 0) {
      snprintf(err, errlen, "Cannot read downloaded payload: %s",
               strerror(errno));
      return -1;
    }
    type   = rd32(ph);
    flags  = rd32(ph + 4);
    off    = rd64(ph + 8);
    vaddr  = rd64(ph + 16);
    filesz = rd64(ph + 32);
    memsz  = rd64(ph + 40);
    align  = rd64(ph + 48);
    if(type == ELF_PT_LOAD) {
      has_load = 1;
      if(filesz > memsz || off > size || filesz > size - off ||
         vaddr > (uint64_t)-1 - memsz ||
         (align != 0 && (align & (align - 1)) != 0)) {
        snprintf(err, errlen,
                 "Downloaded payload has an invalid PS5 load segment");
        return -1;
      }
      /* The entry code must be backed by file bytes, not only by a
       * zero-filled (bss) tail of the segment. */
      if(filesz != 0 && (flags & ELF_PF_X) && entry >= vaddr &&
         entry - vaddr < filesz) {
        entry_ok = 1;
      }
    } else if(type == ELF_PT_DYNAMIC) {
      has_dynamic = 1;
      if(filesz < 16 || (filesz % 16) != 0 || off > size ||
         filesz > size - off) {
        snprintf(err, errlen,
                 "Downloaded payload has an invalid PS5 dynamic segment");
        return -1;
      }
    }
  }
  if(!has_load || !has_dynamic) {
    snprintf(err, errlen,
             "Downloaded payload is not a dynamic PS5 ELF (missing LOAD/DYNAMIC)");
    return -1;
  }
  if(entry == 0 || !entry_ok) {
    snprintf(err, errlen,
             "Downloaded payload entry point is outside its executable segment");
    return -1;
  }
  return 0;
}

/* Hash the whole temporary file and compare it with the expected digest
 * from the release notes.  Returns 0 on success, 1 when cancelled, -1
 * on error/mismatch. */
static int
verify_sha256(int fd, const char *expected, char *err, size_t errlen) {
  sha256_ctx_t  hash;
  unsigned char buf[32768], digest[32];
  char          hex[65];
  uint64_t      off = 0;
  unsigned      diff = 0;
  size_t        i;

  sha256_init(&hash);
  for(;;) {
    ssize_t n;

    if(was_cancelled()) {
      snprintf(err, errlen, "Update cancelled");
      return 1;
    }
    n = pread(fd, buf, sizeof(buf), (off_t)off);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n < 0) {
      snprintf(err, errlen, "Cannot read downloaded payload: %s",
               strerror(errno));
      return -1;
    }
    if(n == 0) {
      break;
    }
    sha256_update(&hash, buf, (size_t)n);
    off += (uint64_t)n;
  }
  sha256_final(&hash, digest);
  sha256_hex(digest, hex);
  for(i = 0; i < 64; i++) {
    diff |= (unsigned int)((unsigned char)hex[i] ^ (unsigned char)expected[i]);
  }
  if(diff != 0) {
    snprintf(err, errlen, "SHA-256 mismatch (downloaded %.64s)", hex);
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* worker                                                              */
/* ------------------------------------------------------------------ */

static void *
worker(void *unused) {
  (void)unused;
  char              dir[UPDATE_DIR_MAX], dest[UPDATE_PATH_MAX];
  char              tmp[UPDATE_PATH_MAX];
  char              err[256] = "";
  int               fd = -1, dirfd = -1, rc = -1;
  int               has_tmp = 0, installed = 0;
  transfer_limits_t limits = {0};
  struct stat       st;

  if(install_dir(dir, sizeof(dir)) != 0 ||
     snprintf(dest, sizeof(dest), "%s/eboot.elf", dir) >= (int)sizeof(dest) ||
     snprintf(tmp, sizeof(tmp), "%s/.eboot.elf.update-XXXXXX", dir) >=
         (int)sizeof(tmp)) {
    snprintf(err, sizeof(err), "Update directory path is too long");
    goto finish;
  }
  if(mkdir(dir, 0755) != 0 && errno != EEXIST) {
    snprintf(err, sizeof(err), "Cannot create update directory: %s",
             strerror(errno));
    goto finish;
  }
  dirfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(dirfd < 0) {
    snprintf(err, sizeof(err), "Cannot open update directory: %s",
             strerror(errno));
    goto finish;
  }
  if(fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
    snprintf(err, sizeof(err), "Update directory is not a directory");
    goto finish;
  }

  /* mkstemp: an unpredictable name created O_EXCL with mode 0600 in the
   * destination directory itself, so the final rename stays on one
   * filesystem and is atomic. */
  fd = mkstemp(tmp);
  if(fd < 0) {
    snprintf(err, sizeof(err), "Cannot create temporary update file: %s",
             strerror(errno));
    goto finish;
  }
  has_tmp = 1;

  rc = download_http(request.url, fd, progress, &limits, err, sizeof(err));
  if(limits.exceeded) {
    snprintf(err, sizeof(err),
             "Downloaded payload exceeds the 16 MiB update limit");
    rc = -1;
  } else if(rc == 1) {
    /* The transport only stops early when progress() cancels it: either
     * the size cap (handled above) or update_shutdown(). */
    if(was_cancelled()) {
      snprintf(err, sizeof(err), "Update cancelled");
    } else if(!err[0]) {
      snprintf(err, sizeof(err), "Update cancelled");
    }
    rc = 1;
  }
  if(rc != 0) {
    goto finish;
  }

  if(fstat(fd, &st) != 0) {
    snprintf(err, sizeof(err), "Cannot stat downloaded payload: %s",
             strerror(errno));
    goto finish;
  }
  if(st.st_size <= 0) {
    snprintf(err, sizeof(err), "Download did not produce a payload");
    goto finish;
  }
  if((uint64_t)st.st_size > UPDATE_MAX_BYTES) {
    snprintf(err, sizeof(err),
             "Downloaded payload exceeds the 16 MiB update limit");
    goto finish;
  }
  if(fsync(fd) != 0) {
    snprintf(err, sizeof(err), "Cannot flush downloaded payload: %s",
             strerror(errno));
    goto finish;
  }

  pthread_mutex_lock(&lock);
  status.state = "checking";
  status.bytes = (uint64_t)st.st_size;
  status.total = (uint64_t)st.st_size;
  pthread_mutex_unlock(&lock);

  rc = verify_elf(fd, (uint64_t)st.st_size, err, sizeof(err));
  if(rc != 0) {
    goto finish;
  }
  rc = verify_sha256(fd, request.sha256, err, sizeof(err));
  if(rc != 0) {
    goto finish;
  }

  if(fchmod(fd, 0755) != 0) {
    snprintf(err, sizeof(err), "Cannot set payload permissions: %s",
             strerror(errno));
    goto finish;
  }
  if(fsync(fd) != 0) {
    snprintf(err, sizeof(err), "Cannot flush downloaded payload: %s",
             strerror(errno));
    goto finish;
  }
  if(close(fd) != 0) {
    fd = -1;
    snprintf(err, sizeof(err), "Cannot close downloaded payload: %s",
             strerror(errno));
    goto finish;
  }
  fd = -1;

  /* Point of no return, made atomic and race-free against cancellation:
   * the cancelled check and the rename happen under the same lock that
   * update_shutdown() must take to request cancellation. */
  pthread_mutex_lock(&lock);
  if(cancelled) {
    snprintf(err, sizeof(err), "Update cancelled");
    rc = 1;
  } else if(rename(tmp, dest) != 0) {
    snprintf(err, sizeof(err), "Cannot install update: %s", strerror(errno));
    rc = -1;
  } else {
    installed = 1;
    has_tmp   = 0;
    if(fsync(dirfd) != 0) {
      snprintf(err, sizeof(err), "Cannot commit update directory: %s",
               strerror(errno));
      rc = -1;
    } else {
      restart_ready = 1;
      rc            = 0;
    }
  }
  pthread_mutex_unlock(&lock);

finish:
  if(fd >= 0) {
    close(fd);
  }
  if(has_tmp && !installed) {
    unlink(tmp);
  }
  if(dirfd >= 0) {
    close(dirfd);
  }
  pthread_mutex_lock(&lock);
  status.state = rc == 0 ? "done" : "error";
  if(rc == 0) {
    status.error[0] = '\0';
  } else {
    snprintf(status.error, sizeof(status.error), "%s",
             err[0] ? err : "Update failed");
  }
  memset(&request, 0, sizeof(request));
  status.busy = 0;
  pthread_cond_broadcast(&finished);
  pthread_mutex_unlock(&lock);
  return NULL;
}

/* ------------------------------------------------------------------ */
/* public API                                                          */
/* ------------------------------------------------------------------ */

int
update_start(const char *version, const char *sha, char *err, size_t errlen) {
  semver_t    want, current;
  char        canonical[24], sha_norm[65], url[UPDATE_URL_MAX];
  char        dummy[24];
  pthread_t   thread;

  /* Parse the running version with the same strict parser; a build
   * whose own version does not parse must fail closed, not guess. */
  dummy[0] = '\0';
  if(parse_semver(ETCHER_VERSION, &current, dummy) != 0) {
    set_err(err, errlen, "Running PS5 USB ISO Manager version is invalid");
    return -1;
  }
  if(parse_semver(version, &want, canonical) != 0) {
    set_err(err, errlen,
            "Enter a semantic version newer than the running version (X.Y.Z)");
    return -1;
  }
  if(semver_cmp(&want, &current) <= 0) {
    set_err(err, errlen,
            "Update version must be newer than the running PS5 USB ISO Manager version");
    return -1;
  }
  if(normalize_sha(sha, sha_norm) != 0) {
    set_err(err, errlen,
            "Enter the exact 64-hex SHA-256 from the official release notes");
    return -1;
  }
  if(build_url(canonical, url, sizeof(url)) != 0) {
    set_err(err, errlen, "Update URL is unavailable");
    return -1;
  }

  pthread_mutex_lock(&lock);
  if(status.busy) {
    pthread_mutex_unlock(&lock);
    set_err(err, errlen, "An update is already running");
    return -2;
  }
  snprintf(request.version, sizeof(request.version), "%s", canonical);
  snprintf(request.sha256, sizeof(request.sha256), "%s", sha_norm);
  snprintf(request.url, sizeof(request.url), "%s", url);
  /* restart_ready is deliberately not cleared: see update.h. */
  snprintf(status.version, sizeof(status.version), "%s", canonical);
  status.error[0] = '\0';
  status.bytes    = 0;
  status.total    = 0;
  status.state    = "installing";
  status.busy     = 1;
  cancelled       = 0;
  if(pthread_create(&thread, NULL, worker, NULL) != 0) {
    status.state = "error";
    status.busy  = 0;
    snprintf(status.error, sizeof(status.error),
             "Could not start update worker");
    set_err(err, errlen, status.error);
    memset(&request, 0, sizeof(request));
    pthread_cond_broadcast(&finished);
    pthread_mutex_unlock(&lock);
    return -1;
  }
  pthread_detach(thread);
  pthread_mutex_unlock(&lock);
  return 0;
}

void
update_status(update_status_t *out) {
  if(!out) {
    return;
  }
  pthread_mutex_lock(&lock);
  *out = status;
  pthread_mutex_unlock(&lock);
}

void
update_shutdown(void) {
  pthread_mutex_lock(&lock);
  cancelled = 1;
  while(status.busy) {
    pthread_cond_wait(&finished, &lock);
  }
  pthread_mutex_unlock(&lock);
}

int
update_restart_ready(void) {
  int ready;

  pthread_mutex_lock(&lock);
  ready = restart_ready;
  pthread_mutex_unlock(&lock);
  return ready;
}
