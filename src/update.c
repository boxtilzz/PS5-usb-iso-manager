/* PS5 Etcher - payload self-update
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Downloads one pinned release asset (never a caller-supplied URL, see
 * update.h) through the shared download_http() transport into a secure
 * temporary file in the install directory, enforces a 16 MiB cap, the
 * exact SHA-256 from the release notes and the PS5 ELF shape, and
 * fsyncs the staged file.  Matching the caller-supplied digest proves
 * the bytes are the ones that digest describes; it does not by itself
 * authenticate the publisher (no signature is checked here).
 *
 * One-click latest (update_start_latest): no caller version/digest --
 * the worker first fetches the fixed repository's
 * api.github.com /releases/latest document through the same JSON
 * transport and validates it with the same strict release parser
 * (canonical "vX.Y.Z" tag derived from the document, stable-only,
 * exactly one fixed asset, rebuilt fixed asset URL, in-range size,
 * well-formed sha256: digest).  The metadata digest/size then bind
 * the staged payload exactly as a caller-supplied digest does above.
 * If that latest version is not newer than the running version, the
 * worker stops before creating the install directory or any file and
 * reports "up-to-date" / "Already up to date: ..." without downloading
 * or writing anything.
 *
 * Install-running-if-missing (update_install_running_if_missing):
 * same validated-metadata + staged-ELF/digest/size checks, but for
 * the exact running tag and with an atomic no-replace commit
 * (link() the staged file to eboot.elf, failing with EEXIST if
 * anything appeared there in the meantime) instead of the
 * preserve-and-rename commit below.  It can therefore never replace
 * an already-installed payload; a post-link failure rolls back by
 * unlinking the just-linked name back to the prior "absent" state.
 *
 * GitHub metadata cross-check: before downloading the payload, the
 * fixed repository's api.github.com release metadata for the exact
 * tag is fetched through the transport's explicit JSON-purpose mode
 * (download_http_json: HTTPS-only, application/json required, body
 * bounded -- the image-purpose content filter is unchanged), and
 * its asset digest/size/URL must agree with the caller-supplied
 * digest and the downloaded payload, failing closed otherwise.  It
 * is a consistency cross-check against GitHub repository metadata
 * over HTTPS, not a cryptographic author signature, and the payload
 * download comes from the same GitHub origin.
 *
 * Commit protocol (see update.h for the states this produces):
 * the previous eboot.elf is first preserved at UPDATE_BACKUP_NAME
 * (hardlink, copy fallback) and the directory flushed, so a recoverable
 * copy exists before anything is replaced.  The staged file is then
 * renamed over eboot.elf, the directory is flushed, and the installed
 * file is re-opened and re-verified (inode/size/ELF/SHA-256) before
 * the restart binding is made to it.  A flush or verification failure
 * after the rename rolls back from the preserved copy and flushes
 * again; only if that rollback also cannot be proven does the worker
 * report the "unverified" (replaced, durability unknown) state, with
 * any surviving previous artifact retained and no restart binding.
 * Failures before the rename leave the previous payload untouched.
 * Nothing here launches or restarts the new payload.
 *
 * Host-test seams (both ignored entirely on a real PS5, where
 * platform_is_ps5() is true): ETCHER_UPDATE_DIR overrides the install
 * directory, and ETCHER_UPDATE_MOCK_URL may point the transport at a
 * loopback http:// URL ending in /ps5_iso_manager.elf so host tests can
 * serve a fixture locally.  ETCHER_UPDATE_FAULT may name a comma-
 * separated list of commit fault points (link_backup, link_install,
 * dirfsync_backup, rename_install, dirfsync_install, verify_installed,
 * rename_rollback,
 * dirfsync_rollback, unlink_backup_cleanup, dirfsync_cleanup) at which
 * the corresponding commit syscall fails once per call site with EIO,
 * so host tests can inject faults at rename, directory flush and
 * post-install cleanup.  Production builds always construct the
 * hardcoded official GitHub release URL and always install to
 * UPDATE_INSTALL_PATH, and ignore the fault seam entirely. */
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
#include <sys/types.h>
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
/* Worker modes (request.mode). */
#define UPDATE_MODE_MANUAL             0 /* caller version + digest */
#define UPDATE_MODE_LATEST             1 /* discover from /releases/latest */
#define UPDATE_MODE_RUNNING_IF_MISSING 2 /* exact running tag, no-replace */

static struct {
  int  mode;
  char version[24];
  char sha256[65];
  char url[UPDATE_URL_MAX];
} request;
static int cancelled;

/* The exact artifact restart readiness is bound to: set only after a
 * post-rename directory flush plus re-verification of the installed
 * file, dropped as soon as a replacement rename lands or the file at
 * the install path stops being this inode/size.  All fields are
 * guarded by lock; valid==0 means no binding. */
typedef struct {
  int      valid;
  char     version[24];
  char     sha256[65];
  char     github_sha256[65]; /* metadata digest for this artifact, "" if none */
  char     path[UPDATE_PATH_MAX];
  uint64_t size;
  dev_t    dev;
  ino_t    ino;
} bound_artifact_t;

/* github_sha256 is the digest fixed-repo GitHub API metadata
 * published for the bound artifact ("" when metadata was not
 * consulted); see bound_artifact_t in the restart-binding section. */
static bound_artifact_t bound;
static int              backup_retained;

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
/* commit fault injection (host tests only)                            */
/* ------------------------------------------------------------------ */

/* Named points in the commit protocol at which a host test can make
 * the corresponding syscall fail with EIO.  FAULT_NONE is never armed
 * and is used for best-effort cleanups outside the commit sequence.
 * Armed only when platform_is_ps5() is false (host/test builds), via
 * the comma-separated ETCHER_UPDATE_FAULT environment variable. */
typedef enum {
  FAULT_NONE = 0,
  FAULT_LINK_BACKUP,
  FAULT_LINK_INSTALL,
  FAULT_DIRFSYNC_BACKUP,
  FAULT_RENAME_INSTALL,
  FAULT_DIRFSYNC_INSTALL,
  FAULT_VERIFY_INSTALLED,
  FAULT_RENAME_ROLLBACK,
  FAULT_DIRFSYNC_ROLLBACK,
  FAULT_UNLINK_BACKUP_CLEANUP,
  FAULT_DIRFSYNC_CLEANUP
} fault_point_t;

static const char *
fault_name(fault_point_t point) {
  switch(point) {
  case FAULT_LINK_BACKUP:           return "link_backup";
  case FAULT_LINK_INSTALL:          return "link_install";
  case FAULT_DIRFSYNC_BACKUP:       return "dirfsync_backup";
  case FAULT_RENAME_INSTALL:        return "rename_install";
  case FAULT_DIRFSYNC_INSTALL:      return "dirfsync_install";
  case FAULT_VERIFY_INSTALLED:      return "verify_installed";
  case FAULT_RENAME_ROLLBACK:       return "rename_rollback";
  case FAULT_DIRFSYNC_ROLLBACK:     return "dirfsync_rollback";
  case FAULT_UNLINK_BACKUP_CLEANUP: return "unlink_backup_cleanup";
  case FAULT_DIRFSYNC_CLEANUP:      return "dirfsync_cleanup";
  case FAULT_NONE:
  default:                          return "";
  }
}

static int
fault_is_armed(fault_point_t point) {
  const char *spec;
  const char *name;
  const char *p;
  size_t      nlen;

  if(point == FAULT_NONE || platform_is_ps5()) {
    return 0;
  }
  spec = getenv("ETCHER_UPDATE_FAULT");
  if(!spec || !*spec) {
    return 0;
  }
  name = fault_name(point);
  nlen = strlen(name);
  p    = spec;
  while(*p) {
    const char *start;
    const char *end;

    while(*p == ' ' || *p == ',') {
      p++;
    }
    if(!*p) {
      break;
    }
    start = p;
    while(*p && *p != ',') {
      p++;
    }
    end = p;
    while(end > start && end[-1] == ' ') {
      end--;
    }
    if((size_t)(end - start) == nlen && !strncmp(start, name, nlen)) {
      return 1;
    }
  }
  return 0;
}

/* Commit wrappers: identical to the plain syscalls unless a fault is
 * armed at point, in which case they fail with EIO without touching
 * the filesystem. */
static int
commit_rename(const char *oldpath, const char *newpath, fault_point_t point) {
  if(fault_is_armed(point)) {
    errno = EIO;
    return -1;
  }
  return rename(oldpath, newpath);
}

static int
commit_link(const char *oldpath, const char *newpath, fault_point_t point) {
  if(fault_is_armed(point)) {
    /* EPERM, not EIO: this fault simulates a filesystem without
     * hardlink support, which is exactly the case preserve_previous()
     * falls back to copying for.  The install-if-missing link has no
     * copy fallback (it must stay atomic) and fails closed instead. */
    errno = EPERM;
    return -1;
  }
  /* port_link: the PS5 SDK's link() is a bare syscall stub that
   * returns -errno without setting errno; normalize it so callers'
   * errno checks (EEXIST etc.) see the real cause. */
  return port_link(oldpath, newpath);
}

static int
commit_unlink(const char *path, fault_point_t point) {
  if(fault_is_armed(point)) {
    errno = EIO;
    return -1;
  }
  return unlink(path);
}

static int
commit_fsync_dir(int dirfd, fault_point_t point) {
  if(fault_is_armed(point)) {
    errno = EIO;
    return -1;
  }
  return fsync(dirfd);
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

/* Host-test mock-URL override: ignored on PS5 (platform_is_ps5() is 1
 * there), and even on the host restricted to loopback http URLs.
 * Returns 1 when an override was copied to out, 0 when there is none,
 * -1 when one is set but invalid/too long. */
static int
mock_url_override(char *out, size_t outsz) {
  const char *mock;

  if(platform_is_ps5()) {
    return 0;
  }
  mock = getenv("ETCHER_UPDATE_MOCK_URL");
  if(!mock || !*mock) {
    return 0;
  }
  if(!mock_url_is_loopback(mock) || snprintf(out, outsz, "%s", mock) >= (int)outsz) {
    return -1;
  }
  return 1;
}

static int
build_url(const char *canonical_version, char *out, size_t outsz) {
  int n;

  n = snprintf(out, outsz,
               "https://github.com/" UPDATE_RELEASE_REPO
               "/releases/download/v%s/" UPDATE_ASSET_NAME,
               canonical_version);
  if(n < 0 || (size_t)n >= outsz) {
    return -1;
  }
  if(mock_url_override(out, outsz) < 0) {
    return -1;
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
 * Returns 0 on success, 1 when cancelled (only when honour_cancel),
 * -1 on any mismatch.  honour_cancel is 0 for post-commit verification,
 * which must run to a deterministic outcome once the rename has landed. */
static int
verify_elf(int fd, uint64_t size, char *err, size_t errlen, int honour_cancel) {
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

    if(honour_cancel && was_cancelled()) {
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

/* Constant-time equality for two validated 64-hex digest strings. */
static int
sha256_text_equal(const char *a, const char *b) {
  unsigned diff = 0;
  size_t   i;

  for(i = 0; i < 64; i++) {
    diff |= (unsigned int)((unsigned char)a[i] ^ (unsigned char)b[i]);
  }
  return diff == 0;
}

/* Hash the whole temporary file and compare it with the expected digest
 * from the release notes.  Returns 0 on success, 1 when cancelled (only
 * when honour_cancel), -1 on error/mismatch. */
static int
verify_sha256(int fd, const char *expected, char *err, size_t errlen,
              int honour_cancel) {
  sha256_ctx_t  hash;
  unsigned char buf[32768], digest[32];
  char          hex[65];
  uint64_t      off = 0;

  sha256_init(&hash);
  for(;;) {
    ssize_t n;

    if(honour_cancel && was_cancelled()) {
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
  if(!sha256_text_equal(hex, expected)) {
    snprintf(err, errlen, "SHA-256 mismatch (downloaded %.64s)", hex);
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* GitHub release metadata cross-check                                 */
/* ------------------------------------------------------------------ */

#define UPDATE_METADATA_MAX_BYTES (256ull * 1024)

typedef struct {
  char     version[24]; /* canonical X.Y.Z from the (validated) tag */
  char     sha256[65]; /* normalized digest from the API metadata */
  uint64_t size;       /* asset size from the API metadata */
} release_asset_meta_t;

static int
meta_is_ws(char c) {
  return c == ' ' || c == '\n' || c == '\r' || c == '\t';
}

/* Index just past the closing quote of the string starting at s[i]
 * (s[i] == '"'), honouring backslash escapes; n when unterminated. */
static size_t
meta_json_string_end(const char *s, size_t n, size_t i) {
  i++;
  while(i < n) {
    if(s[i] == '\\') {
      i += 2;
      continue;
    }
    if(s[i] == '"') {
      return i + 1;
    }
    i++;
  }
  return n;
}

/* Index just past the bracket matching the '{' or '[' at s[i]. */
static size_t
meta_json_composite_end(const char *s, size_t n, size_t i) {
  size_t depth = 0;

  while(i < n) {
    char c = s[i];

    if(c == '"') {
      i = meta_json_string_end(s, n, i);
      continue;
    }
    if(c == '{' || c == '[') {
      depth++;
    } else if(c == '}' || c == ']') {
      depth--;
      if(depth == 0) {
        return i + 1;
      }
    }
    i++;
  }
  return n;
}

static int
meta_json_string_equals(const char *s, size_t start, size_t end,
                        const char *lit) {
  size_t len = strlen(lit);

  if(end < start + 2 || end - start - 2 != len) {
    return 0;
  }
  if(memchr(s + start + 1, '\\', len)) {
    return 0; /* escaped keys are not recognised: fail closed */
  }
  return !memcmp(s + start + 1, lit, len);
}

/* Find key at object depth 1 in the object segment s[0..n) (s[0] must
 * be '{').  On a match returns 1 with the value token in vs/vl: for
 * a string the bounds are the inner (unquoted) bytes and *is_str is
 * 1; for a composite they span the brackets; otherwise they span the
 * bare literal/number token. */
static int
meta_json_field(const char *s, size_t n, const char *key, const char **vs,
                size_t *vl, int *is_str) {
  size_t i = 0, depth = 0;

  if(n == 0 || s[0] != '{') {
    return 0;
  }
  while(i < n) {
    char c = s[i];

    if(c == '"') {
      size_t send = meta_json_string_end(s, n, i);

      if(depth == 1) {
        size_t j = send;

        while(j < n && meta_is_ws(s[j])) {
          j++;
        }
        if(j < n && s[j] == ':' &&
           meta_json_string_equals(s, i, send, key)) {
          j++;
          while(j < n && meta_is_ws(s[j])) {
            j++;
          }
          if(j >= n) {
            return 0;
          }
          *vs     = s + j;
          *is_str = s[j] == '"';
          if(*is_str) {
            size_t ve = meta_json_string_end(s, n, j);

            *vl = ve >= j + 2 ? ve - j - 2 : 0;
            *vs = s + j + 1;
          } else if(s[j] == '{' || s[j] == '[') {
            *vl = meta_json_composite_end(s, n, j) - j;
          } else {
            size_t ve = j;

            while(ve < n && s[ve] != ',' && s[ve] != '}' &&
                  !meta_is_ws(s[ve])) {
              ve++;
            }
            *vl = ve - j;
          }
          return 1;
        }
      }
      i = send;
      continue;
    }
    if(c == '{' || c == '[') {
      depth++;
    } else if(c == '}' || c == ']') {
      if(depth > 0) {
        depth--;
      }
      if(depth == 0) {
        break;
      }
    }
    i++;
  }
  return 0;
}

static int
meta_json_copy(const char *v, size_t vl, char *out, size_t outsz) {
  if(vl >= outsz || memchr(v, '\\', vl)) {
    return -1;
  }
  memcpy(out, v, vl);
  out[vl] = '\0';
  return 0;
}

static int
meta_json_string_field(const char *s, size_t n, const char *key, char *out,
                       size_t outsz) {
  const char *v;
  size_t      vl;
  int         is_str;

  if(!meta_json_field(s, n, key, &v, &vl, &is_str) || !is_str) {
    return 0;
  }
  return meta_json_copy(v, vl, out, outsz) == 0;
}

static int
meta_json_bool_field(const char *s, size_t n, const char *key, int *out) {
  const char *v;
  size_t      vl;
  int         is_str;

  if(!meta_json_field(s, n, key, &v, &vl, &is_str) || is_str) {
    return 0;
  }
  if(vl == 4 && !memcmp(v, "true", 4)) {
    *out = 1;
    return 1;
  }
  if(vl == 5 && !memcmp(v, "false", 5)) {
    *out = 0;
    return 1;
  }
  return 0;
}

static int
meta_json_uint_field(const char *s, size_t n, const char *key,
                     uint64_t *out) {
  const char *v;
  size_t      vl, i;
  int         is_str;
  uint64_t    num = 0;

  if(!meta_json_field(s, n, key, &v, &vl, &is_str) || is_str || vl == 0) {
    return 0;
  }
  for(i = 0; i < vl; i++) {
    if(v[i] < '0' || v[i] > '9') {
      return 0;
    }
    if(num > ((uint64_t)-1) / 10u ||
       (num == ((uint64_t)-1) / 10u && (uint64_t)(v[i] - '0') > 9)) {
      return 0;
    }
    num = num * 10u + (uint64_t)(v[i] - '0');
  }
  *out = num;
  return 1;
}

/* Validate the release document and extract the one asset this
 * updater may install.  expected_asset_url is built from the fixed
 * repo/tag/asset name (by the caller, or here from the validated
 * tag), never taken from the document.
 *
 * Two modes share this one strict parser:
 *  - manual (canonical_version and caller_sha non-NULL): the tag must
 *    be exactly "v<canonical_version>" and the metadata digest must
 *    equal caller_sha;
 *  - latest (both NULL): the tag is derived from the document but
 *    must itself be exactly "v<canonical X.Y.Z>" (strict semver: a
 *    lower-case "v", no leading zeros, no suffixes), and the metadata
 *    digest is adopted as the expected digest (out->version then
 *    holds the discovered canonical version);
 *  - install-if-missing (canonical_version non-NULL, caller_sha NULL):
 *    the tag must be exactly "v<canonical_version>" (the running
 *    version) and the metadata digest is likewise adopted.
 * Either way: draft/prerelease must be present and false, exactly
 * one UPDATE_ASSET_NAME asset, its browser_download_url must equal
 * the fixed URL for that tag, its size must be in
 * 1..UPDATE_MAX_BYTES and its "sha256:<64-hex>" digest well-formed.
 * Returns 0 on success (out filled), -1 with err set on any problem. */
static int
parse_release_metadata(const char *doc, size_t len,
                       const char *canonical_version,
                       const char *expected_asset_url,
                       const char *caller_sha, release_asset_meta_t *out,
                       char *err, size_t errlen) {
  char        expect_tag[32], tag[64], canonical_buf[24];
  char        derived_asset_url[UPDATE_URL_MAX];
  const char *arr, *effective_version = canonical_version;
  const char *effective_asset_url = expected_asset_url;
  size_t      arrlen, idx;
  int         is_str, draft, prerelease, found = 0, terminated = 0;

  memset(out, 0, sizeof(*out));
  if(canonical_version) {
    snprintf(expect_tag, sizeof(expect_tag), "v%s", canonical_version);
    if(!meta_json_string_field(doc, len, "tag_name", tag, sizeof(tag)) ||
       strcmp(tag, expect_tag) != 0) {
      snprintf(err, errlen, "GitHub release metadata tag mismatch");
      return -1;
    }
  } else {
    semver_t discovered;
    int      n;

    if(!meta_json_string_field(doc, len, "tag_name", tag, sizeof(tag)) ||
       parse_semver(tag, &discovered, canonical_buf) != 0) {
      snprintf(err, errlen, "GitHub release metadata tag mismatch");
      return -1;
    }
    n = snprintf(expect_tag, sizeof(expect_tag), "v%s", canonical_buf);
    if(n < 0 || n >= (int)sizeof(expect_tag) || strcmp(tag, expect_tag) != 0) {
      snprintf(err, errlen, "GitHub release metadata tag mismatch");
      return -1;
    }
    effective_version = canonical_buf;
  }
  snprintf(out->version, sizeof(out->version), "%s", effective_version);
  if(!effective_asset_url) {
    if(snprintf(derived_asset_url, sizeof(derived_asset_url),
                "https://github.com/" UPDATE_RELEASE_REPO
                "/releases/download/v%s/" UPDATE_ASSET_NAME,
                effective_version) >= (int)sizeof(derived_asset_url)) {
      snprintf(err, errlen, "GitHub release metadata asset URL mismatch");
      return -1;
    }
    effective_asset_url = derived_asset_url;
  }
  if(!meta_json_bool_field(doc, len, "draft", &draft)) {
    snprintf(err, errlen, "GitHub release metadata is malformed (draft flag)");
    return -1;
  }
  if(draft) {
    snprintf(err, errlen, "GitHub release metadata is a draft release");
    return -1;
  }
  if(!meta_json_bool_field(doc, len, "prerelease", &prerelease)) {
    snprintf(err, errlen,
             "GitHub release metadata is malformed (prerelease flag)");
    return -1;
  }
  if(prerelease) {
    snprintf(err, errlen, "GitHub release metadata is a prerelease");
    return -1;
  }
  if(!meta_json_field(doc, len, "assets", &arr, &arrlen, &is_str) || is_str ||
     arrlen == 0 || arr[0] != '[') {
    snprintf(err, errlen, "GitHub release metadata has no assets array");
    return -1;
  }

  idx = 1;
  while(idx < arrlen) {
    size_t oend;

    while(idx < arrlen && (meta_is_ws(arr[idx]) || arr[idx] == ',')) {
      idx++;
    }
    if(idx >= arrlen) {
      break;
    }
    if(arr[idx] == ']') {
      terminated = 1;
      break;
    }
    if(arr[idx] != '{') {
      snprintf(err, errlen, "GitHub release metadata asset entry is malformed");
      return -1;
    }
    oend = meta_json_composite_end(arr, arrlen, idx);
    if(oend <= idx || oend > arrlen) {
      snprintf(err, errlen, "GitHub release metadata asset entry is malformed");
      return -1;
    }
    {
      const char *obj = arr + idx;
      size_t      objn = oend - idx;
      char        name[128];

      if(!meta_json_string_field(obj, objn, "name", name, sizeof(name))) {
        snprintf(err, errlen,
                 "GitHub release metadata asset entry is malformed");
        return -1;
      }
      if(!strcmp(name, UPDATE_ASSET_NAME)) {
        char digest_raw[128], asset_url[UPDATE_URL_MAX];
        size_t i;

        found++;
        if(found > 1) {
          snprintf(err, errlen,
                   "GitHub release metadata has duplicate " UPDATE_ASSET_NAME
                   " assets");
          return -1;
        }
        if(!meta_json_string_field(obj, objn, "digest", digest_raw,
                                   sizeof(digest_raw))) {
          snprintf(err, errlen,
                   "GitHub release metadata asset has no SHA-256 digest");
          return -1;
        }
        if(!meta_json_string_field(obj, objn, "browser_download_url",
                                   asset_url, sizeof(asset_url)) ||
           !meta_json_uint_field(obj, objn, "size", &out->size)) {
          snprintf(err, errlen,
                   "GitHub release metadata asset is missing required fields");
          return -1;
        }
        if(out->size == 0 || out->size > UPDATE_MAX_BYTES) {
          snprintf(err, errlen,
                   "GitHub release metadata asset size is out of range");
          return -1;
        }
        if(strlen(digest_raw) != 71 || strncmp(digest_raw, "sha256:", 7) != 0) {
          snprintf(err, errlen,
                   "GitHub release metadata asset has a malformed SHA-256 digest");
          return -1;
        }
        for(i = 0; i < 64; i++) {
          char c = digest_raw[7 + i];

          if(c >= '0' && c <= '9') {
            out->sha256[i] = c;
          } else if(c >= 'a' && c <= 'f') {
            out->sha256[i] = c;
          } else if(c >= 'A' && c <= 'F') {
            out->sha256[i] = (char)(c - 'A' + 'a');
          } else {
            snprintf(err, errlen,
                     "GitHub release metadata asset has a malformed SHA-256 digest");
            return -1;
          }
        }
        out->sha256[64] = '\0';
        if(strcmp(asset_url, effective_asset_url) != 0) {
          snprintf(err, errlen, "GitHub release metadata asset URL mismatch");
          return -1;
        }
      }
    }
    idx = oend;
  }
  if(!terminated) {
    snprintf(err, errlen, "GitHub release metadata assets array is malformed");
    return -1;
  }
  if(found == 0) {
    snprintf(err, errlen,
             "GitHub release metadata has no " UPDATE_ASSET_NAME " asset");
    return -1;
  }
  if(caller_sha && !sha256_text_equal(out->sha256, caller_sha)) {
    snprintf(err, errlen,
             "GitHub release metadata SHA-256 mismatch with supplied "
             "digest (metadata %.64s)",
             out->sha256);
    return -1;
  }
  return 0;
}

static int
metadata_progress(void *ctx, uint64_t bytes, uint64_t total) {
  transfer_limits_t *limits = (transfer_limits_t *)ctx;
  int                stop;

  pthread_mutex_lock(&lock);
  stop = cancelled;
  pthread_mutex_unlock(&lock);
  if(bytes > UPDATE_METADATA_MAX_BYTES ||
     (total != 0 && total > UPDATE_METADATA_MAX_BYTES)) {
    if(limits) {
      limits->exceeded = 1;
    }
    return 1;
  }
  return stop;
}

/* Fetch a fixed api.github.com release-metadata URL over HTTPS (the
 * transport enforces TLS verification and https-only redirects for
 * https URLs) and validate it with parse_release_metadata().
 * canonical_version/caller_sha are the manual mode's expected tag
 * version and digest, both NULL in latest mode (tag and digest are
 * then derived from, and strictly validated in, the document), or
 * canonical_version set with caller_sha NULL in
 * install-if-missing mode (exact running tag, digest adopted from
 * the document).
 * Returns 0 on success, 1 when cancelled, -1 on failure. */
static int
fetch_release_metadata_from_url(const char *meta_url,
                                const char *canonical_version,
                                const char *caller_sha,
                                release_asset_meta_t *out, char *err,
                                size_t errlen) {
  char              asset_url[UPDATE_URL_MAX];
  const char       *expected_asset_url = NULL;
  char              merr[256] = "";
  transfer_limits_t limits = {0};
  FILE             *mf;
  struct stat       st;
  char             *doc;
  int               fd, rc;

  if(canonical_version) {
    if(snprintf(asset_url, sizeof(asset_url),
                "https://github.com/" UPDATE_RELEASE_REPO
                "/releases/download/v%s/" UPDATE_ASSET_NAME,
                canonical_version) >= (int)sizeof(asset_url)) {
      snprintf(err, errlen, "Update URL is unavailable");
      return -1;
    }
    expected_asset_url = asset_url;
  }
  mf = tmpfile();
  if(!mf) {
    int e = errno;

    snprintf(err, errlen, "Cannot create temporary metadata file: %s",
             strerror(e));
    return -1;
  }
  fd = fileno(mf);
  /* Explicit JSON purpose: HTTPS-only, application/json required,
   * body bounded to UPDATE_METADATA_MAX_BYTES by the transport
   * itself; metadata_progress re-checks the same bound and
   * cancellation on the updater side. */
  rc = download_http_json(meta_url, fd, UPDATE_METADATA_MAX_BYTES,
                          metadata_progress, &limits, merr, sizeof(merr));
  if(limits.exceeded) {
    snprintf(err, errlen, "GitHub release metadata exceeds the size limit");
    fclose(mf);
    return -1;
  }
  if(rc == 1) {
    if(was_cancelled()) {
      snprintf(err, errlen, "Update cancelled");
      fclose(mf);
      return 1;
    }
    snprintf(err, errlen, "Cannot fetch GitHub release metadata: %.180s",
             merr[0] ? merr : "transfer stopped");
    fclose(mf);
    return -1;
  }
  if(rc != 0) {
    snprintf(err, errlen, "Cannot fetch GitHub release metadata: %.180s",
             merr[0] ? merr : "transfer failed");
    fclose(mf);
    return -1;
  }
  if(fstat(fd, &st) != 0 || st.st_size <= 0 ||
     (uint64_t)st.st_size > UPDATE_METADATA_MAX_BYTES) {
    snprintf(err, errlen, "GitHub release metadata is empty or too large");
    fclose(mf);
    return -1;
  }
  doc = (char *)malloc((size_t)st.st_size + 1);
  if(!doc) {
    snprintf(err, errlen, "Cannot allocate GitHub release metadata buffer");
    fclose(mf);
    return -1;
  }
  rc = read_exact_at(fd, 0, doc, (size_t)st.st_size);
  fclose(mf);
  if(rc != 0) {
    int e = errno;

    free(doc);
    snprintf(err, errlen, "Cannot read GitHub release metadata: %s",
             strerror(e));
    return -1;
  }
  doc[st.st_size] = '\0';
  rc = parse_release_metadata(doc, (size_t)st.st_size, canonical_version,
                              expected_asset_url, caller_sha, out, err,
                              errlen);
  free(doc);
  return rc;
}

/* Manual mode: metadata for the exact requested tag, digest bound to
 * the caller-supplied SHA-256. */
static int
fetch_release_metadata(const char *canonical_version, const char *caller_sha,
                       release_asset_meta_t *out, char *err, size_t errlen) {
  char meta_url[UPDATE_URL_MAX];

  if(snprintf(meta_url, sizeof(meta_url),
              "https://api.github.com/repos/" UPDATE_RELEASE_REPO
              "/releases/tags/v%s",
              canonical_version) >= (int)sizeof(meta_url)) {
    snprintf(err, errlen, "Update URL is unavailable");
    return -1;
  }
  return fetch_release_metadata_from_url(meta_url, canonical_version,
                                         caller_sha, out, err, errlen);
}

/* Latest mode: the fixed repository's latest-release document.  The
 * discovered tag/digest/size come only from this validated document. */
static int
fetch_latest_release_metadata(release_asset_meta_t *out, char *err,
                              size_t errlen) {
  return fetch_release_metadata_from_url(
      "https://api.github.com/repos/" UPDATE_RELEASE_REPO "/releases/latest",
      NULL, NULL, out, err, errlen);
}

/* ------------------------------------------------------------------ */
/* restart binding                                                     */
/* ------------------------------------------------------------------ */

/* Drop the binding if the file at the bound path is no longer the
 * bound inode/size.  Called with lock held; stat() of one path is
 * quick and takes no other lock, so this cannot deadlock. */
static void
refresh_binding_locked(void) {
  struct stat st;

  if(!bound.valid) {
    return;
  }
  if(stat(bound.path, &st) != 0 || st.st_dev != bound.dev ||
     st.st_ino != bound.ino || (uint64_t)st.st_size != bound.size) {
    memset(&bound, 0, sizeof(bound));
  }
}

static void
snapshot_binding(bound_artifact_t *out) {
  pthread_mutex_lock(&lock);
  refresh_binding_locked();
  *out = bound;
  pthread_mutex_unlock(&lock);
}

static void
bind_artifact(const char *path, const char *version, const char *sha,
              const char *github_sha, uint64_t size, dev_t dev, ino_t ino) {
  pthread_mutex_lock(&lock);
  memset(&bound, 0, sizeof(bound));
  bound.valid = 1;
  snprintf(bound.version, sizeof(bound.version), "%s", version);
  snprintf(bound.sha256, sizeof(bound.sha256), "%s", sha);
  snprintf(bound.github_sha256, sizeof(bound.github_sha256), "%s",
           github_sha ? github_sha : "");
  snprintf(bound.path, sizeof(bound.path), "%s", path);
  bound.size = size;
  bound.dev  = dev;
  bound.ino  = ino;
  pthread_mutex_unlock(&lock);
}

static void
set_backup_retained(int retained) {
  pthread_mutex_lock(&lock);
  backup_retained = retained;
  pthread_mutex_unlock(&lock);
}

/* 1 when dest is a regular file of exactly size bytes hashing to sha;
 * on a match dev_out/ino_out hold its identity (which, after a
 * copy-fallback rollback, is the backup copy's inode, not the
 * original's -- the digest, not the inode, is the authority here). */
static int
dest_matches_digest(const char *dest, const char *sha, uint64_t size,
                    dev_t *dev_out, ino_t *ino_out) {
  char        err[64] = "";
  struct stat st;
  int         fd, rc;

  fd = open(dest, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if(fd < 0) {
    return 0;
  }
  if(fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
     (uint64_t)st.st_size != size) {
    close(fd);
    return 0;
  }
  rc = verify_sha256(fd, sha, err, sizeof(err), 0);
  if(rc == 0) {
    *dev_out = st.st_dev;
    *ino_out = st.st_ino;
  }
  close(fd);
  return rc == 0;
}

/* Rebind a previously verified artifact after a rollback restored it,
 * but only if the restored file re-hashes to the bound digest. */
static void
restore_prev_binding(const bound_artifact_t *prev, const char *dest) {
  dev_t dev;
  ino_t ino;

  if(!prev->valid) {
    return;
  }
  if(dest_matches_digest(dest, prev->sha256, prev->size, &dev, &ino)) {
    bind_artifact(dest, prev->version, prev->sha256, prev->github_sha256,
                  prev->size, dev, ino);
  }
}

/* ------------------------------------------------------------------ */
/* commit helpers                                                      */
/* ------------------------------------------------------------------ */

/* Copy the open previous payload to a fresh backup file (used only
 * when hardlinks are unavailable).  srcfd must be unlinked-from-any-
 * name irrelevant; its offset is rewound here. */
static int
copy_preserve(int srcfd, const char *backup, char *err, size_t errlen) {
  unsigned char buf[32768];
  int           bfd, e;

  bfd = open(backup, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
             0600);
  if(bfd < 0) {
    e = errno;
    snprintf(err, errlen, "Cannot preserve previous payload: %s",
             strerror(e));
    return -1;
  }
  if(lseek(srcfd, 0, SEEK_SET) < 0) {
    e = errno;
    close(bfd);
    commit_unlink(backup, FAULT_NONE);
    snprintf(err, errlen, "Cannot preserve previous payload: %s",
             strerror(e));
    return -1;
  }
  for(;;) {
    ssize_t n = read(srcfd, buf, sizeof(buf));
    size_t  off = 0;

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n < 0) {
      e = errno;
      close(bfd);
      commit_unlink(backup, FAULT_NONE);
      snprintf(err, errlen, "Cannot preserve previous payload: %s",
               strerror(e));
      return -1;
    }
    if(n == 0) {
      break;
    }
    while(off < (size_t)n) {
      ssize_t w = write(bfd, buf + off, (size_t)n - off);

      if(w < 0 && errno == EINTR) {
        continue;
      }
      if(w <= 0) {
        e = errno;
        close(bfd);
        commit_unlink(backup, FAULT_NONE);
        snprintf(err, errlen, "Cannot preserve previous payload: %s",
                 strerror(e));
        return -1;
      }
      off += (size_t)w;
    }
  }
  if(fsync(bfd) != 0) {
    e = errno;
    close(bfd);
    commit_unlink(backup, FAULT_NONE);
    snprintf(err, errlen, "Cannot flush previous payload backup: %s",
             strerror(e));
    return -1;
  }
  if(close(bfd) != 0) {
    e = errno;
    commit_unlink(backup, FAULT_NONE);
    snprintf(err, errlen, "Cannot preserve previous payload: %s",
             strerror(e));
    return -1;
  }
  return 0;
}

static int
link_unsupported(int e) {
  /* EIO included: some console filesystems report hardlink
   * operations they cannot serve as EIO rather than EOPNOTSUPP;
   * the copy fallback then decides with a clearer error if the
   * underlying problem is real I/O failure instead. */
  if(e == EPERM || e == EXDEV || e == ENOSYS || e == EIO) {
    return 1;
  }
#ifdef EOPNOTSUPP
  if(e == EOPNOTSUPP) {
    return 1;
  }
#endif
  return 0;
}

/* Preserve the currently installed payload at backup before any
 * replacement.  A stale backup from an earlier attempt (e.g. one whose
 * post-install cleanup failed) is removed first; it is never the file
 * at dest, so discarding it cannot change the installed payload.
 * Returns 0 with *has_prev set, -1 (err set, *has_prev=0, no backup
 * left behind) when the previous payload cannot be preserved; callers
 * must then abort before the rename. */
static int
preserve_previous(const char *dest, const char *backup, int *has_prev,
                  char *err, size_t errlen) {
  struct stat st;
  int         dfd, e;

  *has_prev = 0;
  if(commit_unlink(backup, FAULT_NONE) != 0 && errno != ENOENT) {
    e = errno;
    snprintf(err, errlen, "Cannot remove stale previous payload: %s",
             strerror(e));
    return -1;
  }
  dfd = open(dest, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if(dfd < 0) {
    if(errno == ENOENT) {
      return 0; /* nothing installed yet: nothing to preserve */
    }
    e = errno;
    snprintf(err, errlen, "Cannot open installed payload: %s", strerror(e));
    return -1;
  }
  if(fstat(dfd, &st) != 0) {
    e = errno;
    close(dfd);
    snprintf(err, errlen, "Cannot stat installed payload: %s", strerror(e));
    return -1;
  }
  if(!S_ISREG(st.st_mode)) {
    close(dfd);
    snprintf(err, errlen, "Installed payload is not a regular file");
    return -1;
  }
  if(commit_link(dest, backup, FAULT_LINK_BACKUP) == 0) {
    close(dfd);
    *has_prev = 1;
    return 0;
  }
  e = errno;
  if(e == ENOENT) {
    close(dfd);
    return 0; /* raced with a removal: nothing to preserve */
  }
  if(link_unsupported(e)) {
    if((uint64_t)st.st_size > UPDATE_MAX_BYTES) {
      close(dfd);
      snprintf(err, errlen,
               "Previous payload is too large to preserve without hardlinks");
      return -1;
    }
    if(copy_preserve(dfd, backup, err, errlen) != 0) {
      close(dfd);
      return -1;
    }
    close(dfd);
    *has_prev = 1;
    return 0;
  }
  close(dfd);
  snprintf(err, errlen, "Cannot preserve previous payload: %s", strerror(e));
  return -1;
}

/* Best-effort removal of the backup on a pre-commit abort.  Updates
 * *present; a failed unlink leaves the backup in place and reported
 * as retained rather than silently dropped. */
static void
discard_backup(int dirfd, const char *backup, int *present) {
  if(!*present) {
    return;
  }
  if(commit_unlink(backup, FAULT_NONE) != 0 && errno != ENOENT) {
    return;
  }
  *present = 0;
  (void)commit_fsync_dir(dirfd, FAULT_NONE);
}

/* Roll a landed rename back to the preserved previous payload (or to
 * no payload when there was none) and flush the directory.  Returns 0
 * only when both the rename/unlink and the flush succeeded, i.e. the
 * rollback is durable.  *backup_present is updated to reflect whether
 * the backup path still exists afterwards. */
static int
rollback_install(int dirfd, const char *dest, const char *backup,
                 int has_prev, int *backup_present, char *err,
                 size_t errlen) {
  int e, rc;

  if(has_prev) {
    rc = commit_rename(backup, dest, FAULT_RENAME_ROLLBACK);
  } else {
    rc = commit_unlink(dest, FAULT_NONE);
  }
  if(rc != 0) {
    e = errno;
    *backup_present = has_prev;
    snprintf(err, errlen, "rollback failed: %s", strerror(e));
    return -1;
  }
  *backup_present = 0;
  if(commit_fsync_dir(dirfd, FAULT_DIRFSYNC_ROLLBACK) != 0) {
    e = errno;
    snprintf(err, errlen, "rollback could not be flushed: %s", strerror(e));
    return -1;
  }
  return 0;
}

/* Re-verify the file now at dest is exactly the staged payload: the
 * same inode rename() landed, the staged size, a valid PS5 ELF shape
 * and the expected SHA-256, all checked on one opened descriptor. */
static int
verify_installed_file(const char *dest, dev_t dev, ino_t ino, uint64_t size,
                      const char *sha, char *err, size_t errlen) {
  struct stat st;
  int         fd, rc;

  if(fault_is_armed(FAULT_VERIFY_INSTALLED)) {
    snprintf(err, errlen, "installed payload verification failed (injected fault)");
    return -1;
  }
  fd = open(dest, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
  if(fd < 0) {
    int e = errno;

    snprintf(err, errlen, "Cannot open installed payload: %s", strerror(e));
    return -1;
  }
  if(fstat(fd, &st) != 0) {
    int e = errno;

    snprintf(err, errlen, "Cannot stat installed payload: %s", strerror(e));
    close(fd);
    return -1;
  }
  if(!S_ISREG(st.st_mode) || st.st_dev != dev || st.st_ino != ino ||
     (uint64_t)st.st_size != size) {
    snprintf(err, errlen,
             "Installed payload identity mismatch (file at install path changed)");
    close(fd);
    return -1;
  }
  rc = verify_elf(fd, size, err, errlen, 0);
  if(rc == 0) {
    rc = verify_sha256(fd, sha, err, errlen, 0);
  }
  close(fd);
  return rc == 0 ? 0 : -1;
}

/* Post-install cleanup of the preserved previous payload.  The new
 * payload is already verified and flushed at this point, so a cleanup
 * failure is a warning, not an install failure: the exact verified
 * artifact stays bound and restartable.  *present reports whether the
 * backup still exists (retained for the next attempt to discard). */
static int
cleanup_backup_after_install(int dirfd, const char *backup, int has_prev,
                             int *present, char *err, size_t errlen) {
  int e;

  if(!has_prev) {
    *present = 0;
    return 0;
  }
  if(commit_unlink(backup, FAULT_UNLINK_BACKUP_CLEANUP) != 0) {
    if(errno == ENOENT) {
      *present = 0;
      return 0;
    }
    e = errno;
    *present = 1;
    snprintf(err, errlen,
             "Installed and verified, but removing the previous payload "
             "failed: %s (retained at %s)",
             strerror(e), UPDATE_BACKUP_NAME);
    return -1;
  }
  *present = 0;
  if(commit_fsync_dir(dirfd, FAULT_DIRFSYNC_CLEANUP) != 0) {
    e = errno;
    snprintf(err, errlen,
             "Installed and verified, but flushing removal of the "
             "previous payload failed: %s",
             strerror(e));
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* worker                                                              */
/* ------------------------------------------------------------------ */

/* Worker outcomes, mapped onto update_status_t.state in the finish
 * block: DONE -> "done" (installed/verified), ERROR -> "error"
 * (not changed), UNKNOWN -> "unverified" (replaced, durability
 * unknown), UP_TO_DATE -> "up-to-date" (latest check only: nothing
 * downloaded or written). */
#define UPDATE_OUT_DONE     0
#define UPDATE_OUT_ERROR    1
#define UPDATE_OUT_UNKNOWN  2
#define UPDATE_OUT_UP_TO_DATE 3

static void *
worker(void *unused) {
  (void)unused;
  char              dir[UPDATE_DIR_MAX], dest[UPDATE_PATH_MAX];
  char              tmp[UPDATE_PATH_MAX], backup[UPDATE_PATH_MAX];
  char              url[UPDATE_URL_MAX], sha[65], version[24];
  char              err[256] = "";
  int               fd = -1, dirfd = -1, rc = -1;
  int               has_tmp = 0, has_prev = 0, backup_present = 0;
  int               outcome = UPDATE_OUT_ERROR;
  uint64_t          payload_size = 0;
  dev_t             payload_dev = 0;
  ino_t             payload_ino = 0;
  bound_artifact_t  prev_bound;
  transfer_limits_t limits = {0};
  struct stat       st;
  char              github_sha[65] = ""; /* verified metadata digest */
  uint64_t          meta_size = 0;       /* metadata asset size */
  int               mode, latest, if_missing;

  /* Copy the request under the lock so the commit phase below works
   * from stable locals (finish clears the shared request). */
  memset(&prev_bound, 0, sizeof(prev_bound));
  pthread_mutex_lock(&lock);
  mode       = request.mode;
  latest     = mode == UPDATE_MODE_LATEST;
  if_missing = mode == UPDATE_MODE_RUNNING_IF_MISSING;
  snprintf(url, sizeof(url), "%s", request.url);
  snprintf(sha, sizeof(sha), "%s", request.sha256);
  snprintf(version, sizeof(version), "%s", request.version);
  pthread_mutex_unlock(&lock);

  /* Latest / install-if-missing: discover and validate the release
   * metadata BEFORE creating the install directory or any staged
   * file, so an "already up to date" (or a failed check) downloads no
   * payload and writes nothing.  version/sha/url for the rest of this
   * worker then come solely from that validated metadata and the
   * rebuilt fixed URL.  Latest uses the fixed /releases/latest
   * document; install-if-missing the exact running tag's document. */
  if(mode != UPDATE_MODE_MANUAL) {
    release_asset_meta_t release_meta;
    semver_t             latest_ver, current_ver;
    char                 current_canonical[24] = "";
    char                 latest_canonical[24] = "";

    memset(&release_meta, 0, sizeof(release_meta));
    if(latest) {
      rc = fetch_latest_release_metadata(&release_meta, err, sizeof(err));
    } else {
      char meta_url[UPDATE_URL_MAX];

      if(parse_semver(ETCHER_VERSION, &current_ver, current_canonical) != 0) {
        snprintf(err, sizeof(err),
                 "Running PS5 USB ISO Manager version is invalid");
        goto finish;
      }
      if(snprintf(meta_url, sizeof(meta_url),
                  "https://api.github.com/repos/" UPDATE_RELEASE_REPO
                  "/releases/tags/v%s",
                  current_canonical) >= (int)sizeof(meta_url)) {
        snprintf(err, sizeof(err), "Update URL is unavailable");
        goto finish;
      }
      /* Exact running tag, but no caller digest exists in this mode:
       * the parser adopts the metadata digest as the expected one. */
      rc = fetch_release_metadata_from_url(meta_url, current_canonical, NULL,
                                           &release_meta, err, sizeof(err));
    }
    if(rc != 0) {
      goto finish;
    }
    memcpy(version, release_meta.version, sizeof(version));
    memcpy(sha, release_meta.sha256, sizeof(sha));
    memcpy(github_sha, release_meta.sha256, sizeof(github_sha));
    meta_size = release_meta.size;
    if(parse_semver(ETCHER_VERSION, &current_ver, current_canonical) != 0) {
      snprintf(err, sizeof(err),
               "Running PS5 USB ISO Manager version is invalid");
      goto finish;
    }
    if(parse_semver(version, &latest_ver, latest_canonical) != 0) {
      /* Unreachable: the parser already validated this canonical
       * tag.  Fail closed rather than guess. */
      snprintf(err, sizeof(err), "GitHub release metadata tag mismatch");
      goto finish;
    }
    pthread_mutex_lock(&lock);
    snprintf(status.version, sizeof(status.version), "%s", version);
    status.bytes = 0;
    status.total = meta_size;
    pthread_mutex_unlock(&lock);
    if(was_cancelled()) {
      snprintf(err, sizeof(err), "Update cancelled");
      goto finish;
    }
    if(latest && semver_cmp(&latest_ver, &current_ver) <= 0) {
      if(!strcmp(version, current_canonical)) {
        snprintf(
            err, sizeof(err),
            "Already up to date: PS5 USB ISO Manager %s is the latest "
            "release",
            current_canonical);
      } else {
        snprintf(err, sizeof(err),
                 "Already up to date: running PS5 USB ISO Manager %s is "
                 "newer than the latest release v%s",
                 current_canonical, version);
      }
      outcome = UPDATE_OUT_UP_TO_DATE;
      goto finish;
    }
    if(if_missing) {
      /* Refuse before downloading anything if any entry already sits
       * at eboot.elf.  This is only the early check: the atomic
       * link() at commit time is the final no-replace guarantee. */
      char        pre_dir[UPDATE_DIR_MAX], pre_dest[UPDATE_PATH_MAX];
      struct stat pre_st;
      int         pre_errno;

      if(install_dir(pre_dir, sizeof(pre_dir)) != 0 ||
         snprintf(pre_dest, sizeof(pre_dest), "%s/eboot.elf", pre_dir) >=
             (int)sizeof(pre_dest)) {
        snprintf(err, sizeof(err), "Update directory path is too long");
        goto finish;
      }
      if(lstat(pre_dest, &pre_st) == 0) {
        snprintf(err, sizeof(err),
                 "Refusing to install running version %s: eboot.elf "
                 "already present; existing payload not replaced",
                 version);
        goto finish;
      }
      pre_errno = errno;
      if(pre_errno != ENOENT) {
        snprintf(err, sizeof(err), "Cannot stat installed payload: %s",
                 strerror(pre_errno));
        goto finish;
      }
    }
    if(build_url(version, url, sizeof(url)) != 0) {
      snprintf(err, sizeof(err), "Update URL is unavailable");
      goto finish;
    }
    pthread_mutex_lock(&lock);
    status.state = "installing";
    pthread_mutex_unlock(&lock);
  }

  if(install_dir(dir, sizeof(dir)) != 0 ||
     snprintf(dest, sizeof(dest), "%s/eboot.elf", dir) >= (int)sizeof(dest) ||
     snprintf(tmp, sizeof(tmp), "%s/.eboot.elf.update-XXXXXX", dir) >=
         (int)sizeof(tmp) ||
     snprintf(backup, sizeof(backup), "%s/" UPDATE_BACKUP_NAME, dir) >=
         (int)sizeof(backup)) {
    snprintf(err, sizeof(err), "Update directory path is too long");
    goto finish;
  }
  if(port_mkdir_p(dir, 0777) != 0 && errno != EEXIST) {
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
   * destination directory itself, so the final rename (or, in
   * install-if-missing mode, link) stays on one filesystem and is
   * atomic. */
  fd = mkstemp(tmp);
  if(fd < 0) {
    snprintf(err, sizeof(err), "Cannot create temporary update file: %s",
             strerror(errno));
    goto finish;
  }
  has_tmp = 1;

  /* Manual mode: cross-check fixed-repo GitHub metadata before
   * downloading any payload bytes: its asset digest must equal the
   * caller-supplied digest (fail closed otherwise, previous payload
   * untouched).  Latest/install-if-missing already fetched and
   * validated their metadata above, before any file was created. */
  if(mode == UPDATE_MODE_MANUAL) {
    release_asset_meta_t release_meta;

    memset(&release_meta, 0, sizeof(release_meta));
    rc = fetch_release_metadata(version, sha, &release_meta, err,
                                sizeof(err));
    if(rc != 0) {
      goto finish;
    }
    memcpy(github_sha, release_meta.sha256, sizeof(github_sha));
    meta_size = release_meta.size;
  }

  rc = download_http(url, fd, progress, &limits, err, sizeof(err));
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
  /* Identity of the staged file: rename() preserves it, and the
   * post-install verification below requires exactly this inode at
   * the install path. */
  payload_size = (uint64_t)st.st_size;
  payload_dev  = st.st_dev;
  payload_ino  = st.st_ino;
  if(payload_size != meta_size) {
    snprintf(err, sizeof(err),
             "Downloaded payload size %llu does not match GitHub "
             "release metadata size %llu",
             (unsigned long long)payload_size,
             (unsigned long long)meta_size);
    goto finish;
  }

  pthread_mutex_lock(&lock);
  status.state = "checking";
  status.bytes = (uint64_t)st.st_size;
  status.total = (uint64_t)st.st_size;
  pthread_mutex_unlock(&lock);

  rc = verify_elf(fd, (uint64_t)st.st_size, err, sizeof(err), 1);
  if(rc != 0) {
    goto finish;
  }
  rc = verify_sha256(fd, sha, err, sizeof(err), 1);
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

  /* Install-if-missing commit: never replace anything.  link() is
   * the atomic no-replace commit (EEXIST if any entry appeared at
   * dest in the meantime); everything after it is driven to a proven
   * state (verified+flushed, rolled back to "absent" by unlinking
   * the just-linked name, or explicitly "unverified"), and the
   * restart binding is made only at the very end. */
  if(if_missing) {
    struct stat pre_st;
    int         pre_errno;

    if(was_cancelled()) {
      snprintf(err, sizeof(err), "Update cancelled");
      goto finish;
    }
    if(lstat(dest, &pre_st) == 0) {
      snprintf(err, sizeof(err),
               "Refusing to install running version %s: eboot.elf "
               "already present; existing payload not replaced",
               version);
      goto finish;
    }
    pre_errno = errno;
    if(pre_errno != ENOENT) {
      snprintf(err, sizeof(err), "Cannot stat installed payload: %s",
               strerror(pre_errno));
      goto finish;
    }
    /* A stale dotfile backup from an earlier attempt is not the
     * installed payload; drop it best-effort (the directory flushes
     * below make the removal durable together with this install). */
    (void)commit_unlink(backup, FAULT_NONE);
    if(commit_link(tmp, dest, FAULT_LINK_INSTALL) != 0) {
      int e = errno;

      if(e == EEXIST) {
        snprintf(err, sizeof(err),
                 "Refusing to install running version %s: eboot.elf "
                 "appeared during install; existing payload not "
                 "replaced",
                 version);
        goto finish; /* finish removes the staged name; dest untouched */
      }
      if(!link_unsupported(e)) {
        snprintf(err, sizeof(err),
                 "Cannot install running version %s without replacing "
                 "an existing payload: %s; no payload installed",
                 version, strerror(e));
        goto finish;
      }
      /* Filesystem without hardlinks (the flaky tile/update path):
       * fall back to an exclusive copy.  O_EXCL in copy_preserve
       * keeps the no-replace guarantee, and the copy's identity is
       * adopted for the verification below.  Any failure inside the
       * copy removes dest again (copy_preserve cleans up itself). */
      {
        int  sfd = open(tmp, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        char cerr[256] = "";
        int  copied = 0;

        if(sfd >= 0) {
          copied = copy_preserve(sfd, dest, cerr, sizeof(cerr)) == 0;
          close(sfd);
        }
        if(!copied) {
          snprintf(err, sizeof(err),
                   "Cannot install running version %s without replacing "
                   "an existing payload: link failed (%s); copy fallback "
                   "failed (%s); no payload installed",
                   version, strerror(e), cerr[0] ? cerr : "cannot open staging file");
          goto finish;
        }
        (void)chmod(dest, 0755);
        {
          struct stat dst;

          if(stat(dest, &dst) != 0) {
            int ce = errno;

            commit_unlink(dest, FAULT_NONE);
            snprintf(err, sizeof(err),
                     "Cannot stat copied install payload: %s; no payload "
                     "installed",
                     strerror(ce));
            goto finish;
          }
          payload_dev = dst.st_dev;
          payload_ino = dst.st_ino;
          payload_size = (uint64_t)dst.st_size;
        }
      }
    }
    /* dest now names the staged inode.  From here a failure rolls
     * back by unlinking dest (back to the prior "absent" state); the
     * staged name is removed by finish, or explicitly below. */
    if(commit_fsync_dir(dirfd, FAULT_DIRFSYNC_INSTALL) != 0) {
      int  e = errno;
      char rb_err[256] = "";

      if(rollback_install(dirfd, dest, backup, 0, &backup_present, rb_err,
                          sizeof(rb_err)) != 0) {
        snprintf(err, sizeof(err),
                 "Linked running payload but its durability is unknown "
                 "(%s) and rollback failed (%.100s); do not restart",
                 strerror(e), rb_err);
        outcome = UPDATE_OUT_UNKNOWN;
        goto finish;
      }
      snprintf(err, sizeof(err),
               "Cannot commit update directory: %s; no payload installed",
               strerror(e));
      goto finish;
    }
    if(commit_unlink(tmp, FAULT_NONE) != 0 && errno != ENOENT) {
      int  e = errno;
      char rb_err[256] = "";

      if(rollback_install(dirfd, dest, backup, 0, &backup_present, rb_err,
                          sizeof(rb_err)) != 0) {
        snprintf(err, sizeof(err),
                 "Linked running payload but removing its staging name "
                 "failed (%s) and rollback failed (%.100s); durability "
                 "unknown; do not restart",
                 strerror(e), rb_err);
        outcome = UPDATE_OUT_UNKNOWN;
        goto finish;
      }
      snprintf(err, sizeof(err),
               "Cannot remove staging file after linking running "
               "payload: %s; no payload installed",
               strerror(e));
      goto finish;
    }
    has_tmp = 0; /* the staging name is gone; dest is the only name */
    if(commit_fsync_dir(dirfd, FAULT_DIRFSYNC_INSTALL) != 0) {
      int  e = errno;
      char rb_err[256] = "";

      if(rollback_install(dirfd, dest, backup, 0, &backup_present, rb_err,
                          sizeof(rb_err)) != 0) {
        snprintf(err, sizeof(err),
                 "Linked running payload but its durability is unknown "
                 "(%s) and rollback failed (%.100s); do not restart",
                 strerror(e), rb_err);
        outcome = UPDATE_OUT_UNKNOWN;
        goto finish;
      }
      snprintf(err, sizeof(err),
               "Cannot commit update directory: %s; no payload installed",
               strerror(e));
      goto finish;
    }
    {
      char verr[256] = "";

      if(verify_installed_file(dest, payload_dev, payload_ino, payload_size,
                               sha, verr, sizeof(verr)) != 0) {
        char rb_err[256] = "";

        if(rollback_install(dirfd, dest, backup, 0, &backup_present, rb_err,
                            sizeof(rb_err)) != 0) {
          snprintf(err, sizeof(err),
                   "Installed running payload failed verification "
                   "(%.50s) and rollback failed (%.50s); durability "
                   "unknown; do not restart",
                   verr, rb_err);
          outcome = UPDATE_OUT_UNKNOWN;
          goto finish;
        }
        snprintf(err, sizeof(err),
                 "Installed running payload failed verification and was "
                 "rolled back: %.140s; no payload installed",
                 verr);
        goto finish;
      }
    }
    bind_artifact(dest, version, sha, github_sha, payload_size, payload_dev,
                  payload_ino);
    err[0]  = '\0';
    outcome = UPDATE_OUT_DONE;
    goto finish;
  }

  /* Commit phase.  Everything before the install rename leaves the
   * installed payload untouched; the rename is the point of no
   * return, after which the outcome is always driven to a proven
   * state (installed/verified, rolled back, or explicitly
   * "unverified") instead of being cancelled halfway. */
  snapshot_binding(&prev_bound);
  if(preserve_previous(dest, backup, &has_prev, err, sizeof(err)) != 0) {
    goto finish; /* previous payload untouched, backup already gone */
  }
  backup_present = has_prev;
  set_backup_retained(backup_present);
  if(has_prev && commit_fsync_dir(dirfd, FAULT_DIRFSYNC_BACKUP) != 0) {
    int e = errno;

    snprintf(err, sizeof(err),
             "Cannot flush previous payload backup: %s; "
             "previous payload unchanged",
             strerror(e));
    discard_backup(dirfd, backup, &backup_present);
    goto finish;
  }

  /* The cancelled check and the rename happen under the same lock that
   * update_shutdown() must take to request cancellation. */
  pthread_mutex_lock(&lock);
  if(cancelled) {
    snprintf(err, sizeof(err), "Update cancelled");
    pthread_mutex_unlock(&lock);
    discard_backup(dirfd, backup, &backup_present);
    goto finish;
  }
  if(commit_rename(tmp, dest, FAULT_RENAME_INSTALL) != 0) {
    int e = errno;

    snprintf(err, sizeof(err), "Cannot install update: %s; "
             "previous payload unchanged",
             strerror(e));
    pthread_mutex_unlock(&lock);
    discard_backup(dirfd, backup, &backup_present);
    goto finish;
  }
  has_tmp = 0;
  /* dest is no longer the previously verified artifact: drop its
   * binding now.  It is remade only after the directory flush and
   * post-install verification below (prev_bound keeps a copy for a
   * possible rollback rebind). */
  memset(&bound, 0, sizeof(bound));
  pthread_mutex_unlock(&lock);

  if(commit_fsync_dir(dirfd, FAULT_DIRFSYNC_INSTALL) != 0) {
    int  e = errno;
    char rb_err[256] = "";

    if(rollback_install(dirfd, dest, backup, has_prev, &backup_present,
                        rb_err, sizeof(rb_err)) != 0) {
      snprintf(err, sizeof(err),
               "Update replaced the payload but its durability is "
               "unknown (%s) and rollback failed (%.100s); previous "
               "artifact %s; do not restart",
               strerror(e), rb_err,
               backup_present ? "retained for recovery" : "not retained");
      outcome = UPDATE_OUT_UNKNOWN;
      goto finish;
    }
    restore_prev_binding(&prev_bound, dest);
    snprintf(err, sizeof(err),
             "Cannot commit update directory: %s; previous payload "
             "rolled back and unchanged",
             strerror(e));
    goto finish;
  }

  {
    char verr[256] = "";

    if(verify_installed_file(dest, payload_dev, payload_ino, payload_size,
                             sha, verr, sizeof(verr)) != 0) {
      char rb_err[256] = "";

      if(rollback_install(dirfd, dest, backup, has_prev, &backup_present,
                          rb_err, sizeof(rb_err)) != 0) {
        snprintf(err, sizeof(err),
                 "Installed payload failed verification (%.50s) and "
                 "rollback failed (%.50s); durability unknown; previous "
                 "artifact %s; do not restart",
                 verr, rb_err,
                 backup_present ? "retained for recovery" : "not retained");
        outcome = UPDATE_OUT_UNKNOWN;
        goto finish;
      }
      restore_prev_binding(&prev_bound, dest);
      snprintf(err, sizeof(err),
               "Installed payload failed verification and was rolled "
               "back: %.140s; previous payload unchanged",
               verr);
      goto finish;
    }
  }

  /* Durably installed and exactly the verified staged file: bind
   * restart readiness to it before cleaning up the previous copy. */
  bind_artifact(dest, version, sha, github_sha, payload_size, payload_dev,
                payload_ino);
  if(cleanup_backup_after_install(dirfd, backup, has_prev, &backup_present,
                                  err, sizeof(err)) != 0) {
    outcome = UPDATE_OUT_DONE; /* err holds the cleanup warning */
  } else {
    err[0]  = '\0';
    outcome = UPDATE_OUT_DONE;
  }

finish:
  if(fd >= 0) {
    close(fd);
  }
  if(has_tmp) {
    commit_unlink(tmp, FAULT_NONE);
  }
  if(dirfd >= 0) {
    close(dirfd);
  }
  pthread_mutex_lock(&lock);
  status.state = outcome == UPDATE_OUT_DONE     ? "done"
                 : outcome == UPDATE_OUT_UNKNOWN  ? "unverified"
                 : outcome == UPDATE_OUT_UP_TO_DATE ? "up-to-date"
                                                    : "error";
  /* On "done" this copies a cleanup warning when there is one and the
   * empty string otherwise; on the other outcomes it is the reason
   * (for "up-to-date", the "Already up to date: ..." message). */
  snprintf(status.error, sizeof(status.error), "%s",
           err[0] ? err : (outcome == UPDATE_OUT_DONE ? "" : "Update failed"));
  /* An up-to-date check touched no backup, so leave the retained flag
   * (and any stale backup it describes) exactly as it was. */
  if(outcome != UPDATE_OUT_UP_TO_DATE) {
    backup_retained = backup_present;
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

static int start_update_worker(int mode, const char *canonical,
                               const char *sha_norm, const char *url,
                               char *err, size_t errlen);

int
update_start(const char *version, const char *sha, char *err, size_t errlen) {
  semver_t    want, current;
  char        canonical[24], sha_norm[65], url[UPDATE_URL_MAX];
  char        dummy[24];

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
  return start_update_worker(UPDATE_MODE_MANUAL, canonical, sha_norm, url, err,
                             errlen);
}

/* Shared worker launch for all entry points.  Callers have already
 * validated their inputs (so a rejected start disturbs no status);
 * canonical/sha_norm/url are NULL in latest mode, where the worker
 * derives them from the fixed /releases/latest metadata, and the
 * running version in install-if-missing mode. */
static int
start_update_worker(int mode, const char *canonical, const char *sha_norm,
                    const char *url, char *err, size_t errlen) {
  pthread_t thread;

  pthread_mutex_lock(&lock);
  if(status.busy) {
    pthread_mutex_unlock(&lock);
    set_err(err, errlen, "An update is already running");
    return -2;
  }
  request.mode = mode;
  snprintf(request.version, sizeof(request.version), "%s",
           canonical ? canonical : "");
  snprintf(request.sha256, sizeof(request.sha256), "%s",
           sha_norm ? sha_norm : "");
  snprintf(request.url, sizeof(request.url), "%s", url ? url : "");
  /* The restart binding is deliberately not cleared here: until a new
   * payload actually replaces eboot.elf, the previously verified
   * artifact is still exactly what is installed.  The worker drops
   * and remakes it at the commit; see update.h. */
  snprintf(status.version, sizeof(status.version), "%s",
           canonical ? canonical : "");
  status.error[0] = '\0';
  status.bytes    = 0;
  status.total    = 0;
  status.state    = mode != UPDATE_MODE_MANUAL ? "checking" : "installing";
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

int
update_start_latest(char *err, size_t errlen) {
  semver_t current;
  char     dummy[24], seam_url[UPDATE_URL_MAX];

  /* Same fail-closed running-version check as update_start(), plus
   * the host-test URL seam check build_url() would apply to the
   * payload URL the worker builds from the discovered tag.  Which
   * release is latest is only known inside the worker. */
  dummy[0] = '\0';
  if(parse_semver(ETCHER_VERSION, &current, dummy) != 0) {
    set_err(err, errlen, "Running PS5 USB ISO Manager version is invalid");
    return -1;
  }
  (void)current;
  if(mock_url_override(seam_url, sizeof(seam_url)) < 0) {
    set_err(err, errlen, "Update URL is unavailable");
    return -1;
  }
  return start_update_worker(UPDATE_MODE_LATEST, NULL, NULL, NULL, err,
                             errlen);
}

int
update_install_running_if_missing(char *err, size_t errlen) {
  semver_t    current;
  char        canonical[24], seam_url[UPDATE_URL_MAX];
  char        dir[UPDATE_DIR_MAX], dest[UPDATE_PATH_MAX];
  struct stat st;
  int         e;

  /* The installed artifact must be exactly the running release, so
   * its version has to parse strictly (fail closed, like the other
   * entry points), and the payload URL seam must be acceptable. */
  if(parse_semver(ETCHER_VERSION, &current, canonical) != 0) {
    set_err(err, errlen, "Running PS5 USB ISO Manager version is invalid");
    return -1;
  }
  (void)current;
  if(mock_url_override(seam_url, sizeof(seam_url)) < 0) {
    set_err(err, errlen, "Update URL is unavailable");
    return -1;
  }
  /* Up-front refusal only (the worker re-checks, and its atomic
   * link() commit is the real guarantee): if anything already sits
   * at eboot.elf, do not even start -- and leave status untouched. */
  if(install_dir(dir, sizeof(dir)) != 0 ||
     snprintf(dest, sizeof(dest), "%s/eboot.elf", dir) >= (int)sizeof(dest)) {
    set_err(err, errlen, "Update directory path is too long");
    return -1;
  }
  if(lstat(dest, &st) == 0) {
    set_err(err, errlen,
            "eboot.elf already present; refusing to replace installed "
            "payload");
    return -1;
  }
  e = errno;
  if(e != ENOENT) {
    if(err && errlen) {
      snprintf(err, errlen, "Cannot stat installed payload: %s", strerror(e));
    }
    return -1;
  }
  return start_update_worker(UPDATE_MODE_RUNNING_IF_MISSING, canonical, NULL,
                             NULL, err, errlen);
}

void
update_status(update_status_t *out) {
  if(!out) {
    return;
  }
  pthread_mutex_lock(&lock);
  refresh_binding_locked();
  *out = status;
  if(bound.valid) {
    snprintf(out->verified_version, sizeof(out->verified_version), "%s",
             bound.version);
    snprintf(out->verified_sha256, sizeof(out->verified_sha256), "%s",
             bound.sha256);
    snprintf(out->github_sha256, sizeof(out->github_sha256), "%s",
             bound.github_sha256);
    out->github_digest_match =
        bound.github_sha256[0] != '\0' &&
        sha256_text_equal(bound.github_sha256, bound.sha256);
    out->restart_ready = 1;
  } else {
    out->verified_version[0]   = '\0';
    out->verified_sha256[0]    = '\0';
    out->github_sha256[0]      = '\0';
    out->github_digest_match   = 0;
    out->restart_ready         = 0;
  }
  out->backup_retained = backup_retained;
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
  refresh_binding_locked();
  ready = bound.valid;
  pthread_mutex_unlock(&lock);
  return ready;
}
