/* PS5 USB ISO Manager - home-screen (XMB) tile registration, shared logic
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * See tile_install.h for the mechanism and the deliberate deviations
 * from the upstream websrv/ftpsrv installers.  This code runs with the
 * caller's existing credentials only: it changes no authid/caps, never
 * unregisters or overwrites an existing title, and reports the exact
 * failing call/path/errno/SCE code on every failure path.
 */
#include "tile_install.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>

/* Directly linked (SDK sample style) rather than resolved by name:
 * libSceAppInstUtil.sprx NEEDs libSceIpmi.sprx, and both are linked
 * by Makefile/package.sh.  The single-title entry point itself is
 * resolved by NID like websrv/ftpsrv do, so a firmware without it is
 * a reported failure here instead of a load-time failure.  Upstream
 * (pldmgr, BFpilot) falls back to sceAppInstUtilAppInstallAll when
 * the single-title export is missing, which DOES happen on some
 * firmwares (verified on hardware 2026-12-11).  That call registers
 * every title dir under /user/app, so we only use it with a safety
 * precondition upstream lacks: every other entry under /user/app
 * must already be registered (appmeta present) or belong to this
 * project's payload family, i.e. the broad call cannot publish
 * anything new besides our own (and siblings') tiles. */
int sceAppInstUtilInitialize(void);

typedef int (*xmb_install_title_fn)(const char *, const char *, void *);

/* NID of sceAppInstUtilAppInstallTitleDir, verified with the SDK's
 * prospero-nid against libSceAppInstUtil (same value upstream uses). */
#define XMB_INSTALL_TITLE_NID "Wudg3Xe3heE"

/* NID of sceAppInstUtilAppInstallAll (prospero-nid, same method). */
#define XMB_INSTALL_ALL_NID "+scQA5stvjs"

typedef int (*xmb_install_all_fn)(void *);

#define TILE_APPMETA_PARAM XMB_TILE_APPMETA_DIR "/param.json"
#define TILE_SYSDIR        XMB_TILE_APP_DIR "/sce_sys"

static int
tile_fail(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;

  if(err && errlen) {
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
  }
  return -1;
}

/* Payloads may start chrooted/jailed away from the real filesystem
 * root, in which case /user/app is not the console's /user/app.  The
 * manager already relies on the same switch in api_init(); doing it
 * here as well is what lets the standalone installer (which never
 * calls api_init) reach the real paths.  Changing the process root
 * directory is a filesystem-view change only - no uid/authid/caps. */
static int
switch_to_real_root(char *err, size_t errlen) {
  intptr_t root;
  int      rc;

  if(access("/mnt", F_OK) == 0) {
    return 0; /* real root already visible (manager after api_init) */
  }
  root = kernel_get_root_vnode();
  if(!root) {
    return tile_fail(err, errlen,
                     "kernel root vnode unavailable; cannot reach "
                     "/user/app on the real filesystem root");
  }
  rc = kernel_set_proc_rootdir(getpid(), root);
  if(rc != 0) {
    return tile_fail(err, errlen,
                     "kernel_set_proc_rootdir failed (%d); tile files "
                     "under /user/app would not be on the real root",
                     rc);
  }
  return 0;
}

/* 1 (and *already set) when registration is already complete, 0 to
 * proceed, -1 with err set when the existing state must not be touched
 * or cannot be determined.  Registration is proven by the param.json
 * AppInstUtil writes into appmeta (the same file websrv checks), not
 * merely by our own files under /user/app existing. */
static int
check_already_registered(char *err, size_t errlen) {
  struct stat st;
  int         e;

  if(stat(TILE_APPMETA_PARAM, &st) == 0) {
    if(!S_ISREG(st.st_mode)) {
      return tile_fail(err, errlen,
                       "existing title metadata %s is not a regular "
                       "file; not overriding it",
                       TILE_APPMETA_PARAM);
    }
    if(err && errlen) {
      snprintf(err, errlen,
               "home-screen tile %s is already registered (%s present); "
               "nothing changed",
               XMB_TILE_TITLE_ID, TILE_APPMETA_PARAM);
    }
    return 1;
  }
  e = errno;
  if(e != ENOENT) {
    return tile_fail(err, errlen,
                     "cannot check %s: %s (errno %d); refusing to guess "
                     "whether title %s exists",
                     TILE_APPMETA_PARAM, strerror(e), e, XMB_TILE_TITLE_ID);
  }
  if(stat(XMB_TILE_APPMETA_DIR, &st) == 0) {
    return tile_fail(err, errlen,
                     "title %s already exists at %s without param.json; "
                     "not overriding an existing title",
                     XMB_TILE_TITLE_ID, XMB_TILE_APPMETA_DIR);
  }
  e = errno;
  if(e != ENOENT) {
    return tile_fail(err, errlen,
                     "cannot check %s: %s (errno %d); refusing to guess "
                     "whether title %s exists",
                     XMB_TILE_APPMETA_DIR, strerror(e), e, XMB_TILE_TITLE_ID);
  }
  return 0;
}

static int
ensure_dir(const char *path, char *err, size_t errlen) {
  struct stat st;
  int         e;
  char        tmp[512];
  size_t      len;

  /* Create missing parents too (mkdir -p): on a console where the
   * homebrew tree was never installed, /user/app may have to be
   * created before the title directory itself. */
  len = strlen(path);
  if(len >= sizeof(tmp)) {
    return tile_fail(err, errlen, "path %s too long", path);
  }
  memcpy(tmp, path, len + 1);
  for(char *p = tmp + 1; *p; p++) {
    if(*p == '/') {
      *p = '\0';
      if(mkdir(tmp, 0777) != 0) {
        e = errno;
        if(e != EEXIST) {
          return tile_fail(err, errlen, "mkdir %s failed: %s (errno %d)",
                           tmp, strerror(e), e);
        }
      }
      (void)chmod(tmp, 0777);
      *p = '/';
    }
  }
  if(mkdir(tmp, 0777) != 0) {
    e = errno;
    if(e != EEXIST) {
      return tile_fail(err, errlen, "mkdir %s failed: %s (errno %d)",
                       path, strerror(e), e);
    }
  }
  if(stat(path, &st) != 0) {
    e = errno;
    return tile_fail(err, errlen, "stat %s failed: %s (errno %d)", path,
                     strerror(e), e);
  }
  if(!S_ISDIR(st.st_mode)) {
    return tile_fail(err, errlen,
                     "%s exists and is not a directory; not overriding it",
                     path);
  }
  (void)chmod(path, 0777);
  return 0;
}

/* Create path with exactly data[0..size), or - if it already exists -
 * verify it already holds exactly those bytes (a previous attempt's
 * file, kept as-is).  A file with different content is never
 * overwritten.  A file created by this call that fails to write is
 * removed again so a retry starts clean; a pre-existing file is
 * never removed or modified. */
static int
ensure_file(const char *path, const uint8_t *data, size_t size, char *err,
            size_t errlen) {
  unsigned char buf[8192];
  struct stat   st;
  size_t        off;
  int           fd, e;

  fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
  if(fd >= 0) {
    off = 0;
    while(off < size) {
      ssize_t n = write(fd, data + off, size - off);

      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        e = errno ? errno : EIO;
        close(fd);
        unlink(path); /* ours alone: created O_EXCL by this call */
        return tile_fail(err, errlen, "write %s failed: %s (errno %d)",
                         path, strerror(e), e);
      }
      off += (size_t)n;
    }
    if(fsync(fd) != 0) {
      e = errno;
      close(fd);
      unlink(path);
      return tile_fail(err, errlen, "fsync %s failed: %s (errno %d)",
                       path, strerror(e), e);
    }
    if(close(fd) != 0) {
      e = errno;
      unlink(path);
      return tile_fail(err, errlen, "close %s failed: %s (errno %d)",
                       path, strerror(e), e);
    }
    return 0;
  }

  e = errno;
  if(e != EEXIST) {
    return tile_fail(err, errlen, "open %s failed: %s (errno %d)", path,
                     strerror(e), e);
  }

  /* Pre-existing file: keep it only if it is byte-identical to the
   * tile asset.  Anything else belongs to someone/something else. */
  fd = open(path, O_RDONLY | O_NOFOLLOW);
  if(fd < 0) {
    e = errno;
    return tile_fail(err, errlen,
                     "%s already exists but cannot be opened to verify "
                     "it (errno %d); not overriding it",
                     path, e);
  }
  if(fstat(fd, &st) != 0) {
    e = errno;
    close(fd);
    return tile_fail(err, errlen, "stat %s failed: %s (errno %d)", path,
                     strerror(e), e);
  }
  if(!S_ISREG(st.st_mode) || (uint64_t)st.st_size != (uint64_t)size) {
    close(fd);
    return tile_fail(err, errlen,
                     "existing file %s differs from the tile asset "
                     "(size %lld, expected %zu); not overriding it",
                     path, (long long)st.st_size, size);
  }
  off = 0;
  while(off < size) {
    size_t  want = size - off < sizeof(buf) ? size - off : sizeof(buf);
    ssize_t n    = read(fd, buf, want);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      e = errno ? errno : EIO;
      close(fd);
      return tile_fail(err, errlen,
                       "read %s during verification failed: %s "
                       "(errno %d); not overriding it",
                       path, strerror(e), e);
    }
    if(memcmp(buf, data + off, (size_t)n) != 0) {
      close(fd);
      return tile_fail(err, errlen,
                       "existing file %s differs from the tile asset "
                       "(content mismatch); not overriding it",
                       path);
    }
    off += (size_t)n;
  }
  close(fd);
  return 0;
}

static int
fsync_dir(const char *path, char *err, size_t errlen) {
  int fd, e;

  fd = open(path, O_RDONLY | O_DIRECTORY);
  if(fd < 0) {
    e = errno;
    return tile_fail(err, errlen, "open directory %s failed: %s (errno %d)",
                     path, strerror(e), e);
  }
  if(fsync(fd) != 0) {
    e = errno;
    close(fd);
    return tile_fail(err, errlen, "fsync directory %s failed: %s (errno %d)",
                     path, strerror(e), e);
  }
  close(fd);
  return 0;
}

/* 1 when path is a regular file holding exactly data[0..size), 0
 * when it is missing, not regular, differs in size/content, -1 with
 * err set when it exists but cannot be read to decide.  Read-only:
 * never modifies the file. */
static int
tile_file_equals(const char *path, const uint8_t *data, size_t size,
                 char *err, size_t errlen) {
  unsigned char buf[8192];
  struct stat   st;
  size_t        off;
  int           fd, e;

  fd = open(path, O_RDONLY | O_NOFOLLOW);
  if(fd < 0) {
    e = errno;
    if(e == ENOENT) {
      return 0;
    }
    return tile_fail(err, errlen, "open %s failed: %s (errno %d)", path,
                     strerror(e), e);
  }
  if(fstat(fd, &st) != 0) {
    e = errno;
    close(fd);
    return tile_fail(err, errlen, "stat %s failed: %s (errno %d)", path,
                     strerror(e), e);
  }
  if(!S_ISREG(st.st_mode) || (uint64_t)st.st_size != (uint64_t)size) {
    close(fd);
    return 0;
  }
  off = 0;
  while(off < size) {
    size_t  want = size - off < sizeof(buf) ? size - off : sizeof(buf);
    ssize_t n    = read(fd, buf, want);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      e = errno ? errno : EIO;
      close(fd);
      return tile_fail(err, errlen, "read %s failed: %s (errno %d)", path,
                       strerror(e), e);
    }
    if(memcmp(buf, data + off, (size_t)n) != 0) {
      close(fd);
      return 0;
    }
    off += (size_t)n;
  }
  close(fd);
  return 1;
}

/* Replace path (already verified above) with data via a same-dir
 * temporary file + rename + directory fsync, so the tile page is
 * never observed half-written and any failure before the rename
 * leaves the verified original in place. */
static int
replace_file_verified(const char *path, const uint8_t *data, size_t size,
                      const char *dir, char *err, size_t errlen) {
  char   tmpl[sizeof(XMB_TILE_APP_DIR) + 32];
  size_t off;
  int    fd, e;

  if(snprintf(tmpl, sizeof(tmpl), "%s/.websrv.html.update-XXXXXX", dir) >=
     (int)sizeof(tmpl)) {
    return tile_fail(err, errlen, "tile temporary path too long");
  }
  fd = mkstemp(tmpl);
  if(fd < 0) {
    e = errno;
    return tile_fail(err, errlen, "mkstemp in %s failed: %s (errno %d)",
                     dir, strerror(e), e);
  }
  off = 0;
  while(off < size) {
    ssize_t n = write(fd, data + off, size - off);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      e = errno ? errno : EIO;
      close(fd);
      unlink(tmpl);
      return tile_fail(err, errlen, "write %s failed: %s (errno %d)",
                       tmpl, strerror(e), e);
    }
    off += (size_t)n;
  }
  if(fsync(fd) != 0) {
    e = errno;
    close(fd);
    unlink(tmpl);
    return tile_fail(err, errlen, "fsync %s failed: %s (errno %d)", tmpl,
                     strerror(e), e);
  }
  if(close(fd) != 0) {
    e = errno;
    unlink(tmpl);
    return tile_fail(err, errlen, "close %s failed: %s (errno %d)", tmpl,
                     strerror(e), e);
  }
  if(rename(tmpl, path) != 0) {
    e = errno;
    unlink(tmpl);
    return tile_fail(err, errlen, "rename %s over %s failed: %s (errno %d)",
                     tmpl, path, strerror(e), e);
  }
  return fsync_dir(dir, err, errlen);
}

/* The launcher page is the one tile file whose bytes changed since
 * v0.2.2 (diagnostic text only; both versions deploy the canonical
 * eboot first, then payload.elf).  A tile dir written by the v0.2.2
 * installer whose registration failed therefore holds a page that
 * differs from the current asset: refusing it would fail every
 * retry forever.  Upgrade is permitted only for that exact known
 * page, and only with param.json + icon0.png verified byte-identical
 * to the current assets first (the caller ensures those two before
 * calling this; they are re-verified here so the gate does not rely
 * on call order alone).  Any other existing page is left untouched. */
static int
ensure_websrv_html(char *err, size_t errlen) {
  const char *path = XMB_TILE_APP_DIR "/websrv.html";
  struct stat st;
  int         eq, e;

  eq = tile_file_equals(path, xmb_websrv_html, xmb_websrv_html_size, err,
                        errlen);
  if(eq != 0) {
    return eq > 0 ? 0 : -1;
  }
  eq = tile_file_equals(path, xmb_websrv_html_v0_2_2,
                        xmb_websrv_html_v0_2_2_size, err, errlen);
  if(eq < 0) {
    return -1;
  }
  if(eq == 0) {
    if(stat(path, &st) != 0) {
      e = errno;
      if(e == ENOENT) {
        return ensure_file(path, xmb_websrv_html, xmb_websrv_html_size,
                           err, errlen);
      }
      return tile_fail(err, errlen,
                       "cannot stat %s: %s (errno %d); not overriding it",
                       path, strerror(e), e);
    }
    return tile_fail(err, errlen,
                     "existing file %s differs from both the current "
                     "and the known v0.2.2 launcher page; not "
                     "overriding it",
                     path);
  }

  /* Known v0.2.2 page: owned-tile gates before any replacement. */
  eq = tile_file_equals(TILE_SYSDIR "/param.json", xmb_param_json,
                        xmb_param_json_size, err, errlen);
  if(eq <= 0) {
    return eq == 0
               ? tile_fail(err, errlen,
                           "v0.2.2 launcher page at %s not upgraded: "
                           "param.json is not the owned tile asset; "
                           "not overriding unknown tile files",
                           path)
               : -1;
  }
  eq = tile_file_equals(TILE_SYSDIR "/icon0.png", xmb_icon0_png,
                        xmb_icon0_png_size, err, errlen);
  if(eq <= 0) {
    return eq == 0
               ? tile_fail(err, errlen,
                           "v0.2.2 launcher page at %s not upgraded: "
                           "icon0.png is not the owned tile asset; "
                           "not overriding unknown tile files",
                           path)
               : -1;
  }
  return replace_file_verified(path, xmb_websrv_html, xmb_websrv_html_size,
                               XMB_TILE_APP_DIR, err, errlen);
}

/* Sibling homebrew payloads from this project family (plus
 * Payload Manager itself): their staged-but-unregistered dirs
 * may be published by the same broad call without harm — they
 * are our own tiles.  Unknown unregistered dirs still refuse. */
static int
tile_family_dir(const char *name) {
  static const char *const family[] = {
      "ISOM00001", "PS5T00001", "APPH00001", "CMAR00001",
      "JSBO00001", "LINU00001", "LUAB00001", "PLDM00001"};

  for(size_t i = 0; i < sizeof(family) / sizeof(family[0]); i++) {
    if(!strcmp(name, family[i])) {
      return 1;
    }
  }
  return 0;
}

/* AppInstallAll registers EVERY title dir under /user/app.  Only
 * use it when every other entry there is already registered
 * (appmeta param.json present) or belongs to this project's
 * payload family, so the broad call cannot publish anything new
 * besides our own tile (and its siblings').  0 or -1 (err set). */
static int
user_app_safe_for_install_all(char *err, size_t errlen) {
  DIR           *d;
  struct dirent *dp;

  d = opendir("/user/app");
  if(!d) {
    return tile_fail(err, errlen,
                     "cannot open /user/app to bound the InstallAll "
                     "fallback: %s",
                     strerror(errno));
  }
  while((dp = readdir(d)) != NULL) {
    char meta[512];

    if(!strcmp(dp->d_name, ".") || !strcmp(dp->d_name, "..")) {
      continue;
    }
    if(!strcmp(dp->d_name, XMB_TILE_TITLE_ID) ||
       tile_family_dir(dp->d_name)) {
      continue;
    }
    snprintf(meta, sizeof(meta), "/user/appmeta/%s/param.json",
             dp->d_name);
    if(access(meta, F_OK) != 0) {
      closedir(d);
      return tile_fail(err, errlen,
                       "InstallAll fallback refused: '%s' under "
                       "/user/app has no appmeta registration yet; "
                       "the broad call would publish it too",
                       dp->d_name);
    }
  }
  closedir(d);
  return 0;
}

int
xmb_tile_install(const xmb_tile_blob_t *payload_or_null, char *err,
                 size_t errlen) {
  xmb_install_title_fn install_title;
  xmb_install_all_fn   install_all;
  struct stat          st;
  uint32_t             handle;
  int                  serr, rc, e;

  if(err && errlen) {
    err[0] = '\0';
  }

  if(switch_to_real_root(err, errlen) != 0) {
    return -1;
  }

  rc = check_already_registered(err, errlen);
  if(rc != 0) {
    return rc > 0 ? XMB_TILE_ALREADY : -1;
  }

  if(payload_or_null &&
     (payload_or_null->size < 64 || !payload_or_null->data ||
      payload_or_null->data[0] != 0x7f || payload_or_null->data[1] != 'E' ||
      payload_or_null->data[2] != 'L' || payload_or_null->data[3] != 'F')) {
    return tile_fail(err, errlen,
                     "embedded payload fallback is empty or not an ELF "
                     "image (%zu bytes); tile not registered",
                     payload_or_null->size);
  }

  serr = sceAppInstUtilInitialize();
  if(serr != 0) {
    return tile_fail(err, errlen,
                     "sceAppInstUtilInitialize failed: 0x%08X; tile not "
                     "registered (no files changed beyond any identical "
                     "tile files a previous attempt left)",
                     (unsigned)serr);
  }
  /* Like the SDK sample and websrv, AppInstUtil is intentionally not
   * terminated here: the sample is a short-lived payload and websrv
   * keeps the library initialised for its process lifetime.  This
   * process made at most one attempt, so nothing accumulates. */

  if((rc = kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle)) != 0) {
    return tile_fail(err, errlen,
                     "kernel_dynlib_handle(libSceAppInstUtil.sprx) "
                     "failed (%d); single-title installer unavailable "
                     "on this firmware, tile not registered",
                     rc);
  }
  install_title = (xmb_install_title_fn)kernel_dynlib_resolve(
      -1, handle, XMB_INSTALL_TITLE_NID);
  install_all = (xmb_install_all_fn)kernel_dynlib_resolve(
      -1, handle, XMB_INSTALL_ALL_NID);
  if(!install_title && !install_all) {
    return tile_fail(err, errlen,
                     "neither sceAppInstUtilAppInstallTitleDir (NID %s) "
                     "nor sceAppInstUtilAppInstallAll (NID %s) resolves "
                     "in libSceAppInstUtil.sprx; tile not registered",
                     XMB_INSTALL_TITLE_NID, XMB_INSTALL_ALL_NID);
  }

  if(ensure_dir(XMB_TILE_APP_DIR, err, errlen) != 0 ||
     ensure_dir(TILE_SYSDIR, err, errlen) != 0) {
    return -1;
  }
  if(ensure_file(TILE_SYSDIR "/param.json", xmb_param_json,
                 xmb_param_json_size, err, errlen) != 0 ||
     ensure_file(TILE_SYSDIR "/icon0.png", xmb_icon0_png,
                 xmb_icon0_png_size, err, errlen) != 0 ||
     ensure_websrv_html(err, errlen) != 0) {
    return -1;
  }
  if(payload_or_null &&
     ensure_file(XMB_TILE_APP_DIR "/payload.elf", payload_or_null->data,
                 payload_or_null->size, err, errlen) != 0) {
    return -1;
  }
  if(fsync_dir(XMB_TILE_APP_DIR, err, errlen) != 0 ||
     fsync_dir(TILE_SYSDIR, err, errlen) != 0) {
    return -1;
  }

  serr = 0;
  if(install_title) {
    serr = install_title(XMB_TILE_TITLE_ID, "/user/app/", NULL);
  }
  if(!install_title || serr != 0) {
    /* Bounded AppInstallAll fallback (see header comment): some
     * firmwares do not export AppInstallTitleDir at all, which
     * upstream handles exactly this way. */
    if(!install_all) {
      return tile_fail(err, errlen,
                       "sceAppInstUtilAppInstallTitleDir(%s, "
                       "\"/user/app/\") failed: 0x%08X and "
                       "sceAppInstUtilAppInstallAll unresolved; tile "
                       "not registered",
                       XMB_TILE_TITLE_ID, (unsigned)serr);
    }
    if(user_app_safe_for_install_all(err, errlen) != 0) {
      return -1;
    }
    serr = install_all(NULL);
  }
  if(serr != 0) {
    return tile_fail(err, errlen,
                     "sceAppInstUtil tile install for %s failed: "
                     "0x%08X; tile files under %s are unchanged and "
                     "a retry will reuse identical files; no title "
                     "was unregistered or replaced",
                     XMB_TILE_TITLE_ID, (unsigned)serr, XMB_TILE_APP_DIR);
  }

  /* Do not claim success on the call alone, but do not fail either
   * solely because appmeta is not immediately visible: the system
   * service may publish it asynchronously.  Poll briefly (20 x
   * 500 ms); visible in appmeta is verified INSTALLED, still unseen
   * after the window is PENDING (submitted, not installed) - the
   * next launch's already-registered check is the later verifier,
   * and identical files make a retry register cleanly if the
   * submission never landed. */
  e = ENOENT;
  for(int poll = 0; poll < 20; poll++) {
    struct timespec ts = {0, 500 * 1000 * 1000};

    if(stat(TILE_APPMETA_PARAM, &st) == 0) {
      if(S_ISREG(st.st_mode)) {
        break;
      }
      e = 0; /* present but not a regular file */
    } else {
      e = errno;
    }
    if(poll == 19) {
      if(err && errlen) {
        snprintf(err, errlen,
                 "registration of %s submitted (AppInstUtil succeeded) "
                 "but %s is not visible as a regular file after 10s "
                 "(last stat errno %d); PENDING, not verified "
                 "installed - verify on next launch",
                 XMB_TILE_TITLE_ID, TILE_APPMETA_PARAM, e);
      }
      return XMB_TILE_PENDING;
    }
    nanosleep(&ts, NULL);
  }

  if(err && errlen) {
    snprintf(err, errlen,
             "home-screen tile %s registered under %s",
             XMB_TILE_TITLE_ID, XMB_TILE_APP_DIR);
  }
  return XMB_TILE_INSTALLED;
}
