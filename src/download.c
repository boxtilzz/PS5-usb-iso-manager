/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "download.h"
#include "download_range.h"
#include "download_transport.h"
#include "platform.h"
#include "sha256.h"
#include "util.h"

#include <errno.h>
#include <fcntl.h>
#ifdef ETCHER_TORRENT
#include <ftw.h>
#endif
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#ifdef __FreeBSD__
#include <sys/mount.h>
#else
#include <sys/statvfs.h>
#endif
#include <unistd.h>

#define DOWNLOAD_RESERVE (256ull * 1024 * 1024)
#define METADATA_LIMIT (16ull * 1024 * 1024)

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t finished = PTHREAD_COND_INITIALIZER;
static download_status_t status = {
  .state = "idle",
#ifdef ETCHER_TORRENT
  .torrents = 1,
#endif
};
static struct {
  char url[DOWNLOAD_MAX_URL], name[DOWNLOAD_MAX_NAME], sha256[65];
  download_preset_t preset;
  uint64_t expected_size;
  int torrent;
} request;

/* Pinned Bluefin presets.  Digests/sizes vetted 2026-12-10 against the
 * official publisher artifacts over HTTPS -- never fetched at run time:
 *  - bluefin-server v26.12.3412: immutable GitHub release URL.  The row
 *    in the release SHA256SUMS (GPG-valid against the official repo
 *    pubring, fingerprint 7A87E575D29F60A49B20D475709B547795F99C34)
 *    matches both GitHub's asset digest and an earlier full-file
 *    download hash of all 967,344,640 bytes.
 *  - bluefin workstation: upstream serves this only from a rolling
 *    object (it rotates to bluefin-stable-x86_64-backup-N.iso, there
 *    is no versioned direct URL), so the pin below is the CHECKSUM
 *    digest current at vetting time (5,903,499,776 bytes; its
 *    Sigstore bundle names the official projectbluefin/dakota
 *    daily-iso workflow).  After the next upstream promotion the
 *    bytes will differ and the preset fails closed until a payload
 *    update re-pins it -- that is deliberate, not a fallback to
 *    trusting the unsigned rolling manifest. */
static const download_preset_info_t download_presets[] = {
  {
    DOWNLOAD_PRESET_BLUEFIN, "bluefin", "bluefin-stable-x86_64.iso",
    "https://projectbluefin.dev/bluefin-stable-x86_64.iso",
    "0c10b43d2b425a5fabb28051dc199533c8669d59399e8660b7b238c2f2991e6b",
    "https://projectbluefin.dev/bluefin-stable-x86_64.iso-CHECKSUM",
    "https://projectbluefin.dev/bluefin-stable-x86_64.iso-CHECKSUM.sigstore.json",
    "https://docs.projectbluefin.io/downloads",
    5903499776ull,
  },
  {
    DOWNLOAD_PRESET_BLUEFIN_SERVER, "bluefin-server",
    "bluefin-server-installer_26.12.3412.raw",
    "https://github.com/projectbluefin/server/releases/download/"
    "v26.12.3412/bluefin-server-installer_26.12.3412.raw",
    "7d2f94a16a4004b9545d92b9f231a332e4275b6f0afff0432ef68fa4df60b354",
    "https://github.com/projectbluefin/server/releases/download/"
    "v26.12.3412/SHA256SUMS",
    "https://github.com/projectbluefin/server/releases/download/"
    "v26.12.3412/SHA256SUMS.gpg",
    "https://docs.projectbluefin.io/server",
    967344640ull,
  },
};

int
download_preset_lookup(const char *id, download_preset_info_t *out) {
  if(!id) {
    return 0;
  }
  for(size_t i = 0; i < sizeof(download_presets) / sizeof(download_presets[0]); i++) {
    if(!strcmp(id, download_presets[i].id)) {
      if(out) {
        *out = download_presets[i];
      }
      return 1;
    }
  }
  return 0;
}

const char *
download_preset_id(download_preset_t preset) {
  for(size_t i = 0; i < sizeof(download_presets) / sizeof(download_presets[0]); i++) {
    if(download_presets[i].preset == preset) {
      return download_presets[i].id;
    }
  }
  return "";
}

int
download_preset_reference(const char *path, char sha[65]) {
  if(!sha) {
    return 0;
  }
  sha[0] = '\0';
  if(!path) {
    return 0;
  }
  const char *base = strrchr(path, '/');
  base = base ? base + 1 : path;
  for(size_t i = 0; i < sizeof(download_presets) / sizeof(download_presets[0]); i++) {
    if(!strcasecmp(base, download_presets[i].artifact)) {
      snprintf(sha, 65, "%s", download_presets[i].sha256);
      return 1;
    }
  }
  return 0;
}

static int cancelled;

typedef struct {
  uint64_t limit;
  int exceeded;
  uint64_t expected_size;
  int wrong_size;
} transfer_limits_t;

static int
progress(void *ctx, uint64_t bytes, uint64_t total) {
  transfer_limits_t *limits = ctx;
  pthread_mutex_lock(&lock);
  status.bytes = bytes;
  status.total = total;
  int stop = cancelled;
  pthread_mutex_unlock(&lock);
  if(limits && limits->expected_size &&
     ((total && total != limits->expected_size) || bytes > limits->expected_size)) {
    limits->wrong_size = 1;
    return 1;
  }
  if(limits && (bytes > limits->limit || total > limits->limit)) {
    limits->exceeded = 1;
    return 1;
  }
  return stop;
}

static int
was_cancelled(void) {
  pthread_mutex_lock(&lock);
  int stop = cancelled;
  pthread_mutex_unlock(&lock);
  return stop;
}

static int
available_space(int fd, uint64_t *bytes) {
  uint64_t blocks = 0, unit = 0;
#ifdef __FreeBSD__
  struct statfs space;
  if(fstatfs(fd, &space) != 0) {
    return -1;
  }
  blocks = space.f_bavail > 0 ? (uint64_t)space.f_bavail : 0;
  unit = space.f_bsize > 0 ? (uint64_t)space.f_bsize : 0;
#else
  struct statvfs space;
  if(fstatvfs(fd, &space) != 0) {
    return -1;
  }
  blocks = (uint64_t)space.f_bavail;
  unit = (uint64_t)space.f_frsize;
#endif
  /* Saturate instead of wrapping on very large filesystems. */
  *bytes = (unit && blocks > UINT64_MAX / unit) ? UINT64_MAX : blocks * unit;
  return 0;
}

#ifdef ETCHER_TORRENT
static int
remove_entry(const char *path, const struct stat *st, int type, struct FTW *walk) {
  (void)st;
  (void)type;
  (void)walk;
  remove(path);
  return 0;
}
#endif

static int
hash_image(int fd, char *hex, char *err, size_t errlen) {
  sha256_ctx_t hash;
  unsigned char buf[32768], digest[32];
  sha256_init(&hash);
  if(lseek(fd, 0, SEEK_SET) != 0) {
    snprintf(err, errlen, "Cannot rewind saved image: %s", strerror(errno));
    return -1;
  }
  for(;;) {
    if(was_cancelled()) {
      return 1;
    }
    ssize_t n = read(fd, buf, sizeof(buf));
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      snprintf(err, errlen, "Cannot read saved image: %s", strerror(errno));
      return -1;
    }
    if(n == 0) {
      break;
    }
    sha256_update(&hash, buf, (size_t)n);
  }
  sha256_final(&hash, digest);
  sha256_hex(digest, hex);
  return 0;
}

/* Publish the staged file (payload, inside a staging subdirectory of
 * the download directory) under its final name without ever
 * overwriting an existing image.  Returns 0 on success, -1 on error
 * (err describes the cause) and -2 when the destination already
 * exists.  Both paths claim the destination atomically:
 *
 *  1. linkat(): creates the destination name only if it does not
 *     exist, atomically publishing the fully staged bytes.
 *  2. Filesystems without hard-link support (some console storage
 *     mounts answer linkat() with EOPNOTSUPP/EPERM/EXDEV) fall back
 *     to claiming the name with openat(O_CREAT|O_EXCL) -- the same
 *     atomic no-clobber gate -- verifying the claimed entry still
 *     names the inode just created, then renameat()ing the staged
 *     file over our own claim.  The claim is removed on failure
 *     only while it still names our inode.  <name> is a validated
 *     plain filename (no separators), and payload lives in the same
 *     directory tree, so the rename stays on one filesystem. */
static int
publish_staged(int dirfd, const char *payload, const char *name, char *err,
               size_t errlen) {
  struct stat claimed, now;
  int         claim_fd;

  if(port_linkat(AT_FDCWD, payload, dirfd, name, 0) == 0) {
    return 0;
  }
  if(errno == EEXIST) {
    snprintf(err, errlen,
             "Image '%.96s' already exists in the download directory; refusing to overwrite (choose another name)",
             name);
    return -2;
  }

  claim_fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if(claim_fd < 0) {
    int e = errno;
    if(e == EEXIST) {
      snprintf(err, errlen,
               "Image '%.96s' already exists in the download directory; refusing to overwrite (choose another name)",
               name);
      return -2;
    }
    snprintf(err, errlen, "Cannot save image '%s' in the download directory: %s",
             name, strerror(e));
    return -1;
  }
  if(fstat(claim_fd, &claimed) != 0 || !S_ISREG(claimed.st_mode)) {
    int e = errno;
    close(claim_fd);
    port_unlinkat(dirfd, name, 0);
    snprintf(err, errlen, "Cannot save image '%s' in the download directory: %s",
             name, strerror(e ? e : EIO));
    return -1;
  }
  close(claim_fd);

  if(port_fstatat(dirfd, name, &now, AT_SYMLINK_NOFOLLOW) != 0 ||
     now.st_dev != claimed.st_dev || now.st_ino != claimed.st_ino) {
    /* The name no longer names our (empty) claim: never rename over
     * or unlink an entry that is not provably ours. */
    snprintf(err, errlen,
             "Image '%.96s' already exists in the download directory; refusing to overwrite (choose another name)",
             name);
    return -2;
  }
  if(port_renameat(AT_FDCWD, payload, dirfd, name) != 0) {
    int e = errno;
    if(port_fstatat(dirfd, name, &now, AT_SYMLINK_NOFOLLOW) == 0 &&
       now.st_dev == claimed.st_dev && now.st_ino == claimed.st_ino) {
      port_unlinkat(dirfd, name, 0);
    }
    snprintf(err, errlen, "Cannot save image '%s' in the download directory: %s",
             name, strerror(e));
    return -1;
  }
  return 0;
}

static void *
worker(void *unused) {
  (void)unused;
  const char *root = DOWNLOAD_PS5_DIR;
  if(!platform_is_ps5()) {
    root = getenv("ETCHER_DOWNLOAD_DIR");
    if(!root || !*root) {
      root = "downloads";
    }
  }
  char path[512], stage[512], payload[sizeof(stage) + 32];
  char err[256] = "", sha[65] = "";
  int fd = -1, dirfd = -1, rc = -1, staged = 0;
  struct stat st;

  if(snprintf(path, sizeof(path), "%s/%s", root, request.name) >= (int)sizeof(path) ||
     snprintf(stage, sizeof(stage), "%s/.download-XXXXXX", root) >= (int)sizeof(stage)) {
    snprintf(err, sizeof(err), "Download directory path is too long");
    goto finish;
  }
  if(port_mkdir_p(root, 0700) != 0 && errno != EEXIST) {
    int e = errno;
    snprintf(err, sizeof(err),
             "Cannot create download directory %s: %s (the payload needs write "
             "access there; on PS5 this is under /data)",
             root, strerror(e));
    goto finish;
  }
  dirfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(dirfd < 0) {
    int e = errno;
    snprintf(err, sizeof(err), "Cannot open download directory %s: %s", root,
             strerror(e));
    goto finish;
  }
  if(fstat(dirfd, &st) != 0 || !S_ISDIR(st.st_mode)) {
    snprintf(err, sizeof(err), "Download path %s is not a directory", root);
    goto finish;
  }
  if(port_fstatat(dirfd, request.name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
    snprintf(err, sizeof(err),
             "Image '%.96s' already exists in the download directory; refusing to overwrite (choose another name)",
             request.name);
    goto finish;
  } else if(errno != ENOENT && errno != ENOTDIR) {
    int e = errno;
    snprintf(err, sizeof(err),
             "Cannot check download directory %s for an existing image: %s", root,
             strerror(e));
    goto finish;
  }
  if(!mkdtemp(stage)) {
    int e = errno;
    snprintf(err, sizeof(err),
             "Cannot create download staging directory in %s: %s", root,
             strerror(e));
    goto finish;
  }
  staged = 1;
  snprintf(payload, sizeof(payload), "%s/image.part", stage);
  fd = open(payload, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
  if(fd < 0) {
    snprintf(err, sizeof(err), "Cannot create temporary download: %s", strerror(errno));
    goto finish;
  }

  /* Keep free space for other console operations. A torrent backend can
   * use this budget for a separate staging copy as well as the image. */
  uint64_t free_bytes;
  if(available_space(fd, &free_bytes) != 0) {
    int e = errno;
    snprintf(err, sizeof(err),
             "Cannot check free space in download directory %s: %s", root,
             strerror(e));
    goto finish;
  }
  if(free_bytes <= DOWNLOAD_RESERVE) {
    snprintf(err, sizeof(err),
             "Not enough free space in download directory %s (%llu bytes free, "
             "%llu bytes kept in reserve)",
             root, (unsigned long long)free_bytes,
             (unsigned long long)DOWNLOAD_RESERVE);
    goto finish;
  }
  transfer_limits_t limits = {
    .limit = free_bytes - DOWNLOAD_RESERVE,
    .expected_size = request.expected_size,
  };
  if(limits.expected_size > limits.limit) {
    snprintf(err, sizeof(err),
             "Not enough space in download directory %s for the listed image "
             "(%llu bytes needed, %llu bytes usable)",
             root, (unsigned long long)limits.expected_size,
             (unsigned long long)limits.limit);
    goto finish;
  }

#ifdef ETCHER_TORRENT
  if(request.torrent) {
    const char *source = request.url;
    char metadata[sizeof(stage) + 32];
    if(strncasecmp(source, "magnet:?", 8)) {
      snprintf(metadata, sizeof(metadata), "%s/source.torrent", stage);
      int mfd = open(metadata, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      if(mfd < 0) {
        snprintf(err, sizeof(err), "Cannot create torrent metadata file: %s",
                 strerror(errno));
        goto finish;
      }
      transfer_limits_t meta = { .limit = METADATA_LIMIT };
      rc = download_http(source, mfd, progress, &meta, err, sizeof(err));
      close(mfd);
      if(meta.exceeded) {
        snprintf(err, sizeof(err), "Torrent metadata is larger than 16 MiB");
        rc = -1;
      }
      if(rc != 0) {
        goto finish;
      }
      source = metadata;
    }
    if(progress(NULL, 0, 0)) {
      rc = 1;
      goto finish;
    }
    limits.limit /= 2;
    rc = download_torrent(source, stage, request.name, fd, progress, &limits,
                          err, sizeof(err));
  } else
#endif
  {
    /* Bounded parallel ranges only for a pinned size+digest; the
     * range transport writes nothing when it reports fallback, in
     * which case the existing sequential streaming path below runs
     * unchanged (custom links, small images, servers/backends without
     * a verified strong-ETag range, ...).  Successful parallel output
     * still goes through the size check, fsync and hash-before-publish
     * below before anything is saved. */
    int range_rc = DOWNLOAD_RANGE_FALLBACK;

    if(request.expected_size && request.sha256[0]) {
      range_rc = download_range_http(request.url, fd, request.expected_size,
                                     request.sha256, progress, &limits, err,
                                     sizeof(err));
    }
    if(range_rc == DOWNLOAD_RANGE_FALLBACK) {
      if(lseek(fd, 0, SEEK_SET) != 0 || ftruncate(fd, 0) != 0) {
        snprintf(err, sizeof(err), "Cannot reset temporary download: %s",
                 strerror(errno));
        rc = -1;
        goto finish;
      }
      rc = download_http(request.url, fd, progress, &limits, err, sizeof(err));
    } else {
      rc = range_rc;
    }
  }

  if(limits.wrong_size) {
    snprintf(err, sizeof(err), "Listed image size mismatch. The publisher may have updated it; no image was saved.");
    rc = -1;
  } else if(limits.exceeded) {
    snprintf(err, sizeof(err), "Image exceeds available download storage");
    rc = -1;
  }
  if(rc != 0) {
    goto finish;
  }
  rc = -1;
  if(fstat(fd, &st) != 0 || st.st_size <= 0) {
    snprintf(err, sizeof(err), "Download did not produce a nonempty image");
    goto finish;
  }
  if(request.expected_size && (uint64_t)st.st_size != request.expected_size) {
    snprintf(err, sizeof(err),
             "Downloaded size %lld does not match pinned preset %.16s size %llu: "
             "upstream changed or truncated; refusing to save",
             (long long)st.st_size, download_preset_id(request.preset),
             (unsigned long long)request.expected_size);
    rc = -1;
    goto finish;
  }
  if(fsync(fd) != 0) {
    snprintf(err, sizeof(err), "Cannot flush downloaded image: %s", strerror(errno));
    goto finish;
  }
  pthread_mutex_lock(&lock);
  status.bytes = (uint64_t)st.st_size;
  status.total = status.bytes;
  status.state = "checking";
  pthread_mutex_unlock(&lock);
  rc = hash_image(fd, sha, err, sizeof(err));
  if(rc != 0) {
    goto finish;
  }
  if(request.sha256[0] && strcasecmp(sha, request.sha256)) {
    if(request.preset != DOWNLOAD_PRESET_NONE) {
      snprintf(err, sizeof(err),
               "Preset %.16s SHA-256 mismatch (got %.64s, want %.64s); refusing to save. "
               "Pin may be stale (upstream changed)",
               download_preset_id(request.preset), sha, request.sha256);
    } else {
      snprintf(err, sizeof(err), "SHA-256 mismatch (downloaded %.64s)", sha);
    }
    rc = -1;
    goto finish;
  }
  pthread_mutex_lock(&lock);
  if(cancelled) {
    rc = 1;
  } else if(publish_staged(dirfd, payload, request.name, err, sizeof(err)) != 0) {
    rc = -1;
  } else if(fsync(dirfd) != 0) {
    int e = errno;
    snprintf(err, sizeof(err), "Cannot commit download directory %s: %s", root,
             strerror(e));
    port_unlinkat(dirfd, request.name, 0);
    rc = -1;
  } else {
    snprintf(status.path, sizeof(status.path), "%s", path);
  }
  pthread_mutex_unlock(&lock);

finish:
  if(fd >= 0) {
    close(fd);
  }
  if(dirfd >= 0) {
    close(dirfd);
  }
  if(staged) {
#ifdef ETCHER_TORRENT
    nftw(stage, remove_entry, 16, FTW_DEPTH | FTW_PHYS);
#else
    unlink(payload);
    rmdir(stage);
#endif
  }
  pthread_mutex_lock(&lock);
  status.state = rc == 0 ? "done" : (rc == 1 ? "cancelled" : "error");
  status.sha_checked = rc == 0 && request.sha256[0] != '\0';
  snprintf(status.sha256, sizeof(status.sha256), "%s", sha);
  if(rc < 0) {
    snprintf(status.error, sizeof(status.error), "%s", err[0] ? err : "Download failed");
  }
  memset(&request, 0, sizeof(request));
  status.busy = 0;
  pthread_cond_broadcast(&finished);
  pthread_mutex_unlock(&lock);
  return NULL;
}

static int download_begin(const char *url, const char *name, const char *sha256,
                          int torrent, download_preset_t preset,
                          uint64_t expected_size, char *err, size_t errlen);

int
download_start(const char *url, const char *name, const char *sha256,
               int torrent, char *err, size_t errlen) {
  int magnet = !strncasecmp(url, "magnet:?", 8);
  const char *host = !strncasecmp(url, "https://", 8) ? url + 8 :
                     (!strncasecmp(url, "http://", 7) ? url + 7 : NULL);
  size_t host_len = host ? strcspn(host, "/?#") : 0;
  if((!magnet && (!host_len || memchr(host, '@', host_len))) ||
     strpbrk(url, " \t\r\n\\#") || strlen(url) >= sizeof(request.url)) {
    snprintf(err, errlen, "Enter an HTTP(S) download URL or magnet link without credentials");
    return -1;
  }
  for(const unsigned char *p = (const unsigned char *)url; *p; p++) {
    if(*p < 32 || *p == 127) {
      snprintf(err, errlen, "Download URL contains a control character");
      return -1;
    }
  }
  size_t url_path_len = strcspn(url, "?#");
  torrent = torrent || magnet ||
            (url_path_len >= 8 && !strncasecmp(url + url_path_len - 8, ".torrent", 8));
#ifndef ETCHER_TORRENT
  if(torrent) {
    snprintf(err, errlen, "This payload build does not include a native torrent engine");
    return -1;
  }
#endif
  const char *ext = strrchr(name, '.');
  if(!ext || name[0] == '.' || strlen(name) >= sizeof(request.name) ||
     strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.+ ") != strlen(name) ||
     (strcasecmp(ext, ".iso") && strcasecmp(ext, ".img") && strcasecmp(ext, ".raw") &&
      strcasecmp(ext, ".dmg") && strcasecmp(ext, ".pup"))) {
    snprintf(err, errlen, "Enter an image filename ending in .iso, .img, .raw, .dmg or .pup");
    return -1;
  }
  if(*sha256 && (strlen(sha256) != 64 ||
                 strspn(sha256, "0123456789abcdefABCDEF") != 64)) {
    snprintf(err, errlen, "SHA-256 must be exactly 64 hex characters");
    return -1;
  }

  return download_begin(url, name, sha256, torrent, DOWNLOAD_PRESET_NONE, 0,
                        err, errlen);
}

/* Queue a download from already-validated parts.  Inputs must have
 * passed download_start()'s checks (or, for presets, come verbatim
 * from the compiled-in table). */
static int
download_begin(const char *url, const char *name, const char *sha256,
               int torrent, download_preset_t preset, uint64_t expected_size,
               char *err, size_t errlen) {
  pthread_mutex_lock(&lock);
  if(status.busy) {
    pthread_mutex_unlock(&lock);
    snprintf(err, errlen, "A download is already running");
    return -2;
  }
  snprintf(request.url, sizeof(request.url), "%s", url);
  snprintf(request.name, sizeof(request.name), "%s", name);
  snprintf(request.sha256, sizeof(request.sha256), "%s", sha256);
  request.preset = preset;
  request.expected_size = expected_size;
  request.torrent = torrent;
  status.path[0] = status.sha256[0] = status.error[0] = '\0';
  status.bytes = status.total = 0;
  status.sha_checked = 0;
  status.preset = preset;
  snprintf(status.expected_sha256, sizeof(status.expected_sha256), "%s", sha256);
  status.state = "downloading";
  status.busy = 1;
  cancelled = 0;
  pthread_t thread;
  if(pthread_create(&thread, NULL, worker, NULL) != 0) {
    status.state = "error";
    status.busy = 0;
    memset(&request, 0, sizeof(request));
    snprintf(status.error, sizeof(status.error), "Could not start download worker");
    snprintf(err, errlen, "%s", status.error);
    pthread_mutex_unlock(&lock);
    return -1;
  }
  pthread_detach(thread);
  pthread_mutex_unlock(&lock);
  return 0;
}

int
download_start_preset(const char *preset, char *err, size_t errlen) {
  download_preset_info_t info;

  if(!download_preset_lookup(preset, &info)) {
    snprintf(err, errlen, "Unknown download preset (expected bluefin or bluefin-server)");
    return -1;
  }
  /* URL, canonical saved name, pinned digest and size all come from
   * the table: nothing about a preset download is caller-supplied. */
  return download_begin(info.url, info.artifact, info.sha256, 0, info.preset,
                        info.size, err, errlen);
}

void
download_cancel(void) {
  pthread_mutex_lock(&lock);
  cancelled = 1;
  pthread_mutex_unlock(&lock);
}

void
download_shutdown(void) {
  pthread_mutex_lock(&lock);
  cancelled = 1;
  while(status.busy) {
    pthread_cond_wait(&finished, &lock);
  }
  pthread_mutex_unlock(&lock);
}

void
download_status(download_status_t *out) {
  pthread_mutex_lock(&lock);
  *out = status;
  pthread_mutex_unlock(&lock);
}
