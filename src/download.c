/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "download.h"
#include "download_transport.h"
#include "platform.h"
#include "sha256.h"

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
  int torrent;
} request;
static int cancelled;

typedef struct {
  uint64_t limit;
  int exceeded;
} transfer_limits_t;

static int
progress(void *ctx, uint64_t bytes, uint64_t total) {
  transfer_limits_t *limits = ctx;
  pthread_mutex_lock(&lock);
  status.bytes = bytes;
  status.total = total;
  int stop = cancelled;
  pthread_mutex_unlock(&lock);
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
#ifdef __FreeBSD__
  struct statfs space;
  if(fstatfs(fd, &space) != 0) {
    return -1;
  }
  *bytes = space.f_bavail > 0 ? (uint64_t)space.f_bavail * space.f_bsize : 0;
#else
  struct statvfs space;
  if(fstatvfs(fd, &space) != 0) {
    return -1;
  }
  *bytes = (uint64_t)space.f_bavail * space.f_frsize;
#endif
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
  if(mkdir(root, 0700) != 0 && errno != EEXIST) {
    snprintf(err, sizeof(err), "Download directory is unavailable");
    goto finish;
  }
  dirfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(dirfd < 0) {
    snprintf(err, sizeof(err), "Cannot open download directory: %s", strerror(errno));
    goto finish;
  }
  if(fstatat(dirfd, request.name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
    snprintf(err, sizeof(err), "An image with that name already exists");
    goto finish;
  }
  if(!mkdtemp(stage)) {
    snprintf(err, sizeof(err), "Cannot create download staging directory: %s", strerror(errno));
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
    snprintf(err, sizeof(err), "Cannot check download storage space");
    goto finish;
  }
  if(free_bytes <= DOWNLOAD_RESERVE) {
    snprintf(err, sizeof(err), "Not enough free space in the download directory");
    goto finish;
  }
  transfer_limits_t limits = {free_bytes - DOWNLOAD_RESERVE, 0};

#ifdef ETCHER_TORRENT
  if(request.torrent) {
    const char *source = request.url;
    char metadata[sizeof(stage) + 32];
    if(strncasecmp(source, "magnet:?", 8)) {
      snprintf(metadata, sizeof(metadata), "%s/source.torrent", stage);
      int mfd = open(metadata, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
      if(mfd < 0) {
        snprintf(err, sizeof(err), "Cannot create torrent metadata file");
        goto finish;
      }
      transfer_limits_t meta = {METADATA_LIMIT, 0};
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
    rc = download_http(request.url, fd, progress, &limits, err, sizeof(err));
  }

  if(limits.exceeded) {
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
    snprintf(err, sizeof(err), "SHA-256 mismatch (downloaded %.64s)", sha);
    rc = -1;
    goto finish;
  }
  pthread_mutex_lock(&lock);
  if(cancelled) {
    rc = 1;
  } else if(linkat(AT_FDCWD, payload, dirfd, request.name, 0) != 0) {
    snprintf(err, sizeof(err), "Cannot save image: %s", strerror(errno));
    rc = -1;
  } else if(fsync(dirfd) != 0) {
    snprintf(err, sizeof(err), "Cannot commit download directory: %s", strerror(errno));
    unlinkat(dirfd, request.name, 0);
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

  pthread_mutex_lock(&lock);
  if(status.busy) {
    pthread_mutex_unlock(&lock);
    snprintf(err, errlen, "A download is already running");
    return -2;
  }
  snprintf(request.url, sizeof(request.url), "%s", url);
  snprintf(request.name, sizeof(request.name), "%s", name);
  snprintf(request.sha256, sizeof(request.sha256), "%s", sha256);
  request.torrent = torrent;
  status.path[0] = status.sha256[0] = status.error[0] = '\0';
  status.bytes = status.total = 0;
  status.sha_checked = 0;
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
