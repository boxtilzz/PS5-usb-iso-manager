/* PS5 Etcher - HTTP API
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "api.h"
#include "download.h"
#include "download_transport.h"
#include "flash.h"
#include "log.h"
#include "platform.h"
#include "scan.h"
#include "sha256.h"
#include "update.h"
#include "util.h"
#include "web_assets.h"

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#if defined(__linux__)
#include <sys/random.h> /* getrandom() */
#endif
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define IMAGE_CACHE_MS 2000
#define DRIVE_CACHE_MS 1000
#define SCAN_SLOW_MS 5000
#define DIAG_MOUNT_SAMPLE 128

static void refresh_scans(int force);
static int operations_busy(void);

static flash_job_t   g_job;
static char          g_key[65];
static char          g_view_key[65];
static image_info_t  g_images[ETCHER_MAX_IMAGES];
static int           g_nimages;
static uint64_t      g_images_at;
static drive_info_t  g_drives[ETCHER_MAX_DRIVES];
static int           g_ndrives;
static uint64_t      g_drives_at;
/* Completed drive-scan generation: incremented once per finished
 * scan_drives_task under g_scan_lock.  Diagnostics clients compare
 * it across requests to know whether they are looking at a fresh
 * result or at the previous scan's cached output. */
static uint64_t      g_drive_scan_gen;
static mount_info_t  g_mounts[DIAG_MOUNT_SAMPLE];
static int           g_nmounts = -1;
static int           g_mounts_sampled;
static int           g_mount_error;
static char          g_mount_reason[256];
static int           g_async_scan;
static pthread_mutex_t g_scan_lock = PTHREAD_MUTEX_INITIALIZER;
/* A nonzero start time means one probe of that kind is in flight. */
static uint64_t g_drive_scan_started, g_image_scan_started;
static int g_scan_error;
static int           g_port;
static char          g_ip[64];
static uint64_t      g_started;
static int           g_restart;
static int           g_restart_generic;
static int           g_uninstall;
static unsigned      g_update_request;
static char          g_rootmsg[256];

/* Read-only image SHA-256 check (no drive involved): hashes one
 * listed image and optionally compares it with an expected digest
 * (user-supplied, or the compiled-in preset pin for preset
 * artifacts).  Result is reported in /api/status as image_check. */
typedef struct {
  pthread_mutex_t lock;
  int             busy;
  int             state; /* 0 idle, 1 checking, 2 match/computed, 3 mismatch, 4 error */
  char            path[PATH_MAX];
  char            expected[65];
  char            sha_source[16]; /* manual/sidecar/download/pin/none */
  char            computed[65];
  char            error[256];
  uint64_t        done, total;
  uint64_t        dev, ino;
  int64_t         mtime_sec;
  long            mtime_nsec;
} image_check_t;

static image_check_t g_img_check = {
  .lock = PTHREAD_MUTEX_INITIALIZER,
};

/* Read-only drive-vs-image comparison for a previously written
 * stick: byte-compares the drive prefix with the image and reports
 * differing sectors + first differing offset.  Raw comparison: a
 * stick flashed with changed IDs legitimately differs in the ID
 * sectors, which the diff report makes visible. */
/* Per-sector diff detail for the compare inspector: which
 * sectors differ, by how much, and a short byte preview at the
 * first differing offset (image vs drive). */
#define DRV_DIFF_MAX 512

typedef struct {
  uint64_t      lba;
  uint64_t      offset; /* byte offset of this sector's start */
  uint32_t      nbytes; /* compared bytes in this sector */
  uint32_t      diff_bytes;
  uint32_t      first_in_sector;
  uint32_t      preview_len;
  unsigned char img[16];
  unsigned char drv[16];
} drv_diff_sector_t;

typedef struct {
  pthread_mutex_t lock;
  int             busy;
  int             state; /* 0 idle, 1 comparing, 2 match, 3 differ, 4 error */
  char            source[PATH_MAX];
  char            device[64];
  char            error[256];
  uint64_t        compared, total, diff_sectors;
  drv_diff_sector_t diffs[DRV_DIFF_MAX];
  uint32_t        diffs_stored;
  int64_t         first_diff; /* -1 until the first differing byte */
  uint64_t        src_dev, src_ino, dev_size;
  uint64_t        drv_dev, drv_fsdev, drv_ino;
  int64_t         src_mtime_sec;
  long            src_mtime_nsec;
  unsigned        sector;
} drive_check_t;

static drive_check_t g_drv_check = {
  .lock       = PTHREAD_MUTEX_INITIALIZER,
  .first_diff = -1,
};

void
api_init(int port) {
  char msg[256];

  g_port    = port;
  g_started = now_ms();

  log_init();

  if(!g_key[0] && api_gen_key() != 0) {
    /* No usable OS CSPRNG: fail closed. g_key stays empty, every API
     * call is denied, and main() refuses to start serving. */
    g_key[0] = '\0';
    log_msg("access key generation failed: OS CSPRNG unavailable");
  }

  if(platform_switch_root(msg, sizeof(msg)) != 0) {
    log_msg("root switch: %s", msg);
  }
  snprintf(g_rootmsg, sizeof(g_rootmsg), "%s", msg);

  if(platform_local_ip(g_ip, sizeof(g_ip)) != 0) {
    snprintf(g_ip, sizeof(g_ip), "?");
  }

  flash_job_init(&g_job);
  g_async_scan = platform_is_ps5() || getenv("ETCHER_ASYNC_SCAN") != NULL;
  refresh_scans(1);
}

void
api_set_key(const char *key) {
  if(key && *key) {
    snprintf(g_key, sizeof(g_key), "%s", key);
  }
}

const char *
api_get_key(void) {
  return g_key;
}

/* Fill buf with cryptographically secure random bytes from the OS.
 * Linux: getrandom(2). FreeBSD/PS5 (and other BSDs): arc4random_buf(3),
 * which is seeded from kernel entropy and never exposes a weak state.
 * Fallback: read the kernel urandom device. Returns 0 on success, -1 if
 * no reliable source is available -- callers must not fall back to a
 * home-grown PRNG seeded with clocks/addresses (predictable on a LAN). */
static int
csprng_fill(unsigned char *buf, size_t len) {
#if defined(__linux__)
  size_t done = 0;

  while(done < len) {
    ssize_t n = getrandom(buf + done, len - done, 0);
    if(n < 0) {
      if(errno == EINTR) {
        continue;
      }
      break; /* fall through to /dev/urandom (e.g. ENOSYS on old kernels) */
    }
    if(n == 0) {
      break;
    }
    done += (size_t)n;
  }
  if(done == len) {
    return 0;
  }
#elif defined(__FreeBSD__) || defined(__PROSPERO__) || defined(__APPLE__) || \
    defined(__NetBSD__) || defined(__OpenBSD__) || defined(__DragonFly__)
  arc4random_buf(buf, len);
  return 0;
#endif

  {
    int    fd = open("/dev/urandom", O_RDONLY);
    size_t done = 0;

    if(fd < 0) {
      return -1;
    }
    while(done < len) {
      ssize_t n = read(fd, buf + done, len - done);
      if(n < 0) {
        if(errno == EINTR) {
          continue;
        }
        close(fd);
        return -1;
      }
      if(n == 0) {
        close(fd);
        return -1;
      }
      done += (size_t)n;
    }
    close(fd);
    return 0;
  }
}

/* Per-run access key: 32 bytes (256 bits) from the OS CSPRNG, hex-encoded.
 * Time/PID/address mixing is NOT acceptable here: those are guessable by
 * a LAN attacker who knows roughly when the payload started. */
int
api_gen_key(void) {
  unsigned char raw[32];

  if(csprng_fill(raw, sizeof(raw)) != 0) {
    memset(raw, 0, sizeof(raw));
    g_key[0] = '\0';
    return -1;
  }

  for(size_t i = 0; i < sizeof(raw); i++) {
    snprintf(g_key + i * 2, 3, "%02x", raw[i]);
  }
  g_key[64] = '\0';
  memset(raw, 0, sizeof(raw));
  return 0;
}

/* Constant-time (w.r.t. the expected key) comparison so the key cannot
 * be recovered byte-by-byte via response timing. */
static int
key_equal(const char *a, const char *b) {
  size_t la = strlen(a), lb = strlen(b);
  unsigned int diff = (unsigned int)(la != lb);

  for(size_t i = 0; i < lb; i++) {
    unsigned char av = (i < la) ? (unsigned char)a[i] : 0;
    diff |= (unsigned int)(av ^ (unsigned char)b[i]);
  }
  return diff == 0;
}

int
api_set_view_key(const char *key) {
  if(!key || strlen(key) < 32 || strlen(key) >= sizeof(g_view_key) ||
     key_equal(key, g_key)) {
    return -1;
  }
  snprintf(g_view_key, sizeof(g_view_key), "%s", key);
  return 0;
}

static int
control_peer(const http_req_t *req) {
  char loopback[64], localhost[64];
  snprintf(loopback, sizeof(loopback), "127.0.0.1:%d", g_port);
  snprintf(localhost, sizeof(localhost), "localhost:%d", g_port);
  return req->loopback_peer && !req->view_only &&
         (!strcmp(req->host, loopback) || !strcmp(req->host, localhost) ||
          (g_port == 80 && (!strcmp(req->host, "127.0.0.1") ||
                           !strcmp(req->host, "localhost"))));
}

/* Header-only auth. The X-UsbIsoKey header is the sole credential:
 * ?key=... URL credentials and JSON-body "key" credentials are retired
 * and deliberately not accepted (401), because URLs leak into proxy and
 * browser history/logs and body credentials invited accidental logging
 * of request payloads. If no key could be generated or configured, fail
 * closed and deny everything. */
int
api_authorized(const http_req_t *req) {
  const char *key = req->view_only ? g_view_key : g_key;
  return key[0] && req->key[0] && key_equal(req->key, key);
}

void
api_shutdown(void) {
  flash_cancel(&g_job);
  http_request_shutdown();
}

int
api_restart_requested(void) {
  return g_restart;
}

int
api_restart_generic_requested(void) {
  return g_restart_generic;
}

int
api_uninstall_requested(void) {
  return g_uninstall;
}

/* Stale-running detection for externally installed updates (Payload
 * Manager overwrote eboot.elf while this process kept running):
 * hash the canonical installed ELF once at first status call, then
 * report stale when the on-disk file's hash no longer matches. */
static char g_disk_sha0[65];
static int  g_disk_sha_init;

static int
disk_elf_sha256(char out[65]) {
  unsigned char buf[65536];
  unsigned char digest[32];
  sha256_ctx_t  c;
  FILE         *f;
  size_t        n;

  f = fopen(PLATFORM_ETCHER_INSTALLED_PATH, "rb");
  if(!f) {
    return -1;
  }
  sha256_init(&c);
  while((n = fread(buf, 1, sizeof(buf), f)) > 0) {
    sha256_update(&c, buf, n);
  }
  if(ferror(f)) {
    fclose(f);
    return -1;
  }
  fclose(f);
  sha256_final(&c, digest);
  sha256_hex(digest, out);
  return 0;
}

static int
payload_stale(void) {
  char cur[65];

  if(disk_elf_sha256(cur) != 0) {
    return 0;
  }
  if(!g_disk_sha_init) {
    memcpy(g_disk_sha0, cur, sizeof(g_disk_sha0));
    g_disk_sha_init = 1;
    return 0;
  }
  return g_disk_sha0[0] && strcmp(cur, g_disk_sha0) != 0;
}

/* ------------------------------------------------------------------ */
/* scans                                                               */
/* ------------------------------------------------------------------ */

static void *
scan_images_task(void *unused) {
  (void)unused;
  image_info_t *images = calloc(ETCHER_MAX_IMAGES, sizeof(*images));
  char err[64];
  int count = images ? scan_images(images, ETCHER_MAX_IMAGES, err, sizeof(err)) : 0;
  pthread_mutex_lock(&g_scan_lock);
  if(images && count >= 0) {
    memcpy(g_images, images, (size_t)count * sizeof(*images));
    g_nimages = count;
  }
  g_images_at = now_ms();
  g_image_scan_started = 0;
  pthread_mutex_unlock(&g_scan_lock);
  free(images);
  return NULL;
}

static void *
scan_drives_task(void *unused) {
  (void)unused;
  drive_info_t *drives = calloc(ETCHER_MAX_DRIVES, sizeof(*drives));
  char reason[sizeof(g_mount_reason)] = "";
  int nm;
  mount_info_t *mounts = platform_read_mounts(&nm, reason, sizeof(reason));
  int mount_error = mounts ? 0 : errno;
  int nd = drives ? scan_drives_snapshot(drives, ETCHER_MAX_DRIVES, mounts, nm,
                                        !platform_is_ps5()) : 0;
  pthread_mutex_lock(&g_scan_lock);
  if(nd > 0) {
    memcpy(g_drives, drives, (size_t)nd * sizeof(*drives));
  }
  g_mounts_sampled = 0;
  if(nm > 0 && nm <= DIAG_MOUNT_SAMPLE) {
    memcpy(g_mounts, mounts, (size_t)nm * sizeof(*mounts));
    g_mounts_sampled = nm;
  } else if(nm > DIAG_MOUNT_SAMPLE) {
    /* Display USB-related entries first. Safety checks use the complete
     * list above and never consult this bounded diagnostic sample. */
    for(int i = 0; i < nm && g_mounts_sampled < DIAG_MOUNT_SAMPLE; i++) {
      char disk[16];
      if(extract_disk(mounts[i].source, disk, sizeof(disk)) == 0) {
        g_mounts[g_mounts_sampled++] = mounts[i];
      }
    }
  }
  g_ndrives = nd;
  g_nmounts = nm;
  g_mount_error = mount_error;
  snprintf(g_mount_reason, sizeof(g_mount_reason), "%s", reason);
  g_scan_error = drives ? 0 : ENOMEM;
  g_drives_at = now_ms();
  g_drive_scan_gen++;
  g_drive_scan_started = 0;
  pthread_mutex_unlock(&g_scan_lock);
  free(mounts);
  free(drives);
  return NULL;
}

static void
start_scan(void *(*task)(void *), uint64_t *started, uint64_t now) {
  pthread_t thread;
  *started = now;
  int rc = pthread_create(&thread, NULL, task, NULL);
  if(rc == 0) {
    pthread_detach(thread);
  } else {
    *started = 0;
    if(task == scan_drives_task) {
      g_scan_error = rc;
    }
  }
}

static void
refresh_scans(int force) {
  uint64_t now = now_ms();
  if(!g_async_scan) {
    if(force || now - g_drives_at >= DRIVE_CACHE_MS) {
      scan_drives_task(NULL);
    }
    if(force || now - g_images_at >= IMAGE_CACHE_MS) {
      scan_images_task(NULL);
    }
    return;
  }
  pthread_mutex_lock(&g_scan_lock);
  if(!g_drive_scan_started && (force || now - g_drives_at >= DRIVE_CACHE_MS)) {
    start_scan(scan_drives_task, &g_drive_scan_started, now);
  }
  if(!g_image_scan_started && (force || now - g_images_at >= IMAGE_CACHE_MS)) {
    start_scan(scan_images_task, &g_image_scan_started, now);
  }
  pthread_mutex_unlock(&g_scan_lock);
}

/* Read under g_scan_lock. Cached data is display-only; authorization
 * still checks a fresh complete mount inventory and pinned descriptors. */
static int
drive_scan_stalled(void) {
  return g_scan_error || (g_drive_scan_started &&
                         now_ms() - g_drive_scan_started >= SCAN_SLOW_MS);
}

static void
scan_state_json(sbuf_t *b) {
  sbuf_printf(b, "\"scan\":{\"busy\":%s,\"stalled\":%s,\"ready\":%s,"
                 "\"gen\":%llu,\"completed_at\":%llu,\"stale\":%s,"
                 "\"images_scanning\":%s,\"error\":%d,\"mount_error\":%d,"
                 "\"mount_reason\":",
              g_drive_scan_started ? "true" : "false",
              drive_scan_stalled() ? "true" : "false",
              g_drives_at ? "true" : "false",
              (unsigned long long)g_drive_scan_gen,
              (unsigned long long)g_drives_at,
              (!g_drives_at || g_drive_scan_started) ? "true" : "false",
              g_image_scan_started ? "true" : "false", g_scan_error,
              g_mount_error);
  sbuf_json_string(b, g_mount_reason);
  sbuf_putc(b, '}');
}

/* ------------------------------------------------------------------ */
/* JSON builders                                                       */
/* ------------------------------------------------------------------ */

static void
job_json(sbuf_t *b) {
  flash_snapshot_t s;

  flash_snapshot(&g_job, &s);

  sbuf_printf(b,
              "{\"state\":\"%s\",\"busy\":%s,\"id\":%llu,\"mode\":\"%s\","
              "\"phase\":",
              flash_state_name(s.state), s.busy ? "true" : "false",
              (unsigned long long)s.id,
              s.mode == FJ_MODE_RESET ? "reset" :
              s.mode == FJ_MODE_RESTORE ? "restore" :
              (s.mode == FJ_MODE_PUP ? "pup" : "image"));
  sbuf_json_string(b, s.phase);
  sbuf_puts(b, ",\"message\":");
  sbuf_json_string(b, s.message);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, s.error);
  sbuf_printf(b,
              ",\"percent\":%.2f,\"done\":%llu,\"total\":%llu,"
              "\"speed\":%llu,\"eta\":%d,"
              "\"source_size\":%llu,\"device_size\":%llu,",
              s.percent, (unsigned long long)s.done,
              (unsigned long long)s.total, (unsigned long long)s.speed, s.eta,
              (unsigned long long)s.source_size,
              (unsigned long long)s.device_size);
  sbuf_printf(b,
              "\"source\":");
  sbuf_json_string(b, s.source);
  sbuf_printf(b, ",\"device\":");
  sbuf_json_string(b, s.device);
  sbuf_printf(b,
              ",\"disk\":");
  sbuf_json_string(b, s.disk);
  sbuf_printf(b,
              ",\"verify\":%s,\"dry_run\":%s,\"fill\":%s,\"reserve\":%s,"
                  "\"overwrite_all\":%s,\"sanitize\":%s,"
                  "\"salvaged\":%s,\"salvaged_bytes\":%llu,"
                  "\"target_may_be_modified\":%s,"
                  "\"uuid_mode\":\"%s\",",
              s.verify ? "true" : "false", s.dry_run ? "true" : "false",
              s.fill_random ? "true" : "false",
               s.reserve_hidden ? "true" : "false",
               s.overwrite_all ? "true" : "false",
               s.sanitize ? "true" : "false",
               s.salvaged ? "true" : "false",
               (unsigned long long)s.salvaged_bytes,
               s.target_may_be_modified ? "true" : "false",
              s.uuid_mode == IMAGE_UUID_CUSTOM
                  ? "custom"
                  : (s.uuid_mode == IMAGE_UUID_RANDOM ? "random" : "keep"));
  sbuf_printf(b, "\"ids_patched\":%s,\"reserve_used\":%s,"
                 "\"reserve_bytes\":%llu,\"gpt_relocated\":%s,",
              s.fs_patched ? "true" : "false",
              s.reserve_used ? "true" : "false",
              (unsigned long long)s.reserve_bytes,
              s.gpt_relocated ? "true" : "false");
  sbuf_printf(b, "\"hash_src\":%llu,\"hash_out\":%llu,\"sha256\":",
              (unsigned long long)s.hash_src,
              (unsigned long long)s.hash_out);
  sbuf_json_string(b, s.sha_src);
  sbuf_puts(b, ",\"sha256_ref\":");
  sbuf_json_string(b, s.sha_expected);
  sbuf_printf(b, ",\"sha_checked\":%s,\"notes\":[",
              s.sha_checked ? "true" : "false");
  for(int i = 0; i < s.nnotes; i++) {
    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_json_string(b, s.notes[i]);
  }
  sbuf_puts(b, "],\"analysis\":");
  sbuf_puts(b, s.analysis[0] ? s.analysis : "null");
  sbuf_putc(b, '}');
}

static void
images_json(sbuf_t *b) {
  sbuf_putc(b, '[');
  for(int i = 0; i < g_nimages; i++) {
    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_printf(b, "{\"path\":");
    sbuf_json_string(b, g_images[i].path);
    sbuf_printf(b, ",\"name\":");
    sbuf_json_string(b, g_images[i].name);
    sbuf_printf(b, ",\"size\":%llu,\"kind\":\"%s\","
                   "\"dev\":%llu,\"ino\":%llu,\"mtime_sec\":%lld,"
                   "\"mtime_nsec\":%ld,\"app\":%s}",
                (unsigned long long)g_images[i].size,
                image_kind_name(g_images[i].kind),
                (unsigned long long)g_images[i].dev,
                (unsigned long long)g_images[i].ino,
                (long long)g_images[i].mtime_sec,
                g_images[i].mtime_nsec,
                scan_image_in_app_roots(g_images[i].path) ? "true" : "false");
  }
  sbuf_putc(b, ']');
}

static void
drives_json(sbuf_t *b) {
  sbuf_putc(b, '[');
  for(int i = 0; i < g_ndrives; i++) {
    const drive_info_t *d = &g_drives[i];

    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_printf(b, "{\"name\":");
    sbuf_json_string(b, d->name);
    sbuf_printf(b, ",\"path\":");
    sbuf_json_string(b, d->path);
    sbuf_printf(b,
                ",\"size\":%llu,\"size_known\":%s,\"accessible\":%s,"
                "\"error\":",
                (unsigned long long)d->size, d->size_known ? "true" : "false",
                d->accessible ? "true" : "false");
    sbuf_json_string(b, d->access_error);
    sbuf_printf(b, ",\"protected\":%s,\"reason\":",
                d->protected_ ? "true" : "false");
    sbuf_json_string(b, d->protect_reason);
    sbuf_printf(b, ",\"sector\":%u,\"dev\":%llu,\"fsdev\":%llu,\"ino\":%llu,"
                   "\"recoverable\":%s,\"mounts_known\":%s,"
                   "\"identity_known\":%s,\"geometry_ok\":%s,\"diagnosis\":",
                d->sector,
                (unsigned long long)d->dev_id,
                (unsigned long long)d->fsdev,
                (unsigned long long)d->ino, d->recoverable ? "true" : "false",
                d->mounts_known ? "true" : "false",
                d->identity_known ? "true" : "false",
                d->geometry_ok ? "true" : "false");
    sbuf_json_string(b, drive_diag_name(d->diag));
    sbuf_puts(b, ",\"diagnosis_label\":");
    sbuf_json_string(b, drive_diag_label(d->diag));
    sbuf_puts(b, ",\"diagnosis_detail\":");
    sbuf_json_string(b, d->diag_reason);
    sbuf_puts(b, ",\"write_status\":");
    sbuf_json_string(b, d->write_state == DRIVE_WRITE_READ_ONLY ?
                        "read_only" : "untested");
    sbuf_puts(b, ",\"next_action\":");
    sbuf_json_string(b, d->diag_action);
    sbuf_printf(b, ",\"leftover_regions\":%d,\"leftover_checked\":%s,"
                   "\"leftover_unknown\":%s,\"leftover_desc\":",
                d->leftover_regions, d->leftover_checked ? "true" : "false",
                d->leftover_unknown ? "true" : "false");
    sbuf_json_string(b, d->leftover_desc);
    sbuf_puts(b, ",\"mounts\":[");
    for(int m = 0; m < d->mount_count; m++) {
      if(m) {
        sbuf_putc(b, ',');
      }
      sbuf_json_string(b, d->mounts[m]);
    }
    sbuf_puts(b, "]}");
  }
  sbuf_putc(b, ']');
}

static void
download_json(sbuf_t *b) {
  download_status_t s;
  download_status(&s);
  sbuf_printf(b, "{\"state\":\"%s\",\"busy\":%s,\"torrents\":%s,"
              "\"bytes\":%llu,\"total\":%llu,\"path\":",
              s.state, s.busy ? "true" : "false", s.torrents ? "true" : "false",
              (unsigned long long)s.bytes, (unsigned long long)s.total);
  sbuf_json_string(b, s.path);
  sbuf_puts(b, ",\"sha256\":");
  sbuf_json_string(b, s.sha256);
  sbuf_puts(b, ",\"expected_sha256\":");
  sbuf_json_string(b, s.expected_sha256);
  sbuf_puts(b, ",\"preset\":");
  sbuf_json_string(b, download_preset_id(s.preset));
  sbuf_printf(b, ",\"sha_checked\":%s,\"error\":", s.sha_checked ? "true" : "false");
  sbuf_json_string(b, s.error);
  sbuf_puts(b, ",\"recent\":[");

  for(int i = 0; i < s.nrecent; i++) {
    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_puts(b, "{\"url\":");
    sbuf_json_string(b, s.recent[i].url);
    sbuf_puts(b, ",\"name\":");
    sbuf_json_string(b, s.recent[i].name);
    sbuf_puts(b, ",\"sha256\":");
    sbuf_json_string(b, s.recent[i].sha256);
    sbuf_putc(b, '}');
  }
  sbuf_puts(b, "]}");
}

static void
presets_json(sbuf_t *b) {
  sbuf_putc(b, '[');
  for(int i = DOWNLOAD_PRESET_BLUEFIN; i <= DOWNLOAD_PRESET_BLUEFIN_SERVER; i++) {
    download_preset_info_t info;
    if(!download_preset_lookup(download_preset_id(i), &info)) {
      break;
    }
    if(i != DOWNLOAD_PRESET_BLUEFIN) {
      sbuf_putc(b, ',');
    }
    sbuf_puts(b, "{\"id\":");
    sbuf_json_string(b, info.id);
    sbuf_puts(b, ",\"artifact\":");
    sbuf_json_string(b, info.artifact);
    sbuf_puts(b, ",\"url\":");
    sbuf_json_string(b, info.url);
    sbuf_puts(b, ",\"sha256\":");
    sbuf_json_string(b, info.sha256);
    sbuf_puts(b, ",\"checksum_url\":");
    sbuf_json_string(b, info.checksum_url);
    sbuf_puts(b, ",\"signature_url\":");
    sbuf_json_string(b, info.signature_url);
    sbuf_printf(b, ",\"size\":%llu}", (unsigned long long)info.size);
  }
  sbuf_putc(b, ']');
}

static void
update_json(sbuf_t *b) {
  update_status_t s;
  update_status(&s);
  sbuf_printf(b, "{\"state\":\"%s\",\"busy\":%s,\"can_restart\":%s,\"version\":",
              s.state, s.busy ? "true" : "false",
               platform_is_ps5() && s.restart_ready ? "true" : "false");
  sbuf_json_string(b, s.version);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, s.error);
  sbuf_puts(b, ",\"verified_version\":");
  sbuf_json_string(b, s.verified_version);
  sbuf_puts(b, ",\"verified_sha256\":");
  sbuf_json_string(b, s.verified_sha256);
  sbuf_puts(b, ",\"github_sha256\":");
  sbuf_json_string(b, s.github_sha256);
  sbuf_printf(b, ",\"github_digest_match\":%s,\"restart_ready\":%s,"
                 "\"backup_retained\":%s,\"request_id\":%u",
              s.github_digest_match ? "true" : "false",
              s.restart_ready ? "true" : "false",
              s.backup_retained ? "true" : "false", g_update_request);
  sbuf_putc(b, '}');
}

/* ------------------------------------------------------------------ */
/* read-only image check + drive compare workers                       */
/* ------------------------------------------------------------------ */

static int
stat_same_file(const struct stat *a, const struct stat *b) {
  if(a->st_dev != b->st_dev || a->st_ino != b->st_ino ||
     a->st_size != b->st_size) {
    return 0;
  }
#if defined(__linux__)
  return a->st_mtim.tv_sec == b->st_mtim.tv_sec &&
         a->st_mtim.tv_nsec == b->st_mtim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__)
  return a->st_mtimespec.tv_sec == b->st_mtimespec.tv_sec &&
         a->st_mtimespec.tv_nsec == b->st_mtimespec.tv_nsec;
#else
  return a->st_mtime == b->st_mtime;
#endif
}

static int
read_full_at(int fd, void *buf, size_t len, uint64_t off) {
  unsigned char *p    = buf;
  size_t         done = 0;

  while(done < len) {
    ssize_t n = pread(fd, p + done, len - done, (off_t)(off + done));

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      if(!errno) {
        errno = EIO;
      }
      return -1;
    }
    done += (size_t)n;
  }
  return 0;
}

static void
img_check_fail(const char *fmt, ...) {
  char    msg[256];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  pthread_mutex_lock(&g_img_check.lock);
  g_img_check.state = 4;
  g_img_check.busy  = 0;
  snprintf(g_img_check.error, sizeof(g_img_check.error), "%s", msg);
  pthread_mutex_unlock(&g_img_check.lock);
}

static void *
image_check_task(void *unused) {
  char            path[PATH_MAX];
  char            expected[65];
  unsigned char  *buf = malloc(1024 * 1024);
  struct stat     st;
  sha256_ctx_t    ctx;
  unsigned char   digest[32];
  uint64_t        done = 0;
  int             fd   = -1;

  (void)unused;
  pthread_mutex_lock(&g_img_check.lock);
  snprintf(path, sizeof(path), "%s", g_img_check.path);
  snprintf(expected, sizeof(expected), "%s", g_img_check.expected);
  pthread_mutex_unlock(&g_img_check.lock);

  if(!buf) {
    img_check_fail("out of memory while checking the image");
    return NULL;
  }
  fd = open(path, O_RDONLY | O_CLOEXEC);
  if(fd < 0) {
    img_check_fail("cannot open image %s: %s", path, strerror(errno));
    free(buf);
    return NULL;
  }
  if(fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    img_check_fail("image %s is not a regular file", path);
    close(fd);
    free(buf);
    return NULL;
  }
  pthread_mutex_lock(&g_img_check.lock);
  g_img_check.total = (uint64_t)st.st_size;
  g_img_check.dev   = (uint64_t)st.st_dev;
  g_img_check.ino   = (uint64_t)st.st_ino;
#if defined(__linux__)
  g_img_check.mtime_sec  = (int64_t)st.st_mtim.tv_sec;
  g_img_check.mtime_nsec = (long)st.st_mtim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__)
  g_img_check.mtime_sec  = (int64_t)st.st_mtimespec.tv_sec;
  g_img_check.mtime_nsec = (long)st.st_mtimespec.tv_nsec;
#else
  g_img_check.mtime_sec  = (int64_t)st.st_mtime;
  g_img_check.mtime_nsec = 0;
#endif
  pthread_mutex_unlock(&g_img_check.lock);

  sha256_init(&ctx);
  while(done < (uint64_t)st.st_size) {
    size_t chunk = (uint64_t)st.st_size - done > (1024 * 1024)
                       ? 1024 * 1024
                       : (size_t)((uint64_t)st.st_size - done);

    if(read_full_at(fd, buf, chunk, done) != 0) {
      img_check_fail("read failed at +%llu: %s",
                     (unsigned long long)done, strerror(errno));
      close(fd);
      free(buf);
      return NULL;
    }
    sha256_update(&ctx, buf, chunk);
    done += chunk;
    pthread_mutex_lock(&g_img_check.lock);
    g_img_check.done = done;
    pthread_mutex_unlock(&g_img_check.lock);
  }
  {
    struct stat st2;

    if(fstat(fd, &st2) != 0 || !stat_same_file(&st, &st2)) {
      img_check_fail("source changed during the check; result discarded");
      close(fd);
      free(buf);
      return NULL;
    }
  }
  sha256_final(&ctx, digest);
  close(fd);
  free(buf);

  pthread_mutex_lock(&g_img_check.lock);
  sha256_hex(digest, g_img_check.computed);
  g_img_check.state = expected[0] &&
                              strcasecmp(g_img_check.computed, expected) != 0
                          ? 3
                          : 2;
  g_img_check.busy = 0;
  pthread_mutex_unlock(&g_img_check.lock);
  return NULL;
}

static void
drv_check_fail(const char *fmt, ...) {
  char    msg[256];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(msg, sizeof(msg), fmt, ap);
  va_end(ap);
  pthread_mutex_lock(&g_drv_check.lock);
  g_drv_check.state = 4;
  g_drv_check.busy  = 0;
  snprintf(g_drv_check.error, sizeof(g_drv_check.error), "%s", msg);
  pthread_mutex_unlock(&g_drv_check.lock);
}

static void *
drive_compare_task(void *unused) {
  char           source[PATH_MAX];
  char           device[64];
  unsigned char *sbuf = NULL;
  unsigned char *dbuf = NULL;
  struct stat    st;
  uint64_t       dev_size = 0, total = 0, compared = 0, diff_sectors = 0;
  drv_diff_sector_t local_diffs[DRV_DIFF_MAX];
  uint32_t        local_stored = 0;
  uint64_t       block = 1024 * 1024;
  platform_media_info_t dinfo;
  unsigned       sector    = 512;
  int64_t        first_diff = -1;
  int            sfd = -1, dfd = -1;

  (void)unused;
  pthread_mutex_lock(&g_drv_check.lock);
  snprintf(source, sizeof(source), "%s", g_drv_check.source);
  snprintf(device, sizeof(device), "%s", g_drv_check.device);
  pthread_mutex_unlock(&g_drv_check.lock);

  sfd = open(source, O_RDONLY | O_CLOEXEC);
  if(sfd < 0 || fstat(sfd, &st) != 0 || !S_ISREG(st.st_mode)) {
    drv_check_fail("cannot open source image %s: %s", source,
                   sfd < 0 ? strerror(errno) : "not a regular file");
    goto out;
  }
  total = (uint64_t)st.st_size;
  if(platform_open_media(device, 0, &dfd, &dinfo) != 0 ||
     platform_media_size(device, &dev_size, &sector) != 0) {
    drv_check_fail("cannot open drive %s read-only", device);
    goto out;
  }
  if(dev_size < total) {
    drv_check_fail("drive %s (%llu bytes) is smaller than the image "
                   "(%llu bytes)",
                   device, (unsigned long long)dev_size,
                   (unsigned long long)total);
    goto out;
  }
  if(sector > block) {
    block = sector;
  } else if(sector > 1) {
    block -= block % sector;
    if(!block) {
      block = sector;
    }
  }
  sbuf = malloc((size_t)block);
  dbuf = malloc((size_t)block + sector);
  if(!sbuf || !dbuf) {
    drv_check_fail("out of memory while comparing");
    goto out;
  }
  pthread_mutex_lock(&g_drv_check.lock);
  g_drv_check.diffs_stored  = 0;
  g_drv_check.total         = total;
  g_drv_check.dev_size      = dev_size;
  g_drv_check.sector        = sector;
  g_drv_check.drv_dev       = (uint64_t)dinfo.device;
  g_drv_check.drv_fsdev     = (uint64_t)dinfo.fsdev;
  g_drv_check.drv_ino       = (uint64_t)dinfo.inode;
  g_drv_check.src_dev       = (uint64_t)st.st_dev;
  g_drv_check.src_ino       = (uint64_t)st.st_ino;
#if defined(__linux__)
  g_drv_check.src_mtime_sec  = (int64_t)st.st_mtim.tv_sec;
  g_drv_check.src_mtime_nsec = (long)st.st_mtim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__)
  g_drv_check.src_mtime_sec  = (int64_t)st.st_mtimespec.tv_sec;
  g_drv_check.src_mtime_nsec = (long)st.st_mtimespec.tv_nsec;
#else
  g_drv_check.src_mtime_sec  = (int64_t)st.st_mtime;
  g_drv_check.src_mtime_nsec = 0;
#endif
  pthread_mutex_unlock(&g_drv_check.lock);

  /* Drive reads are rounded up to whole device sectors (raw devices
   * reject short reads); only the actual image bytes are compared.
   * diff_sectors counts device sectors. */
  while(compared < total) {
    size_t slen = total - compared > block ? (size_t)block
                                           : (size_t)(total - compared);
    size_t dlen;

    if(sector > 1) {
      dlen = (slen + sector - 1) & ~((uint64_t)sector - 1);
    } else {
      dlen = slen;
    }
    if(read_full_at(sfd, sbuf, slen, compared) != 0 ||
       read_full_at(dfd, dbuf, dlen, compared) != 0) {
      drv_check_fail("compare read failed at +%llu: %s",
                     (unsigned long long)compared, strerror(errno));
      goto out;
    }
    for(size_t off = 0; off < slen; off += sector) {
      size_t n = slen - off > sector ? sector : slen - off;

      if(memcmp(sbuf + off, dbuf + off, n) != 0) {
        size_t k = 0;

        diff_sectors++;
        while(k < n && sbuf[off + k] == dbuf[off + k]) {
          k++;
        }
        if(first_diff < 0) {
          first_diff = (int64_t)(compared + off + k);
        }
        if(local_stored < DRV_DIFF_MAX) {
          drv_diff_sector_t *ds = &local_diffs[local_stored];
          uint32_t          db  = 0;

          for(size_t j = 0; j < n; j++) {
            if(sbuf[off + j] != dbuf[off + j]) {
              db++;
            }
          }
          memset(ds, 0, sizeof(*ds));
          ds->lba              = (compared + off) / sector;
          ds->offset           = compared + off;
          ds->nbytes           = (uint32_t)n;
          ds->diff_bytes       = db;
          ds->first_in_sector  = (uint32_t)k;
          ds->preview_len      = (uint32_t)((n - k) < 16 ? (n - k) : 16);
          memcpy(ds->img, sbuf + off + k, ds->preview_len);
          memcpy(ds->drv, dbuf + off + k, ds->preview_len);
          local_stored++;
        }
      }
    }
    compared += slen;
    pthread_mutex_lock(&g_drv_check.lock);
    g_drv_check.compared     = compared;
    g_drv_check.diff_sectors = diff_sectors;
    g_drv_check.first_diff   = first_diff;
    if(local_stored > 0) {
      memcpy(g_drv_check.diffs, local_diffs,
             local_stored * sizeof(local_diffs[0]));
      g_drv_check.diffs_stored = local_stored;
    }
    pthread_mutex_unlock(&g_drv_check.lock);
  }

  {
    struct stat               st2;
    platform_media_info_t     now;
    int                       fd2 = -1;
    int                       changed = 0;

    if(fstat(sfd, &st2) != 0 || !stat_same_file(&st, &st2)) {
      changed = 1;
    }
    if(platform_open_media(device, 0, &fd2, &now) != 0) {
      changed = 1;
    } else {
      if(!platform_media_identity_equal(&now, &dinfo) ||
         now.size != dev_size || now.sector != sector) {
        changed = 1;
      }
      close(fd2);
    }
    if(changed) {
      drv_check_fail("source or drive changed during the comparison; "
                     "result discarded");
      goto out;
    }
  }

  pthread_mutex_lock(&g_drv_check.lock);
  g_drv_check.state = diff_sectors ? 3 : 2;
  g_drv_check.busy  = 0;
  pthread_mutex_unlock(&g_drv_check.lock);

out:
  if(sfd >= 0) {
    close(sfd);
  }
  if(dfd >= 0) {
    close(dfd);
  }
  free(sbuf);
  free(dbuf);
  return NULL;
}

static void
preset_check_json(sbuf_t *b) {
  download_preset_check_t s;

  download_preset_check_status(&s);
  sbuf_printf(b, "{\"state\":%d,\"busy\":%s,\"preset\":", s.state,
              s.busy ? "true" : "false");
  sbuf_json_string(b, s.preset);
  sbuf_puts(b, ",\"pin_sha256\":");
  sbuf_json_string(b, s.pin_sha256);
  sbuf_puts(b, ",\"upstream_sha256\":");
  sbuf_json_string(b, s.upstream_sha256);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, s.error);
  sbuf_putc(b, '}');
}

static void
image_check_json(sbuf_t *b) {
  char path[PATH_MAX], expected[65], computed[65], error[256], source_of[16];
  int  busy, state;
  uint64_t done, total, dev, ino;
  int64_t mtime_sec;
  long     mtime_nsec;

  pthread_mutex_lock(&g_img_check.lock);
  busy = g_img_check.busy;
  state = g_img_check.state;
  done = g_img_check.done;
  total = g_img_check.total;
  dev = g_img_check.dev;
  ino = g_img_check.ino;
  mtime_sec = g_img_check.mtime_sec;
  mtime_nsec = g_img_check.mtime_nsec;
  snprintf(path, sizeof(path), "%s", g_img_check.path);
  snprintf(expected, sizeof(expected), "%s", g_img_check.expected);
  snprintf(source_of, sizeof(source_of), "%s", g_img_check.sha_source);
  snprintf(computed, sizeof(computed), "%s", g_img_check.computed);
  snprintf(error, sizeof(error), "%s", g_img_check.error);
  pthread_mutex_unlock(&g_img_check.lock);

  sbuf_printf(b, "{\"state\":%d,\"busy\":%s,\"done\":%llu,\"total\":%llu,"
                 "\"dev\":%llu,\"ino\":%llu,\"mtime_sec\":%lld,"
                 "\"mtime_nsec\":%ld,\"path\":",
              state, busy ? "true" : "false", (unsigned long long)done,
              (unsigned long long)total, (unsigned long long)dev,
              (unsigned long long)ino, (long long)mtime_sec, mtime_nsec);
  sbuf_json_string(b, path);
  sbuf_puts(b, ",\"expected\":");
  sbuf_json_string(b, expected);
  sbuf_puts(b, ",\"sha_source\":");
  sbuf_json_string(b, source_of);
  sbuf_puts(b, ",\"computed\":");
  sbuf_json_string(b, computed);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, error);
  sbuf_putc(b, '}');
}

static void
drive_check_json(sbuf_t *b) {
  char source[PATH_MAX], device[64], error[256];
  int  busy, state;
  uint64_t compared, total, diff_sectors, src_dev, src_ino, dev_size;
  uint64_t drv_dev, drv_fsdev, drv_ino;
  int64_t first_diff, src_mtime_sec;
  long     src_mtime_nsec;
  unsigned sector;
  drv_diff_sector_t diffs_snap[DRV_DIFF_MAX];
  uint32_t diffs_count = 0;

  pthread_mutex_lock(&g_drv_check.lock);
  busy = g_drv_check.busy;
  state = g_drv_check.state;
  compared = g_drv_check.compared;
  total = g_drv_check.total;
  diff_sectors = g_drv_check.diff_sectors;
  first_diff = g_drv_check.first_diff;
  src_dev = g_drv_check.src_dev;
  src_ino = g_drv_check.src_ino;
  src_mtime_sec = g_drv_check.src_mtime_sec;
  src_mtime_nsec = g_drv_check.src_mtime_nsec;
  dev_size = g_drv_check.dev_size;
  sector = g_drv_check.sector;
  drv_dev = g_drv_check.drv_dev;
  drv_fsdev = g_drv_check.drv_fsdev;
  drv_ino = g_drv_check.drv_ino;
  snprintf(source, sizeof(source), "%s", g_drv_check.source);
  snprintf(device, sizeof(device), "%s", g_drv_check.device);
  snprintf(error, sizeof(error), "%s", g_drv_check.error);
  {
    uint32_t want = g_drv_check.diffs_stored;

    if(want > DRV_DIFF_MAX) {
      want = DRV_DIFF_MAX;
    }
    diffs_count = want;
    if(want > 0) {
      memcpy(diffs_snap, g_drv_check.diffs,
             want * sizeof(diffs_snap[0]));
    }
  }
  pthread_mutex_unlock(&g_drv_check.lock);

  sbuf_printf(b, "{\"state\":%d,\"busy\":%s,\"compared\":%llu,\"total\":%llu,"
                 "\"diff_sectors\":%llu,\"first_diff\":%lld,"
                 "\"src_dev\":%llu,\"src_ino\":%llu,\"src_mtime_sec\":%lld,"
                 "\"src_mtime_nsec\":%ld,\"dev_size\":%llu,\"sector\":%u,"
                 "\"drv_dev\":%llu,\"drv_fsdev\":%llu,\"drv_ino\":%llu,"
                 "\"source\":",
              state, busy ? "true" : "false",
              (unsigned long long)compared, (unsigned long long)total,
              (unsigned long long)diff_sectors, (long long)first_diff,
              (unsigned long long)src_dev, (unsigned long long)src_ino,
              (long long)src_mtime_sec, src_mtime_nsec,
              (unsigned long long)dev_size, sector,
              (unsigned long long)drv_dev, (unsigned long long)drv_fsdev,
              (unsigned long long)drv_ino);
  sbuf_json_string(b, source);
  sbuf_puts(b, ",\"device\":");
  sbuf_json_string(b, device);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, error);
  sbuf_printf(b, ",\"diff_sectors_stored\":%u,\"diffs\":[",
              diffs_count);
  for(uint32_t i = 0; i < diffs_count; i++) {
    const drv_diff_sector_t *ds = &diffs_snap[i];
    char                     imghex[33], drvhex[33];
    static const char        hexd[] = "0123456789abcdef";

    for(uint32_t j = 0; j < 16; j++) {
      unsigned char ib = j < ds->preview_len ? ds->img[j] : 0;
      unsigned char db = j < ds->preview_len ? ds->drv[j] : 0;

      imghex[j * 2] = hexd[ib >> 4];
      imghex[j * 2 + 1] = hexd[ib & 15];
      drvhex[j * 2] = hexd[db >> 4];
      drvhex[j * 2 + 1] = hexd[db & 15];
    }
    imghex[32] = '\0';
    drvhex[32] = '\0';
    sbuf_printf(b, "%s{\"lba\":%llu,\"offset\":%llu,\"nbytes\":%u,"
                   "\"diff_bytes\":%u,\"first\":%u,"
                   "\"preview_len\":%u,\"img\":\"%s\",\"drv\":\"%s\"}",
                i ? "," : "",
                (unsigned long long)ds->lba,
                (unsigned long long)ds->offset, ds->nbytes,
                ds->diff_bytes, ds->first_in_sector, ds->preview_len,
                imghex, drvhex);
  }
  sbuf_puts(b, "]}");
}

static void
status_json(sbuf_t *b, int view_only) {
  refresh_scans(0);

  sbuf_printf(b, "{\"version\":\"%s\",\"build_id\":\"%s\","
                 "\"platform\":\"%s\",\"port\":%d,"
                 "\"view_only\":%s,",
              ETCHER_VERSION, ETCHER_BUILD_ID, platform_name(), g_port,
              view_only ? "true" : "false");
  sbuf_puts(b, "\"host\":{\"ip\":");
  sbuf_json_string(b, g_ip);
  sbuf_printf(b, ",\"fw\":\"0x%08x\",\"uptime\":%llu,\"root\":",
              platform_fw_version(),
              (unsigned long long)((now_ms() - g_started) / 1000));
  sbuf_json_string(b, g_rootmsg);
  sbuf_putc(b, '}');

  sbuf_puts(b, ",\"job\":");
  job_json(b);
  sbuf_puts(b, ",\"download\":");
  download_json(b);
  sbuf_puts(b, ",\"presets\":");
  presets_json(b);
  sbuf_puts(b, ",\"update\":");
  update_json(b);
  sbuf_puts(b, ",\"image_check\":");
  image_check_json(b);
  sbuf_puts(b, ",\"drive_check\":");
  drive_check_json(b);
  sbuf_puts(b, ",\"preset_check\":");
  preset_check_json(b);
  pthread_mutex_lock(&g_scan_lock);
  sbuf_putc(b, ',');
  scan_state_json(b);
  sbuf_puts(b, ",\"images\":");
  images_json(b);
  sbuf_puts(b, ",\"drives\":");
  drives_json(b);
  pthread_mutex_unlock(&g_scan_lock);
  sbuf_puts(b, ",\"log\":");
  log_json(b);
  sbuf_printf(b, ",\"stale\":%s,\"can_system_restart\":%s}",
              payload_stale() ? "true" : "false",
              platform_is_ps5() ? "true" : "false");
}

static void
diag_json(sbuf_t *b) {
  char process[160];
  char wp_state[128];

  refresh_scans(!g_async_scan);
  /* Surface the platform network state honestly (initialising it
   * here is idempotent and harmless) plus this process's disk-open
   * credentials and the CAM write-protect detection setting, so a
   * field report can distinguish "console refused write access"
   * from "media reports itself write-protected" from "mount state
   * was stale" instead of guessing. */
  (void)download_platform_net_init();
  platform_process_info(process, sizeof(process));
  platform_wp_detection_state(wp_state, sizeof(wp_state));

  sbuf_printf(b, "{\"version\":\"%s\",\"build_id\":\"%s\","
                 "\"platform\":\"%s\",\"ip\":",
              ETCHER_VERSION, ETCHER_BUILD_ID, platform_name());
  sbuf_json_string(b, g_ip);
  sbuf_printf(b, ",\"port\":%d,\"fw\":\"0x%08x\",\"root\":", g_port,
              platform_fw_version());
  sbuf_json_string(b, g_rootmsg);
  sbuf_puts(b, ",\"process\":");
  sbuf_json_string(b, process);
  sbuf_puts(b, ",\"network\":");
  sbuf_json_string(b, download_net_init_state());
  sbuf_puts(b, ",\"wp_detection\":");
  sbuf_json_string(b, wp_state);
  pthread_mutex_lock(&g_scan_lock);
  sbuf_putc(b, ',');
  scan_state_json(b);
  sbuf_printf(b, ",\"mounts_known\":%s,\"mount_count\":%d,\"mounts\":[",
              g_nmounts >= 0 && !drive_scan_stalled() ? "true" : "false",
              g_nmounts);
  for(int i = 0; i < g_mounts_sampled; i++) {
    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_printf(b, "{\"source\":");
    sbuf_json_string(b, g_mounts[i].source);
    sbuf_printf(b, ",\"mountpoint\":");
    sbuf_json_string(b, g_mounts[i].mountpoint);
    sbuf_printf(b, ",\"fstype\":");
    sbuf_json_string(b, g_mounts[i].fstype);
    sbuf_putc(b, '}');
  }
  sbuf_puts(b, "],\"disks\":");
  drives_json(b);
  sbuf_puts(b, ",\"images\":");
  images_json(b);
  pthread_mutex_unlock(&g_scan_lock);
  sbuf_puts(b, ",\"log\":");
  log_json(b);
  sbuf_putc(b, '}');
}

/* ------------------------------------------------------------------ */
/* handlers                                                            */
/* ------------------------------------------------------------------ */

/* Is "key" present as an object member at all? Mirrors json_find() in
 * util.c (flat payloads only). Needed to tell "sha256 omitted" apart from
 * "sha256 supplied but malformed" -- json_get_str() alone conflates the
 * two (-1 for both), and silently treating a malformed supplied checksum
 * as omitted would write an image the user meant to verify. */
static int
json_key_present(const char *json, const char *key) {
  char        pat[64];
  const char *p;

  if(!json) {
    return 0;
  }
  snprintf(pat, sizeof(pat), "\"%s\"", key);
  p = json;
  while((p = strstr(p, pat)) != NULL) {
    const char *q = p + strlen(pat);

    while(*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') {
      q++;
    }
    if(*q == ':') {
      return 1;
    }
    p++;
  }
  return 0;
}

/* A supplied reference checksum is well-formed only as exactly 64 hex
 * characters (SHA-256). Empty string means "not supplied" (the web UI
 * always sends the field, empty when unused). */
static int
sha256_is_hex64(const char *sha) {
  if(strlen(sha) != 64) {
    return 0;
  }
  for(size_t k = 0; k < 64; k++) {
    char c = sha[k];
    if(!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F'))) {
      return 0;
    }
  }
  return 1;
}

static void
flash_result(http_req_t *req, int rc, const char *err) {
  if(rc == 0) {
    http_reply(req, 202, "application/json", "{\"ok\":true}", 11);
    return;
  }

  sbuf_t b;
  sbuf_init(&b);
  sbuf_puts(&b, "{\"error\":");
  sbuf_json_string(&b, err);
  sbuf_putc(&b, '}');
  http_reply(req, rc == -2 ? 409 : 400, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static int
updating(http_req_t *req) {
  update_status_t s;
  update_status(&s);
  if(s.busy) {
    flash_result(req, -2, "Wait for the payload update to finish");
  }
  return s.busy;
}

typedef struct {
  const char *name;
  char       *string;
  size_t      capacity;
  int        *boolean;
  int64_t    *integer;
  int         seen;
} drive_field_t;

#define DRIVE_TEXT(name, buf) {name, buf, sizeof(buf), NULL, NULL, 0}
#define DRIVE_BOOL(name, var) {name, NULL, 0, &var, NULL, 0}
#define DRIVE_INT(name, var) {name, NULL, 0, NULL, &var, 0}

/* Drive requests are flat objects of strings and JSON booleans. Reject
 * duplicates, unknown keys, malformed strings and trailing input. Paths
 * arrive as literal UTF-8; accept only simple escapes that preserve them. */
static int
drive_string(const char **cursor, char *out, size_t cap) {
  const char *p = *cursor;
  size_t n = 0;
  if(*p++ != '"') {
    return -1;
  }
  while(*p != '"') {
    unsigned char c = (unsigned char)*p++;
    if(c < 32 || n + 1 >= cap) {
      return -1;
    }
    if(c == '\\') {
      c = (unsigned char)*p++;
      if(c != '"' && c != '\\' && c != '/') {
        return -1;
      }
    }
    out[n++] = (char)c;
  }
  out[n] = '\0';
  *cursor = p + 1;
  return 0;
}

static const char *
json_space(const char *p) {
  return p + strspn(p, " \r\n\t");
}

static int
drive_object(const http_req_t *req, drive_field_t *fields, size_t count) {
  if(!req->body || strlen(req->body) != req->body_len) {
    return -1;
  }
  const char *p = json_space(req->body);
  if(*p++ != '{') {
    return -1;
  }
  do {
    char name[32];
    drive_field_t *field = NULL;
    p = json_space(p);
    if(drive_string(&p, name, sizeof(name)) != 0) {
      return -1;
    }
    for(size_t i = 0; i < count; i++) {
      if(!strcmp(name, fields[i].name)) {
        field = &fields[i];
        break;
      }
    }
    p = json_space(p);
    if(!field || field->seen || *p++ != ':') {
      return -1;
    }
    field->seen = 1;
    p = json_space(p);
    if(field->string) {
      if(drive_string(&p, field->string, field->capacity) != 0) {
        return -1;
      }
    } else if(field->integer) {
      char     *end = NULL;
      long long v;

      if(!(*p == '-' || (*p >= '0' && *p <= '9'))) {
        return -1;
      }
      v = strtoll(p, &end, 10);
      if(end == p) {
        return -1;
      }
      *field->integer = (int64_t)v;
      p               = end;
    } else if(!strncmp(p, "true", 4)) {
      *field->boolean = 1;
      p += 4;
    } else if(!strncmp(p, "false", 5)) {
      *field->boolean = 0;
      p += 5;
    } else {
      return -1;
    }
    p = json_space(p);
    if(*p == '}') {
      return *json_space(p + 1) == '\0' ? 0 : -1;
    }
  } while(*p++ == ',');
  return -1;
}

/* The one expected-digest resolver shared by flash preview and the
 * standalone image check, so both agree by construction.
 * Precedence: manual digest > sidecar file next to the image >
 * checksum recorded when this file was downloaded (the explicit
 * upstream-approved path) > compiled-in preset pin.  A sidecar
 * disagreeing with the download record or the pin fails closed
 * (-2); conflicting sidecar rows fail closed (-1).  A download
 * record disagreeing with the pin is the documented upstream-
 * rotation case and wins with origin "download" — visible in the
 * preview/check provenance instead of silently using the stale pin. */
static int
resolve_expected_sha(const char *source, const char *supplied, char out[65],
                     char origin[16]) {
  char side[65] = "", pin[65] = "", rec[65] = "", sup[65] = "";
  int  src;

  /* `out` may alias `supplied` (both callers pass the same buffer):
   * copy the supplied digest before clearing out. */
  if(supplied) {
    snprintf(sup, sizeof(sup), "%s", supplied);
  }
  out[0] = '\0';
  snprintf(origin, 16, "none");
  if(sup[0]) {
    snprintf(out, 65, "%s", sup);
    snprintf(origin, 16, "manual");
    return 0;
  }
  src = download_sidecar_reference(source, side);
  if(src < 0) {
    return -1;
  }
  download_preset_reference(source, pin);
  {
    int rrc = download_recent_reference(source, rec);

    if(rrc < 0) {
      return -1;
    }
  }
  if(src > 0 && rec[0] && strcasecmp(side, rec) != 0) {
    return -2;
  }
  if(src > 0 && pin[0] && strcasecmp(side, pin) != 0) {
    return -2;
  }
  if(src > 0) {
    snprintf(out, 65, "%s", side);
    snprintf(origin, 16, "sidecar");
  } else if(rec[0]) {
    snprintf(out, 65, "%s", rec);
    snprintf(origin, 16, "download");
  } else if(pin[0]) {
    snprintf(out, 65, "%s", pin);
    snprintf(origin, 16, "pin");
  }
  return 0;
}

typedef struct {
  char source[PATH_MAX], device[64], guid[64], sha[65],
    sha_origin[16];
  int  mode, verify, dry, fill, reserve, overwrite, uuid_mode, pc_recovery,
    sanitize;
  uint64_t reserve_mb;
  int64_t reserve_mb_i64;
  int64_t grub_default_i64;
  int64_t grub_timeout_i64;
  int remove_fat;
  char grub_params[256];
  int grub_default;
  int grub_timeout;
  char grub_entry_params[512];
} drive_options_t;

static const char *
parse_flash(const http_req_t *req, drive_options_t *o) {
  char mode[16] = "auto", uuid[16] = "keep";
  drive_field_t fields[] = {
    DRIVE_TEXT("source", o->source), DRIVE_TEXT("device", o->device),
    DRIVE_TEXT("guid", o->guid), DRIVE_TEXT("sha256", o->sha),
    DRIVE_TEXT("mode", mode), DRIVE_TEXT("uuid", uuid),
    DRIVE_BOOL("verify", o->verify), DRIVE_BOOL("dry", o->dry),
    DRIVE_BOOL("fill", o->fill), DRIVE_BOOL("reserve", o->reserve),
    DRIVE_BOOL("overwrite", o->overwrite), DRIVE_BOOL("pc_recovery", o->pc_recovery),
    DRIVE_BOOL("sanitize", o->sanitize),
    DRIVE_BOOL("remove_fat", o->remove_fat),
    DRIVE_TEXT("grub_params", o->grub_params),
    DRIVE_TEXT("grub_entry_params", o->grub_entry_params),
    DRIVE_INT("reserve_mb", o->reserve_mb_i64),
    DRIVE_INT("grub_default", o->grub_default_i64),
    DRIVE_INT("grub_timeout", o->grub_timeout_i64)
  };
  o->verify = 1;
  o->grub_default_i64 = -1;
  o->grub_timeout_i64 = -1;
  if(drive_object(req, fields, sizeof(fields) / sizeof(fields[0])) != 0 ||
     !o->source[0] || !o->device[0]) {
    return "Invalid flash options: source and device are required; use JSON booleans";
  }
  if(o->sha[0] && !sha256_is_hex64(o->sha)) {
    return "sha256 must be 64 hex characters";
  }
  {
    unsigned char *gp;

    if(o->reserve_mb_i64 < 0 || o->reserve_mb_i64 > 8388608) {
      return "reserve_mb out of range (0 = all leftover)";
    }
    o->reserve_mb = (uint64_t)o->reserve_mb_i64;
    if(o->grub_default_i64 < -1 || o->grub_default_i64 > 64) {
      return "grub_default out of range (-1..64)";
    }
    o->grub_default = (int)o->grub_default_i64;
    if(o->grub_timeout_i64 < -1 || o->grub_timeout_i64 > 3600) {
      return "grub_timeout out of range (-1..3600)";
    }
    o->grub_timeout = (int)o->grub_timeout_i64;
    /* grub_params land inside grub.cfg linux lines: printable only,
     * no shell/grub metachars that could smuggle extra lines. */
    for(gp = (unsigned char *)o->grub_params; *gp; gp++) {
      if(*gp < 0x20 || *gp == 0x7f || *gp == '`' || *gp == '\\' ||
         *gp == '$') {
        return "grub_params contains forbidden characters";
      }
    }
    for(gp = (unsigned char *)o->grub_entry_params; *gp; gp++) {
      if(*gp < 0x20 || *gp == 0x7f || *gp == '`' || *gp == '\\' ||
         *gp == '$') {
        return "grub_entry_params contains forbidden characters";
      }
    }
  }
  {
    int rrc = resolve_expected_sha(o->source, o->sha, o->sha, o->sha_origin);

    if(rrc == -1) {
      return "Conflicting SHA-256 rows in checksum files next to the "
             "image; refusing to flash unverified";
    }
    if(rrc == -2) {
      return "Checksum file next to the image disagrees with the "
             "recorded/pinned SHA-256; refusing to flash";
    }
  }
  const char *ext = strrchr(o->source, '.');
  int pup = ext && !strcasecmp(ext, ".pup");
  if(!strcmp(mode, "auto")) {
    o->mode = pup ? FJ_MODE_PUP : FJ_MODE_IMAGE;
  } else if(!strcmp(mode, "image")) {
    o->mode = FJ_MODE_IMAGE;
  } else if(!strcmp(mode, "pup")) {
    o->mode = FJ_MODE_PUP;
  } else {
    return "mode must be auto, image or pup";
  }
  if(!strcmp(uuid, "keep")) {
    o->uuid_mode = IMAGE_UUID_KEEP;
  } else if(!strcmp(uuid, "random")) {
    o->uuid_mode = IMAGE_UUID_RANDOM;
  } else if(!strcmp(uuid, "custom")) {
    o->uuid_mode = IMAGE_UUID_CUSTOM;
  } else {
    return "uuid must be keep, random or custom";
  }
  if(o->pc_recovery) {
    if(o->mode != FJ_MODE_IMAGE || pup) {
      return "PC recovery requires a raw PC boot image, not a PS5 PUP";
    }
    if(!o->sha[0]) {
      download_status_t saved;
      download_status(&saved);
      if(saved.sha_checked && !strcmp(o->source, saved.path)) {
        snprintf(o->sha, sizeof(o->sha), "%s", saved.sha256);
        snprintf(o->sha_origin, sizeof(o->sha_origin), "download");
      }
    }
    if(!o->sha[0]) {
      return "Enter the image publisher's SHA-256 to use Clean Linux recovery USB";
    }
    o->verify = 1;
    o->fill = 0;
    o->reserve = 0;
    o->overwrite = 1;
    o->uuid_mode = IMAGE_UUID_KEEP;
  }
  if(o->sanitize) {
    /* Whole-drive random overwrite + mandatory read-back, forced
     * server-side even if the request asked for verify off: the
     * point of sanitize mode is that no pre-existing bytes survive
     * anywhere on the stick, verified sector-for-sector. */
    o->verify    = 1;
    o->overwrite = 1;
  }
  return NULL;
}

#define APPROVAL_SECONDS 30

/* The listener dispatches requests serially. A new preview replaces any
 * previous approval; only a fresh, matching token can be consumed. */
static struct {
  char token[65];
  time_t expires;
  int target_fd;
  unsigned char inventory[32];
  flash_binding_t binding;
} g_approval = { .target_fd = -1 };

static void
approval_discard(void) {
  g_approval.token[0] = '\0';
  if(g_approval.target_fd >= 0) {
    close(g_approval.target_fd);
    g_approval.target_fd = -1;
  }
}

static int
approval_expired(void) {
  struct timespec now;
  return clock_gettime(CLOCK_MONOTONIC, &now) != 0 ||
         now.tv_sec >= g_approval.expires;
}

static int
same_approval_target(const platform_media_info_t *info,
                     const flash_binding_t *binding) {
  return platform_media_identity_equal(info, &binding->target) &&
         info->size == binding->target.size &&
         info->sector == binding->target.sector;
}

static int
compare_disk_names(const void *a, const void *b) {
  return strcmp(a, b);
}

static int
approval_inventory(unsigned char digest[32]) {
  char names[ETCHER_MAX_DRIVES + 1][16];
  int nd = platform_list_disks(names, ETCHER_MAX_DRIVES + 1);
  if(nd <= 0 || nd > ETCHER_MAX_DRIVES) {
    return -1;
  }
  int nm;
  mount_info_t *mounts = platform_read_mounts(&nm, NULL, 0);
  if(!mounts) {
    return -1;
  }
  sha256_ctx_t hash;
  sha256_init(&hash);
  sha256_update(&hash, &nd, sizeof(nd));
  qsort(names, (size_t)nd, sizeof(names[0]), compare_disk_names);
  for(int i = 0; i < nd; i++) {
    char path[64];
    struct stat st;
    /* A topology check must not issue media I/O to other drives.
     * The selected drive is pinned and checked separately. */
    int rc = platform_disk_path(names[i], path, sizeof(path)) == 0
               ? lstat(path, &st) : -1;
    sha256_update(&hash, names[i], strlen(names[i]) + 1);
    sha256_update(&hash, &rc, sizeof(rc));
    if(rc == 0) {
      sha256_update(&hash, &st.st_rdev, sizeof(st.st_rdev));
      sha256_update(&hash, &st.st_dev, sizeof(st.st_dev));
      sha256_update(&hash, &st.st_ino, sizeof(st.st_ino));
      sha256_update(&hash, &st.st_mode, sizeof(st.st_mode));
    }
  }
  for(int i = 0; i < nm; i++) {
    char disk[16];
    const mount_info_t *m = &mounts[i];
    if(extract_disk(m->source, disk, sizeof(disk)) != 0 &&
       !platform_usb_mountpoint(m->mountpoint)) {
      continue;
    }
    sha256_update(&hash, m->source, strlen(m->source) + 1);
    sha256_update(&hash, m->mountpoint, strlen(m->mountpoint) + 1);
    sha256_update(&hash, m->fstype, strlen(m->fstype) + 1);
  }
  free(mounts);
  sha256_final(&hash, digest);
  return 0;
}

static int
capture_drive(const drive_options_t *o, flash_binding_t *binding,
              char *err, size_t errlen) {
  int rc = flash_preview_capture(o->mode, o->source, o->device,
                                 o->verify, o->dry, o->fill, o->reserve,
                                 o->overwrite, o->uuid_mode, o->guid, o->sha,
                                 o->reserve_mb, o->remove_fat,
                                 o->grub_params, o->grub_default,
                                 o->grub_timeout, o->grub_entry_params,
                                 binding, err, errlen);
  if(rc == 0) {
    binding->pc_recovery = o->pc_recovery;
    binding->sanitize    = o->sanitize;
  }
  return rc;
}

static void
h_drive_preview(http_req_t *req, int operation, int inspect) {
  drive_options_t o = {0};
  flash_binding_t binding;
  char err[256], confirm[64];
  if(updating(req)) {
    return;
  }
  {
    int chk_busy;

    pthread_mutex_lock(&g_img_check.lock);
    chk_busy = g_img_check.busy;
    pthread_mutex_unlock(&g_img_check.lock);
    pthread_mutex_lock(&g_drv_check.lock);
    chk_busy = chk_busy || g_drv_check.busy;
    pthread_mutex_unlock(&g_drv_check.lock);
    if(chk_busy) {
      flash_result(req, -2,
                   "Wait for the image check / drive comparison to finish");
      return;
    }
  }
  if(g_async_scan) {
    pthread_mutex_lock(&g_scan_lock);
    int stalled = drive_scan_stalled();
    int ready = g_drives_at != 0;
    pthread_mutex_unlock(&g_scan_lock);
    if(stalled || !ready) {
      flash_result(req, -2, stalled ?
        "The console's USB scan is not responding. Reconnect the drive and wait for the scan." :
        "Waiting for the initial USB scan.");
      return;
    }
  }
  if(operation != FJ_MODE_IMAGE) {
    drive_field_t fields[] = { DRIVE_TEXT("device", o.device) };
    if(drive_object(req, fields, 1) != 0 || !o.device[0]) {
      flash_result(req, -1, "Expected only a device string");
      return;
    }
    o.mode = operation;
    o.dry = inspect;
    o.verify = 1;
    o.overwrite = !inspect;
    o.uuid_mode = IMAGE_UUID_KEEP;
  } else {
    const char *problem = parse_flash(req, &o);
    if(problem) {
      flash_result(req, -1, problem);
      return;
    }
  }

  if(capture_drive(&o, &binding, err, sizeof(err)) != 0) {
    flash_result(req, -1, err);
    return;
  }
  if(!o.dry) {
    platform_media_probe_t probe;
    if(platform_probe_media(binding.device, &probe) != 0 ||
       !same_approval_target(&probe.info, &binding)) {
      flash_result(req, -1, "Could not recheck the drive. Rescan and try again.");
      return;
    }
    if(probe.write_state == PLATFORM_WRITE_READ_ONLY) {
      flash_result(req, -1, "The drive reports write protection. Erase and flash are unavailable.");
      return;
    }
  }
  snprintf(confirm, sizeof(confirm), "%s %s", flash_confirm_verb(binding.mode),
           binding.disk);
  if(inspect) {
    int rc = flash_start_bound(&g_job, &binding, confirm, err, sizeof(err));
    flash_result(req, rc, err);
    return;
  }

  approval_discard();
  unsigned char raw[32];
  struct timespec now;
  platform_media_info_t held;
  /* Keep the original node open through approval, so a stale devfs node
   * or recycled inode cannot be accepted on the basis of its number. */
  if(platform_open_media(binding.device, 0, &g_approval.target_fd, &held) != 0 ||
     !same_approval_target(&held, &binding) ||
     approval_inventory(g_approval.inventory) != 0 ||
     csprng_fill(raw, sizeof(raw)) != 0 ||
     clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
    approval_discard();
    flash_result(req, -1, "Could not verify the drive inventory for approval");
    return;
  }
  g_approval.binding = binding;
  g_approval.expires = now.tv_sec + APPROVAL_SECONDS;
  for(size_t i = 0; i < sizeof(raw); i++) {
    snprintf(g_approval.token + 2 * i, 3, "%02x", raw[i]);
  }

  sbuf_t b;
  char   guid_txt[40] = "";

  if(binding.uuid_mode == IMAGE_UUID_CUSTOM) {
    image_guid_text(binding.custom_guid, guid_txt, sizeof(guid_txt));
  }
  sbuf_init(&b);
  sbuf_puts(&b, "{\"token\":");
  sbuf_json_string(&b, g_approval.token);
  sbuf_puts(&b, ",\"confirm\":");
  sbuf_json_string(&b, confirm);
  sbuf_puts(&b, ",\"device\":");
  sbuf_json_string(&b, binding.device);
  sbuf_printf(&b, ",\"size\":%llu,\"sector\":%u,\"source_size\":%llu,"
                  "\"verify\":%s,\"dry_run\":%s,\"fill\":%s,\"reserve\":%s,"
                  "\"overwrite_all\":%s,\"sanitize\":%s,\"pc_recovery\":%s,"
                  "\"uuid_mode\":\"%s\",\"guid\":",
              (unsigned long long)binding.target.size, binding.target.sector,
              (unsigned long long)binding.source_id.size,
              binding.verify ? "true" : "false",
              binding.dry_run ? "true" : "false",
              binding.fill_random ? "true" : "false",
              binding.reserve_hidden ? "true" : "false",
              binding.overwrite_all ? "true" : "false",
              binding.sanitize ? "true" : "false",
              binding.pc_recovery ? "true" : "false",
              binding.uuid_mode == IMAGE_UUID_CUSTOM
                  ? "custom"
                  : (binding.uuid_mode == IMAGE_UUID_RANDOM ? "random"
                                                             : "keep"));
  sbuf_json_string(&b, guid_txt);
  sbuf_puts(&b, ",\"sha256\":");
  sbuf_json_string(&b, binding.expected_sha);
  sbuf_puts(&b, ",\"sha_source\":");
  sbuf_json_string(&b, o.sha_origin[0] ? o.sha_origin : "none");
  sbuf_printf(&b, ",\"reserve_mb\":%llu,\"remove_fat\":%s,\"grub_params\":",
              (unsigned long long)binding.reserve_mb,
              binding.remove_fat ? "true" : "false");
  sbuf_json_string(&b, binding.grub_params);
  sbuf_printf(&b, ",\"grub_default\":%d,\"grub_timeout\":%d,"
                  "\"grub_entry_params\":",
              binding.grub_default, binding.grub_timeout);
  sbuf_json_string(&b, binding.grub_entry_params);
  sbuf_printf(&b, ",\"expires_in\":%d}", APPROVAL_SECONDS);
  http_reply(req, 200, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static void
h_drive_submit(http_req_t *req, int operation) {
  char token[65] = "", confirm[64] = "", err[256];
  drive_field_t fields[] = {
    DRIVE_TEXT("token", token), DRIVE_TEXT("confirm", confirm)
  };
  if(drive_object(req, fields, 2) != 0 || !sha256_is_hex64(token) || !confirm[0]) {
    flash_result(req, -1, "Expected a preview token and typed confirmation");
    return;
  }
  if(!g_approval.token[0] || !key_equal(token, g_approval.token)) {
    flash_result(req, -1, "Approval is missing or already used. Preview the drive again.");
    return;
  }
  flash_binding_t *binding = &g_approval.binding;
  int matches = operation == binding->mode ||
                (operation == FJ_MODE_IMAGE && binding->mode == FJ_MODE_PUP);
  if(approval_expired() || !matches) {
    approval_discard();
    flash_result(req, -1, "Approval expired or was for a different operation. Preview the drive again.");
    return;
  }
  if(updating(req)) {
    approval_discard();
    return;
  }
  unsigned char inventory[32];
  platform_media_info_t held;
  if(platform_media_info_fd(g_approval.target_fd, &held) != 0 ||
     !same_approval_target(&held, binding) ||
     approval_inventory(inventory) != 0 ||
     memcmp(inventory, g_approval.inventory, sizeof(inventory)) != 0) {
    approval_discard();
    flash_result(req, -1, "Drive inventory changed. Preview the drive again.");
    return;
  }
  {
    /* A comparison started after this preview must not overlap the
     * approved write: recheck at actual enqueue, not just preview. */
    int chk_busy;

    pthread_mutex_lock(&g_img_check.lock);
    chk_busy = g_img_check.busy;
    pthread_mutex_unlock(&g_img_check.lock);
    pthread_mutex_lock(&g_drv_check.lock);
    chk_busy = chk_busy || g_drv_check.busy;
    pthread_mutex_unlock(&g_drv_check.lock);
    if(chk_busy) {
      approval_discard();
      flash_result(req, -2,
                   "Wait for the image check / drive comparison to finish");
      return;
    }
  }
  int rc = flash_start_bound(&g_job, binding, confirm, err, sizeof(err));
  approval_discard();
  if(rc == 0) {
    flash_snapshot_t snap;
    char             body[64];
    int              len;

    log_msg("drive operation accepted: %s (%s)", binding->device,
            binding->dry_run ? "inspect only" : "write");
    /* Include the job id so the UI can recognise this job's terminal
     * result even when it fails before the first busy poll. */
    flash_snapshot(&g_job, &snap);
    len = snprintf(body, sizeof(body), "{\"ok\":true,\"job_id\":%llu}",
                   (unsigned long long)snap.id);
    http_reply(req, 202, "application/json", body, (size_t)len);
    return;
  }
  flash_result(req, rc, err);
}

static void
h_grub_scan(http_req_t *req) {
  char        source[PATH_MAX] = "";
  int         found = 0, fd, r;
  grub_scan_t scan;
  char        err[256] = "";
  struct stat st;
  sbuf_t      b;

  if(!req->body ||
     json_get_str(req->body, "source", source, sizeof(source)) != 0 ||
     !source[0]) {
    flash_result(req, -1, "Expected a source image path");
    return;
  }
  refresh_scans(1);
  pthread_mutex_lock(&g_scan_lock);
  for(int i = 0; i < g_nimages; i++) {
    if(!strcmp(g_images[i].path, source)) {
      found = 1;
      break;
    }
  }
  pthread_mutex_unlock(&g_scan_lock);
  if(!found) {
    flash_result(req, -1,
                 "Image is not in the current image list; rescan and "
                 "try again");
    return;
  }
  fd = open(source, O_RDONLY | O_CLOEXEC);
  if(fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    if(fd >= 0) {
      close(fd);
    }
    flash_result(req, -1, "Cannot open image read-only");
    return;
  }
  r = image_grub_scan(fd, (uint64_t)st.st_size, &scan, err, sizeof(err));
  close(fd);
  if(r < 0) {
    flash_result(req, -1, err[0] ? err : "GRUB scan failed");
    return;
  }
  sbuf_init(&b);
  sbuf_printf(&b, "{\"found\":%s,\"kind\":\"%s\",\"path\":",
              scan.found ? "true" : "false",
              scan.kind == 2 ? "systemd-boot" : (scan.kind == 1 ? "grub" : "none"));
  sbuf_json_string(&b, scan.path);
  sbuf_printf(&b, ",\"timeout\":%d,\"default\":%d,\"entries\":[",
              scan.timeout, scan.deflt);
  for(int i = 0; i < scan.nentries; i++) {
    sbuf_printf(&b, "%s{\"title\":", i ? "," : "");
    sbuf_json_string(&b, scan.entries[i].title);
    sbuf_puts(&b, ",\"params\":");
    sbuf_json_string(&b, scan.entries[i].params);
    sbuf_puts(&b, ",\"id\":");
    sbuf_json_string(&b, scan.entries[i].id);
    sbuf_putc(&b, '}');
  }
  sbuf_puts(&b, "]}");
  http_reply(req, 200, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static void
h_image_check(http_req_t *req) {
  char source[PATH_MAX] = "", sha[65] = "", sha_origin[16] = "";
  int  found = 0;

  if(!req->body ||
     json_get_str(req->body, "source", source, sizeof(source)) != 0 ||
     !source[0]) {
    flash_result(req, -1, "Expected a source image path");
    return;
  }
  if(json_key_present(req->body, "sha256") &&
     json_get_str(req->body, "sha256", sha, sizeof(sha)) != 0) {
    flash_result(req, -1, "Expected a SHA-256 string");
    return;
  }
  if(sha[0] && !sha256_is_hex64(sha)) {
    flash_result(req, -1, "SHA-256 must be exactly 64 hex characters");
    return;
  }
  pthread_mutex_lock(&g_scan_lock);
  for(int i = 0; i < g_nimages; i++) {
    if(!strcmp(g_images[i].path, source)) {
      found = 1;
      break;
    }
  }
  pthread_mutex_unlock(&g_scan_lock);
  if(!found) {
    flash_result(req, -1,
                 "Image is not in the current image list; rescan and "
                 "try again");
    return;
  }
  {
    /* Shared resolver (manual > sidecar > download record > pin),
     * identical to flash preview by construction. */
    int rrc = resolve_expected_sha(source, sha, sha, sha_origin);

    if(rrc < 0) {
      flash_result(req, -1,
                   rrc == -1
                       ? "Conflicting SHA-256 rows in checksum files "
                         "next to the image"
                       : "Checksum file next to the image disagrees "
                         "with the recorded/pinned SHA-256");
      return;
    }
  }
  pthread_mutex_lock(&g_img_check.lock);
  if(g_img_check.busy) {
    pthread_mutex_unlock(&g_img_check.lock);
    flash_result(req, -2, "An image check is already running");
    return;
  }
  memset(g_img_check.path, 0, sizeof(g_img_check.path));
  memset(g_img_check.expected, 0, sizeof(g_img_check.expected));
  memset(g_img_check.sha_source, 0, sizeof(g_img_check.sha_source));
  snprintf(g_img_check.sha_source, sizeof(g_img_check.sha_source), "%s",
           sha_origin);
  memset(g_img_check.computed, 0, sizeof(g_img_check.computed));
  memset(g_img_check.error, 0, sizeof(g_img_check.error));
  g_img_check.dev = g_img_check.ino = 0;
  g_img_check.mtime_sec = 0;
  g_img_check.mtime_nsec = 0;
  snprintf(g_img_check.path, sizeof(g_img_check.path), "%s", source);
  snprintf(g_img_check.expected, sizeof(g_img_check.expected), "%s", sha);
  g_img_check.done  = 0;
  g_img_check.total = 0;
  g_img_check.state = 1;
  g_img_check.busy  = 1;
  pthread_mutex_unlock(&g_img_check.lock);

  {
    pthread_t thread;

    if(pthread_create(&thread, NULL, image_check_task, NULL) != 0) {
      img_check_fail("cannot start the image check thread");
      flash_result(req, -1, "Cannot start the image check");
      return;
    }
    pthread_detach(thread);
  }
  flash_result(req, 0, "");
}

static void
h_drive_compare(http_req_t *req) {
  char source[PATH_MAX] = "", device[64] = "";
  int  found_src = 0, found_dev = 0, src_pup = 0;

  if(!req->body ||
     json_get_str(req->body, "source", source, sizeof(source)) != 0 ||
     json_get_str(req->body, "device", device, sizeof(device)) != 0 ||
     !source[0] || !device[0]) {
    flash_result(req, -1, "Expected source and device strings");
    return;
  }
  pthread_mutex_lock(&g_scan_lock);
  for(int i = 0; i < g_nimages; i++) {
    if(!strcmp(g_images[i].path, source)) {
      found_src = 1;
      src_pup   = g_images[i].kind == IMG_KIND_PUP;
      break;
    }
  }
  for(int i = 0; i < g_ndrives; i++) {
    if(!strcmp(g_drives[i].path, device)) {
      found_dev = 1;
      break;
    }
  }
  pthread_mutex_unlock(&g_scan_lock);
  if(!found_src || !found_dev) {
    flash_result(req, -1,
                 "Source image or drive is not in the current list; "
                 "rescan and try again");
    return;
  }
  if(src_pup) {
    flash_result(req, -1,
                 "PUP files are inputs for a FAT32 builder, not raw "
                 "disk images; byte comparison does not apply");
    return;
  }
  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  pthread_mutex_lock(&g_drv_check.lock);
  if(g_drv_check.busy) {
    pthread_mutex_unlock(&g_drv_check.lock);
    flash_result(req, -2, "A drive comparison is already running");
    return;
  }
  memset(g_drv_check.source, 0, sizeof(g_drv_check.source));
  memset(g_drv_check.device, 0, sizeof(g_drv_check.device));
  memset(g_drv_check.error, 0, sizeof(g_drv_check.error));
  snprintf(g_drv_check.source, sizeof(g_drv_check.source), "%s", source);
  snprintf(g_drv_check.device, sizeof(g_drv_check.device), "%s", device);
  g_drv_check.compared     = 0;
  g_drv_check.total        = 0;
  g_drv_check.diff_sectors = 0;
  g_drv_check.first_diff   = -1;
  g_drv_check.src_dev = g_drv_check.src_ino = g_drv_check.dev_size = 0;
  g_drv_check.drv_dev = g_drv_check.drv_fsdev = g_drv_check.drv_ino = 0;
  g_drv_check.src_mtime_sec = 0;
  g_drv_check.src_mtime_nsec = 0;
  g_drv_check.sector       = 0;
  g_drv_check.state        = 1;
  g_drv_check.busy         = 1;
  pthread_mutex_unlock(&g_drv_check.lock);

  {
    pthread_t thread;

    if(pthread_create(&thread, NULL, drive_compare_task, NULL) != 0) {
      drv_check_fail("cannot start the comparison thread");
      flash_result(req, -1, "Cannot start the comparison");
      return;
    }
    pthread_detach(thread);
  }
  flash_result(req, 0, "");
}

static void
h_preset_check(http_req_t *req) {
  char preset[32] = "";
  char err[256]   = "";

  if(!req->body ||
     json_get_str(req->body, "preset", preset, sizeof(preset)) != 0 ||
     !preset[0]) {
    flash_result(req, -1, "Expected a preset id");
    return;
  }
  flash_result(req, download_preset_check(preset, err, sizeof(err)), err);
}

static void
h_clear_recent(http_req_t *req) {
  (void)req;
  download_clear_recent();
  flash_result(req, 0, "");
}

static void
h_status(http_req_t *req) {
  sbuf_t b;

  sbuf_init(&b);
  status_json(&b, req->view_only);
  http_reply(req, 200, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static void
h_diag(http_req_t *req) {
  sbuf_t b;

  sbuf_init(&b);
  diag_json(&b);
  http_reply(req, 200, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static void
h_log(http_req_t *req) {
  sbuf_t b;

  sbuf_init(&b);
  log_json(&b);
  http_reply(req, 200, "text/plain; charset=utf-8", b.data, b.len);
  sbuf_free(&b);
}

static void
h_download(http_req_t *req) {
  char url[DOWNLOAD_MAX_URL], name[DOWNLOAD_MAX_NAME], sha[65] = "", err[256];
  int torrent = 0;
  int code;

  if(updating(req)) {
    return;
  }
  if(!req->body ||
     json_get_str(req->body, "url", url, sizeof(url)) != 0 ||
     json_get_str(req->body, "name", name, sizeof(name)) != 0 ||
     (json_key_present(req->body, "sha256") &&
      json_get_str(req->body, "sha256", sha, sizeof(sha)) != 0) ||
     (json_key_present(req->body, "torrent") &&
      json_get_bool(req->body, "torrent", &torrent) != 0)) {
    code = 400;
    snprintf(err, sizeof(err), "Expected url and name strings, an optional SHA-256 string and torrent boolean");
  } else {
    int rc = download_start(url, name, sha, torrent, err, sizeof(err));
    if(rc == 0) {
      const char *msg = "{\"ok\":true}";
      http_reply(req, 202, "application/json", msg, strlen(msg));
      return;
    }
    code = rc == -2 ? 409 : 400;
  }
  sbuf_t b;
  sbuf_init(&b);
  sbuf_puts(&b, "{\"error\":");
  sbuf_json_string(&b, err);
  sbuf_putc(&b, '}');
  http_reply(req, code, "application/json", b.data, b.len);
  sbuf_free(&b);
}

static void
h_download_preset(http_req_t *req) {
  char preset[24] = "", err[256];
  drive_field_t fields[] = { DRIVE_TEXT("preset", preset) };
  if(updating(req)) {
    return;
  }
  if(drive_object(req, fields, 1) != 0 || !preset[0]) {
    flash_result(req, -1, "Choose a listed download");
    return;
  }
  int rc = download_start_preset(preset, err, sizeof(err));
  flash_result(req, rc, err);
}

static void
h_cancel(http_req_t *req) {
  flash_cancel(&g_job);
  http_reply(req, 200, "application/json", "{\"ok\":true}", 11);
}

static int
operations_busy(void) {
  flash_snapshot_t flash;
  download_status_t download;
  update_status_t update;
  flash_snapshot(&g_job, &flash);
  download_status(&download);
  update_status(&update);
  pthread_mutex_lock(&g_img_check.lock);
  int img_busy = g_img_check.busy;
  pthread_mutex_unlock(&g_img_check.lock);
  pthread_mutex_lock(&g_drv_check.lock);
  int drv_busy = g_drv_check.busy;
  pthread_mutex_unlock(&g_drv_check.lock);
  return flash.busy || download.busy || update.busy || img_busy || drv_busy;
}

static void
h_quit(http_req_t *req) {
  if(operations_busy()) {
    flash_result(req, -2, "Finish or cancel the current operation before quitting.");
    return;
  }
  approval_discard();
  flash_result(req, 0, "");
  http_request_shutdown();
}

static void
h_update_latest(http_req_t *req) {
  char err[256];
  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  int rc = update_start_latest(err, sizeof(err));
  if(rc != 0) {
    flash_result(req, rc, err);
    return;
  }
  if(++g_update_request == 0) {
    ++g_update_request;
  }
  char body[64];
  int len = snprintf(body, sizeof(body), "{\"ok\":true,\"request_id\":%u}",
                     g_update_request);
  http_reply(req, 202, "application/json", body, (size_t)len);
}

static void
h_update(http_req_t *req) {
  char version[24], sha[65], err[256];
  const char *busy = "Wait for the current operation to finish";

  if(operations_busy()) {
    flash_result(req, -2, busy);
    return;
  }
  if(!req->body ||
     json_get_str(req->body, "version", version, sizeof(version)) != 0 ||
     json_get_str(req->body, "sha256", sha, sizeof(sha)) != 0 ||
     !sha256_is_hex64(sha)) {
    flash_result(req, -1, "Release version and its published SHA-256 are required");
    return;
  }
  int rc = update_start(version, sha, err, sizeof(err));
  if(rc == 0) {
    ++g_update_request;
  }
  flash_result(req, rc, err);
}

static void
h_update_stop(http_req_t *req, int restart) {
  char err[256];
  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  if(!update_restart_ready()) {
    flash_result(req, -1, "Install a verified update first");
    return;
  }
  if(restart && platform_prepare_update_restart(err, sizeof(err)) != 0) {
    flash_result(req, -1, err);
    return;
  }
  flash_result(req, 0, "");
  g_restart = restart;
  http_request_shutdown();
}

/* Generic restart (e.g. after Payload Manager replaced eboot.elf
 * behind this process's back): same elfldr handoff as the
 * self-update restart, but not bound to a verified update artifact.
 * The URI always targets the canonical installed path, and the handoff
 * only happens in main() after listeners close. */
static void
h_system_restart(http_req_t *req) {
  char err[256];
  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  if(platform_is_ps5() &&
     platform_prepare_update_restart(err, sizeof(err)) != 0) {
    flash_result(req, -1, err);
    return;
  }
  flash_result(req, 0, "");
  g_restart_generic = 1;
  http_request_shutdown();
}

/* Recursive remove (no symlink following). Depth-capped; counts
 * successfully removed entries. Callers pass allowlisted roots only. */
static int
remove_tree_count(const char *path, int depth) {
  struct stat st;
  int         count = 0;

  if(depth > 8 || lstat(path, &st) != 0) {
    return 0;
  }
  if(S_ISDIR(st.st_mode)) {
    DIR *d = opendir(path);
    if(d) {
      struct dirent *e;
      while((e = readdir(d)) != NULL) {
        char child[640];
        if(!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) {
          continue;
        }
        if(snprintf(child, sizeof(child), "%s/%s", path, e->d_name) >=
           (int)sizeof(child)) {
          continue;
        }
        count += remove_tree_count(child, depth + 1);
      }
      closedir(d);
    }
    if(rmdir(path) == 0) {
      count++;
    }
  } else if(unlink(path) == 0) {
    count++;
  }
  return count;
}

/* Clean uninstall: removes the home-screen tile registration, the
 * installed ELF directory written by Payload Manager / self-update,
 * and (only with deleteData) downloaded images. The process then
 * exits without restarting; reinstall anytime from Payload Manager.
 * Firmware offers no tile-unregister call for these staged titles,
 * so the /user/app + /user/appmeta dirs are removed directly
 * (best-effort; failures are omitted from the count, never fatal). */
static void
h_system_uninstall(http_req_t *req) {
  static const char *const roots[] = {
      "/user/app/ISOM00001", "/user/appmeta/ISOM00001",
      "/data/homebrew/PS5ISOManager"};
  static const char *const data_roots[] = {DOWNLOAD_PS5_DIR,
                                           DOWNLOAD_PS5_DIR_ALT};
  char confirm[32] = "";
  int  delete_data = 0;
  int  removed     = 0;
  unsigned i;

  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  if(!req->body ||
     json_get_str(req->body, "confirm", confirm, sizeof(confirm)) != 0 ||
     strcmp(confirm, "UNINSTALL") != 0) {
    flash_result(req, -1, "Type UNINSTALL to confirm");
    return;
  }
  if(json_key_present(req->body, "deleteData") &&
     json_get_bool(req->body, "deleteData", &delete_data) != 0) {
    flash_result(req, -1, "deleteData must be a boolean");
    return;
  }
  for(i = 0; i < sizeof(roots) / sizeof(roots[0]); i++) {
    removed += remove_tree_count(roots[i], 0);
  }
  if(delete_data) {
    for(i = 0; i < sizeof(data_roots) / sizeof(data_roots[0]); i++) {
      removed += remove_tree_count(data_roots[i], 0);
    }
  }
  {
    sbuf_t b;
    char   msg[256];
    snprintf(msg, sizeof(msg),
             "{\"ok\":true,\"removed\":%d,\"deleteData\":%s}", removed,
             delete_data ? "true" : "false");
    sbuf_init(&b);
    sbuf_puts(&b, msg);
    http_reply(req, 200, "application/json", b.data, b.len);
    sbuf_free(&b);
  }
  g_uninstall = 1;
  http_request_shutdown();
}

static int
image_stat_matches(const image_info_t *img, const struct stat *st) {
  int64_t sec;
  long    nsec;

  if(!S_ISREG(st->st_mode) ||
     (uint64_t)st->st_dev != img->dev ||
     (uint64_t)st->st_ino != img->ino ||
     (uint64_t)st->st_size != img->size) {
    return 0;
  }
#if defined(__linux__)
  sec = (int64_t)st->st_mtim.tv_sec;
  nsec = (long)st->st_mtim.tv_nsec;
#elif defined(__FreeBSD__) || defined(__PROSPERO__)
  sec = (int64_t)st->st_mtimespec.tv_sec;
  nsec = (long)st->st_mtimespec.tv_nsec;
#else
  sec = (int64_t)st->st_mtime;
  nsec = 0;
#endif
  return sec == img->mtime_sec && nsec == img->mtime_nsec;
}

/* Delete one image file from an app download folder (never a USB
 * mount).  The request must carry the identity
 * (ino/size/mtime_sec/mtime_nsec) from the listing the operator
 * confirmed; it must match the current scan snapshot, and the file
 * is re-stat'ed through its parent dirfd with AT_SYMLINK_NOFOLLOW
 * before unlinkat.  mtime_nsec is part of the approval tuple: a
 * same-second, same-size edit must make the old approval stale. */
static void
h_image_delete(http_req_t *req) {
  char         path[512];
  char         parent[512];
  const char  *base;
  image_info_t img;
  int          found = 0;
  int          pfd;
  int64_t      req_ino = -1, req_size = -1, req_mtime = -1,
               req_mtime_nsec = -1;

  if(operations_busy()) {
    flash_result(req, -2, "Wait for the current operation to finish");
    return;
  }
  if(!req->body ||
     json_get_str(req->body, "path", path, sizeof(path)) != 0 ||
     !path[0]) {
    flash_result(req, -1, "Image path required");
    return;
  }
  memset(&img, 0, sizeof(img));
  pthread_mutex_lock(&g_scan_lock);
  for(int i = 0; i < g_nimages; i++) {
    if(!strcmp(g_images[i].path, path)) {
      img = g_images[i];
      found = 1;
      break;
    }
  }
  pthread_mutex_unlock(&g_scan_lock);
  if(!found) {
    flash_result(req, -1,
                 "Image is not in the current image list; rescan and "
                 "try again");
    return;
  }
  /* The confirm must name the exact file the operator saw when
   * they armed it (ino/size/mtime_sec/mtime_nsec from that listing).
   * A path-only confirm could delete a replacement file that landed
   * during the arm window after a rescan; a seconds-only confirm
   * could delete a same-second same-size edit of the approved file. */
  if(json_get_i64(req->body, "ino", &req_ino) != 0 ||
     json_get_i64(req->body, "size", &req_size) != 0 ||
     json_get_i64(req->body, "mtime_sec", &req_mtime) != 0 ||
     json_get_i64(req->body, "mtime_nsec", &req_mtime_nsec) != 0) {
    flash_result(req, -1, "Image identity required; rescan and try again");
    return;
  }
  if((uint64_t)req_ino != img.ino || (uint64_t)req_size != img.size ||
     req_mtime != img.mtime_sec ||
     req_mtime_nsec != (int64_t)img.mtime_nsec) {
    flash_result(req, -1,
                 "Image changed since you confirmed it; review the "
                 "refreshed list and try again");
    return;
  }
  if(!scan_image_in_app_roots(img.path)) {
    flash_result(req, -1,
                 "Only images in the app download folder can be "
                 "deleted here; files on USB drives are left alone");
    return;
  }
  snprintf(parent, sizeof(parent), "%s", img.path);
  {
    char *slash = strrchr(parent, '/');

    if(!slash || !slash[1] || strchr(slash + 1, '/')) {
      flash_result(req, -1, "Refusing to delete: malformed image path");
      return;
    }
    base = slash + 1;
    if(slash == parent) {
      parent[1] = '\0';
    } else {
      *slash = '\0';
    }
  }
  pfd = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if(pfd < 0) {
    flash_result(req, -1,
                 "Cannot open the image folder to delete the file");
    return;
  }
  {
    struct stat st;

    if(port_fstatat(pfd, base, &st, AT_SYMLINK_NOFOLLOW) != 0 ||
       !image_stat_matches(&img, &st)) {
      close(pfd);
      flash_result(req, -1,
                   "Image changed since it was listed; rescan and "
                   "try again");
      return;
    }
  }
  if(port_unlinkat(pfd, base, 0) != 0) {
    int e = errno;

    close(pfd);
    flash_result(req, -1,
                 e == ENOENT
                     ? "Image vanished before it could be deleted"
                     : "Cannot delete the image file");
    return;
  }
  close(pfd);
  refresh_scans(1);
  {
    sbuf_t b;

    sbuf_init(&b);
    sbuf_puts(&b, "{\"ok\":true,\"deleted\":");
    sbuf_json_string(&b, img.path);
    sbuf_printf(&b, ",\"bytes\":%llu}", (unsigned long long)img.size);
    http_reply(req, 200, "application/json", b.data, b.len);
    sbuf_free(&b);
  }
}

static void
h_local_key(http_req_t *req) {
  /* The native browser opens a literal loopback address. The Host check
   * rules out a DNS name resolving to loopback; the non-simple header
   * keeps requests from other browser origins behind a denied preflight. */
  if(!control_peer(req) || !req->local_ui || !g_key[0]) {
    const char *msg = "{\"error\":\"Local browser required\"}";
    http_reply(req, 401, "application/json", msg, strlen(msg));
    return;
  }
  sbuf_t b;
  sbuf_init(&b);
  sbuf_puts(&b, "{\"key\":");
  sbuf_json_string(&b, g_key);
  sbuf_putc(&b, '}');
  http_reply(req, 200, "application/json", b.data, b.len);
  sbuf_free(&b);
}

void
api_handle(http_req_t *req) {
  const char *p = req->path;
  if(g_approval.target_fd >= 0 && approval_expired()) {
    approval_discard();
  }
  if(!strcmp(req->method, "GET") && !strcmp(p, "/app-id") &&
     control_peer(req)) {
    static const char id[] = "PS5 USB ISO Manager " ETCHER_VERSION "\n";
    http_reply(req, 200, "text/plain", id, sizeof(id) - 1);
    return;
  }

  if(strncmp(p, "/api/", 5) && !strcmp(req->method, "GET")) {
    /* static assets are served without the key */
    if(!strcmp(p, "/") || !strcmp(p, "/index.html")) {
      http_reply(req, 200, "text/html; charset=utf-8",
                 (const char *)web_index_html, web_index_html_len);
      return;
    }
    if(!strcmp(p, "/style.css")) {
      http_reply(req, 200, "text/css; charset=utf-8",
                 (const char *)web_style_css, web_style_css_len);
      return;
    }
    if(!strcmp(p, "/app.js")) {
      http_reply(req, 200, "text/javascript; charset=utf-8",
                 (const char *)web_app_js, web_app_js_len);
      return;
    }
    if(!strcmp(p, "/favicon.ico")) {
      http_reply(req, 204, "image/x-icon", "", 0);
      return;
    }
  }

  if(!strcmp(req->method, "GET") && !strcmp(p, "/api/local-key")) {
    h_local_key(req);
    return;
  }

  /* All other API calls require the key in the X-UsbIsoKey header. */
  if(!api_authorized(req)) {
    const char *msg = "{\"error\":\"unauthorized: key required\"}";
    http_reply(req, 401, "application/json", msg, strlen(msg));
    return;
  }

  if(!strcmp(req->method, "GET") && !strcmp(p, "/api/status")) {
    h_status(req);
    return;
  }
  if(!strcmp(req->method, "GET") && !strcmp(p, "/api/diag")) {
    h_diag(req);
    return;
  }
  if(!strcmp(req->method, "GET") && !strcmp(p, "/api/log")) {
    h_log(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !control_peer(req)) {
    const char *msg = "{\"error\":\"Control is available only on the local control listener\"}";
    http_reply(req, 403, "application/json", msg, strlen(msg));
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/quit")) {
    h_quit(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/rescan")) {
    refresh_scans(1);
    flash_result(req, 0, "");
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/download/recent/clear")) {
    h_clear_recent(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/preset/check")) {
    h_preset_check(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/image/check")) {
    h_image_check(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/grub/scan")) {
    h_grub_scan(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/image/delete")) {
    h_image_delete(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/drive/compare")) {
    h_drive_compare(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/flash/preview")) {
    h_drive_preview(req, FJ_MODE_IMAGE, 0);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/reset/preview")) {
    h_drive_preview(req, FJ_MODE_RESET, 0);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/reset/inspect")) {
    h_drive_preview(req, FJ_MODE_RESET, 1);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/restore/preview")) {
    h_drive_preview(req, FJ_MODE_RESTORE, 0);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/flash")) {
    h_drive_submit(req, FJ_MODE_IMAGE);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/reset")) {
    h_drive_submit(req, FJ_MODE_RESET);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/restore")) {
    h_drive_submit(req, FJ_MODE_RESTORE);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/update")) {
    h_update(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/update/latest")) {
    h_update_latest(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/update/restart")) {
    h_update_stop(req, 1);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/update/stop")) {
    h_update_stop(req, 0);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/system/restart")) {
    h_system_restart(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/system/uninstall")) {
    h_system_uninstall(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/cancel")) {
    h_cancel(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/download")) {
    h_download(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/download/preset")) {
    h_download_preset(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/download/cancel")) {
    download_cancel();
    const char *msg = "{\"ok\":true}";
    http_reply(req, 200, "application/json", msg, strlen(msg));
    return;
  }

  {
    const char *msg = "{\"error\":\"not found\"}";
    http_reply(req, 404, "application/json", msg, strlen(msg));
  }
}
