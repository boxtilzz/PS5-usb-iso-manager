/* PS5 Etcher - HTTP API
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "api.h"
#include "download.h"
#include "flash.h"
#include "log.h"
#include "platform.h"
#include "scan.h"
#include "update.h"
#include "util.h"
#include "web_assets.h"

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE 1
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#if defined(__linux__)
#include <sys/random.h> /* getrandom() */
#endif
#include <time.h>
#include <unistd.h>

#define IMAGE_CACHE_MS 2000
#define DRIVE_CACHE_MS 1000

static void refresh_scans(int force);

static flash_job_t   g_job;
static char          g_key[65];
static image_info_t  g_images[ETCHER_MAX_IMAGES];
static int           g_nimages;
static uint64_t      g_images_at;
static drive_info_t  g_drives[ETCHER_MAX_DRIVES];
static int           g_ndrives;
static uint64_t      g_drives_at;
static int           g_port;
static char          g_ip[64];
static uint64_t      g_started;
static int           g_restart;
static char          g_rootmsg[256];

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

/* Header-only auth. The X-UsbIsoKey header is the sole credential:
 * ?key=... URL credentials and JSON-body "key" credentials are retired
 * and deliberately not accepted (401), because URLs leak into proxy and
 * browser history/logs and body credentials invited accidental logging
 * of request payloads. If no key could be generated or configured, fail
 * closed and deny everything. */
int
api_authorized(const http_req_t *req) {
  if(!g_key[0]) {
    return 0;
  }

  return req->key[0] && key_equal(req->key, g_key);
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

/* ------------------------------------------------------------------ */
/* scans                                                               */
/* ------------------------------------------------------------------ */

static void
refresh_scans(int force) {
  uint64_t now = now_ms();
  char     err[64];

  if(force || now - g_images_at >= IMAGE_CACHE_MS) {
    g_nimages = scan_images(g_images, ETCHER_MAX_IMAGES, err, sizeof(err));
    g_images_at = now;
  }
  if(force || now - g_drives_at >= DRIVE_CACHE_MS) {
    g_ndrives = scan_drives(g_drives, ETCHER_MAX_DRIVES);
    g_drives_at = now;
  }
}

/* ------------------------------------------------------------------ */
/* JSON builders                                                       */
/* ------------------------------------------------------------------ */

static void
job_json(sbuf_t *b) {
  flash_snapshot_t s;

  flash_snapshot(&g_job, &s);

  sbuf_printf(b,
              "{\"state\":\"%s\",\"busy\":%s,\"mode\":\"%s\","
              "\"phase\":",
              flash_state_name(s.state), s.busy ? "true" : "false",
              s.mode == FJ_MODE_RESET ? "reset" :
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
              "\"overwrite_all\":%s,\"uuid_mode\":\"%s\",",
              s.verify ? "true" : "false", s.dry_run ? "true" : "false",
              s.fill_random ? "true" : "false",
              s.reserve_hidden ? "true" : "false",
              s.overwrite_all ? "true" : "false",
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
    sbuf_printf(b, ",\"size\":%llu,\"kind\":\"%s\"}",
                (unsigned long long)g_images[i].size,
                image_kind_name(g_images[i].kind));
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
  sbuf_printf(b, ",\"sha_checked\":%s,\"error\":", s.sha_checked ? "true" : "false");
  sbuf_json_string(b, s.error);
  sbuf_putc(b, '}');
}

static void
update_json(sbuf_t *b) {
  update_status_t s;
  update_status(&s);
  sbuf_printf(b, "{\"state\":\"%s\",\"busy\":%s,\"can_restart\":%s,\"version\":",
              s.state, s.busy ? "true" : "false",
              platform_is_ps5() && update_restart_ready() ? "true" : "false");
  sbuf_json_string(b, s.version);
  sbuf_puts(b, ",\"error\":");
  sbuf_json_string(b, s.error);
  sbuf_putc(b, '}');
}

static void
status_json(sbuf_t *b) {
  refresh_scans(0);

  sbuf_printf(b, "{\"version\":\"%s\",\"platform\":\"%s\",\"port\":%d,",
              ETCHER_VERSION, platform_name(), g_port);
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
  sbuf_puts(b, ",\"update\":");
  update_json(b);
  sbuf_puts(b, ",\"images\":");
  images_json(b);
  sbuf_puts(b, ",\"drives\":");
  drives_json(b);
  sbuf_puts(b, ",\"log\":");
  log_json(b);
  sbuf_putc(b, '}');
}

static void
diag_json(sbuf_t *b) {
  mount_info_t mounts[64];
  int          nm = platform_list_mounts(mounts, 64);
  char         disks[ETCHER_MAX_DRIVES][16];
  int          nd = platform_list_disks(disks, ETCHER_MAX_DRIVES);

  refresh_scans(1);

  sbuf_printf(b, "{\"platform\":\"%s\",\"ip\":", platform_name());
  sbuf_json_string(b, g_ip);
  sbuf_printf(b, ",\"port\":%d,\"fw\":\"0x%08x\",\"root\":", g_port,
              platform_fw_version());
  sbuf_json_string(b, g_rootmsg);
  sbuf_puts(b, ",\"mounts\":[");
  for(int i = 0; i < nm; i++) {
    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_printf(b, "{\"source\":");
    sbuf_json_string(b, mounts[i].source);
    sbuf_printf(b, ",\"mountpoint\":");
    sbuf_json_string(b, mounts[i].mountpoint);
    sbuf_printf(b, ",\"fstype\":");
    sbuf_json_string(b, mounts[i].fstype);
    sbuf_putc(b, '}');
  }
  sbuf_puts(b, "],\"disks\":[");
  for(int i = 0; i < nd; i++) {
    char path[64];
    uint64_t size = 0;
    unsigned sector = 0;
    int rc = platform_disk_path(disks[i], path, sizeof(path)) == 0
                 ? platform_media_size(path, &size, &sector)
                 : -EIO;
    char why[128];
    why[0] = '\0';

    if(i) {
      sbuf_putc(b, ',');
    }
    sbuf_printf(b, "{\"name\":");
    sbuf_json_string(b, disks[i]);
    sbuf_printf(b, ",\"path\":");
    sbuf_json_string(b, path);
    sbuf_printf(b, ",\"size\":%llu,\"sector\":%u,\"ok\":%s,\"errno\":%d,"
                   "\"protected\":%s,\"reason\":",
                (unsigned long long)size, sector, rc == 0 ? "true" : "false",
                rc == 0 ? 0 : -rc,
                device_protected(disks[i], why, sizeof(why)) ? "true"
                                                             : "false");
    sbuf_json_string(b, why);
    sbuf_putc(b, '}');
  }
  sbuf_puts(b, "],\"images\":");
  images_json(b);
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

static void
h_flash(http_req_t *req) {
  char source[PATH_MAX] = "", device[64] = "", confirm[64] = "";
  char guid[64] = "", mode[16] = "auto", uuid[16] = "random";
  char sha[80] = "";
  int  verify = 1, dry = 0, fill = 1, reserve = 0, overwrite = 0;
  int  uuid_mode = IMAGE_UUID_RANDOM;
  int  job_mode = FJ_MODE_IMAGE;
  int  pc_recovery = 0;
  char err[256];

  if(updating(req)) {
    return;
  }
  if(!req->body || !req->body_len) {
    const char *msg = "{\"error\":\"empty request\"}";
    http_reply(req, 400, "application/json", msg, strlen(msg));
    return;
  }

  json_get_str(req->body, "source", source, sizeof(source));
  json_get_str(req->body, "device", device, sizeof(device));
  json_get_str(req->body, "confirm", confirm, sizeof(confirm));
  json_get_str(req->body, "guid", guid, sizeof(guid));
  json_get_str(req->body, "mode", mode, sizeof(mode));
  /* "sha256" is parsed separately below: supplied-but-malformed must be
   * rejected, not silently treated as omitted. */
  if(json_get_str(req->body, "uuid", uuid, sizeof(uuid)) != 0) {
    snprintf(uuid, sizeof(uuid), "random");
  }
  json_get_bool(req->body, "verify", &verify);
  json_get_bool(req->body, "dry", &dry);
  json_get_bool(req->body, "fill", &fill);
  json_get_bool(req->body, "reserve", &reserve);
  json_get_bool(req->body, "overwrite", &overwrite);
  if(json_key_present(req->body, "pc_recovery") &&
     json_get_bool(req->body, "pc_recovery", &pc_recovery) != 0) {
    const char *msg = "{\"error\":\"pc_recovery must be a boolean\"}";
    http_reply(req, 400, "application/json", msg, strlen(msg));
    return;
  }

  if(!source[0] || !device[0]) {
    const char *msg = "{\"error\":\"source and device required\"}";
    http_reply(req, 400, "application/json", msg, strlen(msg));
    return;
  }

  /* Optional reference checksum. Absent or empty string = not supplied
   * (no authenticity check; the computed source hash is still shown in
   * the result). Any other supplied value must be exactly 64 hex
   * characters, otherwise reject the request (400) before any job is
   * started -- this covers short/non-hex strings, overlong strings that
   * do not fit the buffer, and non-string JSON values (number/bool/null).
   * A well-formed but wrong checksum is a different case: the job is
   * accepted and then refuses to write with a SHA-256 mismatch error. */
  if(json_key_present(req->body, "sha256")) {
    memset(sha, 0, sizeof(sha));
    if(json_get_str(req->body, "sha256", sha, sizeof(sha)) != 0) {
      const char *msg = "{\"error\":\"sha256 must be 64 hex characters\"}";
      http_reply(req, 400, "application/json", msg, strlen(msg));
      return;
    }
  }
  if(sha[0] && !sha256_is_hex64(sha)) {
    const char *msg = "{\"error\":\"sha256 must be 64 hex characters\"}";
    http_reply(req, 400, "application/json", msg, strlen(msg));
    return;
  }

  if(!strcmp(mode, "pup")) {
    job_mode = FJ_MODE_PUP;
  } else if(!strcmp(mode, "image")) {
    job_mode = FJ_MODE_IMAGE;
  } else {
    const char *ext = strrchr(source, '.');
    job_mode = (ext && !strcasecmp(ext, ".pup")) ? FJ_MODE_PUP
                                                 : FJ_MODE_IMAGE;
  }

  if(!strcmp(uuid, "keep")) {
    uuid_mode = IMAGE_UUID_KEEP;
  } else if(!strcmp(uuid, "custom")) {
    uuid_mode = IMAGE_UUID_CUSTOM;
  } else {
    uuid_mode = IMAGE_UUID_RANDOM;
  }

  if(pc_recovery) {
    const char *ext = strrchr(source, '.');
    if(job_mode != FJ_MODE_IMAGE || (ext && !strcasecmp(ext, ".pup"))) {
      const char *msg = "{\"error\":\"PC recovery requires a raw PC boot image, not a PS5 PUP\"}";
      http_reply(req, 400, "application/json", msg, strlen(msg));
      return;
    }
    if(!sha[0]) {
      download_status_t saved;
      download_status(&saved);
      if(saved.sha_checked && !strcmp(source, saved.path)) {
        snprintf(sha, sizeof(sha), "%s", saved.sha256);
      }
    }
    if(!sha[0]) {
      const char *msg = "{\"error\":\"Enter the image publisher's SHA-256 to use Clean Linux recovery USB\"}";
      http_reply(req, 400, "application/json", msg, strlen(msg));
      return;
    }
    verify = 1;
    fill = 0; /* Full wipe below; do not enable GPT relocation. */
    reserve = 0;
    overwrite = 1;
    uuid_mode = IMAGE_UUID_KEEP;
  }

  int rc = flash_start(&g_job, job_mode, source, device, verify, dry, fill,
                       reserve, overwrite, uuid_mode, guid, sha, confirm,
                       err, sizeof(err));

  if(rc == 0) {
    log_msg("flash accepted: %s -> %s", source, device);
  }
  flash_result(req, rc, err);
}

static void
h_reset(http_req_t *req) {
  char device[64], confirm[64], err[256];
  int dry = 0;

  if(updating(req)) {
    return;
  }
  if(!req->body ||
     json_get_str(req->body, "device", device, sizeof(device)) != 0 ||
     json_get_str(req->body, "confirm", confirm, sizeof(confirm)) != 0 ||
     (json_key_present(req->body, "dry") &&
      json_get_bool(req->body, "dry", &dry) != 0)) {
    flash_result(req, -1, "Device and confirmation are required; dry must be a boolean");
    return;
  }

  int rc = flash_start(&g_job, FJ_MODE_RESET, "", device, 1, dry, 0, 0, 1,
                       IMAGE_UUID_KEEP, "", "", confirm, err, sizeof(err));
  if(rc == 0) {
    log_msg("USB reset accepted: %s", device);
  }
  flash_result(req, rc, err);
}

static void
h_status(http_req_t *req) {
  sbuf_t b;

  sbuf_init(&b);
  status_json(&b);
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
  return flash.busy || download.busy || update.busy;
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

static void
h_local_key(http_req_t *req) {
  char loopback[64], localhost[64];
  snprintf(loopback, sizeof(loopback), "127.0.0.1:%d", g_port);
  snprintf(localhost, sizeof(localhost), "localhost:%d", g_port);

  /* The native browser opens a literal loopback address. The Host check
   * rules out a DNS name resolving to loopback; the non-simple header
   * keeps requests from other browser origins behind a denied preflight. */
  if(!req->loopback_peer || !req->local_ui || !g_key[0] ||
     (strcmp(req->host, loopback) && strcmp(req->host, localhost))) {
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
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/flash")) {
    h_flash(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/reset")) {
    h_reset(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/update")) {
    h_update(req);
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
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/cancel")) {
    h_cancel(req);
    return;
  }
  if(!strcmp(req->method, "POST") && !strcmp(p, "/api/download")) {
    h_download(req);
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
