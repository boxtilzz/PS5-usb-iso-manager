/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "download.h"
#include "download_range.h"
#include "download_transport.h"
#include "platform.h"
#include "sha256.h"
#include "util.h"

#include <ctype.h>
#include <dirent.h>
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

/* ------------------------------------------------------------------ */
/* download root, sidecar checksum discovery, recent-download config   */
/* ------------------------------------------------------------------ */

static char           resolved_root[512];
static pthread_once_t root_resolve_once = PTHREAD_ONCE_INIT;

static void
resolve_download_root_once(void) {
  if(platform_is_ps5()) {
    int fd;

    if(port_mkdir_p(DOWNLOAD_PS5_DIR, 0777) == 0 &&
       (fd = open(DOWNLOAD_PS5_DIR,
                  O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)) >= 0) {
      close(fd);
      snprintf(resolved_root, sizeof(resolved_root), "%s", DOWNLOAD_PS5_DIR);
      return;
    }
    snprintf(resolved_root, sizeof(resolved_root), "%s",
             DOWNLOAD_PS5_DIR_ALT);
    return;
  }
  const char *env = getenv("ETCHER_DOWNLOAD_DIR");

  snprintf(resolved_root, sizeof(resolved_root), "%s",
           env && *env ? env : "downloads");
}

static const char *
download_root(void) {
  if(!platform_is_ps5()) {
    /* Host/test builds may point ETCHER_DOWNLOAD_DIR at a fresh
     * sandbox per run (and mid-process in the preset driver):
     * resolve it live there.  Only the PS5 credential-context
     * probe is cached. */
    const char *env = getenv("ETCHER_DOWNLOAD_DIR");

    return env && *env ? env : "downloads";
  }
  pthread_once(&root_resolve_once, resolve_download_root_once);
  return resolved_root;
}

static int
hex64_at(const char *p, size_t avail, char out[65]) {
  if(avail < 64) {
    return 0;
  }
  for(int i = 0; i < 64; i++) {
    if(!isxdigit((unsigned char)p[i])) {
      return 0;
    }
    out[i] = (char)tolower((unsigned char)p[i]);
  }
  out[64] = '\0';
  return 1;
}

typedef struct {
  char match[65];
  int  have_match;
  int  conflict;
  char distinct[65];
  int  distinct_count;
} sha_parse_t;

static void
sha_note_distinct(sha_parse_t *r, const char *hash) {
  if(!r->distinct[0]) {
    snprintf(r->distinct, sizeof(r->distinct), "%s", hash);
    r->distinct_count = 1;
  } else if(strcmp(r->distinct, hash) != 0 && r->distinct_count == 1) {
    r->distinct_count = 2;
  }
}

static void
sha_note_match(sha_parse_t *r, const char *hash) {
  sha_note_distinct(r, hash);
  if(!r->have_match) {
    snprintf(r->match, sizeof(r->match), "%s", hash);
    r->have_match = 1;
  } else if(strcmp(r->match, hash) != 0) {
    r->conflict = 1;
  }
}

static int
name_matches_base(const char *filename, size_t len, const char *base) {
  const char *b = filename;
  size_t      blen = strlen(base);

  while(len > 0 && (filename[len - 1] == ' ' || filename[len - 1] == '\t' ||
                    filename[len - 1] == '\r')) {
    len--;
  }
  for(size_t i = 0; i < len; i++) {
    if(filename[i] == '/') {
      b = filename + i + 1;
      len -= (size_t)(b - filename);
      i    = (size_t)-1;
    }
  }
  return len == blen && !strncasecmp(b, base, blen);
}

/* Parse one checksum-manifest line: GNU "hash<ws>[*]name", BSD
 * "SHA256 (name) = hash", or a bare digest (only a match when
 * allow_bare, i.e. a dedicated sidecar file for this image). */
static void
sha_parse_line(sha_parse_t *r, const char *line, size_t len,
               const char *base, int allow_bare) {
  char hash[65];

  while(len && (*line == ' ' || *line == '\t')) {
    line++;
    len--;
  }
  while(len && (line[len - 1] == ' ' || line[len - 1] == '\t' ||
                line[len - 1] == '\r')) {
    len--;
  }
  if(!len) {
    return;
  }
  if(len > 9 && !strncasecmp(line, "SHA256 (", 8)) {
    const char *close = memchr(line, ')', len);
    char        h[65];

    if(close) {
      const char *p = close + 1;
      size_t      left = len - (size_t)(p - line);

      while(left && (*p == ' ' || *p == '\t' || *p == '=')) {
        p++;
        left--;
      }
      if(hex64_at(p, left, h) &&
         name_matches_base(line + 8, (size_t)(close - (line + 8)), base)) {
        sha_note_match(r, h);
      }
    }
    return;
  }
  if(!hex64_at(line, len, hash)) {
    return;
  }
  if(len == 64) {
    sha_note_distinct(r, hash);
    if(allow_bare) {
      sha_note_match(r, hash);
    }
    return;
  }
  {
    size_t pos = 64;

    if(line[pos] != ' ' && line[pos] != '\t') {
      sha_note_distinct(r, hash);
      return;
    }
    while(pos < len && (line[pos] == ' ' || line[pos] == '\t')) {
      pos++;
    }
    if(pos < len && line[pos] == '*') {
      pos++;
    }
    sha_note_distinct(r, hash);
    if(name_matches_base(line + pos, len - pos, base)) {
      sha_note_match(r, hash);
    }
  }
}

static void
sha_parse_text(sha_parse_t *r, const char *text, size_t len,
               const char *base, int allow_bare) {
  const char *p = text;
  const char *end = text + len;

  while(p < end) {
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    size_t      linelen = nl ? (size_t)(nl - p) : (size_t)(end - p);

    sha_parse_line(r, p, linelen, base, allow_bare);
    p += linelen + (nl ? 1 : 0);
  }
}

static int
read_small_file(const char *path, char **out, size_t *outlen,
                size_t cap) {
  int    fd = open(path, O_RDONLY | O_CLOEXEC);
  struct stat st;
  char  *buf;
  size_t done = 0;

  if(fd < 0 || fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
     (uint64_t)st.st_size > cap) {
    if(fd >= 0) {
      close(fd);
    }
    return -1;
  }
  buf = malloc((size_t)st.st_size + 1);
  if(!buf) {
    close(fd);
    return -1;
  }
  while(done < (size_t)st.st_size) {
    ssize_t n = read(fd, buf + done, (size_t)st.st_size - done);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      free(buf);
      close(fd);
      return -1;
    }
    done += (size_t)n;
  }
  close(fd);
  buf[done] = '\0';
  *out     = buf;
  *outlen  = done;
  return 0;
}

int
download_sidecar_reference(const char *path, char sha[65]) {
  char        dir[512], base[256];
  const char *slash;
  DIR        *d;
  int         found = 0, conflict = 0;
  char        found_hash[65] = "";

  if(!path || !sha) {
    return 0;
  }
  sha[0] = '\0';
  slash  = strrchr(path, '/');
  if(slash) {
    size_t dlen = (size_t)(slash - path);

    if(dlen == 0) {
      dlen = 1;
    }
    if(dlen >= sizeof(dir) || strlen(slash + 1) >= sizeof(base)) {
      return 0;
    }
    memcpy(dir, path, dlen);
    dir[dlen] = '\0';
    snprintf(base, sizeof(base), "%s", slash + 1);
  } else {
    snprintf(dir, sizeof(dir), ".");
    snprintf(base, sizeof(base), "%s", path);
  }
  if(!base[0]) {
    return 0;
  }
  d = opendir(dir);
  if(!d) {
    return 0;
  }
  struct dirent *dp;

  while((dp = readdir(d)) != NULL) {
    char   lname[256], full[768];
    size_t blen = strlen(base);
    int    dedicated;

    if(!strcmp(dp->d_name, base) || strlen(dp->d_name) >= sizeof(lname)) {
      continue;
    }
    for(size_t i = 0; dp->d_name[i]; i++) {
      lname[i] = (char)tolower((unsigned char)dp->d_name[i]);
    }
    lname[strlen(dp->d_name)] = '\0';
    size_t nlen = strlen(lname);

    if((nlen > 4 && !strcmp(lname + nlen - 4, ".gpg")) ||
       (nlen > 4 && !strcmp(lname + nlen - 4, ".sig")) ||
       (nlen > 4 && !strcmp(lname + nlen - 4, ".asc"))) {
      continue;
    }
    dedicated = !strncmp(dp->d_name, base, blen) && dp->d_name[blen] == '.';
    if(!dedicated && !strstr(lname, "sha256") &&
       !strstr(lname, "checksum")) {
      continue;
    }
    if(snprintf(full, sizeof(full), "%s/%s", dir, dp->d_name) >=
       (int)sizeof(full)) {
      continue;
    }
    char  *text = NULL;
    size_t tlen = 0;

    if(read_small_file(full, &text, &tlen, 1024 * 1024) != 0) {
      continue;
    }
    sha_parse_t parsed;
    memset(&parsed, 0, sizeof(parsed));
    sha_parse_text(&parsed, text, tlen, base, dedicated);
    free(text);
    if(parsed.conflict) {
      conflict = 1;
    }
    if(parsed.have_match) {
      if(found && strcmp(found_hash, parsed.match) != 0) {
        conflict = 1;
      }
      found = 1;
      snprintf(found_hash, sizeof(found_hash), "%s", parsed.match);
    }
  }
  closedir(d);
  if(conflict) {
    return -1;
  }
  if(found) {
    snprintf(sha, 65, "%s", found_hash);
    return 1;
  }
  return 0;
}

/* Recent downloads, persisted as <download dir>/.ps5iso-config:
 * simple "url="/"name=" line pairs, most recent first.  The file
 * can also be hand-edited (or dropped in via FTP) to queue links
 * without typing them on the console.  Loaded under `lock`. */
#define RECENT_MAX 10
#define RECENT_CONFIG_NAME ".ps5iso-config"

typedef struct {
  char url[DOWNLOAD_MAX_URL];
  char name[DOWNLOAD_MAX_NAME];
  char sha256[65];
} recent_entry_t;

static recent_entry_t g_recent[RECENT_MAX];
static int            g_nrecent;
static int            g_recent_loaded;
static time_t         g_recent_mtime;
static long           g_recent_mtime_nsec;

static void
recent_config_path(char *out, size_t outsz) {
  snprintf(out, outsz, "%s/%s", download_root(), RECENT_CONFIG_NAME);
}

static void
derive_name_from_url(const char *url, char *out, size_t outsz) {
  const char *p = strrchr(url, '/');
  size_t      n;

  if(!p || !p[1]) {
    snprintf(out, outsz, "image.iso");
    return;
  }
  p++;
  n = strcspn(p, "?#");
  if(n == 0 || n >= outsz) {
    snprintf(out, outsz, "image.iso");
    return;
  }
  memcpy(out, p, n);
  out[n] = '\0';
}

static void
recent_emit_locked(const char *url, const char *name, const char *sha) {
  if(!url || !url[0] || g_nrecent >= RECENT_MAX) {
    return;
  }
  snprintf(g_recent[g_nrecent].url, DOWNLOAD_MAX_URL, "%s", url);
  snprintf(g_recent[g_nrecent].name, DOWNLOAD_MAX_NAME, "%s",
           name ? name : "");
  snprintf(g_recent[g_nrecent].sha256,
           sizeof(g_recent[g_nrecent].sha256), "%s", sha ? sha : "");
  g_nrecent++;
}

static void
recent_load_locked(void) {
  char        path[640];
  struct stat st;
  char       *text = NULL;
  size_t      tlen = 0;
  char        pending_url[DOWNLOAD_MAX_URL] = "";
  char        pending_name[DOWNLOAD_MAX_NAME] = "";
  char        pending_sha[65] = "";

  recent_config_path(path, sizeof(path));
  if(stat(path, &st) != 0) {
    g_nrecent = 0;
    g_recent_loaded = 1;
    g_recent_mtime = 0;
    g_recent_mtime_nsec = 0;
    return;
  }
  if(g_recent_loaded && st.st_mtime == g_recent_mtime &&
     (long)st.st_mtim.tv_nsec == g_recent_mtime_nsec) {
    return;
  }
  g_nrecent = 0;
  if(read_small_file(path, &text, &tlen, 64 * 1024) == 0) {
    char *save = NULL;
    char *line;

    for(line = strtok_r(text, "\n", &save); line;
        line = strtok_r(NULL, "\n", &save)) {
      size_t len = strlen(line);

      while(len && (line[len - 1] == '\r' || line[len - 1] == ' ' ||
                    line[len - 1] == '\t')) {
        line[--len] = '\0';
      }
      if(line[0] == '#' || !line[0]) {
        continue;
      }
      if(!strncmp(line, "url=", 4)) {
        recent_emit_locked(pending_url, pending_name, pending_sha);
        snprintf(pending_url, sizeof(pending_url), "%s", line + 4);
        pending_name[0] = '\0';
        pending_sha[0] = '\0';
      } else if(!strncmp(line, "name=", 5) && pending_url[0]) {
        snprintf(pending_name, sizeof(pending_name), "%s", line + 5);
      } else if(!strncmp(line, "sha256=", 7) && pending_url[0]) {
        snprintf(pending_sha, sizeof(pending_sha), "%s", line + 7);
        recent_emit_locked(pending_url, pending_name, pending_sha);
        pending_url[0] = '\0';
        pending_name[0] = '\0';
        pending_sha[0] = '\0';
      } else if(!strncasecmp(line, "http://", 7) ||
                !strncasecmp(line, "https://", 8) ||
                !strncasecmp(line, "magnet:?", 8)) {
        char nm[DOWNLOAD_MAX_NAME];

        recent_emit_locked(pending_url, pending_name, pending_sha);
        derive_name_from_url(line, nm, sizeof(nm));
        recent_emit_locked(line, nm, "");
        pending_url[0] = '\0';
        pending_name[0] = '\0';
        pending_sha[0] = '\0';
      }
    }
    recent_emit_locked(pending_url, pending_name, pending_sha);
    free(text);
  }
  g_recent_loaded     = 1;
  g_recent_mtime      = st.st_mtime;
  g_recent_mtime_nsec = (long)st.st_mtim.tv_nsec;
}

/* Open a config temp file for writing without ever following a
 * planted symlink at the predictable "<config>.tmp<pid>" name: the
 * temp is created O_EXCL|O_NOFOLLOW, and on EEXIST the stale name is
 * unlinked (removing the link itself, never its target) and creation
 * retried once.  Returns NULL on failure (callers treat the save as
 * best-effort history, exactly as with the old fopen). */
static FILE *
config_tmp_open(const char *tmp) {
  for(int attempt = 0; attempt < 2; attempt++) {
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                  0644);

    if(fd >= 0) {
      FILE *f = fdopen(fd, "w");

      if(f) {
        return f;
      }
      close(fd);
      return NULL;
    }
    if(errno != EEXIST || attempt == 1) {
      return NULL;
    }
    unlink(tmp);
  }
  return NULL;
}

static void
recent_save_locked(void) {
  char path[640], tmp[680];
  FILE *f;

  recent_config_path(path, sizeof(path));
  if(port_mkdir_p(download_root(), 0777) != 0) {
    return;
  }
  snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
  f = config_tmp_open(tmp);
  if(!f) {
    return;
  }
  fprintf(f,
          "# PS5 USB ISO Manager download config: recent downloads,\n"
          "# most recent first. Add \"url=\" / \"name=\" pairs (or bare\n"
          "# URLs) to queue links without typing them on the console.\n");
  for(int i = 0; i < g_nrecent; i++) {
    fprintf(f, "url=%s\nname=%s\n", g_recent[i].url, g_recent[i].name);
    if(g_recent[i].sha256[0]) {
      fprintf(f, "sha256=%s\n", g_recent[i].sha256);
    }
  }
  if(fflush(f) != 0 || fsync(fileno(f)) != 0) {
    fclose(f);
    unlink(tmp);
    return;
  }
  fclose(f);
  if(rename(tmp, path) != 0) {
    unlink(tmp);
  }
}

static void
record_recent(const char *url, const char *name, const char *sha) {
  recent_entry_t entry;
  recent_entry_t rebuilt[RECENT_MAX];
  int            n = 0;
  char          *query;

  if(!url || !*url) {
    return;
  }
  memset(&entry, 0, sizeof(entry));
  snprintf(entry.url, sizeof(entry.url), "%s", url);
  /* Signed/private URLs must not be persisted: keep only
   * scheme+host+path.  A redacted link cannot be replayed, which
   * is deliberate — history is context, not a credential store. */
  query = strchr(entry.url, '?');
  if(query) {
    *query = '\0';
  }
  if(name && *name) {
    snprintf(entry.name, sizeof(entry.name), "%s", name);
  } else {
    derive_name_from_url(entry.url, entry.name, sizeof(entry.name));
  }
  if(sha && *sha) {
    snprintf(entry.sha256, sizeof(entry.sha256), "%s", sha);
  }
  pthread_mutex_lock(&lock);
  recent_load_locked();
  rebuilt[n++] = entry;
  for(int i = 0; i < g_nrecent && n < RECENT_MAX; i++) {
    if(strcmp(g_recent[i].url, entry.url) != 0) {
      rebuilt[n++] = g_recent[i];
    }
  }
  memcpy(g_recent, rebuilt, sizeof(recent_entry_t) * (size_t)n);
  g_nrecent = n;
  recent_save_locked();
  pthread_mutex_unlock(&lock);
}


/* Checksum receipts: durable provenance for downloaded artifacts,
 * deliberately separate from the recent-link history above.
 * Clearing history never touches receipts, and history eviction
 * (10 entries) cannot evict receipts (50).  A receipt binds the
 * artifact basename to the (query-redacted) source URL and the
 * published byte size, so a later flash/check of that exact file
 * resolves the same digest the download was verified against. */
#define RECEIPTS_MAX 50
#define RECEIPTS_CONFIG_NAME ".ps5iso-receipts"

typedef struct {
  char     url[DOWNLOAD_MAX_URL];
  char     name[DOWNLOAD_MAX_NAME];
  char     sha256[65];
  uint64_t size;
} receipt_entry_t;

static receipt_entry_t g_receipts[RECEIPTS_MAX];
static int             g_nreceipts;
static int             g_receipts_loaded;
static time_t          g_receipts_mtime;
static long            g_receipts_mtime_nsec;

static void
receipts_config_path(char *out, size_t outsz) {
  snprintf(out, outsz, "%s/%s", download_root(), RECEIPTS_CONFIG_NAME);
}

static void
receipts_emit_locked(const char *url, const char *name, const char *sha,
                     const char *size_str) {
  if(!url || !url[0] || !name || !name[0] || !sha || !sha[0] ||
     g_nreceipts >= RECEIPTS_MAX) {
    return;
  }
  snprintf(g_receipts[g_nreceipts].url, DOWNLOAD_MAX_URL, "%s", url);
  snprintf(g_receipts[g_nreceipts].name, DOWNLOAD_MAX_NAME, "%s", name);
  snprintf(g_receipts[g_nreceipts].sha256, 65, "%s", sha);
  g_receipts[g_nreceipts].size = size_str ? strtoull(size_str, NULL, 10) : 0;
  g_nreceipts++;
}

static void
receipts_load_locked(void) {
  char        path[640];
  struct stat st;
  char       *text = NULL;
  size_t      tlen = 0;
  char        p_url[DOWNLOAD_MAX_URL] = "";
  char        p_name[DOWNLOAD_MAX_NAME] = "";
  char        p_sha[65] = "";
  char        p_size[32] = "";

  receipts_config_path(path, sizeof(path));
  if(stat(path, &st) != 0) {
    g_nreceipts = 0;
    g_receipts_loaded = 1;
    g_receipts_mtime = 0;
    g_receipts_mtime_nsec = 0;
    return;
  }
  if(g_receipts_loaded && st.st_mtime == g_receipts_mtime &&
     (long)st.st_mtim.tv_nsec == g_receipts_mtime_nsec) {
    return;
  }
  g_nreceipts = 0;
  if(read_small_file(path, &text, &tlen, 256 * 1024) == 0) {
    char *save = NULL;
    char *line;

    for(line = strtok_r(text, "\n", &save); line;
        line = strtok_r(NULL, "\n", &save)) {
      size_t len = strlen(line);

      while(len && (line[len - 1] == '\r' || line[len - 1] == ' ' ||
                    line[len - 1] == '\t')) {
        line[--len] = '\0';
      }
      if(line[0] == '#' || !line[0]) {
        continue;
      }
      if(!strncmp(line, "url=", 4)) {
        receipts_emit_locked(p_url, p_name, p_sha, p_size);
        snprintf(p_url, sizeof(p_url), "%s", line + 4);
        p_name[0] = '\0';
        p_sha[0] = '\0';
        p_size[0] = '\0';
      } else if(!strncmp(line, "name=", 5) && p_url[0]) {
        snprintf(p_name, sizeof(p_name), "%s", line + 5);
      } else if(!strncmp(line, "sha256=", 7) && p_url[0]) {
        snprintf(p_sha, sizeof(p_sha), "%s", line + 7);
      } else if(!strncmp(line, "size=", 5) && p_url[0]) {
        snprintf(p_size, sizeof(p_size), "%s", line + 5);
        receipts_emit_locked(p_url, p_name, p_sha, p_size);
        p_url[0] = '\0';
        p_name[0] = '\0';
        p_sha[0] = '\0';
        p_size[0] = '\0';
      }
    }
    receipts_emit_locked(p_url, p_name, p_sha, p_size);
    free(text);
  }
  g_receipts_loaded     = 1;
  g_receipts_mtime      = st.st_mtime;
  g_receipts_mtime_nsec = (long)st.st_mtim.tv_nsec;
}

static void
receipts_save_locked(void) {
  char path[640], tmp[680];
  FILE *f;

  receipts_config_path(path, sizeof(path));
  if(port_mkdir_p(download_root(), 0777) != 0) {
    return;
  }
  snprintf(tmp, sizeof(tmp), "%s.tmp%ld", path, (long)getpid());
  f = config_tmp_open(tmp);
  if(!f) {
    return;
  }
  fprintf(f,
          "# PS5 USB ISO Manager checksum receipts: artifact name,\n"
          "# source URL (query redacted) and published size for each\n"
          "# checksum-verified download. Kept when recent-link\n"
          "# history is cleared.\n");
  for(int i = 0; i < g_nreceipts; i++) {
    fprintf(f, "url=%s\nname=%s\nsha256=%s\nsize=%llu\n",
            g_receipts[i].url, g_receipts[i].name, g_receipts[i].sha256,
            (unsigned long long)g_receipts[i].size);
  }
  if(fflush(f) != 0 || fsync(fileno(f)) != 0) {
    fclose(f);
    unlink(tmp);
    return;
  }
  fclose(f);
  if(rename(tmp, path) != 0) {
    unlink(tmp);
  }
}

static void
record_receipt(const char *url, const char *name, const char *sha,
               uint64_t size) {
  receipt_entry_t entry;
  receipt_entry_t rebuilt[RECEIPTS_MAX];
  char           *query;
  int             n = 0;

  if(!url || !*url || !name || !*name || !sha || !*sha) {
    return;
  }
  memset(&entry, 0, sizeof(entry));
  snprintf(entry.url, sizeof(entry.url), "%s", url);
  query = strchr(entry.url, '?');
  if(query) {
    *query = '\0';
  }
  snprintf(entry.name, sizeof(entry.name), "%s", name);
  snprintf(entry.sha256, sizeof(entry.sha256), "%s", sha);
  entry.size = size;

  pthread_mutex_lock(&lock);
  receipts_load_locked();
  rebuilt[n++] = entry;
  for(int i = 0; i < g_nreceipts && n < RECEIPTS_MAX; i++) {
    if(strcmp(g_receipts[i].name, entry.name) != 0 ||
       strcmp(g_receipts[i].url, entry.url) != 0) {
      rebuilt[n++] = g_receipts[i];
    }
  }
  memcpy(g_receipts, rebuilt, sizeof(receipt_entry_t) * (size_t)n);
  g_nreceipts = n;
  receipts_save_locked();
  pthread_mutex_unlock(&lock);
}

/* Checksum recorded when this exact file (by name, directly in the
 * download root) was downloaded — the provenance that lets an
 * explicitly upstream-approved download flash later without
 * falling back to a stale preset pin for its canonical name. */
int
download_recent_reference(const char *path, char sha[65]) {
  const char *root;
  const char *slash;
  const char *base;
  size_t      dlen, rlen;
  struct stat st;
  uint64_t    fsize = 0;
  int         have_stat, found = 0, conflict = 0;
  char        found_sha[65] = "";

  if(!path || !sha) {
    return 0;
  }
  sha[0] = '\0';
  root   = download_root();
  slash  = strrchr(path, '/');
  if(!slash || !slash[1]) {
    return 0;
  }
  dlen = (size_t)(slash - path);
  rlen = strlen(root);
  while(rlen > 1 && root[rlen - 1] == '/') {
    rlen--;
  }
  if(dlen != rlen || strncmp(path, root, rlen) != 0) {
    return 0;
  }
  base      = slash + 1;
  have_stat = stat(path, &st) == 0;
  if(have_stat) {
    fsize = (uint64_t)st.st_size;
  }
  pthread_mutex_lock(&lock);
  receipts_load_locked();
  for(int i = 0; i < g_nreceipts; i++) {
    if(strcmp(g_receipts[i].name, base) != 0) {
      continue;
    }
    if(g_receipts[i].size && have_stat && g_receipts[i].size != fsize) {
      continue;
    }
    if(found && strcmp(found_sha, g_receipts[i].sha256) != 0) {
      conflict = 1;
    }
    found = 1;
    snprintf(found_sha, sizeof(found_sha), "%s", g_receipts[i].sha256);
  }
  pthread_mutex_unlock(&lock);
  if(conflict) {
    return -1;
  }
  if(found) {
    snprintf(sha, 65, "%s", found_sha);
    return 1;
  }
  return 0;
}


void
download_clear_recent(void) {
  pthread_mutex_lock(&lock);
  g_nrecent = 0;
  recent_save_locked();
  g_recent_loaded = 0;
  pthread_mutex_unlock(&lock);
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

  claim_fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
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
  const char *root = download_root();
  char path[512], stage[512], payload[sizeof(stage) + 32];
  char err[256] = "", sha[65] = "";
  int fd = -1, dirfd = -1, rc = -1, staged = 0;
  struct stat st;

  if(snprintf(path, sizeof(path), "%s/%s", root, request.name) >= (int)sizeof(path) ||
     snprintf(stage, sizeof(stage), "%s/.download-XXXXXX", root) >= (int)sizeof(stage)) {
    snprintf(err, sizeof(err), "Download directory path is too long");
    goto finish;
  }
  if(port_mkdir_p(root, 0777) != 0 && errno != EEXIST) {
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
  fd = open(payload, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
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
      int mfd = open(metadata, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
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
               "Preset %.16s SHA-256 mismatch; refusing to save. "
               "Got %.64s, want %.64s (pin unchanged)",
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
  if(rc == 0) {
    record_recent(request.url, request.name, request.sha256);
    record_receipt(request.url, request.name, request.sha256,
                   (uint64_t)st.st_size);
  }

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

/* ------------------------------------------------------------------ */
/* preset publisher-checksum recheck                                   */
/* ------------------------------------------------------------------ */

static download_preset_check_t preset_check_state;
static pthread_mutex_t         preset_check_lock = PTHREAD_MUTEX_INITIALIZER;

/* Progress callback for preset_check_task: enforces the manifest size
 * cap DURING the transfer.  preset_check_task previously passed
 * progress=NULL, so its transfer_limits_t could never fire and an
 * oversize (or lying-Content-Length) manifest was written to the temp
 * file in full before the read-back truncation noticed.  Deliberately
 * does not touch the download status fields the shared progress()
 * maintains for real downloads. */
static int
preset_check_progress(void *context, uint64_t bytes, uint64_t total) {
  transfer_limits_t *limits = (transfer_limits_t *)context;

  if(!limits) {
    return 0;
  }
  if(bytes > limits->limit || (total && total > limits->limit)) {
    limits->exceeded = 1;
    return 1;
  }
  return 0;
}

static void
preset_check_fail(const char *msg) {
  pthread_mutex_lock(&preset_check_lock);
  preset_check_state.state = 4;
  preset_check_state.busy  = 0;
  snprintf(preset_check_state.error, sizeof(preset_check_state.error), "%s",
           msg);
  pthread_mutex_unlock(&preset_check_lock);
}

static void *
preset_check_task(void *arg) {
  download_preset_t        preset = (download_preset_t)(intptr_t)arg;
  download_preset_info_t   info;
  char                     err[256] = "";
  char                     tmpl[768];
  char                    *text = NULL;
  size_t                   tlen = 0;
  int                      fd = -1;

  if(!download_preset_lookup(download_preset_id(preset), &info)) {
    preset_check_fail("unknown preset");
    return NULL;
  }
  if(port_mkdir_p(download_root(), 0777) != 0) {
    preset_check_fail("cannot create the download directory");
    return NULL;
  }
  snprintf(tmpl, sizeof(tmpl), "%s/.preset-check-XXXXXX", download_root());
  fd = mkstemp(tmpl);
  if(fd < 0) {
    preset_check_fail("cannot create a temporary file for the checksum check");
    return NULL;
  }
  {
    transfer_limits_t limits = { .limit = 1024 * 1024 };

    if(download_http(info.checksum_url, fd, preset_check_progress, &limits,
                     err, sizeof(err)) != 0) {
      preset_check_fail(limits.exceeded
                            ? "publisher checksum manifest is larger than 1 MiB"
                            : (err[0] ? err : "failed to fetch the publisher checksum manifest"));
      goto done;
    }
  }
  if(lseek(fd, 0, SEEK_SET) < 0) {
    preset_check_fail("cannot read back the publisher checksum manifest");
    goto done;
  }
  text = malloc(1024 * 1024 + 1);
  if(!text) {
    preset_check_fail("out of memory during the checksum check");
    goto done;
  }
  while(tlen <= 1024 * 1024) {
    ssize_t n = read(fd, text + tlen, (1024 * 1024 + 1) - tlen);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    tlen += (size_t)n;
  }
  {
    sha_parse_t parsed;
    const char *upstream;
    /* A bare digest is trusted only from a manifest dedicated to
     * this artifact (its URL names the artifact, e.g.
     * "<artifact>-CHECKSUM"); a shared manifest must name the
     * artifact in a row — never guess from another file's row. */
    int dedicated_bare = strstr(info.checksum_url, info.artifact) != NULL;

    memset(&parsed, 0, sizeof(parsed));
    sha_parse_text(&parsed, text, tlen, info.artifact, dedicated_bare);
    upstream = parsed.have_match ? parsed.match : "";
    if(parsed.conflict) {
      preset_check_fail("publisher manifest has conflicting rows for the artifact");
    } else if(!upstream[0]) {
      char msg[320];

      snprintf(msg, sizeof(msg),
               "no checksum row for %s in the publisher manifest",
               info.artifact);
      preset_check_fail(msg);
    } else {
      pthread_mutex_lock(&preset_check_lock);
      snprintf(preset_check_state.upstream_sha256,
               sizeof(preset_check_state.upstream_sha256), "%s", upstream);
      preset_check_state.state =
          strcasecmp(upstream, info.sha256) != 0 ? 3 : 2;
      preset_check_state.error[0] = '\0';
      preset_check_state.busy     = 0;
      pthread_mutex_unlock(&preset_check_lock);
    }
  }

done:
  if(fd >= 0) {
    close(fd);
    unlink(tmpl);
  }
  free(text);
  return NULL;
}

int
download_preset_check(const char *preset_id, char *err, size_t errlen) {
  download_preset_info_t info;
  pthread_t              thread;

  if(!preset_id || !download_preset_lookup(preset_id, &info)) {
    if(err && errlen) {
      snprintf(err, errlen, "Unknown download preset");
    }
    return -1;
  }
  pthread_mutex_lock(&preset_check_lock);
  if(preset_check_state.busy) {
    pthread_mutex_unlock(&preset_check_lock);
    if(err && errlen) {
      snprintf(err, errlen, "A preset checksum check is already running");
    }
    return -2;
  }
  memset(preset_check_state.preset, 0, sizeof(preset_check_state.preset));
  memset(preset_check_state.upstream_sha256, 0,
         sizeof(preset_check_state.upstream_sha256));
  memset(preset_check_state.error, 0, sizeof(preset_check_state.error));
  snprintf(preset_check_state.preset, sizeof(preset_check_state.preset), "%s",
           info.id);
  snprintf(preset_check_state.pin_sha256,
           sizeof(preset_check_state.pin_sha256), "%s", info.sha256);
  preset_check_state.state = 1;
  preset_check_state.busy  = 1;
  pthread_mutex_unlock(&preset_check_lock);

  if(pthread_create(&thread, NULL, preset_check_task,
                    (void *)(intptr_t)info.preset) != 0) {
    preset_check_fail("cannot start the checksum check thread");
    if(err && errlen) {
      snprintf(err, errlen, "Cannot start the checksum check");
    }
    return -1;
  }
  pthread_detach(thread);
  return 0;
}

void
download_preset_check_status(download_preset_check_t *out) {
  pthread_mutex_lock(&preset_check_lock);
  *out = preset_check_state;
  pthread_mutex_unlock(&preset_check_lock);
}

void
download_status(download_status_t *out) {
  pthread_mutex_lock(&lock);
  recent_load_locked();
  *out          = status;
  out->nrecent  = g_nrecent;
  for(int i = 0; i < g_nrecent; i++) {
    memcpy(out->recent[i].url, g_recent[i].url, DOWNLOAD_MAX_URL);
    memcpy(out->recent[i].name, g_recent[i].name, DOWNLOAD_MAX_NAME);
    memcpy(out->recent[i].sha256, g_recent[i].sha256,
           sizeof(out->recent[i].sha256));
  }
  pthread_mutex_unlock(&lock);
}
