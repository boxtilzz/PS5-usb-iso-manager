/* PS5 Etcher - pinned Bluefin preset downloads (backend only).
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Run via test/run-download-preset.sh.  Links the real src/download.c
 * against a stub transport that serves fixed canned bytes, so no
 * network is involved: every preset download here must fail its
 * pinned digest and publish nothing, which is exactly the fail-closed
 * behaviour a stale or tampered upstream object must get.  The
 * positive publish path (hash matches, file appears) is covered by
 * the custom-download case at the end, through the same worker code.
 */
#define _GNU_SOURCE
#include "download.h"
#include "download_transport.h"
#include "sha256.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SERVER_SHA "7d2f94a16a4004b9545d92b9f231a332e4275b6f0afff0432ef68fa4df60b354"
#define SERVER_NAME "bluefin-server-installer_26.12.3412.raw"
#define SERVER_URL \
  "https://github.com/projectbluefin/server/releases/download/" \
  "v26.12.3412/bluefin-server-installer_26.12.3412.raw"
#define WORKSTATION_SHA "0c10b43d2b425a5fabb28051dc199533c8669d59399e8660b7b238c2f2991e6b"
#define WORKSTATION_NAME "bluefin-stable-x86_64.iso"
#define WORKSTATION_URL "https://projectbluefin.dev/bluefin-stable-x86_64.iso"

static unsigned char canned[8192];
static char seen_url[DOWNLOAD_MAX_URL];
static int seen_url_set;
/* When set, the stub transport creates this destination file (with
 * sentinel bytes) mid-download, simulating a file that appears
 * between the worker's up-front existence check and publish. */
static char race_path[600];
#define RACE_SENTINEL "SENTINEL-pre-existing-image-must-survive\n"
/* When set, the SHA256SUMS manifest served to preset rechecks is
 * oversize (>1 MiB); the stub honours the progress contract chunk by
 * chunk like the real transport. */
static int oversize_manifest;

static void
fail(const char *what) {
  fprintf(stderr, "FAIL: %s\n", what);
  exit(1);
}

static void
ok(const char *what) {
  printf("ok: %s\n", what);
}

static void
expect(int cond, const char *what) {
  if(!cond) {
    fail(what);
  }
  ok(what);
}

/* --- stubs replacing the platform/transport layers in download.c --- */

int
platform_is_ps5(void) {
  return 0;
}

int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  (void)err;
  (void)errlen;
  snprintf(seen_url, sizeof(seen_url), "%s", url);
  seen_url_set = 1;
  if(race_path[0]) {
    int rfd = open(race_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if(rfd >= 0) {
      ssize_t wr = write(rfd, RACE_SENTINEL, strlen(RACE_SENTINEL));
      (void)wr;
      close(rfd);
    }
    race_path[0] = '\0';
  }
  static char manifest[256];
  const unsigned char *serve     = canned;
  size_t               serve_len = sizeof(canned);

  if(strstr(url, "SHA256SUMS")) {
    snprintf(manifest, sizeof(manifest), "%s  %s\n", SERVER_SHA, SERVER_NAME);
    serve     = (const unsigned char *)manifest;
    serve_len = strlen(manifest);
  } else if(strstr(url, "CHECKSUM")) {
    /* Dedicated per-artifact manifest as a bare digest: accepted
     * only because the URL names the artifact (dedicated_bare). */
    snprintf(manifest, sizeof(manifest),
             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n");
    serve     = (const unsigned char *)manifest;
    serve_len = strlen(manifest);
  }
  size_t done = 0;

  if(oversize_manifest && strstr(url, "SHA256SUMS")) {
    static unsigned char big[8192];
    size_t               total = 2 * 1024 * 1024;

    memset(big, 'a', sizeof(big));
    while(done < total) {
      size_t   chunk = total - done > sizeof(big) ? sizeof(big) : total - done;
      ssize_t  n     = write(out_fd, big, chunk);

      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        return -1;
      }
      done += (size_t)n;
      if(progress && progress(context, done, done)) {
        return 1; /* caller size cap: stop like the real transport */
      }
    }
    return 0;
  }

  while(done < serve_len) {
    ssize_t n = write(out_fd, serve + done, serve_len - done);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      return -1;
    }
    done += (size_t)n;
  }
  if(progress && progress(context, done, done)) {
    return 1;
  }
  return 0;
}

/* --- helpers --- */

static void
wait_idle(download_status_t *out) {
  for(int i = 0; i < 500; i++) {
    download_status(out);
    if(!out->busy) {
      return;
    }
    usleep(10000);
  }
  fail("download worker never went idle");
}

/* Wait for THIS preset job to finish: mere idleness is not enough,
 * because the previous job's terminal state is also idle and a
 * fast worker can be missed between polls.  The preset+pin pair
 * is unique per job, so require the snapshot to carry it. */
static void
wait_idle_preset(download_status_t *out, download_preset_t preset,
                 const char *sha) {
  for(int i = 0; i < 5000; i++) {
    download_status(out);
    if(!out->busy && out->preset == preset &&
       !strcmp(out->expected_sha256, sha)) {
      return;
    }
    usleep(2000);
  }
  fail("preset download worker never went idle");
}

static int
wait_preset_check(download_preset_check_t *out) {
  for(int i = 0; i < 500; i++) {
    download_preset_check_status(out);
    if(!out->busy) {
      return 0;
    }
    usleep(10000);
  }
  return -1;
}

static int
staging_present(const char *dirpath) {
  DIR *d = opendir(dirpath);
  struct dirent *dp;
  int found = 0;

  if(!d) {
    return 0;
  }
  while((dp = readdir(d)) != NULL) {
    if(!strncmp(dp->d_name, ".download-", 10)) {
      found = 1;
    }
  }
  closedir(d);
  return found;
}

static void
canned_sha(char hex[65]) {
  unsigned char digest[32];
  sha256_ctx_t hash;

  sha256_init(&hash);
  sha256_update(&hash, canned, sizeof(canned));
  sha256_final(&hash, digest);
  sha256_hex(digest, hex);
}

int
main(void) {
  char dir[] = "/tmp/opencode/download-preset-test-XXXXXX";
  char err[256];
  char sha[65], want[65];
  download_preset_info_t info;
  download_status_t st;

  for(size_t i = 0; i < sizeof(canned); i++) {
    canned[i] = (unsigned char)(i * 31u + 7u);
  }
  canned_sha(want);

  if(!mkdtemp(dir)) {
    fail("mkdtemp");
  }
  setenv("ETCHER_DOWNLOAD_DIR", dir, 1);

  /* lookup table */
  expect(download_preset_lookup("bluefin-server", &info) == 1 &&
             info.preset == DOWNLOAD_PRESET_BLUEFIN_SERVER &&
             !strcmp(info.id, "bluefin-server") &&
             !strcmp(info.artifact, SERVER_NAME) &&
             !strcmp(info.url, SERVER_URL) &&
             !strcmp(info.sha256, SERVER_SHA) &&
             info.size == 967344640ull &&
             info.checksum_url &&
             strstr(info.checksum_url, "/v26.12.3412/SHA256SUMS") &&
             info.guide_url && strstr(info.guide_url, "docs.projectbluefin.io/server"),
         "server preset row is the pinned v26.12.3412 release");
  expect(download_preset_lookup("bluefin", &info) == 1 &&
             info.preset == DOWNLOAD_PRESET_BLUEFIN &&
             !strcmp(info.artifact, WORKSTATION_NAME) &&
             !strcmp(info.url, WORKSTATION_URL) &&
             !strcmp(info.sha256, WORKSTATION_SHA) &&
             info.size == 5903499776ull,
         "workstation preset row is the vetted rolling build");
  expect(!download_preset_lookup("bluefin_server", NULL) &&
             !download_preset_lookup("Bluefin", NULL) &&
             !download_preset_lookup("", NULL) &&
             !download_preset_lookup(NULL, NULL),
         "lookup rejects non-exact preset ids");
  expect(!strcmp(download_preset_id(DOWNLOAD_PRESET_BLUEFIN), "bluefin") &&
             !strcmp(download_preset_id(DOWNLOAD_PRESET_BLUEFIN_SERVER), "bluefin-server") &&
             !strcmp(download_preset_id(DOWNLOAD_PRESET_NONE), ""),
         "preset id strings");

  /* restart-proof reference reuse (by canonical basename) */
  expect(download_preset_reference("/data/PS5ISOManagerDownloads/" SERVER_NAME, sha) == 1 &&
             !strcmp(sha, SERVER_SHA),
         "reference resolves a saved server preset by path");
  expect(download_preset_reference(WORKSTATION_NAME, sha) == 1 &&
             !strcmp(sha, WORKSTATION_SHA),
         "reference resolves a bare workstation artifact name");
  expect(download_preset_reference("/data/PS5ISOManagerDownloads/renamed-backup.iso", sha) == 0 &&
             sha[0] == '\0',
         "renamed copies get no preset reference");
  expect(download_preset_reference(NULL, sha) == 0 && sha[0] == '\0' &&
             download_preset_reference(WORKSTATION_NAME, NULL) == 0,
         "reference rejects NULL inputs");

  /* invalid preset starts nothing */
  err[0] = '\0';
  expect(download_start_preset("bluefin-server2", err, sizeof(err)) == -1 && err[0] &&
             download_start_preset(NULL, err, sizeof(err)) == -1,
         "unknown presets are rejected synchronously");
  download_status(&st);
  expect(!st.busy && !strcmp(st.state, "idle"), "rejected preset left the worker idle");

  /* canned bytes vs the server pin: size gate fires first (8192 bytes
   * is not the pinned 967,344,640), nothing is published. */
  seen_url_set = 0;
  err[0] = '\0';
  expect(download_start_preset("bluefin-server", err, sizeof(err)) == 0, "server preset accepted");
  wait_idle_preset(&st, DOWNLOAD_PRESET_BLUEFIN_SERVER, SERVER_SHA);
  expect(seen_url_set && !strcmp(seen_url, SERVER_URL), "worker fetched the immutable server URL");
  expect(!strcmp(st.state, "error") && !st.sha_checked &&
             st.preset == DOWNLOAD_PRESET_BLUEFIN_SERVER &&
             !strcmp(st.expected_sha256, SERVER_SHA),
         "server preset failure carries preset + pinned digest in status");
  {
    char published[600];
    snprintf(published, sizeof(published), "%s/%s", dir, SERVER_NAME);
    expect(access(published, F_OK) != 0 && errno == ENOENT,
           "size-gated preset download published nothing");
  }
  expect(strstr(st.error, "size") != NULL, "size-gate error names the failure");

  /* canned bytes vs the workstation pin: same fail-closed shape. */
  seen_url_set = 0;
  expect(download_start_preset("bluefin", err, sizeof(err)) == 0, "workstation preset accepted");
  wait_idle_preset(&st, DOWNLOAD_PRESET_BLUEFIN, WORKSTATION_SHA);
  expect(seen_url_set && !strcmp(seen_url, WORKSTATION_URL) &&
             !strcmp(st.state, "error") && !st.sha_checked &&
             st.preset == DOWNLOAD_PRESET_BLUEFIN &&
             !strcmp(st.expected_sha256, WORKSTATION_SHA),
         "workstation preset fetched the rolling URL and failed closed");
  {
    char published[600];
    snprintf(published, sizeof(published), "%s/%s", dir, WORKSTATION_NAME);
    expect(access(published, F_OK) != 0 && errno == ENOENT,
           "workstation preset download published nothing");
  }

  /* Symlink fixtures for the config saves below: a planted symlink at
   * the predictable ".ps5iso-config.tmp<pid>" / ".ps5iso-receipts.tmp
   * <pid>" temp names must never be followed (fopen "w" would truncate
   * the victim).  Fix: O_EXCL create (unlink the stale temp, retry
   * once) in recent_save_locked/receipts_save_locked. */
  {
    char   victim_r[600], victim_c[600], link_r[640], link_c[640];
    char const *sentinel = "VICTIM-MUST-SURVIVE\n";
    int    fd2;

    snprintf(victim_r, sizeof(victim_r), "%s/victim-receipts.txt", dir);
    snprintf(victim_c, sizeof(victim_c), "%s/victim-recent.txt", dir);
    snprintf(link_r, sizeof(link_r), "%s/.ps5iso-receipts.tmp%ld", dir,
             (long)getpid());
    snprintf(link_c, sizeof(link_c), "%s/.ps5iso-config.tmp%ld", dir,
             (long)getpid());
    fd2 = open(victim_r, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 &&
               write(fd2, sentinel, strlen(sentinel)) > 0 && close(fd2) == 0,
           "receipts symlink victim fixture created");
    fd2 = open(victim_c, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 &&
               write(fd2, sentinel, strlen(sentinel)) > 0 && close(fd2) == 0,
           "recent-config symlink victim fixture created");
    expect(symlink(victim_r, link_r) == 0 && symlink(victim_c, link_c) == 0,
           "temp-config symlinks planted at predictable save names");
  }

  /* custom download with the correct supplied digest still publishes
   * through the shared worker (regression for the start refactor). */
  expect(download_start("https://example.invalid/custom.iso", "custom.iso", want, 0,
                        err, sizeof(err)) == 0,
         "custom download accepted");
  wait_idle(&st);
  {
    char published[600];
    struct stat pst;
    snprintf(published, sizeof(published), "%s/custom.iso", dir);
    expect(!strcmp(st.state, "done") && st.sha_checked && !strcmp(st.sha256, want) &&
               st.preset == DOWNLOAD_PRESET_NONE && !strcmp(st.expected_sha256, want) &&
               stat(published, &pst) == 0 && pst.st_size == (off_t)sizeof(canned),
           "custom download with matching digest publishes and checks");
  }
  {
    /* Both config saves ran during the successful publish above:
     * neither planted temp symlink may have been followed. */
    char   victim[600], buf[128] = "";
    int    fd2;
    ssize_t nrd;

    snprintf(victim, sizeof(victim), "%s/victim-receipts.txt", dir);
    fd2 = open(victim, O_RDONLY);
    nrd = fd2 >= 0 ? read(fd2, buf, sizeof(buf) - 1) : -1;
    if(fd2 >= 0) {
      close(fd2);
    }
    expect(nrd > 0 && !strcmp(buf, "VICTIM-MUST-SURVIVE\n"),
           "receipts save did not follow planted temp symlink");
    memset(buf, 0, sizeof(buf));
    snprintf(victim, sizeof(victim), "%s/victim-recent.txt", dir);
    fd2 = open(victim, O_RDONLY);
    nrd = fd2 >= 0 ? read(fd2, buf, sizeof(buf) - 1) : -1;
    if(fd2 >= 0) {
      close(fd2);
    }
    expect(nrd > 0 && !strcmp(buf, "VICTIM-MUST-SURVIVE\n"),
           "recent-config save did not follow planted temp symlink");
  }

  /* wrong supplied digest still refuses to publish (existing gate). */
  expect(download_start("https://example.invalid/custom2.iso", "custom2.iso", SERVER_SHA, 0,
                        err, sizeof(err)) == 0,
         "custom mismatch download accepted");
  wait_idle(&st);
  {
    char published[600];
    snprintf(published, sizeof(published), "%s/custom2.iso", dir);
    expect(!strcmp(st.state, "error") && !st.sha_checked && access(published, F_OK) != 0 &&
               strstr(st.error, "SHA-256 mismatch") != NULL,
           "custom digest mismatch publishes nothing");
  }

  /* A destination that appears mid-download (after the up-front
   * existence check) must never be overwritten at publish time,
   * whichever publish mechanism the filesystem supports, and the
   * staging directory must still be cleaned up.  Run under
   * test/linkat_fail_preload.c (LD_PRELOAD) this same case proves
   * the O_EXCL-claim fallback refuses identically. */
  snprintf(race_path, sizeof(race_path), "%s/race.iso", dir);
  expect(download_start("https://example.invalid/race.iso", "race.iso", want, 0,
                        err, sizeof(err)) == 0,
         "race download accepted");
  wait_idle(&st);
  {
    char sink[600], buf[128] = "";
    int fd2;
    snprintf(sink, sizeof(sink), "%s/race.iso", dir);
    fd2 = open(sink, O_RDONLY);
    expect(fd2 >= 0 && read(fd2, buf, sizeof(buf) - 1) > 0 && close(fd2) == 0 &&
               !strcmp(buf, RACE_SENTINEL),
           "mid-download destination bytes are untouched (no clobber)");
    expect(!strcmp(st.state, "error") &&
               strstr(st.error, "already exists") != NULL,
           "mid-download destination is refused by name at publish");
    expect(!staging_present(dir), "refused publish cleaned its staging directory");
  }

  /* Download root that is a regular file: the error must name the
   * path and the OS reason, not a bare "unavailable". */
  {
    char notadir[600];
    int fd2;
    snprintf(notadir, sizeof(notadir), "%s/notadir", dir);
    fd2 = open(notadir, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 && close(fd2) == 0, "regular-file fixture created");
    setenv("ETCHER_DOWNLOAD_DIR", notadir, 1);
    expect(download_start("https://example.invalid/badroot.iso", "badroot.iso",
                          want, 0, err, sizeof(err)) == 0,
           "bad-root download accepted");
    wait_idle(&st);
    expect(!strcmp(st.state, "error") &&
               strstr(st.error, "Not a directory") != NULL &&
               strstr(st.error, "notadir") != NULL,
           "non-directory download root reports path + reason");
    setenv("ETCHER_DOWNLOAD_DIR", dir, 1);
    unlink(notadir);
  }

  /* Preset recheck: server manifest row matches the pin (state 2),
   * workstation manifest row differs (state 3, stale). */
  {
    download_preset_check_t pc;

    expect(download_preset_check("bluefin-server", err, sizeof(err)) == 0 &&
               wait_preset_check(&pc) == 0,
           "server preset recheck accepted");
    expect(pc.state == 2 && !strcmp(pc.upstream_sha256, SERVER_SHA) &&
               !strcmp(pc.pin_sha256, SERVER_SHA),
           "server preset recheck reports pin current");
    expect(download_preset_check("bluefin", err, sizeof(err)) == 0 &&
               wait_preset_check(&pc) == 0,
           "workstation preset recheck accepted");
    expect(pc.state == 3 && pc.upstream_sha256[0] == 'a' &&
               !strcmp(pc.pin_sha256, WORKSTATION_SHA),
           "workstation preset recheck reports pin stale with upstream digest");

    /* Oversize manifest: the 1 MiB cap must abort the transfer, not
     * merely truncate the read-back.  Pre-fix preset_check_task passed
     * progress=NULL, so limits.exceeded could never fire and the whole
     * body was written to the temp file first.  Fix: pass a progress
     * callback that enforces the limit during the transfer. */
    oversize_manifest = 1;
    expect(download_preset_check("bluefin-server", err, sizeof(err)) == 0 &&
               wait_preset_check(&pc) == 0,
           "oversize preset recheck accepted");
    oversize_manifest = 0;
    expect(pc.state == 4 && strstr(pc.error, "larger than 1 MiB") != NULL,
           "oversize publisher manifest aborted by the 1 MiB cap");
  }

  /* Sidecar discovery next to an image: manifest row wins, a
   * conflicting dedicated sidecar refuses. */
  {
    char side_dir[600], file_path[700], sum_path[700], ded_path[700];
    char sha_out[65] = "";
    int  fd2;

    snprintf(side_dir, sizeof(side_dir), "%s/sidecar", dir);
    expect(mkdir(side_dir, 0700) == 0, "sidecar fixture dir created");
    snprintf(file_path, sizeof(file_path), "%s/fake.iso", side_dir);
    fd2 = open(file_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 && close(fd2) == 0, "sidecar image fixture created");
    snprintf(sum_path, sizeof(sum_path), "%s/SHA256SUMS", side_dir);
    fd2 = open(sum_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 &&
               write(fd2, SERVER_SHA, strlen(SERVER_SHA)) > 0 &&
               write(fd2, "  fake.iso\n", 11) > 0 && close(fd2) == 0,
           "sidecar manifest fixture created");
    expect(download_sidecar_reference(file_path, sha_out) == 1 &&
               !strcmp(sha_out, SERVER_SHA),
           "sidecar manifest row supplies the digest");
    snprintf(ded_path, sizeof(ded_path), "%s/fake.iso.sha256", side_dir);
    fd2 = open(ded_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    expect(fd2 >= 0 &&
               write(fd2, "0000000000000000000000000000000000000000000000000000000000000000\n", 65) > 0 &&
               close(fd2) == 0,
           "conflicting dedicated sidecar fixture created");
    expect(download_sidecar_reference(file_path, sha_out) == -1,
           "conflicting sidecar rows are reported");
    unlink(ded_path);
  }

  /* The successful custom download above must be remembered in the
   * download folder config (most recent first, url=/name= pairs). */
  {
    char   cfg[700], buf[4096] = "";
    int    fd2;
    ssize_t nrd;

    snprintf(cfg, sizeof(cfg), "%s/.ps5iso-config", dir);
    fd2 = open(cfg, O_RDONLY);
    nrd = fd2 >= 0 ? read(fd2, buf, sizeof(buf) - 1) : -1;
    if(fd2 >= 0) {
      close(fd2);
    }
    expect(nrd > 0 && strstr(buf, "url=https://example.invalid/custom.iso") &&
               strstr(buf, "name=custom.iso"),
           "recent download persisted to folder config");
  }

  /* Clearing link history must not alter checksum resolution: the
   * receipt lives separately and survives history clearing. */
  {
    char rec_sha[65] = "";
    char custom_path[700];

    snprintf(custom_path, sizeof(custom_path), "%s/custom.iso", dir);
    expect(download_recent_reference(custom_path, rec_sha) == 1 &&
               !strcmp(rec_sha, want),
           "download receipt resolves before history clear");
    download_clear_recent();
    download_status(&st);
    expect(st.nrecent == 0, "clear empties recent-link history");
    rec_sha[0] = '\0';
    expect(download_recent_reference(custom_path, rec_sha) == 1 &&
               !strcmp(rec_sha, want),
           "checksum receipt survives history clear");
  }

  download_shutdown();
  printf("download preset test: all passed\n");
  return 0;
}
