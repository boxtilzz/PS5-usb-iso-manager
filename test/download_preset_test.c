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
  size_t done = 0;

  while(done < sizeof(canned)) {
    ssize_t n = write(out_fd, canned + done, sizeof(canned) - done);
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
  wait_idle(&st);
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
  wait_idle(&st);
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

  download_shutdown();
  printf("download preset test: all passed\n");
  return 0;
}
