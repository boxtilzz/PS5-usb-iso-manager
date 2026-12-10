/* PS5 Etcher - entry point
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "api.h"
#include "download.h"
#include "flash.h"
#include "http.h"
#include "log.h"
#include "platform.h"
#include "util.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
on_signal(int sig) {
  (void)sig;
  api_shutdown();
}

static void
usage(void) {
  fprintf(stderr,
          "PS5 Etcher " ETCHER_VERSION "\n"
          "usage: ps5_etcher [--port N] [--key HEX] [--bind all|localhost]\n"
          "\n"
          "Serves an Etcher-style web UI and flashes images / builds PS5\n"
          "recovery USB sticks on a jailbroken console.\n"
          "\n"
          "All API calls require the per-run key shown in the startup\n"
          "notification unless --key provides a fixed one. The key is\n"
          "accepted only in the X-Etcher-Key header (never in the URL\n"
          "or request body); static UI assets are served without it.\n"
          "\n"
          "The server speaks plain HTTP (no TLS). With the default\n"
          "--bind all it is reachable from the whole LAN, so only run\n"
          "it on a trusted network and never port-forward it. Use\n"
          "--bind localhost to restrict it to this device (e.g. the\n"
          "console's own browser, or an SSH tunnel ending on this host).\n");
}

int
main(int argc, char **argv) {
  int  port = 50000;
  int  loopback = 0;
  char err[256];
  int  lfd;
  char ip[64];
  char msg[448];

  for(int i = 1; i < argc; i++) {
    if(!strcmp(argv[i], "--port") && i + 1 < argc) {
      port = atoi(argv[++i]);
    } else if(!strcmp(argv[i], "--key") && i + 1 < argc) {
      api_set_key(argv[++i]);
    } else if(!strcmp(argv[i], "--bind") && i + 1 < argc) {
      const char *b = argv[++i];
      if(!strcmp(b, "localhost") || !strcmp(b, "127.0.0.1")) {
        loopback = 1;
      } else if(!strcmp(b, "all") || !strcmp(b, "0.0.0.0")) {
        loopback = 0;
      } else {
        fprintf(stderr, "invalid --bind value (use all|localhost)\n");
        return 1;
      }
    } else if(!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
      usage();
      return 0;
    } else if(!strcmp(argv[i], "--version")) {
      printf("PS5 Etcher %s\n", ETCHER_VERSION);
      return 0;
    } else {
      usage();
      return 1;
    }
  }

  if(port <= 0 || port > 65535) {
    fprintf(stderr, "invalid port\n");
    return 1;
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGPIPE, SIG_IGN);

  api_init(port);

  if(!api_get_key()[0]) {
    /* api_gen_key() failed: no OS CSPRNG entropy. Fail closed instead
     * of serving the API unauthenticated or with a predictable key. */
    log_msg("cannot start: no access key (OS CSPRNG unavailable)");
    platform_notify("PS5 Etcher: cannot generate access key");
    return 1;
  }

  log_msg("PS5 Etcher %s starting (port %d, %s)", ETCHER_VERSION, port,
          loopback ? "loopback only" : "all interfaces (trusted LAN)");

  lfd = http_listen(port, loopback, err, sizeof(err));
  if(lfd < 0) {
    log_msg("listen failed: %s", err);
    snprintf(msg, sizeof(msg), "PS5 Etcher: cannot bind port %d", port);
    platform_notify(msg);
    return 1;
  }

  if(platform_local_ip(ip, sizeof(ip)) != 0) {
    snprintf(ip, sizeof(ip), "<console-ip>");
  }

  snprintf(msg, sizeof(msg),
           "PS5 Etcher ready\nhttp://%s:%d/\nkey: %s",
           loopback ? "localhost" : ip, port, api_get_key());
  /* Do not put the key into the log ring: Diagnostics returns the log to
   * authenticated clients, and users share it publicly. The key is only
   * shown in the on-screen notification (or supplied via --key). */
  log_msg("PS5 Etcher ready: http://%s:%d/ (key shown on screen)",
          loopback ? "localhost" : ip, port);
  platform_notify(msg);

  http_serve_forever(lfd, api_handle);

  download_shutdown();
  log_msg("shutting down");
  return 0;
}
