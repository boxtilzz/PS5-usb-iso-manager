/* PS5 USB ISO Manager - entry point
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "api.h"
#include "download.h"
#include "flash.h"
#include "http.h"
#include "log.h"
#include "platform.h"
#include "update.h"
#include "util.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void
on_signal(int sig) {
  (void)sig;
  api_shutdown();
}

/* The port actually bound by the listening socket (the requested port
 * today, since --port 0 is rejected; getsockname keeps the browser URL
 * and any restart args honest if that ever changes). */
static int
bound_port(int lfd, int fallback) {
  struct sockaddr_storage ss;
  socklen_t               sl = sizeof(ss);

  if(getsockname(lfd, (struct sockaddr *)&ss, &sl) == 0 &&
     ss.ss_family == AF_INET) {
    int p = ntohs(((struct sockaddr_in *)&ss)->sin_port);
    if(p > 0) {
      return p;
    }
  }
  return fallback;
}

static void
usage(void) {
  fprintf(stderr,
          "PS5 USB ISO Manager " ETCHER_VERSION "\n"
          "usage: ps5_iso_manager [--port N] [--key HEX] [--bind all|localhost] "
          "[--no-browser]\n"
          "\n"
          "Serves a web UI and flashes images / builds PS5\n"
          "recovery USB sticks on a jailbroken console.\n"
          "\n"
          "On a PS5, once listening succeeds the console browser is opened\n"
          "at http://127.0.0.1:<bound-port>/ automatically, unless\n"
          "--no-browser is given. If that fails a notification explains\n"
          "how to open the URL manually. Host/headless builds never launch\n"
          "a browser. --no-browser is preserved across a controlled\n"
          "self-restart (--key never is)."
          "\n"
          "All API calls require the per-run key shown in the startup\n"
          "notification unless --key provides a fixed one. The key is\n"
          "accepted only in the X-UsbIsoKey header (never in the URL\n"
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
  int  effective_port = 50000;
  int  loopback = 0;
  int  no_browser = 0;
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
    } else if(!strcmp(argv[i], "--no-browser")) {
      no_browser = 1;
    } else if(!strcmp(argv[i], "--help") || !strcmp(argv[i], "-h")) {
      usage();
      return 0;
    } else if(!strcmp(argv[i], "--version")) {
      printf("PS5 USB ISO Manager %s\n", ETCHER_VERSION);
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
    platform_notify("PS5 USB ISO Manager: cannot generate access key");
    return 1;
  }

  log_msg("PS5 USB ISO Manager %s starting (port %d, %s)", ETCHER_VERSION,
          port, loopback ? "loopback only" : "all interfaces (trusted LAN)");

  lfd = http_listen(port, loopback, err, sizeof(err));
  if(lfd < 0) {
    log_msg("listen failed: %s", err);
    snprintf(msg, sizeof(msg), "PS5 USB ISO Manager: cannot bind port %d",
             port);
    platform_notify(msg);
    return 1;
  }
  /* Only now - listen() has succeeded - may anything be pointed at the
   * server: the browser URL below and the ready toast both use the
   * effective bound port, never a merely requested one. */
  effective_port = bound_port(lfd, port);

  if(platform_local_ip(ip, sizeof(ip)) != 0) {
    snprintf(ip, sizeof(ip), "<console-ip>");
  }

  snprintf(msg, sizeof(msg),
           "PS5 USB ISO Manager ready\nhttp://%s:%d/\nkey: %s",
           loopback ? "localhost" : ip, effective_port, api_get_key());
  /* Do not put the key into the log ring: Diagnostics returns the log to
   * authenticated clients, and users share it publicly. The key is only
   * shown in the on-screen notification (or supplied via --key). */
  log_msg("PS5 USB ISO Manager ready: http://%s:%d/ (key shown on screen)",
          loopback ? "localhost" : ip, effective_port);
  platform_notify(msg);

  if(!no_browser && platform_is_ps5()) {
    char url[64];

    snprintf(url, sizeof(url), "http://127.0.0.1:%d/", effective_port);
    /* Launch only, never await a renderer: this runs in main() before
     * the (single-threaded) serve loop, and the browser's first
     * connection simply waits in the listen backlog until accept().
     * The key is not part of the URL - the UI asks for it separately. */
    if(platform_open_browser(url) != 0) {
      log_msg("PS5 browser auto-open failed; manual open required: %s", url);
      if(loopback) {
        snprintf(msg, sizeof(msg),
                 "PS5 USB ISO Manager: browser did not open\n"
                 "Open %s in the PS5 browser\n(loopback-only server). "
                 "Enter the startup key shown earlier.",
                 url);
      } else {
        snprintf(msg, sizeof(msg),
                 "PS5 USB ISO Manager: browser did not open\n"
                 "Open %s in the PS5 browser, or http://%s:%d/ on a "
                 "PC/phone. Enter the startup key shown earlier.",
                 url, ip, effective_port);
      }
      platform_notify(msg);
    } else {
      log_msg("opened PS5 browser at %s", url);
    }
  }

  http_serve_forever(lfd, api_handle);
  /* http_serve_forever() has returned and closed the listener (lfd is
   * closed there, after the last connection - including any restart
   * HTTP response - finished).  Only from here on is the Etcher port
   * free for a restarted instance to bind. */

  update_shutdown();
  download_shutdown();

  if(api_restart_requested()) {
    if(!platform_is_ps5()) {
      log_msg("restart requested on a non-PS5 host; ignoring "
              "(no elfldr submission)");
    } else if(platform_submit_elfldr_restart(PLATFORM_ELFLDR_PORT,
                                             effective_port, loopback,
                                             no_browser) != 0) {
      /* Loader send failure: say so and point at a compatible sender.
       * Never fall back to any other execution endpoint. */
      log_msg("self-restart via elfldr on 127.0.0.1:%d failed",
              PLATFORM_ELFLDR_PORT);
      platform_notify("PS5 USB ISO Manager: restart failed\n"
                      "Could not reach elfldr on 127.0.0.1:9021. "
                      "Re-launch with a compatible sender/websrv "
                      "(elfldr on port 9021), then start PS5 USB ISO "
                      "Manager again.");
    } else {
      /* Submitted over the prepared (or a fresh) elfldr connection.
       * Exit at once: do not wait on the same HTTP handler for a new
       * renderer/browser - the new instance opens its own browser
       * after its own listen() succeeds. */
      log_msg("self-restart submitted to elfldr; exiting for new instance");
    }
  }

  log_msg("shutting down");
  return 0;
}
