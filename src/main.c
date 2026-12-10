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
          "usage: ps5_iso_manager [--port N] [--key HEX] [--bind localhost] "
          "[--view-port N --view-key HEX] [--no-browser]\n"
          "\n"
          "Serves a web UI and flashes images / builds PS5\n"
          "recovery USB sticks on a jailbroken console.\n"
          "\n"
          "The control listener always binds 127.0.0.1 (loopback) only and\n"
          "must never be forwarded or proxied. --bind all / 0.0.0.0 is no\n"
          "longer supported; --bind localhost is accepted for compatibility.\n"
          "\n"
          "Off-device access is opt-in only: --view-port N starts a separate\n"
          "view listener, always on 127.0.0.1, and requires an explicit\n"
          "--view-key that differs from the control key. Only that view\n"
          "listener may be published through an HTTPS reverse proxy or an\n"
          "encrypted tunnel; the control listener and the view listener must\n"
          "never be exposed directly to a LAN or the internet. A self-restart\n"
          "handoff forwards only --port/--bind/--no-browser: the view\n"
          "listener and both keys are not forwarded, so re-enable view access\n"
          "after a restart.\n"
          "\n"
          "On a PS5, once listening succeeds the console browser is opened\n"
          "at http://127.0.0.1:<bound-port>/ automatically, unless\n"
          "--no-browser is given. If that fails a notification explains\n"
          "how to open the URL manually. Host/headless builds never launch\n"
          "a browser. --no-browser is preserved across a controlled\n"
          "self-restart (--key and --view-key never are)."
          "\n"
          "All API calls require the per-run key shown in the startup\n"
          "notification unless --key provides a fixed one. The key is\n"
          "accepted only in the X-UsbIsoKey header (never in the URL\n"
          "or request body); static UI assets are served without it.\n");
}

static int
reject_lan_bind(void) {
  fprintf(stderr,
          "--bind all is no longer supported: the control listener is\n"
          "loopback-only and must never be forwarded or proxied.\n"
          "Off-device access is opt-in only: start --view-port N with an\n"
          "explicit --view-key HEX and publish only that view listener\n"
          "through an HTTPS reverse proxy or encrypted tunnel. Never expose\n"
          "the control port or the view listener directly to a LAN or the\n"
          "internet.\n");
  return 1;
}

int
main(int argc, char **argv) {
  int  port = 50000;
  int  effective_port = 50000;
  int  view_port = 0;
  int  view_seen = 0;
  int  effective_view_port = 0;
  int  loopback = 1; /* control is loopback-only; kept for restart args */
  int  no_browser = 0;
  char view_key[65] = "";
  char err[256];
  char verr[256];
  int  lfd;
  int  view_lfd = -1;
  char msg[448];

  for(int i = 1; i < argc; i++) {
    if(!strcmp(argv[i], "--port") && i + 1 < argc) {
      port = atoi(argv[++i]);
    } else if(!strcmp(argv[i], "--view-port") && i + 1 < argc) {
      view_seen = 1;
      view_port = atoi(argv[++i]);
    } else if(!strcmp(argv[i], "--key") && i + 1 < argc) {
      api_set_key(argv[++i]);
    } else if(!strcmp(argv[i], "--view-key") && i + 1 < argc) {
      const char *k = argv[++i];
      if(strlen(k) < 32) {
        fprintf(stderr, "view key too short (min 32 characters)\n");
        return 1;
      }
      if(strlen(k) >= sizeof(view_key)) {
        fprintf(stderr, "view key too long (max 64 characters)\n");
        return 1;
      }
      snprintf(view_key, sizeof(view_key), "%s", k);
    } else if(!strcmp(argv[i], "--bind") && i + 1 < argc) {
      const char *b = argv[++i];
      if(!strcmp(b, "localhost") || !strcmp(b, "127.0.0.1") ||
         !strcmp(b, "loopback")) {
        loopback = 1;
      } else if(!strcmp(b, "all") || !strcmp(b, "0.0.0.0")) {
        return reject_lan_bind();
      } else {
        fprintf(stderr,
                "invalid --bind value (only localhost/127.0.0.1 is "
                "supported)\n");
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
  if(view_seen && (view_port <= 0 || view_port > 65535)) {
    fprintf(stderr, "invalid view port\n");
    return 1;
  }
  if(view_port && !view_key[0]) {
    fprintf(stderr, "--view-port requires an explicit --view-key\n");
    return 1;
  }
  if(!view_port && view_key[0]) {
    fprintf(stderr, "--view-key requires --view-port\n");
    return 1;
  }
  if(view_port && view_port == port) {
    fprintf(stderr, "--view-port must differ from --port\n");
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

  /* The generated control key is now available.  api_set_view_key()
   * validates length and rejects a view key equal to the control key
   * (including a just-generated one); fail closed if it does. */
  if(view_port && api_set_view_key(view_key) != 0) {
    log_msg("cannot start: invalid --view-key (32..64 characters and "
            "different from the control key)");
    platform_notify("PS5 USB ISO Manager: view key must be 32..64 "
                    "characters and differ from the control key");
    return 1;
  }

  if(view_port) {
    log_msg("PS5 USB ISO Manager %s starting (control 127.0.0.1:%d, "
            "view 127.0.0.1:%d)", ETCHER_VERSION, port, view_port);
  } else {
    log_msg("PS5 USB ISO Manager %s starting (control 127.0.0.1:%d, "
            "view disabled)", ETCHER_VERSION, port);
  }

  lfd = http_listen(port, 1, err, sizeof(err));
  if(lfd < 0) {
    log_msg("listen failed: %s", err);
    snprintf(msg, sizeof(msg), "PS5 USB ISO Manager: cannot bind port %d",
             port);
    platform_notify(msg);
    return 1;
  }

  if(view_port) {
    view_lfd = http_listen(view_port, 1, verr, sizeof(verr));
    if(view_lfd < 0) {
      log_msg("view listen failed: %s", verr);
      close(lfd);
      snprintf(msg, sizeof(msg),
               "PS5 USB ISO Manager: cannot bind view port %d", view_port);
      platform_notify(msg);
      return 1;
    }
    effective_view_port = bound_port(view_lfd, view_port);
  }

  /* Only now - listen() has succeeded - may anything be pointed at the
   * server: the browser URL below and the ready toast both use the
   * effective bound ports, never merely requested ones. */
  effective_port = bound_port(lfd, port);

  if(view_port) {
    snprintf(msg, sizeof(msg),
             "PS5 USB ISO Manager ready\n"
             "control: http://127.0.0.1:%d/\n"
             "view: http://127.0.0.1:%d/ (proxy/tunnel only)\n"
             "control key: %s",
             effective_port, effective_view_port, api_get_key());
  } else {
    snprintf(msg, sizeof(msg),
             "PS5 USB ISO Manager ready\n"
             "control: http://127.0.0.1:%d/\n"
             "control key: %s",
             effective_port, api_get_key());
  }
  /* Do not put either key into the log ring: Diagnostics returns the log
   * to authenticated clients, and users share it publicly. The control
   * key is only shown in the on-screen notification (or supplied via
   * --key); the view key is supplied by the operator via --view-key and
   * is never echoed. */
  if(view_port) {
    log_msg("PS5 USB ISO Manager ready: control http://127.0.0.1:%d/, "
            "view http://127.0.0.1:%d/ (keys not logged)",
            effective_port, effective_view_port);
  } else {
    log_msg("PS5 USB ISO Manager ready: control http://127.0.0.1:%d/ "
            "(key shown on screen)", effective_port);
  }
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
      snprintf(msg, sizeof(msg),
               "PS5 USB ISO Manager: browser did not open\n"
               "Open %s in the PS5 browser. Enter the startup key shown "
               "earlier.",
               url);
      platform_notify(msg);
    } else {
      log_msg("opened PS5 browser at %s", url);
    }
  }

  http_serve_pair_forever(lfd, view_lfd, api_handle);
  /* http_serve_pair_forever() has returned and closed both listeners
   * (after the last connection - including any restart HTTP response -
   * finished).  Only from here on are the control and view ports free
   * for a restarted instance to bind. */

  update_shutdown();
  download_shutdown();

  if(api_restart_requested()) {
    if(!platform_is_ps5()) {
      log_msg("restart requested on a non-PS5 host; ignoring "
              "(no elfldr submission)");
    } else if(!update_restart_ready()) {
      /* The restart was authorized before shutdown, but the verified
       * install may have changed since (replaced/removed/corrupted).
       * Re-bind immediately before handing off to elfldr; never submit
       * a restart that no longer points at the exact verified artifact. */
      log_msg("restart aborted: verified install is no longer bound to "
              "the installed payload");
      platform_notify("PS5 USB ISO Manager: restart cancelled\n"
                      "The verified update is no longer the installed "
                      "payload. Install it again before restarting.");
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
