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
#include "scan.h"
#include "update.h"
#include "util.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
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

/* ------------------------------------------------------------------ */
/* Duplicate-launch guard                                             */
/* ------------------------------------------------------------------ */
/* Quitting the PS5 app (closing its card) does not stop this payload:
 * the process keeps the control port, so loading the ELF again used
 * to fail with "cannot bind port 50000".  Before binding, probe the
 * requested loopback port and classify whatever answers:
 *
 *   PROBE_SAME_NEW    - GET /app-id returned exactly
 *                       "PS5 USB ISO Manager <version>\n" (text/plain).
 *                       The running copy is this manager.  Whatever
 *                       its version, this launch reopens its browser
 *                       and exits without binding, killing anything,
 *                       or serving: a second write-capable copy is
 *                       never started beside a running one.  The
 *                       UI's Quit action
 *                       (POST /api/quit) is the way to stop it before
 *                       launching a different build.
 *   PROBE_SAME_LEGACY - no /app-id, but GET / serves this manager's
 *                       pre-/app-id (v0.2.1) web UI.  Same handling,
 *                       plus update instructions: that build has no
 *                       Quit, so it is updated through its own Payload
 *                       updates flow and then restarted/stopped there.
 *   PROBE_OTHER       - an unrelated HTTP service owns the port.
 *                       Never kill or displace it; the caller falls
 *                       back to a nearby loopback port.
 *   PROBE_UNCERTAIN   - a listener did not identify itself. Do not
 *                       run a second writer on another port.
 *   PROBE_NONE        - nothing answered (port free, or the previous
 *                       owner is still exiting): bind normally.
 *
 * The probe runs before api_init() (no key is generated for a launch
 * that turns out to be a duplicate) and only ever speaks HTTP to
 * 127.0.0.1:<requested port> with short timeouts, so a free port is
 * detected by an instantly-refused loopback connect. */

#define PROBE_BUF_MAX     (64 * 1024)
#define PROBE_TIMEOUT_MS  700

typedef enum {
  PROBE_NONE = 0,
  PROBE_OTHER,
  PROBE_UNCERTAIN,
  PROBE_SAME_NEW,
  PROBE_SAME_LEGACY
} probe_kind_t;

static const char *
bounded_strstr(const char *hay, size_t haylen, const char *needle) {
  size_t nl = strlen(needle);

  if(!hay || !nl || haylen < nl) {
    return NULL;
  }
  for(size_t i = 0; i + nl <= haylen; i++) {
    if(!memcmp(hay + i, needle, nl)) {
      return hay + i;
    }
  }
  return NULL;
}

static int
version_cmp(const char *a, const char *b) {
  for(;;) {
    long av = 0, bv = 0;
    int  anum = 0, bnum = 0;

    while(isdigit((unsigned char)*a)) {
      if(av < 100000000) {
        av = av * 10 + (*a - '0');
      }
      a++;
      anum = 1;
    }
    while(isdigit((unsigned char)*b)) {
      if(bv < 100000000) {
        bv = bv * 10 + (*b - '0');
      }
      b++;
      bnum = 1;
    }
    if((anum || bnum) && av != bv) {
      return av < bv ? -1 : 1;
    }
    while(*a && !isdigit((unsigned char)*a)) {
      a++;
    }
    while(*b && !isdigit((unsigned char)*b)) {
      b++;
    }
    if(!*a && !*b) {
      return 0;
    }
    if(!*a) {
      return -1;
    }
    if(!*b) {
      return 1;
    }
  }
}

/* Parse the exact /app-id body "PS5 USB ISO Manager <version>\n".
 * Only trailing CR/LF after the version is tolerated; anything else
 * (extra words, spaces, binary junk) is not this manager. */
static int
parse_app_id(const char *body, size_t len, char *ver_out, size_t ver_cap) {
  static const char prefix[] = "PS5 USB ISO Manager ";
  size_t              off = sizeof(prefix) - 1;
  size_t              vl;

  if(!body || len < off || memcmp(body, prefix, off)) {
    return -1;
  }
  vl = len - off;
  while(vl && (body[off + vl - 1] == '\n' || body[off + vl - 1] == '\r')) {
    vl--;
  }
  if(!vl || vl >= ver_cap) {
    return -1;
  }
  for(size_t i = 0; i < vl; i++) {
    unsigned char c = (unsigned char)body[off + i];

    if(!isalnum(c) && c != '.' && c != '-' && c != '+') {
      return -1;
    }
  }
  memcpy(ver_out, body + off, vl);
  ver_out[vl] = '\0';
  return 0;
}

static int
connect_loopback_bounded(int port) {
  int                flags, rc, fd;
  struct sockaddr_in a;
  struct timeval     tv = {0, PROBE_TIMEOUT_MS * 1000};

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) {
    return -1;
  }
  flags = fcntl(fd, F_GETFL, 0);
  if(flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
    close(fd);
    return -1;
  }
  memset(&a, 0, sizeof(a));
  a.sin_family      = AF_INET;
  a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  a.sin_port        = htons((uint16_t)port);
  rc = connect(fd, (struct sockaddr *)&a, sizeof(a));
  if(rc != 0 && errno != EINPROGRESS) {
    close(fd);
    return -1;
  }
  if(rc != 0) {
    struct pollfd pfd;
    int           so = 0;
    socklen_t     sl = sizeof(so);

    pfd.fd      = fd;
    pfd.events  = POLLOUT;
    pfd.revents = 0;
    if(poll(&pfd, 1, PROBE_TIMEOUT_MS) <= 0 ||
       getsockopt(fd, SOL_SOCKET, SO_ERROR, &so, &sl) != 0 || so != 0) {
      close(fd);
      return -1;
    }
  }
  if(fcntl(fd, F_SETFL, flags) < 0) {
    close(fd);
    return -1;
  }
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  return fd;
}

/* One bounded loopback HTTP GET.  Returns 0 when a full HTTP response
 * was read (*status_out, *len_out set), -1 when nothing connected,
 * and -2 when something connected but answered no recognisable HTTP.
 * No key is sent: /app-id and the static UI are unauthenticated by
 * design, and credentials never belong in this probe. */
static int
probe_http_get(int port, const char *path, char *buf, size_t cap,
               size_t *len_out, int *status_out) {
  char   req[256];
  int    fd, reqlen;
  size_t total = 0;

  *len_out    = 0;
  *status_out = 0;
  fd          = connect_loopback_bounded(port);
  if(fd < 0) {
    return -1;
  }
  reqlen = snprintf(req, sizeof(req),
                    "GET %s HTTP/1.1\r\n"
                    "Host: 127.0.0.1:%d\r\n"
                    "Connection: close\r\n"
                    "Accept: */*\r\n"
                    "\r\n",
                    path, port);
  {
    size_t sent = 0;
    int    ok   = 1;

    while(sent < (size_t)reqlen) {
      ssize_t n = send(fd, req + sent, (size_t)reqlen - sent, 0);

      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        ok = 0;
        break;
      }
      sent += (size_t)n;
    }
    if(!ok) {
      close(fd);
      return -2;
    }
  }
  while(total + 1 < cap) {
    ssize_t n = recv(fd, buf + total, cap - 1 - total, 0);

    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    total += (size_t)n;
  }
  close(fd);
  buf[total] = '\0';
  *len_out   = total;
  if(total < 5 || memcmp(buf, "HTTP/", 5)) {
    return -2;
  }
  {
    const char *sp = bounded_strstr(buf, total, " ");

    if(!sp) {
      return -2;
    }
    *status_out = atoi(sp + 1);
  }
  return 0;
}

static const char *
response_body(const char *buf, size_t len, size_t *body_len) {
  const char *p;
  size_t      skip;

  p    = bounded_strstr(buf, len, "\r\n\r\n");
  skip = 4;
  if(!p) {
    p    = bounded_strstr(buf, len, "\n\n");
    skip = 2;
  }
  if(!p) {
    return NULL;
  }
  p += skip;
  *body_len = len - (size_t)(p - buf);
  return p;
}

static probe_kind_t
probe_existing_manager(int port, char *ver_out, size_t ver_cap) {
  static char  buf[PROBE_BUF_MAX];
  size_t       total = 0, body_len = 0;
  int          status = 0, rc;
  const char  *body;

  if(ver_out && ver_cap) {
    ver_out[0] = '\0';
  }
  rc = probe_http_get(port, "/app-id", buf, sizeof(buf), &total, &status);
  if(rc < 0) {
    return rc == -1 ? PROBE_NONE : PROBE_UNCERTAIN;
  }
  body = response_body(buf, total, &body_len);
  if(status == 200 && body &&
     parse_app_id(body, body_len, ver_out, ver_cap) == 0) {
    return PROBE_SAME_NEW;
  }
  /* Not the current identity protocol: it may be an older build
   * without /app-id.  Its static UI is served unauthenticated and
   * carries a distinctive title plus page markers - require both
   * title and a body marker so an unrelated lookalike title alone
   * is not mistaken for this manager. */
  rc = probe_http_get(port, "/", buf, sizeof(buf), &total, &status);
  if(rc < 0) {
    return PROBE_UNCERTAIN;
  }
  if(status == 200 &&
     bounded_strstr(buf, total, "<title>PS5 USB ISO Manager</title>") &&
     (bounded_strstr(buf, total, "Build a recovery drive") ||
      bounded_strstr(buf, total, "PS5UPDATE.PUP"))) {
    return PROBE_SAME_LEGACY;
  }
  return PROBE_OTHER;
}

/* A launch found this manager already running on the control port:
 * reopen its UI and exit 0.  Nothing is bound, signalled or killed;
 * the running copy's key is never asked for or shown here. */
static int
handle_existing_instance(int port, probe_kind_t kind,
                         const char *running_ver, int no_browser) {
  char url[64];
  char msg[768];

  snprintf(url, sizeof(url), "http://127.0.0.1:%d/", port);
  if(kind == PROBE_SAME_LEGACY) {
    fprintf(stderr,
            "duplicate launch: older PS5 USB ISO Manager (no /app-id, "
            "v0.2.1 UI) already running at %s; reopening it instead of "
            "starting a second copy\n",
            url);
    snprintf(msg, sizeof(msg),
             "PS5 USB ISO Manager is already running (older version)\n"
             "Opened the running copy at %s. This launch started no "
             "second copy and stopped nothing.\n"
             "To update: in that UI open Payload updates, install the "
             "new release, then Restart via elfldr (or Stop for manual "
             "relaunch and load the new ELF again).",
             url);
  } else if(!strcmp(running_ver, ETCHER_VERSION)) {
    fprintf(stderr,
            "duplicate launch: PS5 USB ISO Manager %s already running "
            "at %s; reopening it instead of starting a second copy\n",
            running_ver, url);
    snprintf(msg, sizeof(msg),
             "PS5 USB ISO Manager %s is already running\n"
             "Opened the running copy at %s. This launch started no "
             "second copy.\n"
             "Use Quit in its UI to stop it, then launch again.",
             running_ver, url);
  } else if(version_cmp(running_ver, ETCHER_VERSION) < 0) {
    fprintf(stderr,
            "duplicate launch: older PS5 USB ISO Manager %s already "
            "running at %s (this launch is %s); reopening the running "
            "copy instead of starting a second one\n",
            running_ver, url, ETCHER_VERSION);
    snprintf(msg, sizeof(msg),
             "An older PS5 USB ISO Manager (%s) is already running\n"
             "Opened it at %s. This launch (%s) started no second copy.\n"
             "Quit the running copy from its UI, then launch this "
             "build again.",
             running_ver, url, ETCHER_VERSION);
  } else {
    fprintf(stderr,
            "duplicate launch: newer PS5 USB ISO Manager %s already "
            "running at %s (this launch is %s); reopening the running "
            "copy instead of starting an older second one\n",
            running_ver, url, ETCHER_VERSION);
    snprintf(msg, sizeof(msg),
             "A newer PS5 USB ISO Manager (%s) is already running\n"
             "Opened it at %s. This older launch (%s) started nothing.\n"
             "Quit it from its UI before using an older build.",
             running_ver, url, ETCHER_VERSION);
  }
  platform_notify(msg);

  if(no_browser) {
    fprintf(stderr,
            "--no-browser was given: not opening a browser; the running "
            "copy is at %s\n",
            url);
  } else if(platform_is_ps5()) {
    if(platform_open_browser(url) != 0) {
      fprintf(stderr,
              "could not reopen the browser for the running copy at "
              "%s\n",
              url);
      snprintf(msg, sizeof(msg),
               "PS5 USB ISO Manager is already running, but the browser "
               "did not reopen.\n"
               "Open %s in the PS5 browser, or use Quit in its UI and "
               "launch again.",
               url);
      platform_notify(msg);
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* Home-screen tile: default first-launch attempt                      */
/* ------------------------------------------------------------------ */
/* Runs on a detached thread after the listeners are bound and the
 * browser launch has been requested, so tile registration can
 * neither delay startup nor fail it: the manager always serves.
 * platform_install_xmb_tile() is idempotent, so on every launch
 * after the first successful registration this is a couple of stats
 * and a log line.  A duplicate launch (handle_existing_instance)
 * never reaches this: the running copy already made its attempt.
 * Outcomes are reported exactly: installed/failed are notified on
 * screen (the notification buffer is far larger than the 300-byte
 * log line) and always logged for Diagnostics. */
static void *
xmb_tile_thread(void *unused) {
  char note[1024];
  char err[640] = "";
  int  rc;

  (void)unused;
  rc = platform_install_xmb_tile(err, sizeof(err));
  if(rc == PLATFORM_XMB_TILE_INSTALLED) {
    log_msg("home-screen tile: %s", err[0] ? err : "installed");
    platform_notify("PS5 USB ISO Manager: home-screen icon added\n"
                    "Return to the PS5 home screen to use it. The tile "
                    "needs websrv (port 8080) and an ELF loader "
                    "running, and launches the installed manager at "
                    "/data/homebrew/PS5ISOManager/eboot.elf.");
  } else if(rc == PLATFORM_XMB_TILE_ALREADY) {
    log_msg("home-screen tile: %s", err[0] ? err : "already installed");
  } else if(rc == PLATFORM_XMB_TILE_PENDING) {
    /* Submitted but not verified: say exactly that.  A later launch
     * verifies via the appmeta check (or retries registration on
     * the identical files if the submission never landed). */
    log_msg("home-screen tile: %s", err[0] ? err : "pending");
    snprintf(note, sizeof(note),
             "PS5 USB ISO Manager: home-screen icon submitted\n"
             "Registration was accepted but not yet verified on the "
             "home screen. %s\n"
             "Relaunch the manager later to verify it.",
             err[0] ? err : "Verification pending.");
    platform_notify(note);
  } else {
    log_msg("home-screen tile not installed: %s",
            err[0] ? err : "unknown error");
    snprintf(note, sizeof(note),
             "PS5 USB ISO Manager: home-screen icon not added\n"
             "%s\n"
             "The manager is running normally without it.",
             err[0] ? err : "platform_install_xmb_tile failed without "
                            "a reason");
    platform_notify(note);
  }
  return NULL;
}

static void
start_xmb_tile_thread(void) {
  pthread_t thread;
  int       rc = pthread_create(&thread, NULL, xmb_tile_thread, NULL);

  if(rc != 0) {
    log_msg("home-screen tile: could not start the background "
            "installer thread (error %d); manager continues without "
            "a tile attempt this launch",
            rc);
    return;
  }
  pthread_detach(thread);
}

static void
usage(void) {
  fprintf(stderr,
          "PS5 USB ISO Manager " ETCHER_VERSION "\n"
          "usage: ps5_iso_manager [--port N] [--key HEX] [--bind localhost] "
          "[--view-port N --view-key HEX] [--no-browser] "
          "[--no-xmb-tile]\n"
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
          "\n\n"
          "If PS5 USB ISO Manager is already running on the control\n"
          "port, a second launch binds nothing and kills nothing: it\n"
          "reopens the running copy's UI and exits. Older copies\n"
          "without /app-id (recognised by their web UI) are reported\n"
          "with update instructions. Use Quit in the running copy's UI\n"
          "to stop it before launching a different build.\n"
          "\n"
          "If an unrelated service occupies --port, this manager falls\n"
           "try a nearby loopback port instead of failing;\n"
          "the startup notification shows the real address. Pass a\n"
          "specific free --port when a stable address is required."
          "\n"
          "All API calls require the per-run key shown in the startup\n"
          "notification unless --key provides a fixed one. The key is\n"
          "accepted only in the X-UsbIsoKey header (never in the URL\n"
          "or request body); static UI assets are served without it.\n"
          "\n"
          "On a PS5, a successful first start also tries - in the\n"
          "background, never blocking or failing startup - to add the\n"
          "PS5 home-screen tile (title ISOM00001) through the SDK's\n"
          "single-title AppInstUtil registration. It is idempotent\n"
          "(already-registered is a no-op), never unregisters or\n"
          "overwrites an existing title, and requires the canonical\n"
          "installed eboot at /data/homebrew/PS5ISOManager/eboot.elf\n"
          "because the tile relaunches that file after Quit. If that\n"
          "file is absent, the background attempt first installs the\n"
          "exact running official release there through the verified\n"
          "update path (only if still absent, never replacing a file)\n"
          "and registers only once it is present; every outcome\n"
          "(installed / already present / submitted-but-unverified /\n"
          "exact failure reason) is notified and logged. Pass\n"
          "--no-xmb-tile to skip the attempt entirely. The\n"
          "flag is not forwarded by a self-restart handoff; a\n"
          "restarted copy simply finds the tile already registered.\n"
          "Using the tile still requires websrv (port 8080) and an ELF\n"
          "loader running on the console.\n");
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
  int  no_xmb_tile = 0;
  char view_key[65] = "";
  char err[256];
  char verr[256];
  int  lfd = -1;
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
    } else if(!strcmp(argv[i], "--no-xmb-tile")) {
      no_xmb_tile = 1;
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

  /* Name this process for the console process manager so an
   * already-running copy is identifiable (and killable) by name
   * instead of showing as a generic payload. */
  platform_set_process_title("PS5 USB ISO Manager");

  /* Use a predictable fallback so a later tile launch can find the
   * same instance. An unresponsive listener might be an older manager
   * blocked in a USB syscall; never start another writer past it. */
  int alternate = port < 65534 ? port + 1 : 50001;
  if(alternate == view_port) {
    alternate++;
  }
  char probe_ver[32] = "", alt_ver[32] = "";
  probe_kind_t probe = probe_existing_manager(port, probe_ver, sizeof(probe_ver));
  probe_kind_t alt = PROBE_NONE;
  if(platform_is_ps5() || probe == PROBE_OTHER) {
    alt = probe_existing_manager(alternate, alt_ver, sizeof(alt_ver));
  }
  if(alt == PROBE_SAME_NEW || alt == PROBE_SAME_LEGACY) {
    return handle_existing_instance(alternate, alt, alt_ver, no_browser);
  }

  /* Never start a second write-capable manager alongside an older copy.
   * Ask the operator to quit the running instance before launching again. */
  if(probe == PROBE_SAME_NEW || probe == PROBE_SAME_LEGACY) {
    return handle_existing_instance(port, probe, probe_ver, no_browser);
  }

  if(lfd < 0) {
    lfd = http_listen(port, 1, err, sizeof(err));
  }
  if(lfd < 0) {
    probe = probe_existing_manager(port, probe_ver, sizeof(probe_ver));
    if(probe == PROBE_SAME_NEW || probe == PROBE_SAME_LEGACY) {
      return handle_existing_instance(port, probe, probe_ver, no_browser);
    }
    if(probe == PROBE_OTHER && alt == PROBE_NONE) {
      lfd = http_listen(alternate, 1, err, sizeof(err));
      if(lfd < 0) {
        alt = probe_existing_manager(alternate, alt_ver, sizeof(alt_ver));
        if(alt == PROBE_SAME_NEW || alt == PROBE_SAME_LEGACY) {
          return handle_existing_instance(alternate, alt, alt_ver, no_browser);
        }
      }
    }
    if(lfd < 0) {
      fprintf(stderr, "listen failed: %s\n", err);
      platform_notify("PS5 USB ISO Manager: control port is busy. "
                      "Quit the existing manager before relaunching.");
      return 1;
    }
  }

  effective_port = bound_port(lfd, port);

  api_init(effective_port);

  if(!api_get_key()[0]) {
    /* api_gen_key() failed: no OS CSPRNG entropy. Fail closed instead
     * of serving the API unauthenticated or with a predictable key. */
    log_msg("cannot start: no access key (OS CSPRNG unavailable)");
    platform_notify("PS5 USB ISO Manager: cannot generate access key");
    close(lfd);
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
    close(lfd);
    return 1;
  }

  /* Remove orphaned download staging dirs from a crashed previous
   * run (BFpilot private-staging pattern).  Only this serving
   * instance reaches here, and no download job can be running yet. */
  {
    int swept = scan_sweep_staging();

    if(swept > 0) {
      log_msg("removed %d orphaned download staging folder(s)", swept);
    }
  }

  if(effective_port != port) {
    log_msg("requested control port %d was busy (another service); "
            "serving on port %d instead",
            port, effective_port);
  }

  if(view_port) {
    log_msg("PS5 USB ISO Manager %s starting (control 127.0.0.1:%d, "
            "view 127.0.0.1:%d)", ETCHER_VERSION, effective_port,
            view_port);
  } else {
    log_msg("PS5 USB ISO Manager %s starting (control 127.0.0.1:%d, "
            "view disabled)", ETCHER_VERSION, effective_port);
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
   * effective bound ports, never merely requested ones.
   * resolved before api_init() above. */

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
  if(effective_port != port) {
    size_t ml = strlen(msg);

    snprintf(msg + ml, sizeof(msg) - ml,
             "\nPort %d was busy. Using port %d.", port, effective_port);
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

  /* Default first-launch home-screen tile attempt: background and
   * best-effort only (see xmb_tile_thread).  api_init() has already
   * switched to the real filesystem root, the listeners are bound
   * and the ready notification/browser launch above used the
   * effective ports, so nothing here may delay or undo them.
   * Duplicate launches returned earlier and never reach this. */
  platform_ensure_app_dirs();
  if(!no_xmb_tile && platform_is_ps5()) {
    start_xmb_tile_thread();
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
  } else if(api_restart_generic_requested()) {
    /* Generic restart (externally installed update): same elfldr
     * handoff, target always the canonical installed ELF path. */
    if(!platform_is_ps5()) {
      log_msg("generic restart requested on a non-PS5 host; exiting "
              "for relaunch");
    } else if(platform_submit_elfldr_restart(PLATFORM_ELFLDR_PORT,
                                             effective_port, loopback,
                                             no_browser) != 0) {
      log_msg("generic restart via elfldr on 127.0.0.1:%d failed",
              PLATFORM_ELFLDR_PORT);
      platform_notify("PS5 USB ISO Manager: restart failed\n"
                      "Could not reach elfldr on 127.0.0.1:9021. "
                      "Re-launch the payload from Payload Manager.");
    } else {
      log_msg("generic restart submitted to elfldr; exiting");
    }
  }

  if(api_uninstall_requested()) {
    log_msg("uninstall complete: tile and installed files removed; "
            "exiting without restart");
    platform_notify("PS5 USB ISO Manager uninstalled\n"
                    "Reinstall anytime from Payload Manager.");
  }

  log_msg("shutting down");
  return 0;
}
