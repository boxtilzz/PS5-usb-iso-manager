/* PS5 Etcher - minimal HTTP server
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "http.h"
#include "log.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define HDR_LIMIT  (16 * 1024)
#define BODY_LIMIT (2 * 1024 * 1024)

static volatile sig_atomic_t g_stop;

void
http_request_shutdown(void) {
  g_stop = 1;
}

int
http_should_stop(void) {
  return g_stop;
}

int
http_listen(int port, int loopback, char *err, size_t errlen) {
  int                fd;
  int                one = 1;
  struct sockaddr_in a;

  memset(&a, 0, sizeof(a));

  fd = socket(AF_INET, SOCK_STREAM, 0);
  if(fd < 0) {
    snprintf(err, errlen, "socket() failed (errno %d)", errno);
    return -1;
  }

  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  a.sin_family      = AF_INET;
  a.sin_addr.s_addr = loopback ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
  a.sin_port        = htons((uint16_t)port);

  if(bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
    snprintf(err, errlen, "cannot bind port %d (errno %d)", port, errno);
    close(fd);
    return -1;
  }

  if(listen(fd, 16) != 0) {
    snprintf(err, errlen, "listen() failed (errno %d)", errno);
    close(fd);
    return -1;
  }

  return fd;
}

static const char *
reason(int status) {
  switch(status) {
  case 200: return "OK";
  case 202: return "Accepted";
  case 204: return "No Content";
  case 400: return "Bad Request";
  case 401: return "Unauthorized";
  case 404: return "Not Found";
  case 405: return "Method Not Allowed";
  case 409: return "Conflict";
  case 413: return "Payload Too Large";
  case 500: return "Internal Server Error";
  default:  return "OK";
  }
}

void
http_reply(http_req_t *req, int status, const char *ctype, const void *body,
           size_t len) {
  char hdr[512];

  snprintf(hdr, sizeof(hdr),
           "HTTP/1.1 %d %s\r\n"
           "Content-Type: %s\r\n"
           "Content-Length: %zu\r\n"
           "Cache-Control: no-store\r\n"
           "Connection: close\r\n"
           "\r\n",
           status, reason(status), ctype, len);

  size_t hl = strlen(hdr);
  size_t total = hl + len;
  char  *out = malloc(total);
  if(!out) {
    close(req->fd);
    return;
  }

  memcpy(out, hdr, hl);
  if(len) {
    memcpy(out + hl, body, len);
  }

  size_t sent = 0;
  while(sent < total) {
    ssize_t n = write(req->fd, out + sent, total - sent);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      break;
    }
    sent += (size_t)n;
  }

  free(out);
}

static int
read_more(int fd, char *buf, size_t *len, size_t cap) {
  if(*len >= cap) {
    return -1;
  }
  ssize_t n = read(fd, buf + *len, cap - *len);
  if(n < 0 && errno == EINTR) {
    return 0;
  }
  if(n <= 0) {
    return -1;
  }
  *len += (size_t)n;
  return 0;
}

static int
find_header_ci(const char *buf, const char *name, const char **out) {
  size_t nl = strlen(name);
  const char *p = buf;

  while((p = strstr(p, "\r\n"))) {
    p += 2;
    if(p[0] == '\r' && p[1] == '\n') {
      break;
    }
    size_t i;
    for(i = 0; i < nl; i++) {
      char a = name[i];
      char b = p[i];
      if(b >= 'A' && b <= 'Z') {
        b = (char)(b - 'A' + 'a');
      }
      if(a != b) {
        break;
      }
    }
    if(i == nl) {
      *out = p + nl;
      return 0;
    }
  }
  return -1;
}

static void
copy_header(const char *buf, const char *name, char *out, size_t cap) {
  const char *p;
  if(find_header_ci(buf, name, &p) != 0) {
    return;
  }
  p += strspn(p, " \t");
  size_t n = strcspn(p, "\r\n");
  while(n && (p[n - 1] == ' ' || p[n - 1] == '\t')) {
    n--;
  }
  if(n < cap) {
    memcpy(out, p, n);
    out[n] = '\0';
  }
}

static void
handle_conn(int cfd, int loopback_peer, int view_only, http_handler_t h) {
  char          buf[HDR_LIMIT];
  size_t        len = 0;
  http_req_t    req;
  int           body_cap = 0;
  const char   *pend;

  memset(&req, 0, sizeof(req));
  req.fd = cfd;
  req.loopback_peer = loopback_peer;
  req.view_only = view_only;

  struct timeval tv = {5, 0};
  setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  tv.tv_sec = 15;
  setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  /* read until end of headers */
  for(;;) {
    buf[len] = '\0';
    pend = strstr(buf, "\r\n\r\n");
    if(pend) {
      break;
    }
    if(read_more(cfd, buf, &len, HDR_LIMIT - 1) != 0) {
      return;
    }
  }

  size_t hdr_len = (size_t)(pend - buf) + 4;

  /* request line */
  {
    char target[600];
    if(sscanf(buf, "%7s %599s", req.method, target) != 2) {
      http_reply(&req, 400, "application/json", "{\"error\":\"bad request\"}",
                 25);
      return;
    }

    /* Discard the query string entirely: credentials in the URL are
     * retired, so there is nothing to keep (and keeping it would only
     * risk it being logged). Routing uses the path alone. */
    char *q = strchr(target, '?');
    if(q) {
      *q = '\0';
    }
    { size_t tl = strlen(target); if (tl >= sizeof(req.path)) tl = sizeof(req.path) - 1; memcpy(req.path, target, tl); req.path[tl] = 0; }
  }

  /* content-length */
  {
    const char *p = NULL;
    size_t      cl = 0;
    copy_header(buf, "x-usbisokey:", req.key, sizeof(req.key));
    if(loopback_peer) {
      char local[8] = "";
      copy_header(buf, "host:", req.host, sizeof(req.host));
      copy_header(buf, "x-usbiso-local:", local, sizeof(local));
      req.local_ui = !strcmp(local, "1");
    }

    if(find_header_ci(buf, "content-length:", &p) == 0) {
      cl = (size_t)strtoul(p, NULL, 10);
    }
    if(cl > BODY_LIMIT) {
      http_reply(&req, 413, "application/json", "{\"error\":\"too large\"}",
                 22);
      return;
    }

    if(cl) {
      body_cap = (int)cl + 1;
      req.body = malloc((size_t)body_cap);
      if(!req.body) {
        return;
      }
    }

    size_t have = len - hdr_len;
    if(cl && have > cl) {
      have = cl;
    }
    if(cl) {
      memcpy(req.body, buf + hdr_len, have);
      req.body_len = have;
    }

    while(req.body_len < cl) {
      if(read_more(cfd, req.body, &req.body_len, (size_t)body_cap) != 0) {
        free(req.body);
        req.body = NULL;
        return;
      }
    }
    if(req.body) {
      req.body[req.body_len] = '\0';
    }
  }

  h(&req);

  free(req.body);
}

static int
peer_is_loopback(const struct sockaddr_in *peer) {
  return peer->sin_family == AF_INET &&
         peer->sin_addr.s_addr == htonl(INADDR_LOOPBACK);
}

void
http_serve_pair_forever(int control_lfd, int view_lfd, http_handler_t h) {
  struct pollfd pfd[2];
  int           nfds = 0;
  int           view_idx = -1;

  if(control_lfd >= 0) {
    pfd[nfds].fd = control_lfd;
    pfd[nfds].events = POLLIN;
    pfd[nfds].revents = 0;
    nfds++;
  }
  if(view_lfd >= 0) {
    view_idx = nfds;
    pfd[nfds].fd = view_lfd;
    pfd[nfds].events = POLLIN;
    pfd[nfds].revents = 0;
    nfds++;
  }

  while(!http_should_stop()) {
    int ready = poll(pfd, (nfds_t)nfds, 1000);

    if(ready < 0) {
      if(errno == EINTR) {
        continue;
      }
      break;
    }
    if(ready == 0) {
      continue;
    }

    for(int i = 0; i < nfds; i++) {
      struct sockaddr_in peer;
      socklen_t          peer_len;
      int                cfd;

      if(!pfd[i].revents) {
        continue;
      }

      memset(&peer, 0, sizeof(peer));
      peer_len = sizeof(peer);
      cfd = accept(pfd[i].fd, (struct sockaddr *)&peer, &peer_len);
      if(cfd < 0) {
        if(errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
          continue;
        }
        log_msg("accept failed (errno %d: %s) — exiting serve loop",
                errno, strerror(errno));
        goto done;
      }

      handle_conn(cfd, peer_is_loopback(&peer), i == view_idx, h);
      close(cfd);

      /* Shutdown may be requested by the request that just finished
       * (including a restart).  Close both listeners before returning
       * so the replacement instance can bind them; never accept more
       * work after that point. */
      if(http_should_stop()) {
        goto done;
      }

      /* One connection per poll round: keeps handling serial and stops
       * a busy listener from starving the other one. */
      break;
    }
  }

done:
  if(control_lfd >= 0) {
    close(control_lfd);
  }
  if(view_lfd >= 0) {
    close(view_lfd);
  }
}

void
http_serve_forever(int lfd, http_handler_t h) {
  http_serve_pair_forever(lfd, -1, h);
}
