/* PS5 Etcher - minimal HTTP server
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>

typedef struct {
  int    fd;
  char   method[8];
  char   path[600];
  /* Query strings are discarded by the server: credentials must never
   * travel in the URL (it ends up in logs, history and Referer headers).
   * The X-UsbIsoKey header below is the only accepted credential. */
  char   key[128];   /* X-UsbIsoKey header, if sent */
  char   host[128];
  int    loopback_peer;
  int    local_ui;
  /* Set by the server, never by the client: 1 when this request arrived
   * on the separate view listener, 0 when it arrived on the control
   * listener.  The API uses this to keep view credentials from
   * authorizing control/write routes. */
  int    view_only;
  char  *body;
  size_t body_len;
} http_req_t;

typedef void (*http_handler_t)(http_req_t *req);

int  http_listen(int port, int loopback, char *err, size_t errlen);

/* Single-listener control loop (kept for callers/tests that predate the
 * optional view listener).  Equivalent to
 * http_serve_pair_forever(lfd, -1, h). */
void http_serve_forever(int lfd, http_handler_t h);

/* Serve until shutdown is requested, polling two already-listening
 * sockets and handling one connection at a time (strictly serial, so
 * restart/shutdown ordering is unchanged).  Requests accepted on
 * control_lfd get req.view_only = 0; requests accepted on view_lfd get
 * req.view_only = 1.  Pass view_lfd < 0 when no view listener is
 * configured.  Both descriptors are closed on return, after the last
 * response (including a restart response) has been written. */
void http_serve_pair_forever(int control_lfd, int view_lfd, http_handler_t h);

void http_request_shutdown(void);
int  http_should_stop(void);

void http_reply(http_req_t *req, int status, const char *ctype,
                const void *body, size_t len);
