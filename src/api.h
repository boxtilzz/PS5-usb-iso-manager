/* PS5 Etcher - HTTP API
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "http.h"

void api_init(int port);
void api_handle(http_req_t *req);
void api_shutdown(void);
int api_restart_requested(void);
void api_set_key(const char *key);
const char *api_get_key(void);
/* Generate a fresh per-run key from the OS CSPRNG (32 bytes, hex).
 * Returns 0 on success; on failure the key is cleared (API fails closed). */
int api_gen_key(void);
/* Header-only auth: the X-UsbIsoKey header is the sole credential.
 * URL query and request-body credentials are deliberately not accepted. */
int api_authorized(const http_req_t *req);
int api_set_view_key(const char *key);

/* An older copy of this manager is still serving on another port.
 *   Reported in /api/status so the UI can name it. */
void api_set_other_instance(const char *version, int port);
