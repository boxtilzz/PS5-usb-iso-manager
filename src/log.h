/* PS5 Etcher - in-memory log ring + platform logger
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include "util.h"

#define LOG_LINES 100
#define LOG_LINE_LEN 300

void log_init(void);
void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
void log_json(sbuf_t *out);
