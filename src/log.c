/* PS5 Etcher - in-memory log ring + platform logger
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "log.h"
#include "platform.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <pthread.h>

static char            ring[LOG_LINES][LOG_LINE_LEN];
static int             ring_count;
static int             ring_next;
static pthread_mutex_t ring_lock = PTHREAD_MUTEX_INITIALIZER;

void
log_init(void) {
  pthread_mutex_lock(&ring_lock);
  ring_count = 0;
  ring_next  = 0;
  memset(ring, 0, sizeof(ring));
  pthread_mutex_unlock(&ring_lock);
}

void
log_msg(const char *fmt, ...) {
  char    line[LOG_LINE_LEN];
  va_list ap;

  va_start(ap, fmt);
  vsnprintf(line, sizeof(line), fmt, ap);
  va_end(ap);

  platform_log(line);

  pthread_mutex_lock(&ring_lock);
  snprintf(ring[ring_next], LOG_LINE_LEN, "%llu  %s",
           (unsigned long long)now_ms() / 1000u, line);
  ring_next = (ring_next + 1) % LOG_LINES;
  if(ring_count < LOG_LINES) {
    ring_count++;
  }
  pthread_mutex_unlock(&ring_lock);
}

void
log_json(sbuf_t *out) {
  sbuf_putc(out, '[');

  pthread_mutex_lock(&ring_lock);
  for(int i = 0; i < ring_count; i++) {
    int idx = (ring_next - ring_count + i + LOG_LINES * 2) % LOG_LINES;

    if(i) {
      sbuf_putc(out, ',');
    }
    sbuf_json_string(out, ring[idx]);
  }
  pthread_mutex_unlock(&ring_lock);

  sbuf_putc(out, ']');
}
