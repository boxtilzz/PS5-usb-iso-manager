/* PS5 Etcher - small utilities
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#define ETCHER_NAME    "PS5 USB ISO Manager"
#define ETCHER_VERSION "0.2.3"

#define ETCHER_MAX_IMAGES 64
#define ETCHER_MAX_DRIVES 16

/* Growable string buffer used to build JSON. */
typedef struct {
  char  *data;
  size_t len;
  size_t cap;
} sbuf_t;

void sbuf_init(sbuf_t *b);
void sbuf_free(sbuf_t *b);
int  sbuf_printf(sbuf_t *b, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));
void sbuf_puts(sbuf_t *b, const char *s);
void sbuf_putc(sbuf_t *b, char c);
void sbuf_json_string(sbuf_t *b, const char *s);

uint64_t now_ms(void);
void     sleep_ms(unsigned ms);

void fmt_bytes(uint64_t n, char *out, size_t outsz);
void fmt_speed(uint64_t bytes_per_sec, char *out, size_t outsz);
void fmt_duration(uint64_t seconds, char *out, size_t outsz);

/* Minimal JSON field readers for flat request objects. Return 0 on success. */
int json_get_str(const char *json, const char *key, char *out, size_t outsz);
int json_get_bool(const char *json, const char *key, int *out);

const char *path_basename(const char *path);
int path_is_within(const char *path, const char *root);

/* "da0", "/dev/da0", "/dev/da0s1", "/dev/da0p1" -> "da0".
 * Returns 0 on success, -1 if the name is not a whole USB disk. */
int extract_disk(const char *device, char *disk, size_t outsz);
