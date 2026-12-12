/* PS5 Etcher - small utilities
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>

#define ETCHER_NAME    "PS5 USB ISO Manager"
#define ETCHER_VERSION "0.2.12"

/* Unique per-source-tree build identifier ("<git-sha>[-dirty]"),
 * generated into $(BUILD)/build_id.h by tools/gen-build-id.sh and
 * shown in the UI header, /api/status and /api/diag.  A version
 * label alone cannot distinguish two binaries built from different
 * trees; the build ID can.  Informational only: nothing may gate a
 * write on it. */
#if defined(__has_include)
#if __has_include("build_id.h")
#include "build_id.h"
#endif
#endif
#ifndef ETCHER_BUILD_ID
#define ETCHER_BUILD_ID "dev"
#endif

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
int json_get_i64(const char *json, const char *key, int64_t *out);

const char *path_basename(const char *path);
int path_is_within(const char *path, const char *root);

/* "da0", "/dev/da0", "/dev/da0s1", "/dev/da0p1" -> "da0".
 * Returns 0 on success, -1 if the name is not a whole USB disk. */
int extract_disk(const char *device, char *disk, size_t outsz);

/* Normalized link-family wrappers.  The PS5 SDK's libc implements
 * link/linkat/fstatat/unlinkat/renameat as bare syscall stubs
 * (naked `syscall; ret` in libc/syscalls.c): on failure they return
 * -errno in rax and never set errno, unlike a normal libc (-1 with
 * errno set).  Callers here branch on errno (EEXIST/ENOENT/...), so
 * these wrappers normalize both conventions to 0/-1 with errno set.
 * Return-value-only callers are unaffected. */
int port_link(const char *oldpath, const char *newpath);
int port_linkat(int olddirfd, const char *oldpath, int newdirfd,
                const char *newpath, int flags);
int port_fstatat(int dirfd, const char *pathname, struct stat *statbuf,
                 int flags);
int port_unlinkat(int dirfd, const char *pathname, int flags);
int port_renameat(int olddirfd, const char *oldpath, int newdirfd,
                  const char *newpath);

/* mkdir -p: create path and any missing parents with mode; an
 * already-existing directory is success.  Returns 0, or -1 with
 * errno from the failing mkdir. */
int port_mkdir_p(const char *path, int mode);
