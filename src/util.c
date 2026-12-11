/* PS5 Etcher - small utilities
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#include "util.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

void
sbuf_init(sbuf_t *b) {
  b->cap  = 2048;
  b->len  = 0;
  b->data = malloc(b->cap);
  if(b->data) {
    b->data[0] = '\0';
  } else {
    b->cap = 0;
  }
}

void
sbuf_free(sbuf_t *b) {
  free(b->data);
  b->data = NULL;
  b->len  = 0;
  b->cap  = 0;
}

static int
sbuf_reserve(sbuf_t *b, size_t extra) {
  size_t need = b->len + extra + 1;
  char *p;

  if(need <= b->cap) {
    return 0;
  }

  size_t cap = b->cap ? b->cap : 64;
  while(cap < need) {
    cap *= 2;
  }

  p = realloc(b->data, cap);
  if(!p) {
    return -1;
  }

  b->data = p;
  b->cap  = cap;
  return 0;
}

static int
sbuf_vprintf(sbuf_t *b, const char *fmt, va_list ap) {
  char    tmp[1024];
  va_list cp;
  int     n;

  va_copy(cp, ap);
  n = vsnprintf(tmp, sizeof(tmp), fmt, cp);
  va_end(cp);

  if(n < 0) {
    return -1;
  }

  if((size_t)n < sizeof(tmp)) {
    if(sbuf_reserve(b, (size_t)n)) {
      return -1;
    }
    memcpy(b->data + b->len, tmp, (size_t)n + 1);
    b->len += (size_t)n;
    return 0;
  }

  if(sbuf_reserve(b, (size_t)n)) {
    return -1;
  }

  va_copy(cp, ap);
  vsnprintf(b->data + b->len, (size_t)n + 1, fmt, cp);
  va_end(cp);
  b->len += (size_t)n;

  return 0;
}

int
sbuf_printf(sbuf_t *b, const char *fmt, ...) {
  va_list ap;
  int     rc;

  if(!b->data) {
    return -1;
  }

  va_start(ap, fmt);
  rc = sbuf_vprintf(b, fmt, ap);
  va_end(ap);

  return rc;
}

void
sbuf_puts(sbuf_t *b, const char *s) {
  size_t n = strlen(s);

  if(sbuf_reserve(b, n) == 0) {
    memcpy(b->data + b->len, s, n + 1);
    b->len += n;
  }
}

void
sbuf_putc(sbuf_t *b, char c) {
  if(sbuf_reserve(b, 1) == 0) {
    b->data[b->len++] = c;
    b->data[b->len]   = '\0';
  }
}

void
sbuf_json_string(sbuf_t *b, const char *s) {
  const unsigned char *p = (const unsigned char *)(s ? s : "");

  sbuf_putc(b, '"');
  for(; *p; p++) {
    switch(*p) {
    case '"':  sbuf_puts(b, "\\\""); break;
    case '\\': sbuf_puts(b, "\\\\"); break;
    case '\n': sbuf_puts(b, "\\n");  break;
    case '\r': sbuf_puts(b, "\\r");  break;
    case '\t': sbuf_puts(b, "\\t");  break;
    default:
      if(*p < 0x20) {
        sbuf_printf(b, "\\u%04x", *p);
      } else {
        sbuf_putc(b, (char)*p);
      }
      break;
    }
  }
  sbuf_putc(b, '"');
}

uint64_t
now_ms(void) {
  struct timeval tv;

  gettimeofday(&tv, NULL);
  return (uint64_t)tv.tv_sec * 1000u + (uint64_t)tv.tv_usec / 1000u;
}

void
sleep_ms(unsigned ms) {
  usleep(ms * 1000u);
}

void
fmt_bytes(uint64_t n, char *out, size_t outsz) {
  static const char *units[] = {"B", "KB", "MB", "GB", "TB"};
  double v = (double)n;
  int    u = 0;

  while(v >= 1024.0 && u < 4) {
    v /= 1024.0;
    u++;
  }

  if(u == 0) {
    snprintf(out, outsz, "%llu B", (unsigned long long)n);
  } else if(v >= 100.0) {
    snprintf(out, outsz, "%.0f %s", v, units[u]);
  } else if(v >= 10.0) {
    snprintf(out, outsz, "%.1f %s", v, units[u]);
  } else {
    snprintf(out, outsz, "%.2f %s", v, units[u]);
  }
}

void
fmt_speed(uint64_t bytes_per_sec, char *out, size_t outsz) {
  char buf[32];

  fmt_bytes(bytes_per_sec, buf, sizeof(buf));
  snprintf(out, outsz, "%s/s", buf);
}

void
fmt_duration(uint64_t seconds, char *out, size_t outsz) {
  unsigned long long h = seconds / 3600;
  unsigned long long m = (seconds % 3600) / 60;
  unsigned long long s = seconds % 60;

  if(h) {
    snprintf(out, outsz, "%lluh %llum", h, m);
  } else if(m) {
    snprintf(out, outsz, "%llum %llus", m, s);
  } else {
    snprintf(out, outsz, "%llus", s);
  }
}

/* Find the start of a top-level "key" member. The payload is only ever a
 * flat object, so a substring search is enough; it still skips mismatched
 * longer keys because we verify the character after the closing quote. */
static const char *
json_find(const char *json, const char *key) {
  char        pat[128];
  const char *p;
  size_t      n;

  if(!json) {
    return NULL;
  }

  n = strlen(key);
  if(n + 3 >= sizeof(pat)) {
    return NULL;
  }

  snprintf(pat, sizeof(pat), "\"%s\"", key);
  p = json;

  while((p = strstr(p, pat))) {
    const char *q = p + strlen(pat);

    while(*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') {
      q++;
    }
    if(*q == ':') {
      q++;
      while(*q == ' ' || *q == '\t' || *q == '\r' || *q == '\n') {
        q++;
      }
      return q;
    }
    p++;
  }

  return NULL;
}

int
json_get_str(const char *json, const char *key, char *out, size_t outsz) {
  const char *p = json_find(json, key);
  size_t      i = 0;

  if(!p || *p != '"' || outsz == 0) {
    return -1;
  }
  p++;

  while(*p && *p != '"') {
    if(i + 1 >= outsz) {
      return -1;
    }

    if(*p == '\\') {
      p++;
      switch(*p) {
      case 'n':  out[i++] = '\n'; break;
      case 'r':  out[i++] = '\r'; break;
      case 't':  out[i++] = '\t'; break;
      case '"':  out[i++] = '"';  break;
      case '\\': out[i++] = '\\'; break;
      case '/':  out[i++] = '/';  break;
      case 'u':
        /* Paths on the console are ASCII; skip the escape safely. */
        if(p[1] && p[2] && p[3] && p[4]) {
          p += 4;
        }
        break;
      default:
        if(*p) {
          out[i++] = *p;
        }
        break;
      }
      if(*p) {
        p++;
      }
    } else {
      out[i++] = *p++;
    }
  }

  if(*p != '"') {
    return -1;
  }

  out[i] = '\0';
  return 0;
}

int
json_get_bool(const char *json, const char *key, int *out) {
  const char *p = json_find(json, key);

  if(!p) {
    return -1;
  }

  if(!strncmp(p, "true", 4)) {
    *out = 1;
    return 0;
  }
  if(!strncmp(p, "false", 5)) {
    *out = 0;
    return 0;
  }
  if(*p == '1' || *p == '0') {
    *out = (*p == '1');
    return 0;
  }

  return -1;
}

int
json_get_i64(const char *json, const char *key, int64_t *out) {
  const char *p = json_find(json, key);
  char       *end = NULL;
  long long   v;

  if(!p) {
    return -1;
  }
  while(*p == ' ' || *p == '\t') {
    p++;
  }
  if(!(*p == '-' || (*p >= '0' && *p <= '9'))) {
    return -1;
  }
  v = strtoll(p, &end, 10);
  if(end == p) {
    return -1;
  }
  *out = (int64_t)v;
  return 0;
}

const char *
path_basename(const char *path) {
  const char *p;

  if(!path) {
    return "";
  }

  p = strrchr(path, '/');
  return p ? p + 1 : path;
}

int
path_is_within(const char *path, const char *root) {
  size_t n;

  if(!path || !root) {
    return 0;
  }

  n = strlen(root);
  if(!n) {
    return 0;
  }

  if(!strcmp(root, "/")) {
    return 1;
  }

  if(strncmp(path, root, n)) {
    return 0;
  }

  return path[n] == '\0' || path[n] == '/';
}

int
extract_disk(const char *device, char *disk, size_t outsz) {
  const char *base = path_basename(device);
  const char *p;
  size_t      n;

  if(strncmp(base, "da", 2)) {
    return -1;
  }

  p = base + 2;
  if(!isdigit((unsigned char)*p)) {
    return -1;
  }

  while(isdigit((unsigned char)*p)) {
    p++;
  }

  n = (size_t)(p - base);

  /* Accept only an optional MBR slice (sN) or GPT partition (pN). */
  if(*p) {
    const char *q = p;

    if(*q != 's' && *q != 'p') {
      return -1;
    }
    q++;
    if(!isdigit((unsigned char)*q)) {
      return -1;
    }
    while(isdigit((unsigned char)*q)) {
      q++;
    }
    if(*q) {
      return -1;
    }
  }

  if(n + 1 > outsz) {
    return -1;
  }

  memcpy(disk, base, n);
  disk[n] = '\0';
  return 0;
}

/* ------------------------------------------------------------------ */
/* bare-stub syscall normalization (see util.h)                        */
/* ------------------------------------------------------------------ */

static int
port_finish(int rc) {
  int e;

  if(rc == 0) {
    return 0;
  }
#if defined(__PROSPERO__) || defined(__SCE__)
  /* Bare stub: failure returns -errno in rax, errno untouched. */
  e = rc < 0 ? -rc : EIO;
#else
  e = errno ? errno : EIO;
#endif
  errno = e > 0 ? e : EIO;
  return -1;
}

int
port_link(const char *oldpath, const char *newpath) {
  return port_finish(link(oldpath, newpath));
}

int
port_linkat(int olddirfd, const char *oldpath, int newdirfd,
            const char *newpath, int flags) {
  return port_finish(linkat(olddirfd, oldpath, newdirfd, newpath, flags));
}

int
port_fstatat(int dirfd, const char *pathname, struct stat *statbuf,
             int flags) {
  return port_finish(fstatat(dirfd, pathname, statbuf, flags));
}

int
port_unlinkat(int dirfd, const char *pathname, int flags) {
  return port_finish(unlinkat(dirfd, pathname, flags));
}

int
port_renameat(int olddirfd, const char *oldpath, int newdirfd,
              const char *newpath) {
  return port_finish(renameat(olddirfd, oldpath, newdirfd, newpath));
}

int
port_mkdir_p(const char *path, int mode) {
  char   tmp[512];
  size_t len;

  if(!path || !*path) {
    errno = EINVAL;
    return -1;
  }
  len = strlen(path);
  if(len >= sizeof(tmp)) {
    errno = ENAMETOOLONG;
    return -1;
  }
  memcpy(tmp, path, len + 1);
  for(char *p = tmp + 1; *p; p++) {
    if(*p == '/') {
      *p = '\0';
      if(mkdir(tmp, mode) != 0 && errno != EEXIST) {
        return -1;
      }
      /* Payloads launched through different routes (direct sender,
       * home-screen tile, launcher app) can run under different
       * credentials on the PS5.  Manager-owned directories are
       * therefore made group/world accessible (best effort: also
       * migrates directories an earlier build created 0777-unfriendly
       * when this process owns them). */
      (void)chmod(tmp, 0777);
      *p = '/';
    }
  }
  if(mkdir(tmp, mode) != 0 && errno != EEXIST) {
    return -1;
  }
  (void)chmod(tmp, 0777);
  return 0;
}
