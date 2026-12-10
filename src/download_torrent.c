/* PS5 Etcher - native BitTorrent transport
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Self-contained BitTorrent client for the PS5 payload.  It uses only the
 * C library, BSD sockets and pthreads that the ps5-payload-sdk already
 * provides, so it cross-builds with prospero-clang without OpenSSL, zlib,
 * libcurl, libevent or Boost (none of which exist in the SDK sysroot).
 *
 * Build integration (the shared Makefiles are intentionally untouched):
 *     CFLAGS += -DETCHER_TORRENT
 *     SRCS   += download_torrent.c
 * Nothing else is required; this file does not call download_http().
 *
 * Supported: local .torrent, plain-HTTP .torrent URL, HTTP trackers,
 * mainline DHT peer discovery (BEP 5), magnet links with metadata
 * exchange (BEP 9), multi-file image selection, and the peer wire
 * protocol with per-piece SHA-1 validation.  Piece fetching runs over
 * a bounded set of concurrent peer workers (see TOR_MAX_WORKERS),
 * each with private buffers; a piece is written to the staging file
 * only after its full SHA-1 matches, and duplicate/endgame claims
 * resolve to a single committed copy.
 * Not supported: HTTPS trackers/web seeds (the SDK has no TLS headers,
 * only the unheadered proprietary libSceSsl.so), UDP trackers, and
 * BitTorrent v2-only metadata.
 * Tests: make -f Makefile.torrent check
 */

#include "download_transport.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define TOR_MAX_METADATA      (16ull * 1024 * 1024)
#define TOR_MAX_PIECE         (16ull * 1024 * 1024)
#define TOR_MAX_PIECES        (4ull * 1024 * 1024)
#define TOR_MAX_TRACKERS      32
#define TOR_MAX_PEERS         512
#define TOR_MAX_FILES         8192
#define TOR_MAX_PATH          1024
#define TOR_MAX_NAME          256
#define TOR_MAX_TRACKER_URL   1024
#define TOR_MAX_HTTP_BODY     (16ull * 1024 * 1024)
#define TOR_MAX_MSG           (4u * 1024 * 1024)
#define TOR_BLOCK             16384
#define TOR_MAX_PENDING       16
/* Bounded multi-peer piece fetching: at most TOR_MAX_WORKERS peer
 * connections (one worker thread each) run concurrently, and the sum of
 * their private piece buffers is capped at TOR_WORKER_BUF_BUDGET so a
 * torrent with very large pieces degrades to fewer (even one) workers
 * instead of multiplying memory use.  ETCHER_TORRENT_WORKERS can lower
 * (or raise, up to the cap) the worker count at runtime. */
#define TOR_DEFAULT_WORKERS   4
#define TOR_MAX_WORKERS       8
#define TOR_WORKER_BUF_BUDGET (16ull * 1024 * 1024)
/* A piece still in flight this long after every other needed piece has
 * been claimed may be claimed again by an idle peer (endgame mode), so a
 * single slow peer cannot hold up completion.  At most one duplicate
 * claim per piece is allowed. */
#define TOR_ENDGAME_MS        3000
#define TOR_CONNECT_TIMEOUT   10000
#define TOR_IO_TIMEOUT        20000
#define TOR_META_TIMEOUT     30000
#define TOR_HANDSHAKE_TIMEOUT 5000

#define TOR_EXT_HANDSHAKE 0
#define TOR_OUR_UT_METADATA 1

#ifdef TORRENT_DEBUG
#define TDBG(...)   do {     fprintf(stderr, "[torrent] " __VA_ARGS__);     fputc('\n', stderr);   } while(0)
#else
#define TDBG(...) do { } while(0)
#endif

/* ------------------------------------------------------------------ */
/* small helpers                                                       */
/* ------------------------------------------------------------------ */

static void
set_err(char *err, size_t errlen, const char *fmt, ...) {
  va_list ap;

  if(!err || errlen == 0) {
    return;
  }
  va_start(ap, fmt);
  vsnprintf(err, errlen, fmt, ap);
  va_end(ap);
}

static uint64_t
now_ms(void) {
  struct timespec ts;

  if(clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

static uint64_t
deadline_in(int ms) {
  return now_ms() + (uint64_t)ms;
}

static int
random_bytes(unsigned char *out, size_t len) {
  int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  size_t done = 0;

  if(fd >= 0) {
    while(done < len) {
      ssize_t n = read(fd, out + done, len - done);
      if(n < 0 && errno == EINTR) {
        continue;
      }
      if(n <= 0) {
        break;
      }
      done += (size_t)n;
    }
    close(fd);
  }
  if(done != len) {
    /* Peer ids and extension ids do not need cryptographic strength; this
     * fallback only keeps them from being constant if /dev/urandom is not
     * reachable in an unusual sandbox. */
    uint64_t x = now_ms() ^ ((uint64_t)getpid() << 32) ^ (uintptr_t)out;
    for(; done < len; done++) {
      x ^= x << 13;
      x ^= x >> 7;
      x ^= x << 17;
      out[done] = (unsigned char)x;
    }
  }
  return 0;
}

static int
hexval(int c) {
  if(c >= '0' && c <= '9') {
    return c - '0';
  }
  if(c >= 'a' && c <= 'f') {
    return c - 'a' + 10;
  }
  if(c >= 'A' && c <= 'F') {
    return c - 'A' + 10;
  }
  return -1;
}

static int
hex_decode(const char *in, size_t inlen, unsigned char *out, size_t outsz) {
  if(inlen != outsz * 2) {
    return -1;
  }
  for(size_t i = 0; i < outsz; i++) {
    int hi = hexval((unsigned char)in[i * 2]);
    int lo = hexval((unsigned char)in[i * 2 + 1]);
    if(hi < 0 || lo < 0) {
      return -1;
    }
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 0;
}

static int
base32_decode(const char *in, size_t inlen, unsigned char *out, size_t outsz) {
  uint32_t acc = 0;
  int bits = 0;
  size_t o = 0;

  for(size_t i = 0; i < inlen; i++) {
    int c = (unsigned char)in[i];
    int v;
    if(c >= 'A' && c <= 'Z') {
      v = c - 'A';
    } else if(c >= 'a' && c <= 'z') {
      v = c - 'a';
    } else if(c >= '2' && c <= '7') {
      v = c - '2' + 26;
    } else if(c == '=') {
      break;
    } else {
      return -1;
    }
    acc = (acc << 5) | (uint32_t)v;
    bits += 5;
    if(bits >= 8) {
      bits -= 8;
      if(o >= outsz) {
        return -1;
      }
      out[o++] = (unsigned char)((acc >> bits) & 0xff);
    }
  }
  return o == outsz ? 0 : -1;
}

static void
percent_decode(const char *in, size_t inlen, char *out, size_t outsz) {
  size_t o = 0;

  for(size_t i = 0; i < inlen && o + 1 < outsz; i++) {
    if(in[i] == '%' && i + 2 < inlen) {
      int hi = hexval((unsigned char)in[i + 1]);
      int lo = hexval((unsigned char)in[i + 2]);
      if(hi >= 0 && lo >= 0) {
        out[o++] = (char)((hi << 4) | lo);
        i += 2;
        continue;
      }
    }
    out[o++] = in[i];
  }
  out[o] = '\0';
}

static void
url_encode(const unsigned char *in, size_t len, char *out, size_t outsz) {
  static const char tab[] = "0123456789ABCDEF";
  size_t o = 0;

  for(size_t i = 0; i < len && o + 4 < outsz; i++) {
    unsigned char c = in[i];
    if((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
       (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' ||
       c == '~') {
      out[o++] = (char)c;
    } else {
      out[o++] = '%';
      out[o++] = tab[c >> 4];
      out[o++] = tab[c & 15];
    }
  }
  out[o] = '\0';
}

/* ------------------------------------------------------------------ */
/* SHA-1 (BitTorrent piece hashes and info-hash)                        */
/* ------------------------------------------------------------------ */

typedef struct {
  uint32_t h[5];
  uint64_t bits;
  unsigned char block[64];
  size_t used;
} sha1_ctx;

static uint32_t
rol32(uint32_t v, int n) {
  return (v << n) | (v >> (32 - n));
}

static void
sha1_block(sha1_ctx *c, const unsigned char *p) {
  uint32_t w[80];
  uint32_t a, b, d, e, f, k, t;

  for(int i = 0; i < 16; i++) {
    w[i] = ((uint32_t)p[i * 4] << 24) | ((uint32_t)p[i * 4 + 1] << 16) |
           ((uint32_t)p[i * 4 + 2] << 8) | (uint32_t)p[i * 4 + 3];
  }
  for(int i = 16; i < 80; i++) {
    w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
  }
  a = c->h[0];
  b = c->h[1];
  uint32_t cc = c->h[2];
  d = c->h[3];
  e = c->h[4];
  for(int i = 0; i < 80; i++) {
    if(i < 20) {
      f = (b & cc) | ((~b) & d);
      k = 0x5a827999u;
    } else if(i < 40) {
      f = b ^ cc ^ d;
      k = 0x6ed9eba1u;
    } else if(i < 60) {
      f = (b & cc) | (b & d) | (cc & d);
      k = 0x8f1bbcdcu;
    } else {
      f = b ^ cc ^ d;
      k = 0xca62c1d6u;
    }
    t = rol32(a, 5) + f + e + k + w[i];
    e = d;
    d = cc;
    cc = rol32(b, 30);
    b = a;
    a = t;
  }
  c->h[0] += a;
  c->h[1] += b;
  c->h[2] += cc;
  c->h[3] += d;
  c->h[4] += e;
}

static void
sha1_init(sha1_ctx *c) {
  c->h[0] = 0x67452301u;
  c->h[1] = 0xefcdab89u;
  c->h[2] = 0x98badcfeu;
  c->h[3] = 0x10325476u;
  c->h[4] = 0xc3d2e1f0u;
  c->bits = 0;
  c->used = 0;
}

static void
sha1_update(sha1_ctx *c, const void *data, size_t len) {
  const unsigned char *p = data;

  c->bits += (uint64_t)len * 8;
  while(len) {
    size_t n = 64 - c->used;
    if(n > len) {
      n = len;
    }
    memcpy(c->block + c->used, p, n);
    c->used += n;
    p += n;
    len -= n;
    if(c->used == 64) {
      sha1_block(c, c->block);
      c->used = 0;
    }
  }
}

static void
sha1_final(sha1_ctx *c, unsigned char out[20]) {
  uint64_t bits = c->bits;
  unsigned char pad = 0x80;
  unsigned char zero = 0;
  unsigned char lenbuf[8];

  sha1_update(c, &pad, 1);
  while(c->used != 56) {
    sha1_update(c, &zero, 1);
  }
  for(int i = 0; i < 8; i++) {
    lenbuf[7 - i] = (unsigned char)(bits >> (i * 8));
  }
  sha1_update(c, lenbuf, 8);
  for(int i = 0; i < 5; i++) {
    out[i * 4] = (unsigned char)(c->h[i] >> 24);
    out[i * 4 + 1] = (unsigned char)(c->h[i] >> 16);
    out[i * 4 + 2] = (unsigned char)(c->h[i] >> 8);
    out[i * 4 + 3] = (unsigned char)c->h[i];
  }
}

static void
sha1_buf(const void *data, size_t len, unsigned char out[20]) {
  sha1_ctx c;
  sha1_init(&c);
  sha1_update(&c, data, len);
  sha1_final(&c, out);
}

/* ------------------------------------------------------------------ */
/* bencode                                                             */
/* ------------------------------------------------------------------ */

enum { BN_INT = 0, BN_STR, BN_LIST, BN_DICT };

typedef struct bnode bnode;
struct bnode {
  int type;
  long long ival;
  const unsigned char *s;
  size_t slen;
  bnode *head;
  bnode *next;
  bnode *alloc_next;
  const unsigned char *key;
  size_t klen;
  const unsigned char *raw;
  size_t rawlen;
};

typedef struct {
  bnode *all;
  int count;
} bpool;

typedef struct {
  const unsigned char *p;
  const unsigned char *end;
  bpool *pool;
  int depth;
} bparser;

static void
bpool_free(bpool *p) {
  bnode *n = p->all;
  while(n) {
    bnode *next = n->alloc_next;
    free(n);
    n = next;
  }
  p->all = NULL;
  p->count = 0;
}

static bnode *
bnode_new(bpool *p) {
  bnode *n;

  if(p->count >= 1000000) {
    return NULL;
  }
  n = calloc(1, sizeof(*n));
  if(!n) {
    return NULL;
  }
  n->alloc_next = p->all;
  p->all = n;
  p->count++;
  return n;
}

static bnode *
bparse_value(bparser *bp) {
  bnode *n;
  const unsigned char *start = bp->p;

  if(bp->depth++ > 64 || bp->p >= bp->end) {
    bp->depth--;
    return NULL;
  }

  if(*bp->p == 'i') {
    int neg = 0;
    unsigned long long v = 0;
    bp->p++;
    if(bp->p < bp->end && *bp->p == '-') {
      neg = 1;
      bp->p++;
    }
    if(bp->p >= bp->end || !isdigit(*bp->p)) {
      bp->depth--;
      return NULL;
    }
    while(bp->p < bp->end && isdigit(*bp->p)) {
      unsigned d = (unsigned)(*bp->p - '0');
      if(v > (0x7fffffffffffffffull - d) / 10ull) {
        bp->depth--;
        return NULL;
      }
      v = v * 10ull + d;
      bp->p++;
    }
    if(bp->p >= bp->end || *bp->p != 'e') {
      bp->depth--;
      return NULL;
    }
    bp->p++;
    n = bnode_new(bp->pool);
    if(!n) {
      bp->depth--;
      return NULL;
    }
    n->type = BN_INT;
    n->ival = neg ? -(long long)v : (long long)v;
  } else if(isdigit(*bp->p)) {
    unsigned long long len = 0;
    while(bp->p < bp->end && isdigit(*bp->p)) {
      unsigned d = (unsigned)(*bp->p - '0');
      if(len > (unsigned long long)(bp->end - bp->p)) {
        bp->depth--;
        return NULL;
      }
      len = len * 10ull + d;
      bp->p++;
    }
    if(bp->p >= bp->end || *bp->p != ':') {
      bp->depth--;
      return NULL;
    }
    bp->p++;
    if(len > (unsigned long long)(bp->end - bp->p)) {
      bp->depth--;
      return NULL;
    }
    n = bnode_new(bp->pool);
    if(!n) {
      bp->depth--;
      return NULL;
    }
    n->type = BN_STR;
    n->s = bp->p;
    n->slen = (size_t)len;
    bp->p += len;
  } else if(*bp->p == 'l') {
    bnode *tail = NULL;
    bp->p++;
    n = bnode_new(bp->pool);
    if(!n) {
      bp->depth--;
      return NULL;
    }
    n->type = BN_LIST;
    while(bp->p < bp->end && *bp->p != 'e') {
      bnode *v = bparse_value(bp);
      if(!v) {
        bp->depth--;
        return NULL;
      }
      if(tail) {
        tail->next = v;
      } else {
        n->head = v;
      }
      tail = v;
    }
    if(bp->p >= bp->end || *bp->p != 'e') {
      bp->depth--;
      return NULL;
    }
    bp->p++;
  } else if(*bp->p == 'd') {
    bnode *tail = NULL;
    bp->p++;
    n = bnode_new(bp->pool);
    if(!n) {
      bp->depth--;
      return NULL;
    }
    n->type = BN_DICT;
    while(bp->p < bp->end && *bp->p != 'e') {
      bnode *k = bparse_value(bp);
      bnode *v;
      if(!k || k->type != BN_STR) {
        bp->depth--;
        return NULL;
      }
      v = bparse_value(bp);
      if(!v) {
        bp->depth--;
        return NULL;
      }
      v->key = k->s;
      v->klen = k->slen;
      if(tail) {
        tail->next = v;
      } else {
        n->head = v;
      }
      tail = v;
    }
    if(bp->p >= bp->end || *bp->p != 'e') {
      bp->depth--;
      return NULL;
    }
    bp->p++;
  } else {
    bp->depth--;
    return NULL;
  }

  n->raw = start;
  n->rawlen = (size_t)(bp->p - start);
  bp->depth--;
  return n;
}

/* Parse one value; *consumed receives the bytes used (trailing bytes are
 * allowed, which is required for ut_metadata responses). */
static bnode *
bdecode_prefix(const unsigned char *buf, size_t len, bpool *pool,
               size_t *consumed) {
  bparser bp;

  bp.p = buf;
  bp.end = buf + len;
  bp.pool = pool;
  bp.depth = 0;
  bnode *n = bparse_value(&bp);
  if(!n) {
    return NULL;
  }
  if(consumed) {
    *consumed = (size_t)(bp.p - buf);
  }
  return n;
}

static bnode *
bdict_get(bnode *d, const char *key) {
  size_t kl = strlen(key);

  if(!d || d->type != BN_DICT) {
    return NULL;
  }
  for(bnode *n = d->head; n; n = n->next) {
    if(n->klen == kl && memcmp(n->key, key, kl) == 0) {
      return n;
    }
  }
  return NULL;
}

typedef struct {
  unsigned char *data;
  size_t len;
  size_t cap;
} membuf;

static int
mb_reserve(membuf *b, size_t extra, size_t max) {
  size_t need = b->len + extra;
  if(need < b->len || need > max) {
    return -1;
  }
  if(need <= b->cap) {
    return 0;
  }
  size_t cap = b->cap ? b->cap : 256;
  while(cap < need) {
    if(cap > max / 2) {
      cap = max;
      break;
    }
    cap *= 2;
  }
  unsigned char *p = realloc(b->data, cap + 1);
  if(!p) {
    return -1;
  }
  b->data = p;
  b->cap = cap;
  return 0;
}

static int
mb_append(membuf *b, const void *data, size_t len, size_t max) {
  if(mb_reserve(b, len, max) != 0) {
    return -1;
  }
  memcpy(b->data + b->len, data, len);
  b->len += len;
  b->data[b->len] = '\0';
  return 0;
}

static void
mb_free(membuf *b) {
  free(b->data);
  b->data = NULL;
  b->len = b->cap = 0;
}

typedef struct {
  unsigned char *data;
  size_t len;
  size_t cap;
} wbuf;

static int
wb_put(wbuf *w, const void *data, size_t len) {
  if(w->len + len < w->len) {
    return -1;
  }
  if(w->len + len > w->cap) {
    size_t cap = w->cap ? w->cap : 256;
    while(cap < w->len + len) {
      cap *= 2;
    }
    unsigned char *p = realloc(w->data, cap);
    if(!p) {
      return -1;
    }
    w->data = p;
    w->cap = cap;
  }
  memcpy(w->data + w->len, data, len);
  w->len += len;
  return 0;
}

static int
wb_printf(wbuf *w, const char *fmt, ...) {
  char tmp[512];
  va_list ap;
  int n;

  va_start(ap, fmt);
  n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
  va_end(ap);
  if(n < 0 || (size_t)n >= sizeof(tmp)) {
    return -1;
  }
  return wb_put(w, tmp, (size_t)n);
}

static void
wb_free(wbuf *w) {
  free(w->data);
  w->data = NULL;
  w->len = w->cap = 0;
}

/* ------------------------------------------------------------------ */
/* torrent metadata                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  char path[TOR_MAX_PATH];
  uint64_t length;
  uint64_t offset;
  int is_pad;
} tor_file;

typedef struct {
  unsigned char info_hash[20];
  char name[TOR_MAX_NAME];
  uint64_t piece_length;
  unsigned char *pieces;
  size_t pieces_len;
  uint64_t total_length;
  tor_file *files;
  int nfiles;
  char trackers[TOR_MAX_TRACKERS][TOR_MAX_TRACKER_URL];
  int ntrackers;
  int is_private;
} tor_meta;

static void
meta_init(tor_meta *m) {
  memset(m, 0, sizeof(*m));
}

static void
meta_free(tor_meta *m) {
  free(m->pieces);
  free(m->files);
  memset(m, 0, sizeof(*m));
}

static int
meta_add_tracker(tor_meta *m, const unsigned char *s, size_t len) {
  if(len == 0 || len >= TOR_MAX_TRACKER_URL) {
    return 0;
  }
  for(int i = 0; i < m->ntrackers; i++) {
    if(strlen(m->trackers[i]) == len &&
       memcmp(m->trackers[i], s, len) == 0) {
      return 0;
    }
  }
  if(m->ntrackers >= TOR_MAX_TRACKERS) {
    return 0;
  }
  memcpy(m->trackers[m->ntrackers], s, len);
  m->trackers[m->ntrackers][len] = '\0';
  m->ntrackers++;
  return 0;
}

/* A torrent path component must be a plain name: no separators, no
 * "."/"..", no control bytes.  We never use torrent names as host paths
 * (staging files have fixed names), but rejecting them keeps matching and
 * diagnostics unambiguous. */
static int
safe_component(const unsigned char *s, size_t len) {
  if(len == 0 || len >= 256) {
    return 0;
  }
  if((len == 1 && s[0] == '.') || (len == 2 && s[0] == '.' && s[1] == '.')) {
    return 0;
  }
  for(size_t i = 0; i < len; i++) {
    if(s[i] == '/' || s[i] == '\\' || s[i] == '\0' || s[i] < 0x20) {
      return 0;
    }
  }
  return 1;
}

static void
safe_display_name(const unsigned char *s, size_t len, char *out,
                  size_t outsz) {
  size_t o = 0;

  for(size_t i = 0; i < len && o + 1 < outsz; i++) {
    unsigned char c = s[i];
    if(c == '/' || c == '\\' || c < 0x20 || c == 0x7f) {
      c = '_';
    }
    out[o++] = (char)c;
  }
  out[o] = '\0';
  if(o == 0) {
    snprintf(out, outsz, "torrent");
  }
}

/* Build the file table and piece geometry from a parsed info dictionary.
 * info->raw/rawlen is used for the info-hash. */
static int
meta_parse_info(tor_meta *m, bnode *info, char *err, size_t errlen) {
  bnode *name = bdict_get(info, "name");
  bnode *plen = bdict_get(info, "piece length");
  bnode *pieces = bdict_get(info, "pieces");
  bnode *files = bdict_get(info, "files");
  bnode *length = bdict_get(info, "length");
  bnode *priv = bdict_get(info, "private");
  uint64_t offset = 0;

  if(!info || info->type != BN_DICT || !name || name->type != BN_STR ||
     !plen || plen->type != BN_INT || !pieces || pieces->type != BN_STR) {
    set_err(err, errlen, "Torrent info dictionary is missing name, piece length or pieces");
    return -1;
  }
  if(plen->ival <= 0 || (uint64_t)plen->ival > TOR_MAX_PIECE) {
    set_err(err, errlen, "Torrent piece length is out of range");
    return -1;
  }
  m->piece_length = (uint64_t)plen->ival;
  m->pieces = malloc(pieces->slen ? pieces->slen : 1);
  if(!m->pieces) {
    set_err(err, errlen, "Out of memory for torrent piece hashes");
    return -1;
  }
  memcpy(m->pieces, pieces->s, pieces->slen);
  m->pieces_len = pieces->slen;
  m->is_private = priv && priv->type == BN_INT && priv->ival != 0;
  safe_display_name(name->s, name->slen, m->name, sizeof(m->name));

  if(files && files->type == BN_LIST) {
    int count = 0;
    for(bnode *n = files->head; n; n = n->next) {
      if(n->type != BN_DICT) {
        set_err(err, errlen, "Torrent file entry is not a dictionary");
        return -1;
      }
      count++;
    }
    if(count <= 0 || count > TOR_MAX_FILES) {
      set_err(err, errlen, "Torrent has an unsupported number of files");
      return -1;
    }
    m->files = calloc((size_t)count, sizeof(*m->files));
    if(!m->files) {
      set_err(err, errlen, "Out of memory for torrent file list");
      return -1;
    }
    for(bnode *n = files->head; n; n = n->next) {
      bnode *flen = bdict_get(n, "length");
      bnode *fpath = bdict_get(n, "path");
      bnode *attr = bdict_get(n, "attr");
      tor_file *f = &m->files[m->nfiles];
      size_t o = 0;

      if(!flen || flen->type != BN_INT || flen->ival < 0 || !fpath ||
         fpath->type != BN_LIST) {
        set_err(err, errlen, "Torrent file entry is malformed");
        return -1;
      }
      for(bnode *c = fpath->head; c; c = c->next) {
        if(c->type != BN_STR || !safe_component(c->s, c->slen)) {
          set_err(err, errlen, "Torrent contains an unsafe file path");
          return -1;
        }
        if(o && o + 1 < sizeof(f->path)) {
          f->path[o++] = '/';
        }
        size_t copy = c->slen;
        if(copy > sizeof(f->path) - 1 - o) {
          copy = sizeof(f->path) - 1 - o;
        }
        memcpy(f->path + o, c->s, copy);
        o += copy;
      }
      f->path[o] = '\0';
      if(o == 0) {
        set_err(err, errlen, "Torrent contains an empty file path");
        return -1;
      }
      f->length = (uint64_t)flen->ival;
      f->offset = offset;
      /* BEP 47 padding ("p") and symlink ("l") entries are never image
       * candidates. */
      f->is_pad = attr && attr->type == BN_STR &&
                  (memchr(attr->s, 'p', attr->slen) != NULL ||
                   memchr(attr->s, 'l', attr->slen) != NULL);
      if(offset + f->length < offset) {
        set_err(err, errlen, "Torrent file sizes overflow");
        return -1;
      }
      offset += f->length;
      m->nfiles++;
    }
  } else if(length && length->type == BN_INT && length->ival >= 0) {
    m->files = calloc(1, sizeof(*m->files));
    if(!m->files) {
      set_err(err, errlen, "Out of memory for torrent file list");
      return -1;
    }
    /* Single-file torrent: use the info name as the file name. */
    if(!safe_component(name->s, name->slen)) {
      set_err(err, errlen, "Torrent contains an unsafe file name");
      return -1;
    }
    size_t copy = name->slen < sizeof(m->files[0].path) - 1
                      ? name->slen
                      : sizeof(m->files[0].path) - 1;
    memcpy(m->files[0].path, name->s, copy);
    m->files[0].path[copy] = '\0';
    m->files[0].length = (uint64_t)length->ival;
    m->files[0].offset = 0;
    m->nfiles = 1;
    offset = m->files[0].length;
  } else {
    set_err(err, errlen, "Torrent info dictionary has neither length nor files");
    return -1;
  }

  m->total_length = offset;
  if(m->pieces_len % 20 != 0) {
    set_err(err, errlen, "Torrent piece hash list is malformed");
    return -1;
  }
  uint64_t expected = m->total_length / m->piece_length +
                      (m->total_length % m->piece_length ? 1 : 0);
  if(expected != m->pieces_len / 20 || expected > TOR_MAX_PIECES) {
    set_err(err, errlen, "Torrent piece count does not match its size");
    return -1;
  }
  if(m->total_length == 0) {
    set_err(err, errlen, "Torrent contains no data");
    return -1;
  }
  sha1_buf(info->raw, info->rawlen, m->info_hash);
  return 0;
}

/* Parse a complete .torrent buffer. */
static int
meta_parse_torrent(const unsigned char *buf, size_t len, tor_meta *m,
                   char *err, size_t errlen) {
  bpool pool = {0};
  bnode *root;
  bnode *info;
  bnode *announce;
  bnode *announce_list;

  meta_init(m);
  root = bdecode_prefix(buf, len, &pool, NULL);
  if(!root || root->type != BN_DICT) {
    set_err(err, errlen, "Torrent metadata is not a valid bencoded dictionary");
    bpool_free(&pool);
    return -1;
  }
  info = bdict_get(root, "info");
  if(!info) {
    set_err(err, errlen, "Torrent metadata has no info dictionary");
    bpool_free(&pool);
    return -1;
  }

  announce_list = bdict_get(root, "announce-list");
  if(announce_list && announce_list->type == BN_LIST) {
    for(bnode *tier = announce_list->head; tier; tier = tier->next) {
      if(tier->type != BN_LIST) {
        continue;
      }
      for(bnode *u = tier->head; u; u = u->next) {
        if(u->type == BN_STR) {
          meta_add_tracker(m, u->s, u->slen);
        }
      }
    }
  }
  announce = bdict_get(root, "announce");
  if(announce && announce->type == BN_STR) {
    meta_add_tracker(m, announce->s, announce->slen);
  }

  if(meta_parse_info(m, info, err, errlen) != 0) {
    bpool_free(&pool);
    meta_free(m);
    return -1;
  }
  bpool_free(&pool);
  return 0;
}

typedef struct {
  unsigned char hash[20];
  char display_name[TOR_MAX_NAME];
  char trackers[TOR_MAX_TRACKERS][TOR_MAX_TRACKER_URL];
  int ntrackers;
  char exact_source[2048];
} magnet_info;

static int
magnet_parse(const char *uri, magnet_info *out, char *err, size_t errlen) {
  const char *p;
  int have_hash = 0;

  memset(out, 0, sizeof(*out));
  if(strncasecmp(uri, "magnet:?", 8) != 0) {
    set_err(err, errlen, "Not a magnet link");
    return -1;
  }
  p = uri + 8;
  while(*p) {
    const char *amp = strchr(p, '&');
    size_t part = amp ? (size_t)(amp - p) : strlen(p);
    const char *eq = memchr(p, '=', part);
    if(eq) {
      size_t klen = (size_t)(eq - p);
      const char *val = eq + 1;
      size_t vlen = part - klen - 1;
      char dec[2048] = "";

      if(klen == 2 && !strncmp(p, "xt", 2)) {
        percent_decode(val, vlen, dec, sizeof(dec));
        if(!strncasecmp(dec, "urn:btih:", 9)) {
          const char *h = dec + 9;
          size_t hl = strlen(h);
          if(hl == 40 && hex_decode(h, hl, out->hash, 20) == 0) {
            have_hash = 1;
          } else if(hl == 32 && base32_decode(h, hl, out->hash, 20) == 0) {
            have_hash = 1;
          }
        }
      } else if(klen == 2 && !strncmp(p, "dn", 2)) {
        percent_decode(val, vlen, dec, sizeof(dec));
        safe_display_name((const unsigned char *)dec, strlen(dec),
                          out->display_name, sizeof(out->display_name));
      } else if(klen >= 2 && !strncmp(p, "tr", 2)) {
        if(out->ntrackers < TOR_MAX_TRACKERS) {
          percent_decode(val, vlen, out->trackers[out->ntrackers],
                         TOR_MAX_TRACKER_URL);
          out->ntrackers++;
        }
      } else if((klen == 2 && !strncmp(p, "xs", 2)) ||
                (klen == 2 && !strncmp(p, "as", 2))) {
        percent_decode(val, vlen, dec, sizeof(dec));
        if(!strncasecmp(dec, "http://", 7) ||
           !strncasecmp(dec, "https://", 8)) {
          snprintf(out->exact_source, sizeof(out->exact_source), "%s", dec);
        }
      }
    }
    if(!amp) {
      break;
    }
    p = amp + 1;
  }
  if(!have_hash) {
    set_err(err, errlen, "Magnet link has no supported urn:btih info hash");
    return -1;
  }
  return 0;
}

/* Read a local file with a hard size limit. */
static int
read_file_limit(const char *path, size_t max, membuf *out, char *err,
                size_t errlen) {
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  struct stat st;

  if(fd < 0) {
    set_err(err, errlen, "Cannot open torrent metadata: %s", strerror(errno));
    return -1;
  }
  if(fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0 ||
     (uint64_t)st.st_size > max) {
    set_err(err, errlen, "Torrent metadata file has an invalid size");
    close(fd);
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if(mb_reserve(out, (size_t)st.st_size, max) != 0) {
    set_err(err, errlen, "Out of memory reading torrent metadata");
    close(fd);
    return -1;
  }
  while(out->len < (size_t)st.st_size) {
    ssize_t n = read(fd, out->data + out->len, (size_t)st.st_size - out->len);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      set_err(err, errlen, "Cannot read torrent metadata");
      mb_free(out);
      close(fd);
      return -1;
    }
    out->len += (size_t)n;
  }
  out->data[out->len] = '\0';
  close(fd);
  return 0;
}

/* ------------------------------------------------------------------ */
/* progress / cancellation                                             */
/* ------------------------------------------------------------------ */

typedef struct {
  download_progress_fn progress;
  void *progress_ctx;
  uint64_t done;
  uint64_t total;
  uint64_t last_report;
  int cancelled;
  /* Serializes progress callbacks and guards done/cancelled: piece
   * worker threads poll this context concurrently, and the user
   * callback is never invoked from two threads at once.  The mutex is
   * initialized in download_torrent() before any use. */
  pthread_mutex_t lock;
} dl_ctx;

static int
dl_check(dl_ctx *c, int force) {
  uint64_t now;
  int stop = 0;

  pthread_mutex_lock(&c->lock);
  if(c->cancelled) {
    pthread_mutex_unlock(&c->lock);
    return 1;
  }
  if(!c->progress) {
    pthread_mutex_unlock(&c->lock);
    return 0;
  }
  now = now_ms();
  if(!force && now - c->last_report < 400) {
    pthread_mutex_unlock(&c->lock);
    return 0;
  }
  c->last_report = now;
  if(c->progress(c->progress_ctx, c->done, c->total) != 0) {
    c->cancelled = 1;
    stop = 1;
  }
  pthread_mutex_unlock(&c->lock);
  return stop;
}

/* Cancellation peek without invoking the progress callback. */
static int
dl_is_cancelled(dl_ctx *c) {
  int r;

  pthread_mutex_lock(&c->lock);
  r = c->cancelled;
  pthread_mutex_unlock(&c->lock);
  return r;
}

static void
dl_set_done(dl_ctx *c, uint64_t done) {
  pthread_mutex_lock(&c->lock);
  c->done = done;
  pthread_mutex_unlock(&c->lock);
}

static void
dl_force_cancel(dl_ctx *c) {
  pthread_mutex_lock(&c->lock);
  c->cancelled = 1;
  pthread_mutex_unlock(&c->lock);
}

/* ------------------------------------------------------------------ */
/* sockets                                                             */
/* ------------------------------------------------------------------ */

static int
sock_setup(int fd) {
  int flags = fcntl(fd, F_GETFL, 0);
  if(flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
    return -1;
  }
#ifdef SO_NOSIGPIPE
  {
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
  }
#endif
  return 0;
}

/* 0 ready, 1 cancelled, -1 timeout/error */
static int
fd_wait(int fd, short events, uint64_t deadline, dl_ctx *c) {
  for(;;) {
    if(dl_check(c, 0)) {
      return 1;
    }
    int timeout = 500;
    if(deadline) {
      uint64_t now = now_ms();
      if(now >= deadline) {
        return -1;
      }
      if(deadline - now < (uint64_t)timeout) {
        timeout = (int)(deadline - now);
      }
    }
    struct pollfd p;
    p.fd = fd;
    p.events = events;
    p.revents = 0;
    int r = poll(&p, 1, timeout);
    if(r > 0) {
      return 0;
    }
    if(r == 0) {
      continue;
    }
    if(errno == EINTR) {
      continue;
    }
    return -1;
  }
}

static int
net_send_all(int fd, const void *data, size_t len, uint64_t deadline,
             dl_ctx *c) {
  const unsigned char *p = data;

  while(len) {
    ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
    if(n > 0) {
      p += n;
      len -= (size_t)n;
      continue;
    }
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      int w = fd_wait(fd, POLLOUT, deadline, c);
      if(w) {
        return w;
      }
      continue;
    }
    return -1;
  }
  return 0;
}

typedef struct {
  int fd;
  unsigned char buf[65536];
  size_t pos;
  size_t len;
} rbuf;

static void
rb_init(rbuf *r, int fd) {
  r->fd = fd;
  r->pos = r->len = 0;
}

static int
rb_fill(rbuf *r, uint64_t deadline, dl_ctx *c) {
  if(r->pos < r->len) {
    return 0;
  }
  r->pos = r->len = 0;
  for(;;) {
    ssize_t n = recv(r->fd, r->buf, sizeof(r->buf), 0);
    if(n > 0) {
      r->len = (size_t)n;
      return 0;
    }
    if(n == 0) {
      return -1;
    }
    if(errno == EINTR) {
      continue;
    }
    if(errno == EAGAIN || errno == EWOULDBLOCK) {
      int w = fd_wait(r->fd, POLLIN, deadline, c);
      if(w) {
        return w;
      }
      continue;
    }
    return -1;
  }
}

static int
rb_read(rbuf *r, void *out, size_t len, uint64_t deadline, dl_ctx *c) {
  unsigned char *p = out;

  while(len) {
    if(rb_fill(r, deadline, c) != 0) {
      return -1;
    }
    size_t avail = r->len - r->pos;
    size_t n = avail < len ? avail : len;
    memcpy(p, r->buf + r->pos, n);
    r->pos += n;
    p += n;
    len -= n;
  }
  return 0;
}

static int
rb_read_line(rbuf *r, char *out, size_t outsz, uint64_t deadline,
             dl_ctx *c) {
  size_t o = 0;

  for(;;) {
    if(rb_fill(r, deadline, c) != 0) {
      return -1;
    }
    while(r->pos < r->len) {
      char ch = (char)r->buf[r->pos++];
      if(ch == '\n') {
        while(o > 0 && out[o - 1] == '\r') {
          o--;
        }
        out[o] = '\0';
        return 0;
      }
      if(o + 1 < outsz) {
        out[o++] = ch;
      }
    }
  }
}

static int
tcp_connect_addr(const struct sockaddr *sa, socklen_t salen,
                 uint64_t deadline, dl_ctx *c, char *err, size_t errlen) {
  int fd = socket(sa->sa_family, SOCK_STREAM, 0);
  if(fd < 0) {
    set_err(err, errlen, "Cannot create socket: %s", strerror(errno));
    return -1;
  }
  if(sock_setup(fd) != 0) {
    set_err(err, errlen, "Cannot configure socket: %s", strerror(errno));
    close(fd);
    return -1;
  }
  if(connect(fd, sa, salen) != 0) {
    if(errno != EINPROGRESS && errno != EWOULDBLOCK) {
      set_err(err, errlen, "Cannot connect: %s", strerror(errno));
      close(fd);
      return -1;
    }
    int w = fd_wait(fd, POLLOUT, deadline, c);
    if(w != 0) {
      set_err(err, errlen, w == 1 ? "Download cancelled" : "Connection timed out");
      close(fd);
      return w == 1 ? 1 : -1;
    }
    int soerr = 0;
    socklen_t sl = sizeof(soerr);
    if(getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &sl) != 0 || soerr != 0) {
      set_err(err, errlen, "Cannot connect: %s",
              strerror(soerr ? soerr : errno));
      close(fd);
      return -1;
    }
  }
  return fd;
}

static int
tcp_connect_host(const char *host, const char *port, uint64_t deadline,
                 dl_ctx *c, char *err, size_t errlen) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  int rc;

  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  rc = getaddrinfo(host, port, &hints, &res);
  if(rc != 0 || !res) {
    set_err(err, errlen, "Cannot resolve %s: %s", host, gai_strerror(rc));
    return -1;
  }
  int last = -1;
  char lasterr[256] = "Cannot connect";
  for(struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    int fd = tcp_connect_addr(ai->ai_addr, ai->ai_addrlen, deadline, c,
                             lasterr, sizeof(lasterr));
    if(fd >= 0) {
      freeaddrinfo(res);
      return fd;
    }
    last = fd;
    if(fd == 1) {
      break;
    }
  }
  freeaddrinfo(res);
  set_err(err, errlen, "%s", lasterr);
  return last;
}

/* ------------------------------------------------------------------ */
/* plain HTTP GET (tracker announce, optional .torrent URL)             */
/* ------------------------------------------------------------------ */

typedef struct {
  char scheme[8];
  char host[256];
  char port[8];
  char path[2048];
} parsed_url;

static int
url_parse(const char *url, parsed_url *u, char *err, size_t errlen) {
  const char *p = strstr(url, "://");
  const char *host;
  const char *slash;

  memset(u, 0, sizeof(*u));
  if(!p || (size_t)(p - url) >= sizeof(u->scheme)) {
    set_err(err, errlen, "Invalid URL");
    return -1;
  }
  for(size_t i = 0; i < (size_t)(p - url); i++) {
    u->scheme[i] = (char)tolower((unsigned char)url[i]);
  }
  u->scheme[p - url] = '\0';
  host = p + 3;
  slash = strchr(host, '/');
  size_t hostlen = slash ? (size_t)(slash - host) : strlen(host);
  if(hostlen == 0 || hostlen >= sizeof(u->host)) {
    set_err(err, errlen, "Invalid URL host");
    return -1;
  }
  if(memchr(host, '@', hostlen)) {
    set_err(err, errlen, "URL credentials are not supported");
    return -1;
  }
  const char *portstr = NULL;
  size_t portlen = 0;
  if(host[0] == '[') {
    const char *close = memchr(host, ']', hostlen);
    if(!close) {
      set_err(err, errlen, "Invalid IPv6 URL host");
      return -1;
    }
    size_t hl = (size_t)(close - host - 1);
    if(hl == 0 || hl >= sizeof(u->host)) {
      set_err(err, errlen, "Invalid URL host");
      return -1;
    }
    memcpy(u->host, host + 1, hl);
    u->host[hl] = '\0';
    if(close + 1 < host + hostlen) {
      if(close[1] != ':') {
        set_err(err, errlen, "Invalid URL port");
        return -1;
      }
      portstr = close + 2;
      portlen = hostlen - (size_t)(portstr - host);
    }
  } else {
    const char *colon = memchr(host, ':', hostlen);
    size_t hl = colon ? (size_t)(colon - host) : hostlen;
    if(hl == 0 || hl >= sizeof(u->host)) {
      set_err(err, errlen, "Invalid URL host");
      return -1;
    }
    memcpy(u->host, host, hl);
    u->host[hl] = '\0';
    if(colon) {
      portstr = colon + 1;
      portlen = hostlen - hl - 1;
    }
  }
  if(portstr) {
    if(portlen == 0 || portlen >= sizeof(u->port)) {
      set_err(err, errlen, "Invalid URL port");
      return -1;
    }
    memcpy(u->port, portstr, portlen);
    u->port[portlen] = '\0';
  } else {
    snprintf(u->port, sizeof(u->port), "%d",
             !strcmp(u->scheme, "https") ? 443 : 80);
  }
  snprintf(u->path, sizeof(u->path), "%s", slash ? slash : "/");
  for(const char *q = url; *q; q++) {
    if((unsigned char)*q < 0x20 || *q == 0x7f) {
      set_err(err, errlen, "URL contains control characters");
      return -1;
    }
  }
  return 0;
}

/* Fetch an http:// URL into memory (bounded).  https:// is reported as
 * unsupported because the SDK exposes no TLS headers/library. */
static int
http_get(dl_ctx *c, const char *url, size_t max, membuf *out, char *err,
         size_t errlen, int depth) {
  parsed_url u;
  int fd = -1;
  char req[4096];
  int rc = -1;
  rbuf r;
  char line[2048];
  int status = 0;
  long long content_length = -1;
  int chunked = 0;
  char location[2048] = "";
  uint64_t deadline;

  memset(out, 0, sizeof(*out));
  if(depth > 5) {
    set_err(err, errlen, "Too many HTTP redirects");
    return -1;
  }
  if(url_parse(url, &u, err, errlen) != 0) {
    return -1;
  }
  if(strcmp(u.scheme, "http") != 0) {
    set_err(err, errlen,
           "HTTPS is not supported: the payload SDK has no TLS library");
    return -1;
  }
  deadline = deadline_in(TOR_CONNECT_TIMEOUT);
  fd = tcp_connect_host(u.host, u.port, deadline, c, err, errlen);
  if(fd < 0) {
    return fd;
  }

  int n = snprintf(req, sizeof(req),
                   "GET %s HTTP/1.1\r\n"
                   "Host: %s%s%s\r\n"
                   "User-Agent: PS5ISOManager/0.2\r\n"
                   "Accept: */*\r\n"
                   "Connection: close\r\n"
                   "\r\n",
                   u.path, u.host,
                   (!strcmp(u.port, "80") ? "" : ":"), u.port);
  if(n < 0 || (size_t)n >= sizeof(req)) {
    set_err(err, errlen, "HTTP request is too long");
    goto done;
  }
  deadline = deadline_in(TOR_IO_TIMEOUT);
  int w = net_send_all(fd, req, (size_t)n, deadline, c);
  if(w != 0) {
    set_err(err, errlen, w == 1 ? "Download cancelled" : "HTTP send failed");
    rc = w == 1 ? 1 : -1;
    goto done;
  }

  rb_init(&r, fd);
  if(rb_read_line(&r, line, sizeof(line), deadline, c) != 0 ||
     sscanf(line, "HTTP/%*d.%*d %d", &status) != 1) {
    set_err(err, errlen, "Invalid HTTP response");
    goto done;
  }
  for(;;) {
    if(rb_read_line(&r, line, sizeof(line), deadline, c) != 0) {
      set_err(err, errlen, "Truncated HTTP headers");
      goto done;
    }
    if(!line[0]) {
      break;
    }
    char *colon = strchr(line, ':');
    if(!colon) {
      continue;
    }
    *colon = '\0';
    char *val = colon + 1;
    while(*val == ' ' || *val == '\t') {
      val++;
    }
    if(!strcasecmp(line, "Content-Length")) {
      content_length = strtoll(val, NULL, 10);
    } else if(!strcasecmp(line, "Transfer-Encoding")) {
      if(strstr(val, "chunked")) {
        chunked = 1;
      }
    } else if(!strcasecmp(line, "Location")) {
      snprintf(location, sizeof(location), "%s", val);
    }
  }

  if(status == 301 || status == 302 || status == 303 || status == 307 ||
     status == 308) {
    char next[4096];
    if(!location[0]) {
      set_err(err, errlen, "HTTP redirect without Location");
      goto done;
    }
    if(!strncasecmp(location, "http://", 7) ||
       !strncasecmp(location, "https://", 8)) {
      snprintf(next, sizeof(next), "%s", location);
    } else if(location[0] == '/') {
      if(!strcmp(u.scheme, "http") && !strcmp(u.port, "80")) {
        snprintf(next, sizeof(next), "%s://%s%s", u.scheme, u.host, location);
      } else {
        snprintf(next, sizeof(next), "%s://%s:%s%s", u.scheme, u.host, u.port,
                 location);
      }
    } else {
      set_err(err, errlen, "Unsupported HTTP redirect target");
      goto done;
    }
    close(fd);
    return http_get(c, next, max, out, err, errlen, depth + 1);
  }
  if(status != 200) {
    set_err(err, errlen, "HTTP request failed with status %d", status);
    goto done;
  }

  if(chunked) {
    for(;;) {
      if(rb_read_line(&r, line, sizeof(line), deadline, c) != 0) {
        set_err(err, errlen, "Truncated HTTP chunk header");
        goto done;
      }
      char *semi = strchr(line, ';');
      if(semi) {
        *semi = '\0';
      }
      unsigned long chunk = strtoul(line, NULL, 16);
      if(chunk == 0) {
        break;
      }
      if(chunk > max || out->len + chunk > max) {
        set_err(err, errlen, "HTTP response is larger than the limit");
        goto done;
      }
      if(mb_reserve(out, chunk, max) != 0) {
        set_err(err, errlen, "Out of memory for HTTP response");
        goto done;
      }
      if(rb_read(&r, out->data + out->len, chunk, deadline, c) != 0) {
        set_err(err, errlen, "Truncated HTTP chunk");
        goto done;
      }
      out->len += chunk;
      char crlf[2];
      if(rb_read(&r, crlf, 2, deadline, c) != 0) {
        set_err(err, errlen, "Truncated HTTP chunk terminator");
        goto done;
      }
    }
  } else if(content_length >= 0) {
    if((uint64_t)content_length > max) {
      set_err(err, errlen, "HTTP response is larger than the limit");
      goto done;
    }
    if(mb_reserve(out, (size_t)content_length, max) != 0) {
      set_err(err, errlen, "Out of memory for HTTP response");
      goto done;
    }
    if(rb_read(&r, out->data, (size_t)content_length, deadline, c) != 0) {
      set_err(err, errlen, "Truncated HTTP response");
      goto done;
    }
    out->len = (size_t)content_length;
  } else {
    for(;;) {
      if(rb_fill(&r, deadline, c) != 0) {
        if(dl_is_cancelled(c)) {
          set_err(err, errlen, "Download cancelled");
          goto done;
        }
        break;
      }
      size_t avail = r.len - r.pos;
      if(out->len + avail > max) {
        set_err(err, errlen, "HTTP response is larger than the limit");
        goto done;
      }
      if(mb_append(out, r.buf + r.pos, avail, max) != 0) {
        set_err(err, errlen, "Out of memory for HTTP response");
        goto done;
      }
      r.pos = r.len;
    }
  }
  if(out->data) {
    out->data[out->len] = '\0';
  }
  rc = 0;

done:
  if(fd >= 0) {
    close(fd);
  }
  if(rc != 0 && dl_is_cancelled(c)) {
    rc = 1;
    set_err(err, errlen, "Download cancelled");
  }
  if(rc != 0) {
    mb_free(out);
  }
  return rc;
}

/* ------------------------------------------------------------------ */
/* peers / trackers                                                    */
/* ------------------------------------------------------------------ */

typedef struct {
  struct sockaddr_storage addr;
  socklen_t addrlen;
} peer_addr;

typedef struct {
  peer_addr *items;
  int count;
  int cap;
} peer_list;

static void
peers_free(peer_list *p) {
  free(p->items);
  p->items = NULL;
  p->count = p->cap = 0;
}

static int
peer_same(const peer_addr *a, const peer_addr *b) {
  if(a->addr.ss_family != b->addr.ss_family) {
    return 0;
  }
  if(a->addr.ss_family == AF_INET) {
    const struct sockaddr_in *x = (const struct sockaddr_in *)&a->addr;
    const struct sockaddr_in *y = (const struct sockaddr_in *)&b->addr;
    return x->sin_port == y->sin_port &&
           x->sin_addr.s_addr == y->sin_addr.s_addr;
  }
  if(a->addr.ss_family == AF_INET6) {
    const struct sockaddr_in6 *x = (const struct sockaddr_in6 *)&a->addr;
    const struct sockaddr_in6 *y = (const struct sockaddr_in6 *)&b->addr;
    return x->sin6_port == y->sin6_port &&
           memcmp(&x->sin6_addr, &y->sin6_addr, sizeof(x->sin6_addr)) == 0;
  }
  return 0;
}

static int
peer_add(peer_list *p, const struct sockaddr *sa, socklen_t salen) {
  peer_addr item;

  if((sa->sa_family != AF_INET && sa->sa_family != AF_INET6) ||
     salen > sizeof(item.addr) || p->count >= TOR_MAX_PEERS) {
    return 0;
  }
  memset(&item, 0, sizeof(item));
  memcpy(&item.addr, sa, salen);
  item.addrlen = salen;
  for(int i = 0; i < p->count; i++) {
    if(peer_same(&p->items[i], &item)) {
      return 0;
    }
  }
  if(p->count == p->cap) {
    int cap = p->cap ? p->cap * 2 : 16;
    if(cap > TOR_MAX_PEERS) {
      cap = TOR_MAX_PEERS;
    }
    peer_addr *n = realloc(p->items, (size_t)cap * sizeof(*n));
    if(!n) {
      return -1;
    }
    p->items = n;
    p->cap = cap;
  }
  p->items[p->count++] = item;
  return 0;
}

static int
peer_add_compact4(peer_list *p, const unsigned char *s, size_t len) {
  for(size_t i = 0; i + 6 <= len; i += 6) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    memcpy(&a.sin_addr, s + i, 4);
    memcpy(&a.sin_port, s + i + 4, 2);
    if(peer_add(p, (struct sockaddr *)&a, sizeof(a)) != 0) {
      return -1;
    }
  }
  return 0;
}

static int
peer_add_compact6(peer_list *p, const unsigned char *s, size_t len) {
  for(size_t i = 0; i + 18 <= len; i += 18) {
    struct sockaddr_in6 a;
    memset(&a, 0, sizeof(a));
    a.sin6_family = AF_INET6;
    memcpy(&a.sin6_addr, s + i, 16);
    memcpy(&a.sin6_port, s + i + 16, 2);
    if(peer_add(p, (struct sockaddr *)&a, sizeof(a)) != 0) {
      return -1;
    }
  }
  return 0;
}

static void
peer_format(const peer_addr *p, char *out, size_t outsz) {
  char host[INET6_ADDRSTRLEN] = "?";
  unsigned port = 0;

  if(p->addr.ss_family == AF_INET) {
    const struct sockaddr_in *a = (const struct sockaddr_in *)&p->addr;
    inet_ntop(AF_INET, &a->sin_addr, host, sizeof(host));
    port = ntohs(a->sin_port);
  } else if(p->addr.ss_family == AF_INET6) {
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)&p->addr;
    inet_ntop(AF_INET6, &a->sin6_addr, host, sizeof(host));
    port = ntohs(a->sin6_port);
  }
  snprintf(out, outsz, "%s:%u", host, port);
}

/* ------------------------------------------------------------------ */
/* minimal mainline DHT (BEP 5) - IPv4, get_peers only                  */
/* ------------------------------------------------------------------ */

#define DHT_MAX_NODES 256
#define DHT_MAX_QUERIES 40
#define DHT_QUERY_TIMEOUT 1200
#define DHT_MAX_CONSEC_TIMEOUT 6
#define DHT_DEFAULT_BOOTSTRAP \
  "router.bittorrent.com:6881,dht.transmissionbt.com:6881," \
  "router.utorrent.com:6881"

typedef struct {
  struct sockaddr_in addr;
  unsigned char id[20];
  int have_id;
  int queried;
} dht_node;

typedef struct {
  int fd;
  unsigned char id[20];
  dht_node nodes[DHT_MAX_NODES];
  int count;
  unsigned short tx;
  dl_ctx *dl;
} dht_ctx;

static int
bn_str_eq(const bnode *n, const char *s) {
  size_t l = strlen(s);
  return n && n->type == BN_STR && n->slen == l && memcmp(n->s, s, l) == 0;
}

static int
dht_dist_cmp(const unsigned char *a, const unsigned char *b,
             const unsigned char *target) {
  for(int i = 0; i < 20; i++) {
    unsigned char x = a[i] ^ target[i];
    unsigned char y = b[i] ^ target[i];
    if(x != y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

static int
dht_same_addr(const struct sockaddr_in *a, const struct sockaddr_in *b) {
  return a->sin_addr.s_addr == b->sin_addr.s_addr &&
         a->sin_port == b->sin_port;
}

static void
dht_add_node(dht_ctx *d, const unsigned char *id,
             const struct sockaddr_in *addr, const unsigned char *target) {
  for(int i = 0; i < d->count; i++) {
    if(dht_same_addr(&d->nodes[i].addr, addr)) {
      if(!d->nodes[i].have_id && id) {
        memcpy(d->nodes[i].id, id, 20);
        d->nodes[i].have_id = 1;
      }
      return;
    }
  }
  if(d->count < DHT_MAX_NODES) {
    dht_node *n = &d->nodes[d->count++];
    memset(n, 0, sizeof(*n));
    n->addr = *addr;
    if(id) {
      memcpy(n->id, id, 20);
      n->have_id = 1;
    }
    return;
  }
  if(!id) {
    return;
  }
  /* Full: replace the farthest already-queried node if the new one is
   * closer to the target. */
  int worst = -1;
  for(int i = 0; i < d->count; i++) {
    if(!d->nodes[i].queried || !d->nodes[i].have_id) {
      continue;
    }
    if(worst < 0 ||
       dht_dist_cmp(d->nodes[i].id, d->nodes[worst].id, target) > 0) {
      worst = i;
    }
  }
  if(worst >= 0 && dht_dist_cmp(id, d->nodes[worst].id, target) < 0) {
    memset(&d->nodes[worst], 0, sizeof(d->nodes[worst]));
    d->nodes[worst].addr = *addr;
    memcpy(d->nodes[worst].id, id, 20);
    d->nodes[worst].have_id = 1;
  }
}

static int
dht_add_bootstrap(dht_ctx *d, const char *spec) {
  char host[256];
  char port[16];
  const char *colon = strrchr(spec, ':');

  if(!colon || (size_t)(colon - spec) >= sizeof(host)) {
    return -1;
  }
  memcpy(host, spec, (size_t)(colon - spec));
  host[colon - spec] = '\0';
  snprintf(port, sizeof(port), "%s", colon + 1);

  struct addrinfo hints;
  struct addrinfo *res = NULL;
  memset(&hints, 0, sizeof(hints));
  hints.ai_family = AF_INET;
  hints.ai_socktype = SOCK_DGRAM;
  if(getaddrinfo(host, port, &hints, &res) != 0) {
    return -1;
  }
  int added = 0;
  for(struct addrinfo *ai = res; ai; ai = ai->ai_next) {
    if(ai->ai_addrlen >= sizeof(struct sockaddr_in)) {
      dht_add_node(d, NULL, (const struct sockaddr_in *)ai->ai_addr, NULL);
      added++;
    }
  }
  freeaddrinfo(res);
  return added ? 0 : -1;
}

static int
dht_send_query(dht_ctx *d, dht_node *n, const char *q,
               const unsigned char *target, unsigned short tx,
               dl_ctx *c) {
  wbuf w = {0};
  unsigned char txb[2] = {(unsigned char)(tx >> 8), (unsigned char)tx};
  int rc = -1;

  static const char head[] = "d1:ad2:id20:";
  static const char info_key[] = "9:info_hash20:";
  static const char target_key[] = "6:target20:";
  static const char tail[] = "1:y1:qe";

  if(wb_put(&w, head, strlen(head)) != 0 ||
     wb_put(&w, d->id, 20) != 0) {
    goto done;
  }
  if(!strcmp(q, "get_peers")) {
    if(wb_put(&w, info_key, strlen(info_key)) != 0 ||
       wb_put(&w, target, 20) != 0) {
      goto done;
    }
  } else if(!strcmp(q, "find_node")) {
    if(wb_put(&w, target_key, strlen(target_key)) != 0 ||
       wb_put(&w, target, 20) != 0) {
      goto done;
    }
  }
  if(wb_printf(&w, "e1:q%zu:%s1:t2:", strlen(q), q) != 0 ||
     wb_put(&w, txb, 2) != 0 || wb_put(&w, tail, strlen(tail)) != 0) {
    goto done;
  }
  for(;;) {
    ssize_t s = sendto(d->fd, w.data, w.len, MSG_NOSIGNAL,
                      (struct sockaddr *)&n->addr, sizeof(n->addr));
    if(s == (ssize_t)w.len) {
      rc = 0;
      break;
    }
    if(s < 0 && errno == EINTR) {
      continue;
    }
    if(s < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      if(fd_wait(d->fd, POLLOUT, deadline_in(1000), c) != 0) {
        break;
      }
      continue;
    }
    break;
  }
done:
  wb_free(&w);
  return rc;
}

static int
dht_wait_response(dht_ctx *d, unsigned short tx, int node_idx,
                  const unsigned char *target, peer_list *peers,
                  uint64_t deadline) {
  unsigned char buf[4096];

  for(;;) {
    if(dl_check(d->dl, 0)) {
      return 1;
    }
    int timeout = 500;
    uint64_t now = now_ms();
    if(now >= deadline) {
      return -1;
    }
    if(deadline - now < (uint64_t)timeout) {
      timeout = (int)(deadline - now);
    }
    struct pollfd p;
    p.fd = d->fd;
    p.events = POLLIN;
    p.revents = 0;
    int r = poll(&p, 1, timeout);
    if(r == 0) {
      continue;
    }
    if(r < 0) {
      if(errno == EINTR) {
        continue;
      }
      return -1;
    }
    struct sockaddr_in from;
    socklen_t fromlen = sizeof(from);
    ssize_t n = recvfrom(d->fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&from, &fromlen);
    if(n <= 0) {
      continue;
    }
    bpool pool = {0};
    bnode *root = bdecode_prefix(buf, (size_t)n, &pool, NULL);
    if(!root) {
      bpool_free(&pool);
      continue;
    }
    bnode *y = bdict_get(root, "y");
    bnode *t = bdict_get(root, "t");
    if(!t || t->type != BN_STR || t->slen != 2 ||
       t->s[0] != (unsigned char)(tx >> 8) ||
       t->s[1] != (unsigned char)tx) {
      bpool_free(&pool);
      continue;
    }
    int ret = -1;
    if(y && bn_str_eq(y, "r")) {
      bnode *r = bdict_get(root, "r");
      bnode *id = bdict_get(r, "id");
      if(id && id->type == BN_STR && id->slen == 20 &&
         node_idx >= 0 && node_idx < d->count) {
        memcpy(d->nodes[node_idx].id, id->s, 20);
        d->nodes[node_idx].have_id = 1;
      }
      bnode *values = bdict_get(r, "values");
      if(values && values->type == BN_LIST) {
        for(bnode *v = values->head; v; v = v->next) {
          if(v->type == BN_STR) {
            peer_add_compact4(peers, v->s, v->slen);
          }
        }
      } else if(values && values->type == BN_STR) {
        peer_add_compact4(peers, values->s, values->slen);
      }
      bnode *nodes = bdict_get(r, "nodes");
      if(nodes && nodes->type == BN_STR) {
        for(size_t i = 0; i + 26 <= nodes->slen; i += 26) {
          struct sockaddr_in a;
          memset(&a, 0, sizeof(a));
          a.sin_family = AF_INET;
          memcpy(&a.sin_addr, nodes->s + i + 20, 4);
          memcpy(&a.sin_port, nodes->s + i + 24, 2);
          dht_add_node(d, nodes->s + i, &a, target);
        }
      }
      ret = 0;
    } else if(y && bn_str_eq(y, "e")) {
      ret = -2;
    }
    bpool_free(&pool);
    return ret;
  }
}

/* Iteratively ask the DHT for peers of info_hash.  Returns 0 if at least
 * one peer was added, 1 on cancellation, -1 on failure. */
static int
dht_find_peers(dl_ctx *c, const unsigned char info_hash[20], peer_list *peers,
               char *err, size_t errlen) {
  dht_ctx d;
  int rc = -1;
  int queries = 0;
  int consec_timeout = 0;

  memset(&d, 0, sizeof(d));
  d.dl = c;
  d.fd = -1;
  random_bytes(d.id, sizeof(d.id));

  const char *boot = getenv("ETCHER_DHT_BOOTSTRAP");
  if(!boot || !*boot) {
    boot = DHT_DEFAULT_BOOTSTRAP;
  }
  char spec[1024];
  snprintf(spec, sizeof(spec), "%s", boot);
  for(char *p = spec; p && *p;) {
    char *comma = strchr(p, ',');
    if(comma) {
      *comma = '\0';
    }
    dht_add_bootstrap(&d, p);
    if(!comma) {
      break;
    }
    p = comma + 1;
  }
  if(d.count == 0) {
    set_err(err, errlen, "Cannot resolve any DHT bootstrap node");
    return -1;
  }

  d.fd = socket(AF_INET, SOCK_DGRAM, 0);
  if(d.fd < 0 || sock_setup(d.fd) != 0) {
    set_err(err, errlen, "Cannot create DHT socket: %s", strerror(errno));
    if(d.fd >= 0) {
      close(d.fd);
    }
    return -1;
  }

  while(queries < DHT_MAX_QUERIES && peers->count < 50) {
    int best = -1;
    for(int i = 0; i < d.count; i++) {
      if(d.nodes[i].queried) {
        continue;
      }
      if(best < 0) {
        best = i;
      } else if(!d.nodes[i].have_id) {
        best = i;
      } else if(d.nodes[best].have_id &&
                dht_dist_cmp(d.nodes[i].id, d.nodes[best].id, info_hash) < 0) {
        best = i;
      }
    }
    if(best < 0) {
      break;
    }
    d.nodes[best].queried = 1;
    unsigned short tx = ++d.tx;
    if(dht_send_query(&d, &d.nodes[best], "get_peers", info_hash, tx, c) != 0) {
      continue;
    }
    int r = dht_wait_response(&d, tx, best, info_hash, peers,
                             deadline_in(DHT_QUERY_TIMEOUT));
    queries++;
    if(r == 1) {
      rc = 1;
      goto done;
    }
    if(r == -1) {
      consec_timeout++;
      if(consec_timeout >= DHT_MAX_CONSEC_TIMEOUT) {
        break;
      }
    } else {
      consec_timeout = 0;
    }
  }
  if(peers->count > 0) {
    rc = 0;
  } else {
    set_err(err, errlen, "DHT lookup found no peers");
  }

done:
  if(d.fd >= 0) {
    close(d.fd);
  }
  return rc;
}

/* Announce to one HTTP tracker.  Returns 0 if the tracker answered (even
 * with zero peers), 1 on cancellation, -1 on failure. */
static int
tracker_announce(dl_ctx *c, const char *tracker,
                 const unsigned char info_hash[20],
                 const unsigned char peer_id[20], unsigned short port,
                 uint64_t left, int event, peer_list *peers, int *interval,
                 char *err, size_t errlen) {
  char ih[128], pid[128];
  char url[TOR_MAX_TRACKER_URL + 512];
  membuf body = {0};
  bpool pool = {0};
  bnode *root;
  int rc;

  if(strncasecmp(tracker, "http://", 7) != 0) {
    set_err(err, errlen, "Skipping non-HTTP tracker %s", tracker);
    return -1;
  }
  url_encode(info_hash, 20, ih, sizeof(ih));
  url_encode(peer_id, 20, pid, sizeof(pid));
  int n = snprintf(url, sizeof(url),
                   "%s%cinfo_hash=%s&peer_id=%s&port=%u&uploaded=0&"
                   "downloaded=0&left=%llu&compact=1&numwant=50%s%s",
                   tracker, strchr(tracker, '?') ? '&' : '?', ih, pid,
                   (unsigned)port, (unsigned long long)left,
                   event ? "&event=" : "", event == 1 ? "started" :
                   (event == 2 ? "completed" : ""));
  if(n < 0 || (size_t)n >= sizeof(url)) {
    set_err(err, errlen, "Tracker URL is too long");
    return -1;
  }

  rc = http_get(c, url, 4ull * 1024 * 1024, &body, err, errlen, 0);
  if(rc != 0) {
    mb_free(&body);
    return rc;
  }
  root = bdecode_prefix(body.data, body.len, &pool, NULL);
  if(!root || root->type != BN_DICT) {
    set_err(err, errlen, "Tracker returned invalid metadata");
    bpool_free(&pool);
    mb_free(&body);
    return -1;
  }
  bnode *failure = bdict_get(root, "failure reason");
  if(failure && failure->type == BN_STR) {
    set_err(err, errlen, "Tracker error: %.*s", (int)failure->slen,
            (const char *)failure->s);
    bpool_free(&pool);
    mb_free(&body);
    return -1;
  }
  bnode *iv = bdict_get(root, "interval");
  if(iv && iv->type == BN_INT && iv->ival > 0 && iv->ival < 86400) {
    *interval = (int)iv->ival;
  }
  bnode *ps = bdict_get(root, "peers");
  if(ps && ps->type == BN_STR) {
    peer_add_compact4(peers, ps->s, ps->slen);
  } else if(ps && ps->type == BN_LIST) {
    for(bnode *e = ps->head; e; e = e->next) {
      bnode *ip = bdict_get(e, "ip");
      bnode *pt = bdict_get(e, "port");
      if(ip && ip->type == BN_STR && pt && pt->type == BN_INT &&
         pt->ival > 0 && pt->ival <= 65535) {
        char host[256];
        size_t l = ip->slen < sizeof(host) - 1 ? ip->slen : sizeof(host) - 1;
        memcpy(host, ip->s, l);
        host[l] = '\0';
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof(hints));
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        char service[16];
        snprintf(service, sizeof(service), "%d", (int)pt->ival);
        if(getaddrinfo(host, service, &hints, &res) == 0 && res) {
          for(struct addrinfo *ai = res; ai; ai = ai->ai_next) {
            peer_add(peers, ai->ai_addr, ai->ai_addrlen);
          }
          freeaddrinfo(res);
        }
      }
    }
  }
  bnode *ps6 = bdict_get(root, "peers6");
  if(ps6 && ps6->type == BN_STR) {
    peer_add_compact6(peers, ps6->s, ps6->slen);
  }

  bpool_free(&pool);
  mb_free(&body);
  return 0;
}

/* Try all HTTP trackers.  Returns 0 if at least one answered, 1 on
 * cancellation, -1 if none answered (err describes the last failure). */
static int
announce_all(dl_ctx *c, tor_meta *m, const unsigned char peer_id[20],
             unsigned short port, uint64_t left, int event, peer_list *peers,
             int *interval, char *err, size_t errlen) {
  int ok = 0;
  char lasterr[256] = "Torrent has no usable HTTP tracker";

  for(int i = 0; i < m->ntrackers; i++) {
    if(peers->count >= 200) {
      break;
    }
    int rc = tracker_announce(c, m->trackers[i], m->info_hash, peer_id, port,
                              left, event, peers, interval, lasterr,
                              sizeof(lasterr));
    if(rc == 1) {
      set_err(err, errlen, "Download cancelled");
      return 1;
    }
    if(rc == 0) {
      ok++;
    }
  }
  if(ok == 0) {
    set_err(err, errlen, "%s", lasterr);
    return -1;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* peer wire protocol                                                  */
/* ------------------------------------------------------------------ */

enum {
  MSG_CHOKE = 0,
  MSG_UNCHOKE = 1,
  MSG_INTERESTED = 2,
  MSG_NOT_INTERESTED = 3,
  MSG_HAVE = 4,
  MSG_BITFIELD = 5,
  MSG_REQUEST = 6,
  MSG_PIECE = 7,
  MSG_CANCEL = 8,
  MSG_PORT = 9,
  MSG_EXTENDED = 20
};

typedef struct {
  int fd;
  rbuf rb;
  unsigned char peer_id[20];
  unsigned char reserved[8];
  unsigned char *bitfield;
  size_t bitfield_len;
  uint64_t npieces;
  uint64_t cursor;
  int have_bitfield;
  int supports_ext;
  int ext_ut_metadata;
  uint64_t metadata_size;
  int choked;
} peer_conn;

typedef struct {
  unsigned char *data;
  size_t cap;
} msg_buf;

static void
msg_buf_free(msg_buf *m) {
  free(m->data);
  m->data = NULL;
  m->cap = 0;
}

static int
msg_buf_reserve(msg_buf *m, size_t len) {
  if(len <= m->cap) {
    return 0;
  }
  unsigned char *p = realloc(m->data, len);
  if(!p) {
    return -1;
  }
  m->data = p;
  m->cap = len;
  return 0;
}

static int
peer_send_msg(peer_conn *pc, int id, const void *payload, size_t len,
              uint64_t deadline, dl_ctx *c) {
  unsigned char hdr[5];

  if(len + 1 > TOR_MAX_MSG) {
    return -1;
  }
  uint32_t total = (uint32_t)(len + 1);
  hdr[0] = (unsigned char)(total >> 24);
  hdr[1] = (unsigned char)(total >> 16);
  hdr[2] = (unsigned char)(total >> 8);
  hdr[3] = (unsigned char)total;
  hdr[4] = (unsigned char)id;
  if(net_send_all(pc->fd, hdr, sizeof(hdr), deadline, c) != 0) {
    return -1;
  }
  if(len && net_send_all(pc->fd, payload, len, deadline, c) != 0) {
    return -1;
  }
  return 0;
}

/* Returns 0 with id, payload and length set; 1 on cancellation; -1 on error. */
static int
peer_recv_msg(peer_conn *pc, msg_buf *mb, uint64_t deadline, dl_ctx *c,
              int *id, unsigned char **payload, size_t *plen) {
  for(;;) {
    unsigned char hdr[4];
    if(rb_read(&pc->rb, hdr, 4, deadline, c) != 0) {
      return dl_is_cancelled(c) ? 1 : -1;
    }
    uint32_t len = ((uint32_t)hdr[0] << 24) | ((uint32_t)hdr[1] << 16) |
                   ((uint32_t)hdr[2] << 8) | (uint32_t)hdr[3];
    if(len == 0) {
      continue; /* keepalive */
    }
    if(len > TOR_MAX_MSG || msg_buf_reserve(mb, len) != 0) {
      return -1;
    }
    if(rb_read(&pc->rb, mb->data, len, deadline, c) != 0) {
      return dl_is_cancelled(c) ? 1 : -1;
    }
    *id = mb->data[0];
    *payload = mb->data + 1;
    *plen = len - 1;
    return 0;
  }
}

static int
peer_has_bit(const peer_conn *pc, uint64_t idx) {
  if(!pc->have_bitfield || idx >= pc->npieces || idx / 8 >= pc->bitfield_len) {
    return 0;
  }
  return (pc->bitfield[idx / 8] >> (7 - (idx % 8))) & 1;
}

static void
peer_set_bit(peer_conn *pc, uint64_t idx) {
  if(idx >= pc->npieces || idx / 8 >= pc->bitfield_len) {
    return;
  }
  pc->bitfield[idx / 8] |= (unsigned char)(1u << (7 - (idx % 8)));
  pc->have_bitfield = 1;
}

/* Common non-data messages.  Returns 1 if the message was consumed. */
static int
peer_handle_common(peer_conn *pc, int id, unsigned char *payload, size_t plen) {
  switch(id) {
  case MSG_CHOKE:
    pc->choked = 1;
    return 1;
  case MSG_UNCHOKE:
    pc->choked = 0;
    return 1;
  case MSG_HAVE:
    if(plen >= 4) {
      uint64_t idx = ((uint32_t)payload[0] << 24) |
                     ((uint32_t)payload[1] << 16) |
                     ((uint32_t)payload[2] << 8) | (uint32_t)payload[3];
      peer_set_bit(pc, idx);
    }
    return 1;
  case MSG_BITFIELD:
    if(pc->bitfield_len) {
      size_t n = plen < pc->bitfield_len ? plen : pc->bitfield_len;
      memcpy(pc->bitfield, payload, n);
      pc->have_bitfield = 1;
    }
    return 1;
  default:
    return 0;
  }
}

static void
peer_close(peer_conn *pc) {
  if(pc->fd >= 0) {
    close(pc->fd);
  }
  free(pc->bitfield);
  pc->bitfield = NULL;
  pc->fd = -1;
}

static int
peer_handshake(peer_conn *pc, const unsigned char info_hash[20],
               const unsigned char peer_id[20], int want_ext, uint64_t npieces,
               dl_ctx *c, char *err, size_t errlen) {
  unsigned char hs[68];
  unsigned char resp[68];
  uint64_t deadline = deadline_in(TOR_HANDSHAKE_TIMEOUT);
  int fd = pc->fd;

  memset(pc, 0, sizeof(*pc));
  pc->fd = fd;
  pc->choked = 1;
  pc->npieces = npieces;
  pc->bitfield_len = (size_t)((npieces + 7) / 8);
  if(pc->bitfield_len == 0) {
    pc->bitfield_len = 1;
  }
  pc->bitfield = calloc(1, pc->bitfield_len);
  if(!pc->bitfield) {
    set_err(err, errlen, "Out of memory for peer bitfield");
    return -1;
  }

  hs[0] = 19;
  memcpy(hs + 1, "BitTorrent protocol", 19);
  memset(hs + 20, 0, 8);
  if(want_ext) {
    hs[20 + 5] |= 0x10;
  }
  memcpy(hs + 28, info_hash, 20);
  memcpy(hs + 48, peer_id, 20);
  if(net_send_all(pc->fd, hs, sizeof(hs), deadline, c) != 0) {
    set_err(err, errlen, "Cannot send BitTorrent handshake");
    return -1;
  }
  rb_init(&pc->rb, pc->fd);
  if(rb_read(&pc->rb, resp, sizeof(resp), deadline, c) != 0) {
    set_err(err, errlen, "Cannot read BitTorrent handshake");
    return -1;
  }
  if(resp[0] != 19 || memcmp(resp + 1, "BitTorrent protocol", 19) != 0) {
    set_err(err, errlen, "Peer is not a BitTorrent peer");
    return -1;
  }
  if(memcmp(resp + 28, info_hash, 20) != 0) {
    set_err(err, errlen, "Peer handshake has a different info hash");
    return -1;
  }
  memcpy(pc->reserved, resp + 20, 8);
  memcpy(pc->peer_id, resp + 48, 20);
  pc->supports_ext = (pc->reserved[5] & 0x10) != 0;
  return 0;
}

static int
peer_send_ext_handshake(peer_conn *pc, dl_ctx *c, const char *version) {
  wbuf w = {0};
  unsigned char *payload;
  uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);
  int rc;

  static const char ext_hdr[] = "d1:md11:ut_metadatai1ee";
  static const char ext_reqq[] = "4:reqqi64e";

  if(wb_put(&w, ext_hdr, strlen(ext_hdr)) != 0 ||
     wb_put(&w, ext_reqq, strlen(ext_reqq)) != 0 ||
     wb_printf(&w, "1:v%zu:%s", strlen(version), version) != 0 ||
     wb_put(&w, "e", 1) != 0) {
    wb_free(&w);
    return -1;
  }
  payload = malloc(w.len + 1);
  if(!payload) {
    wb_free(&w);
    return -1;
  }
  payload[0] = TOR_EXT_HANDSHAKE;
  memcpy(payload + 1, w.data, w.len);
  rc = peer_send_msg(pc, MSG_EXTENDED, payload, w.len + 1, deadline, c);
  free(payload);
  wb_free(&w);
  return rc;
}

static int
peer_send_metadata_request(peer_conn *pc, int ext_id, int piece, dl_ctx *c) {
  wbuf w = {0};
  unsigned char *payload;
  uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);
  int rc;

  if(wb_printf(&w, "d8:msg_typei0e5:piecei%dee", piece) != 0) {
    wb_free(&w);
    return -1;
  }
  payload = malloc(w.len + 1);
  if(!payload) {
    wb_free(&w);
    return -1;
  }
  payload[0] = (unsigned char)ext_id;
  memcpy(payload + 1, w.data, w.len);
  rc = peer_send_msg(pc, MSG_EXTENDED, payload, w.len + 1, deadline, c);
  free(payload);
  wb_free(&w);
  return rc;
}

/* Ask one peer for the info dictionary via ut_metadata (BEP 9). */
static int
fetch_metadata_from_peer(const peer_addr *addr,
                         const unsigned char info_hash[20],
                         const unsigned char peer_id[20], unsigned char **out,
                         size_t *outlen, dl_ctx *c, char *err, size_t errlen) {
  int fd;
  peer_conn pc;
  msg_buf mb = {0};
  unsigned char *meta = NULL;
  unsigned char *have = NULL;
  size_t meta_len = 0;
  int nmeta = 0;
  int got = 0;
  int peer_um = 0;
  int rc = -1;
  char where[64] = "";

  *out = NULL;
  *outlen = 0;
  peer_format(addr, where, sizeof(where));
  fd = tcp_connect_addr((const struct sockaddr *)&addr->addr, addr->addrlen,
                        deadline_in(TOR_CONNECT_TIMEOUT), c, err, errlen);
  if(fd < 0) {
    return dl_is_cancelled(c) ? 1 : -1;
  }
  if(dl_is_cancelled(c)) {
    if(fd != 1) {
      close(fd);
    }
    return 1;
  }
  pc.fd = fd;
  if(peer_handshake(&pc, info_hash, peer_id, 1, 0, c, err, errlen) != 0) {
    char why[256];
    snprintf(why, sizeof(why), "%s", err);
    set_err(err, errlen, "Metadata peer %s: %s", where,
            why[0] ? why : "handshake failed");
    goto done;
  }
  if(!pc.supports_ext) {
    set_err(err, errlen, "Metadata peer %s does not support extensions", where);
    goto done;
  }
  if(peer_send_ext_handshake(&pc, c, "PS5ISOManager/0.2") != 0) {
    set_err(err, errlen, "Metadata peer %s: cannot send extension handshake",
            where);
    goto done;
  }

  uint64_t deadline = deadline_in(TOR_META_TIMEOUT);
  for(;;) {
    int id;
    unsigned char *pl;
    size_t pln;
    int r = peer_recv_msg(&pc, &mb, deadline, c, &id, &pl, &pln);
    if(r != 0) {
      set_err(err, errlen, "Metadata peer %s: %s", where,
              r == 1 ? "cancelled" : "timed out");
      rc = r;
      goto done;
    }
    deadline = deadline_in(TOR_IO_TIMEOUT);

    if(id == MSG_EXTENDED && pln > 0) {
      int ext = pl[0];
      unsigned char *d = pl + 1;
      size_t dl = pln - 1;

      if(ext == TOR_EXT_HANDSHAKE) {
        bpool pool = {0};
        bnode *root = bdecode_prefix(d, dl, &pool, NULL);
        bnode *m = bdict_get(root, "m");
        bnode *um = bdict_get(m, "ut_metadata");
        bnode *ms = bdict_get(root, "metadata_size");
        if(um && um->type == BN_INT && um->ival > 0 && um->ival < 256) {
          peer_um = (int)um->ival;
        }
        if(ms && ms->type == BN_INT && ms->ival > 0 &&
           (uint64_t)ms->ival <= TOR_MAX_METADATA) {
          meta_len = (size_t)ms->ival;
        }
        bpool_free(&pool);
        if(peer_um && meta_len && !meta) {
          nmeta = (int)((meta_len + TOR_BLOCK - 1) / TOR_BLOCK);
          meta = calloc(1, meta_len);
          have = calloc((size_t)nmeta, 1);
          if(!meta || !have) {
            set_err(err, errlen, "Out of memory for torrent metadata");
            goto done;
          }
          if(peer_send_metadata_request(&pc, peer_um, 0, c) != 0) {
            set_err(err, errlen, "Metadata peer %s: cannot request metadata",
                    where);
            goto done;
          }
        } else if(peer_um && !meta_len && !meta) {
          if(peer_send_metadata_request(&pc, peer_um, 0, c) != 0) {
            set_err(err, errlen, "Metadata peer %s: cannot request metadata",
                    where);
            goto done;
          }
        }
      } else if(ext == TOR_OUR_UT_METADATA) {
        bpool pool = {0};
        size_t consumed = 0;
        bnode *root = bdecode_prefix(d, dl, &pool, &consumed);
        bnode *mt = bdict_get(root, "msg_type");
        bnode *pi = bdict_get(root, "piece");
        bnode *ts = bdict_get(root, "total_size");

        if(mt && mt->type == BN_INT && mt->ival == 2) {
          set_err(err, errlen, "Metadata peer %s rejected the request", where);
          bpool_free(&pool);
          goto done;
        }
        if(mt && mt->type == BN_INT && mt->ival == 1 && pi &&
           pi->type == BN_INT && pi->ival >= 0) {
          if(!meta && ts && ts->type == BN_INT && ts->ival > 0 &&
             (uint64_t)ts->ival <= TOR_MAX_METADATA) {
            meta_len = (size_t)ts->ival;
            nmeta = (int)((meta_len + TOR_BLOCK - 1) / TOR_BLOCK);
            meta = calloc(1, meta_len);
            have = calloc((size_t)nmeta, 1);
            if(!meta || !have) {
              set_err(err, errlen, "Out of memory for torrent metadata");
              bpool_free(&pool);
              goto done;
            }
          }
          size_t pidx = (size_t)pi->ival;
          if(meta && pidx < (size_t)nmeta) {
            size_t off = pidx * TOR_BLOCK;
            size_t n = meta_len - off;
            if(n > TOR_BLOCK) {
              n = TOR_BLOCK;
            }
            if(consumed + n <= dl) {
              memcpy(meta + off, d + consumed, n);
              if(!have[pidx]) {
                have[pidx] = 1;
                got++;
              }
            }
          }
        }
        bpool_free(&pool);
        if(meta && got == nmeta) {
          unsigned char hash[20];
          sha1_buf(meta, meta_len, hash);
          if(memcmp(hash, info_hash, 20) == 0) {
            *out = meta;
            *outlen = meta_len;
            meta = NULL;
            rc = 0;
            goto done;
          }
          set_err(err, errlen, "Metadata peer %s sent metadata with a bad hash",
                  where);
          goto done;
        }
        if(meta && peer_um) {
          for(int i = 0; i < nmeta; i++) {
            if(!have[i]) {
              if(peer_send_metadata_request(&pc, peer_um, i, c) != 0) {
                set_err(err, errlen,
                        "Metadata peer %s: cannot request metadata", where);
                goto done;
              }
              break;
            }
          }
        }
      }
    } else {
      peer_handle_common(&pc, id, pl, pln);
    }
  }

done:
  free(meta);
  free(have);
  msg_buf_free(&mb);
  peer_close(&pc);
  return rc;
}

/* ------------------------------------------------------------------ */
/* torrent context: selection, staging and piece download              */
/* ------------------------------------------------------------------ */

/* Per-piece scheduler state (guarded by tor_ctx.lock). */
enum {
  PS_NONE = 0,    /* not part of the selected file */
  PS_PENDING = 1, /* needed, not yet claimed */
  PS_INFLIGHT = 2,/* claimed by one worker (plus at most one duplicate) */
  PS_DONE = 3     /* verified and committed */
};

typedef struct {
  tor_meta meta;
  int dir_fd;
  int stage_fd;
  int stage_file;
  int out_fd;
  tor_file *sel;
  uint64_t sel_len;
  uint64_t total;
  uint64_t done;
  uint64_t npieces;
  unsigned char *pstate;    /* PS_* per piece */
  unsigned char *claims;    /* live claimants per piece (0..2) */
  uint64_t *claimed_ms;     /* primary claim time per piece */
  uint64_t pending_count;
  uint64_t inflight_count;
  int *fails;
  /* Guards pstate/claims/claimed_ms, the counters above, done, fails
   * and fatal{,_err}.  Workers hold it only to claim a piece, to commit
   * an already-verified piece (the pwrite itself is serialized here so
   * progress accounting and the done transition are atomic), or to
   * release a claim.  Piece downloads and SHA-1 checks happen outside
   * the lock on per-worker buffers. */
  pthread_mutex_t lock;
  pthread_cond_t cond;
  int fatal;                /* local write failure: stop every worker */
  char fatal_err[256];
  dl_ctx dl;
  unsigned char peer_id[20];
  unsigned short port;
  peer_list peers;
  int interval;
  int started_announced;
  int dht_used;
  int dht_tries;
} tor_ctx;

static uint64_t
torrent_piece_len(const tor_meta *m, uint64_t idx) {
  uint64_t start = idx * m->piece_length;
  uint64_t left = m->total_length - start;
  return left < m->piece_length ? left : m->piece_length;
}

static uint64_t
piece_intersection(const tor_ctx *t, uint64_t idx) {
  uint64_t ps = idx * t->meta.piece_length;
  uint64_t pe = ps + torrent_piece_len(&t->meta, idx);
  uint64_t ss = t->sel->offset;
  uint64_t se = ss + t->sel->length;
  uint64_t is = ps > ss ? ps : ss;
  uint64_t ie = pe < se ? pe : se;
  return ie > is ? ie - is : 0;
}

/* Caller must hold t->lock. */
static void
release_claim_locked(tor_ctx *t, uint64_t idx) {
  if(idx >= t->npieces || t->pstate[idx] != PS_INFLIGHT) {
    return;
  }
  if(t->claims[idx] > 0) {
    t->claims[idx]--;
  }
  if(t->claims[idx] == 0) {
    t->pstate[idx] = PS_PENDING;
    t->pending_count++;
    if(t->inflight_count > 0) {
      t->inflight_count--;
    }
    pthread_cond_broadcast(&t->cond);
  }
}

static uint64_t
tor_done_snapshot(tor_ctx *t) {
  uint64_t done;

  pthread_mutex_lock(&t->lock);
  done = t->done;
  pthread_mutex_unlock(&t->lock);
  return done;
}

/* Timed wait on the scheduler condition (lock must be held).  The
 * timeout bounds cancellation latency for workers idle-waiting for a
 * released or duplicated piece. */
static void
sched_wait_ms(tor_ctx *t, int ms) {
  struct timespec ts;

  if(clock_gettime(CLOCK_REALTIME, &ts) != 0) {
    return;
  }
  ts.tv_nsec += (long)ms * 1000000L;
  while(ts.tv_nsec >= 1000000000L) {
    ts.tv_nsec -= 1000000000L;
    ts.tv_sec++;
  }
  pthread_cond_timedwait(&t->cond, &t->lock, &ts);
}

static const char *
path_base(const char *p) {
  const char *s = strrchr(p, '/');
  return s ? s + 1 : p;
}

static int
select_file(tor_meta *m, const char *requested, tor_file **out, char *err,
            size_t errlen) {
  static const char *const image_exts[] = {".iso", ".img", ".raw", ".dmg",
                                           ".pup", NULL};
  tor_file *only = NULL;
  tor_file *exact = NULL;
  tor_file *extmatch = NULL;
  tor_file *imagematch = NULL;
  int nonpad = 0;
  int nexact = 0;
  int next = 0;
  int nimage = 0;
  const char *rext = strrchr(requested, '.');

  for(int i = 0; i < m->nfiles; i++) {
    if(!m->files[i].is_pad) {
      nonpad++;
      only = &m->files[i];
    }
  }
  if(nonpad == 0) {
    set_err(err, errlen, "Torrent contains no usable image file");
    return -1;
  }
  if(nonpad == 1) {
    *out = only;
    return 0;
  }
  for(int i = 0; i < m->nfiles; i++) {
    tor_file *f = &m->files[i];
    const char *base;
    const char *fe;
    if(f->is_pad) {
      continue;
    }
    base = path_base(f->path);
    if(!strcasecmp(base, requested)) {
      nexact++;
      exact = f;
    }
    fe = strrchr(base, '.');
    if(rext && fe && !strcasecmp(fe, rext)) {
      next++;
      extmatch = f;
    }
    if(fe) {
      for(int e = 0; image_exts[e]; e++) {
        if(!strcasecmp(fe, image_exts[e])) {
          nimage++;
          imagematch = f;
          break;
        }
      }
    }
  }
  if(nexact == 1) {
    *out = exact;
    return 0;
  }
  if(nexact > 1) {
    set_err(err, errlen,
           "Torrent has multiple files named %s; cannot choose one",
           requested);
    return -1;
  }
  if(next == 1) {
    *out = extmatch;
    return 0;
  }
  if(next > 1) {
    set_err(err, errlen,
           "Torrent has multiple image candidates; requested name does not "
           "match exactly one");
    return -1;
  }
  if(nimage == 1) {
    *out = imagematch;
    return 0;
  }
  if(nimage > 1) {
    set_err(err, errlen,
           "Torrent has multiple image files; requested name does not match "
           "exactly one");
    return -1;
  }
  set_err(err, errlen,
         "Torrent has multiple files and none matches the requested image name");
  return -1;
}

static int
stage_open(tor_ctx *t, const char *directory, char *err, size_t errlen) {
  t->dir_fd = open(directory, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if(t->dir_fd < 0) {
    set_err(err, errlen, "Cannot open torrent staging directory: %s",
            strerror(errno));
    return -1;
  }
  t->stage_fd = openat(t->dir_fd, "payload.part",
                      O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  if(t->stage_fd < 0) {
    set_err(err, errlen, "Cannot create torrent staging file: %s",
            strerror(errno));
    return -1;
  }
  t->stage_file = 1;
  if(ftruncate(t->stage_fd, (off_t)t->sel_len) != 0) {
    set_err(err, errlen, "Cannot size torrent staging file: %s",
            strerror(errno));
    return -1;
  }
  return 0;
}

static void
stage_close(tor_ctx *t) {
  if(t->stage_fd >= 0) {
    close(t->stage_fd);
    t->stage_fd = -1;
  }
  if(t->dir_fd >= 0) {
    if(t->stage_file) {
      unlinkat(t->dir_fd, "payload.part", 0);
    }
    close(t->dir_fd);
    t->dir_fd = -1;
  }
  t->stage_file = 0;
}

static int
copy_to_output(tor_ctx *t, char *err, size_t errlen) {
  unsigned char *buf;
  uint64_t off = 0;
  int rc = -1;

  if(fsync(t->stage_fd) != 0) {
    set_err(err, errlen, "Cannot flush torrent staging file: %s",
            strerror(errno));
    return -1;
  }
  if(lseek(t->stage_fd, 0, SEEK_SET) < 0 ||
     lseek(t->out_fd, 0, SEEK_SET) < 0 || ftruncate(t->out_fd, 0) != 0) {
    set_err(err, errlen, "Cannot prepare output image: %s", strerror(errno));
    return -1;
  }
  buf = malloc(256 * 1024);
  if(!buf) {
    set_err(err, errlen, "Out of memory copying torrent image");
    return -1;
  }
  while(off < t->sel_len) {
    if(dl_check(&t->dl, 0)) {
      rc = 1;
      set_err(err, errlen, "Download cancelled");
      break;
    }
    size_t want = (size_t)(t->sel_len - off);
    if(want > 256 * 1024) {
      want = 256 * 1024;
    }
    ssize_t n = read(t->stage_fd, buf, want);
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      set_err(err, errlen, "Cannot read torrent staging file");
      break;
    }
    size_t written = 0;
    while(written < (size_t)n) {
      ssize_t w = write(t->out_fd, buf + written, (size_t)n - written);
      if(w < 0 && errno == EINTR) {
        continue;
      }
      if(w <= 0) {
        set_err(err, errlen, "Cannot write output image: %s", strerror(errno));
        break;
      }
      written += (size_t)w;
    }
    if(written != (size_t)n) {
      break;
    }
    off += (uint64_t)n;
  }
  if(off == t->sel_len) {
    rc = 0;
  }
  if(rc != 0) {
    ftruncate(t->out_fd, 0);
  }
  free(buf);
  return rc;
}

/* Commit one piece whose full SHA-1 has already been verified by the
 * calling worker against the torrent hash, into the staging file at
 * the selected file's offset.  The piece-state check, pwrite and
 * progress accounting happen atomically under t->lock, so two workers
 * racing to finish the same (duplicate-claimed) piece cannot write or
 * count it twice: the loser simply discards its verified copy.
 * Returns 0 committed, 2 duplicate already committed by another
 * worker, 1 cancelled, -1 fatal local write error. */
static int
commit_verified_piece(tor_ctx *t, uint64_t idx, uint32_t plen,
                      const unsigned char *buf, char *err,
                      size_t errlen) {
  uint64_t ps = idx * t->meta.piece_length;
  uint64_t ss = t->sel->offset;
  uint64_t se = ss + t->sel->length;
  uint64_t is = ps > ss ? ps : ss;
  uint64_t ie = ps + plen < se ? ps + plen : se;
  uint64_t done_now;
  int rc = 0;

  pthread_mutex_lock(&t->lock);
  if(idx >= t->npieces || t->pstate[idx] == PS_DONE) {
    if(idx < t->npieces && t->claims[idx] > 0) {
      t->claims[idx]--;
    }
    pthread_mutex_unlock(&t->lock);
    return 2;
  }
  if(t->pstate[idx] != PS_INFLIGHT) {
    pthread_mutex_unlock(&t->lock);
    return 2;
  }
  if(ie > is) {
    size_t n = (size_t)(ie - is);
    ssize_t w = pwrite(t->stage_fd, buf + (is - ps), n, (off_t)(is - ss));
    if(w != (ssize_t)n) {
      int e = errno;
      t->fatal = 1;
      snprintf(t->fatal_err, sizeof(t->fatal_err),
               "Cannot write torrent staging file: %s", strerror(e));
      set_err(err, errlen, "%s", t->fatal_err);
      pthread_mutex_unlock(&t->lock);
      dl_force_cancel(&t->dl);
      return -1;
    }
    t->done += n;
  }
  t->pstate[idx] = PS_DONE;
  t->claims[idx] = 0;
  if(t->inflight_count > 0) {
    t->inflight_count--;
  }
  done_now = t->done;
  pthread_cond_broadcast(&t->cond);
  pthread_mutex_unlock(&t->lock);

  dl_set_done(&t->dl, done_now);
  if(dl_check(&t->dl, 0)) {
    rc = 1;
  }
  return rc;
}

static void
sched_release_claim(tor_ctx *t, uint64_t idx) {
  pthread_mutex_lock(&t->lock);
  release_claim_locked(t, idx);
  pthread_mutex_unlock(&t->lock);
}

/* A peer sent a piece whose hash did not match: count the failure
 * against the piece and return it to the pool for another peer. */
static void
sched_hash_fail(tor_ctx *t, uint64_t idx) {
  pthread_mutex_lock(&t->lock);
  if(idx < t->npieces) {
    t->fails[idx]++;
  }
  release_claim_locked(t, idx);
  pthread_mutex_unlock(&t->lock);
}

/* Claim the next piece this peer offers.  Primary claims take pending
 * pieces in cursor order (each worker's cursor keeps peers spread over
 * different pieces).  When nothing is pending for this peer but other
 * workers still hold pieces, wait; once claimable work is exhausted
 * globally, a piece whose primary claim is older than TOR_ENDGAME_MS
 * may be claimed once more by an idle peer so a slow holder cannot
 * stall completion.  Returns 0 with *out set, or 1 when this worker
 * should stop (cancelled, fatal, all done, or this peer offers none of
 * the remaining pieces). */
static int
sched_claim_piece(tor_ctx *t, peer_conn *pc, uint64_t *out) {
  pthread_mutex_lock(&t->lock);
  for(;;) {
    uint64_t now;

    if(t->fatal || dl_is_cancelled(&t->dl)) {
      pthread_mutex_unlock(&t->lock);
      return 1;
    }
    if(t->pending_count + t->inflight_count == 0) {
      pthread_mutex_unlock(&t->lock);
      return 1;
    }
    for(uint64_t n = 0; n < t->npieces; n++) {
      uint64_t idx = (pc->cursor + n) % t->npieces;
      if(t->pstate[idx] == PS_PENDING && peer_has_bit(pc, idx)) {
        t->pstate[idx] = PS_INFLIGHT;
        t->claims[idx] = 1;
        t->claimed_ms[idx] = now_ms();
        t->pending_count--;
        t->inflight_count++;
        pc->cursor = (idx + 1) % t->npieces;
        *out = idx;
        pthread_mutex_unlock(&t->lock);
        return 0;
      }
    }
    if(t->inflight_count == 0) {
      /* Remaining pending pieces are not offered by this peer. */
      pthread_mutex_unlock(&t->lock);
      return 1;
    }
    if(t->pending_count == 0) {
      now = now_ms();
      for(uint64_t n = 0; n < t->npieces; n++) {
        uint64_t idx = (pc->cursor + n) % t->npieces;
        if(t->pstate[idx] == PS_INFLIGHT && t->claims[idx] == 1 &&
           peer_has_bit(pc, idx) &&
           now - t->claimed_ms[idx] >= TOR_ENDGAME_MS) {
          t->claims[idx] = 2;
          pc->cursor = (idx + 1) % t->npieces;
          *out = idx;
          pthread_mutex_unlock(&t->lock);
          return 0;
        }
      }
    }
    sched_wait_ms(t, 100);
  }
}

static int
peer_prime(peer_conn *pc, msg_buf *mb, dl_ctx *c, char *err, size_t errlen) {
  uint64_t deadline = deadline_in(TOR_HANDSHAKE_TIMEOUT);

  while(!pc->have_bitfield) {
    int id;
    unsigned char *pl;
    size_t pln;
    int r = peer_recv_msg(pc, mb, deadline, c, &id, &pl, &pln);
    if(r != 0) {
      set_err(err, errlen, "Peer did not send a piece list (%s)",
              r == 1 ? "cancelled" : "timeout");
      return r;
    }
    if(peer_handle_common(pc, id, pl, pln)) {
      continue;
    }
    /* Extended handshake or other chatter before the bitfield: ignore. */
  }
  return 0;
}

static int
peer_wait_unchoke(peer_conn *pc, msg_buf *mb, dl_ctx *c, char *err,
                  size_t errlen) {
  uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);

  while(pc->choked) {
    int id;
    unsigned char *pl;
    size_t pln;
    int r = peer_recv_msg(pc, mb, deadline, c, &id, &pl, &pln);
    if(r != 0) {
      set_err(err, errlen, "Peer did not unchoke (%s)",
              r == 1 ? "cancelled" : "timeout");
      return r;
    }
    deadline = deadline_in(TOR_IO_TIMEOUT);
    peer_handle_common(pc, id, pl, pln);
  }
  return 0;
}

static int
peer_download_piece(peer_conn *pc, uint64_t idx, uint32_t plen,
                    unsigned char *piece, msg_buf *mb, dl_ctx *c, char *err,
                    size_t errlen) {
  uint32_t nblocks = (plen + TOR_BLOCK - 1) / TOR_BLOCK;
  unsigned char *state;
  uint32_t received = 0;
  uint32_t pending = 0;
  int rc = -1;

  if(pc->choked) {
    int r = peer_wait_unchoke(pc, mb, c, err, errlen);
    if(r != 0) {
      return r;
    }
  }
  state = calloc(nblocks, 1);
  if(!state) {
    set_err(err, errlen, "Out of memory for piece blocks");
    return -1;
  }

  for(;;) {
    while(pending < TOR_MAX_PENDING && received + pending < nblocks) {
      uint32_t b;
      for(b = 0; b < nblocks; b++) {
        if(state[b] == 0) {
          break;
        }
      }
      if(b == nblocks) {
        break;
      }
      uint32_t begin = b * TOR_BLOCK;
      uint32_t len = plen - begin;
      if(len > TOR_BLOCK) {
        len = TOR_BLOCK;
      }
      unsigned char req[12];
      req[0] = (unsigned char)(idx >> 24);
      req[1] = (unsigned char)(idx >> 16);
      req[2] = (unsigned char)(idx >> 8);
      req[3] = (unsigned char)idx;
      req[4] = (unsigned char)(begin >> 24);
      req[5] = (unsigned char)(begin >> 16);
      req[6] = (unsigned char)(begin >> 8);
      req[7] = (unsigned char)begin;
      req[8] = (unsigned char)(len >> 24);
      req[9] = (unsigned char)(len >> 16);
      req[10] = (unsigned char)(len >> 8);
      req[11] = (unsigned char)len;
      uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);
      if(peer_send_msg(pc, MSG_REQUEST, req, sizeof(req), deadline, c) != 0) {
        set_err(err, errlen, "Cannot send piece request");
        goto done;
      }
      state[b] = 1;
      pending++;
    }
    if(received == nblocks) {
      rc = 0;
      goto done;
    }

    int id;
    unsigned char *pl;
    size_t pln;
    uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);
    int r = peer_recv_msg(pc, mb, deadline, c, &id, &pl, &pln);
    if(r != 0) {
      set_err(err, errlen, "Peer stalled while sending piece (%s)",
              r == 1 ? "cancelled" : "timeout");
      rc = r;
      goto done;
    }
    if(id == MSG_PIECE) {
      if(pln < 8) {
        set_err(err, errlen, "Malformed piece message");
        goto done;
      }
      uint32_t pidx = ((uint32_t)pl[0] << 24) | ((uint32_t)pl[1] << 16) |
                      ((uint32_t)pl[2] << 8) | (uint32_t)pl[3];
      uint32_t begin = ((uint32_t)pl[4] << 24) | ((uint32_t)pl[5] << 16) |
                       ((uint32_t)pl[6] << 8) | (uint32_t)pl[7];
      uint32_t dlen = (uint32_t)(pln - 8);
      if(pidx == (uint32_t)idx && begin % TOR_BLOCK == 0 &&
         begin < plen) {
        uint32_t b = begin / TOR_BLOCK;
        if(b < nblocks && state[b] == 1) {
          /* The block must arrive with exactly the length requested:
           * a short or overlong answer for a pending block is a
           * malformed peer, not data to be padded or trusted (the
           * SHA-1 check would catch it later, but never accept a
           * block frame that does not match the request). */
          uint32_t want = plen - begin;
          if(want > TOR_BLOCK) {
            want = TOR_BLOCK;
          }
          if(dlen != want) {
            set_err(err, errlen, "Malformed piece block length");
            goto done;
          }
          memcpy(piece + begin, pl + 8, dlen);
          state[b] = 2;
          received++;
          pending--;
        }
      }
    } else if(id == MSG_CHOKE) {
      set_err(err, errlen, "Peer choked during download");
      rc = -1;
      goto done;
    } else {
      peer_handle_common(pc, id, pl, pln);
    }
  }

done:
  free(state);
  return rc;
}

/* One peer connection's work.  Runs either on its own thread (bounded
 * by torrent_fetch_round) or inline on the calling thread when only a
 * single worker is used / thread creation failed, so the single-peer
 * path keeps its original sequential semantics.  All mutable wire and
 * piece state (peer_conn, msg_buf, the piece buffer) is private to
 * the worker; the only shared state is the scheduler in tor_ctx and the
 * mutex-guarded dl_ctx.  buf is a caller-allocated private piece
 * buffer of meta.piece_length bytes. */
typedef struct {
  tor_ctx *t;
  const peer_addr *addr;
  unsigned char *buf;
  int rc;        /* 1 cancelled, 0 otherwise */
  int progressed;
  char perr[256];
} peer_worker;

/* Download from one peer until it runs out of useful pieces or fails.
 * Returns 1 on cancellation; 0 otherwise (progress is reported through
 * w->progressed, and w->perr carries a non-fatal diagnostic). */
static int
peer_worker_run(peer_worker *w) {
  tor_ctx *t = w->t;
  dl_ctx *c = &t->dl;
  char *perr = w->perr;
  size_t perrlen = sizeof(w->perr);
  peer_conn pc;
  msg_buf mb = {0};
  int rc = 0;
  char where[64] = "";

  peer_format(w->addr, where, sizeof(where));
  perr[0] = '\0';
  TDBG("peer_worker %s: connecting", where);
  int fd = tcp_connect_addr((const struct sockaddr *)&w->addr->addr,
                            w->addr->addrlen,
                            deadline_in(TOR_CONNECT_TIMEOUT), c, perr,
                            perrlen);
  if(fd < 0) {
    TDBG("peer_worker %s: connect failed: %s", where, perr);
    return dl_is_cancelled(c) ? 1 : 0;
  }
  if(dl_is_cancelled(c)) {
    /* tcp_connect_addr reports cancellation as the sentinel fd 1
     * (already closed); a genuine socket must be closed here. */
    if(fd != 1) {
      close(fd);
    }
    return 1;
  }
  TDBG("peer_worker %s: connected", where);
  pc.fd = fd;
  if(peer_handshake(&pc, t->meta.info_hash, t->peer_id, 0, t->npieces, c, perr,
                    perrlen) != 0) {
    char why[256];
    snprintf(why, sizeof(why), "%s", perr);
    set_err(perr, perrlen, "Peer %s: %s", where,
            why[0] ? why : "handshake failed");
    TDBG("peer_worker %s: %s", where, perr);
    peer_close(&pc);
    return 0;
  }
  if(peer_prime(&pc, &mb, c, perr, perrlen) != 0) {
    TDBG("peer_worker %s: prime failed: %s", where, perr);
    if(dl_is_cancelled(c)) {
      rc = 1;
    }
    peer_close(&pc);
    msg_buf_free(&mb);
    return rc;
  }

  int interested = 0;
  for(;;) {
    if(dl_check(c, 0)) {
      rc = 1;
      break;
    }
    uint64_t idx;
    if(sched_claim_piece(t, &pc, &idx) != 0) {
      break;
    }
    if(!interested) {
      uint64_t deadline = deadline_in(TOR_IO_TIMEOUT);
      if(peer_send_msg(&pc, MSG_INTERESTED, NULL, 0, deadline, c) != 0) {
        sched_release_claim(t, idx);
        break;
      }
      interested = 1;
    }
    uint64_t plen64 = torrent_piece_len(&t->meta, idx);
    uint32_t plen = (uint32_t)plen64;
    TDBG("peer_worker %s: downloading piece %llu (%u bytes)", where,
         (unsigned long long)idx, plen);
    int r = peer_download_piece(&pc, idx, plen, w->buf, &mb, c, perr,
                                perrlen);
    if(r == 1) {
      sched_release_claim(t, idx);
      rc = 1;
      break;
    }
    if(r < 0) {
      TDBG("peer_worker %s: piece %llu failed: %s", where,
           (unsigned long long)idx, perr);
      sched_release_claim(t, idx);
      break;
    }
    /* Full-piece SHA-1 verification completes before any byte of this
     * piece reaches the staging file. */
    unsigned char hash[20];
    sha1_buf(w->buf, plen, hash);
    if(memcmp(hash, t->meta.pieces + idx * 20, 20) != 0) {
      sched_hash_fail(t, idx);
      set_err(perr, perrlen, "Peer %s sent a piece with a bad hash", where);
      break;
    }
    int cr = commit_verified_piece(t, idx, plen, w->buf, perr, perrlen);
    if(cr == 1) {
      rc = 1;
      break;
    }
    if(cr < 0) {
      break;
    }
    if(cr == 0) {
      w->progressed = 1;
    }
    TDBG("peer_worker %s: piece %llu committed (%llu/%llu)", where,
         (unsigned long long)idx,
         (unsigned long long)tor_done_snapshot(t),
         (unsigned long long)t->total);
  }
  peer_close(&pc);
  msg_buf_free(&mb);
  return rc;
}

static void *
peer_worker_main(void *arg) {
  peer_worker *w = arg;

  w->rc = peer_worker_run(w);
  return NULL;
}

/* How many peer workers may run this round: bounded by the configured
 * cap, the number of known peers, the outstanding piece count, and a
 * total private-buffer budget derived from the piece length. */
static int
bounded_worker_count(tor_ctx *t) {
  int want = TOR_DEFAULT_WORKERS;
  const char *env = getenv("ETCHER_TORRENT_WORKERS");
  uint64_t by_budget, outstanding;
  int n;

  if(env && *env) {
    long v = strtol(env, NULL, 10);
    if(v < 1) {
      want = 1;
    } else if(v > TOR_MAX_WORKERS) {
      want = TOR_MAX_WORKERS;
    } else {
      want = (int)v;
    }
  }
  by_budget = t->meta.piece_length
                  ? TOR_WORKER_BUF_BUDGET / t->meta.piece_length
                  : 1;
  if(by_budget < 1) {
    by_budget = 1;
  }
  if(by_budget > TOR_MAX_WORKERS) {
    by_budget = TOR_MAX_WORKERS;
  }
  n = want;
  if(n > t->peers.count) {
    n = t->peers.count;
  }
  if((uint64_t)n > by_budget) {
    n = (int)by_budget;
  }
  pthread_mutex_lock(&t->lock);
  outstanding = t->pending_count + t->inflight_count;
  pthread_mutex_unlock(&t->lock);
  if(outstanding > 0 && (uint64_t)n > outstanding) {
    n = outstanding > TOR_MAX_WORKERS ? TOR_MAX_WORKERS : (int)outstanding;
  }
  if(n < 1) {
    n = 1;
  }
  TDBG("bounded_worker_count: %d (peers=%d cap=%d budget=%d env=%s)", n,
       t->peers.count, want, (int)by_budget, env ? env : "");
  return n;
}

static int
cancel_sleep(dl_ctx *c, int ms) {
  uint64_t end = now_ms() + (uint64_t)ms;
  while(now_ms() < end) {
    if(dl_check(c, 0)) {
      return 1;
    }
    struct pollfd dummy;
    dummy.fd = -1;
    dummy.events = 0;
    dummy.revents = 0;
    poll(&dummy, 0, 100);
  }
  return 0;
}

/* Run one wave of concurrent peer workers for peers[start..start+n).
 * *attempted receives how many peer slots were actually run (fewer
 * than n if buffer allocation failed partway).  Returns 1 on
 * cancellation, -1 on a fatal local error (err set), 0 otherwise. */
static int
torrent_fetch_wave(tor_ctx *t, int start, int nworkers, int *progressed,
                   int *attempted, char *err, size_t errlen) {
  peer_worker *workers = calloc((size_t)nworkers, sizeof(*workers));
  pthread_t *threads = calloc((size_t)nworkers, sizeof(*threads));
  unsigned char *spawned = calloc((size_t)nworkers, 1);
  int allocated = 0;
  int rc = 0;

  if(!workers || !threads || !spawned) {
    set_err(err, errlen, "Out of memory preparing torrent download");
    free(workers);
    free(threads);
    free(spawned);
    return -1;
  }
  for(int i = 0; i < nworkers; i++) {
    workers[i].buf = malloc((size_t)t->meta.piece_length);
    if(!workers[i].buf) {
      break;
    }
    workers[i].t = t;
    workers[i].addr = &t->peers.items[start + i];
    allocated++;
  }
  if(allocated == 0) {
    set_err(err, errlen, "Out of memory preparing torrent download");
    free(workers);
    free(threads);
    free(spawned);
    return -1;
  }
  nworkers = allocated;
  *attempted = nworkers;

  if(nworkers == 1) {
    workers[0].rc = peer_worker_run(&workers[0]);
  } else {
    for(int i = 0; i < nworkers; i++) {
      if(pthread_create(&threads[i], NULL, peer_worker_main,
                        &workers[i]) == 0) {
        spawned[i] = 1;
      }
    }
    /* Fall back to running unspawned workers inline while the others
     * proceed concurrently; never lose a peer slot to a failed
     * pthread_create. */
    for(int i = 0; i < nworkers; i++) {
      if(!spawned[i]) {
        workers[i].rc = peer_worker_run(&workers[i]);
      }
    }
    for(int i = 0; i < nworkers; i++) {
      if(spawned[i]) {
        pthread_join(threads[i], NULL);
      }
    }
  }

  pthread_mutex_lock(&t->lock);
  if(t->fatal) {
    if(t->fatal_err[0] && (errlen == 0 || !err[0])) {
      set_err(err, errlen, "%s", t->fatal_err);
    }
    rc = -1;
  }
  pthread_mutex_unlock(&t->lock);

  for(int i = 0; i < nworkers; i++) {
    if(workers[i].progressed) {
      *progressed = 1;
    }
    if(workers[i].perr[0] && tor_done_snapshot(t) < t->total && !err[0]) {
      set_err(err, errlen, "%s", workers[i].perr);
    }
    if(workers[i].rc == 1 && rc == 0) {
      rc = 1;
    }
    free(workers[i].buf);
  }
  if(rc == 0 && dl_is_cancelled(&t->dl)) {
    rc = 1;
  }
  free(workers);
  free(threads);
  free(spawned);
  return rc;
}

/* Run one round over the current peer list in waves of at most
 * bounded_worker_count(t) concurrent workers.  Every peer is attempted
 * within the round (as with the previous sequential loop), so a piece
 * only offered by a later peer is still reached; the caller's
 * re-announce/DHT/no-progress logic between rounds is unchanged.
 * Returns 1 on cancellation, -1 on a fatal local error (err set),
 * 0 otherwise; *progressed reports whether any worker committed a
 * piece this round.  Diagnostics from the first failing peer are
 * copied to err when err is still empty. */
static int
torrent_fetch_round(tor_ctx *t, int *progressed, char *err,
                    size_t errlen) {
  int rc = 0;

  *progressed = 0;
  for(int start = 0; start < t->peers.count;) {
    int nworkers = bounded_worker_count(t);
    int wave_progressed = 0;

    if(start + nworkers > t->peers.count) {
      nworkers = t->peers.count - start;
    }
    if(nworkers < 1) {
      break;
    }
    int attempted = 0;
    rc = torrent_fetch_wave(t, start, nworkers, &wave_progressed,
                            &attempted, err, errlen);
    if(wave_progressed) {
      *progressed = 1;
    }
    start += attempted > 0 ? attempted : nworkers;
    if(rc != 0 || tor_done_snapshot(t) >= t->total) {
      break;
    }
    /* The wave's workers all exited (e.g. they offered none of the
     * remaining pieces); move on to the next wave of peers. */
  }
  return rc;
}

static int
torrent_fetch_pieces(tor_ctx *t, char *err, size_t errlen) {
  int rounds = 0;
  int no_progress = 0;

  while(tor_done_snapshot(t) < t->total) {
    int progressed = 0;
    int rc;
    if(dl_check(&t->dl, 0)) {
      return 1;
    }
    TDBG("round %d: %d peer(s), %llu/%llu", rounds, t->peers.count,
         (unsigned long long)tor_done_snapshot(t),
         (unsigned long long)t->total);
    rc = torrent_fetch_round(t, &progressed, err, errlen);
    if(rc == 1) {
      return 1;
    }
    if(rc < 0) {
      return -1;
    }
    if(tor_done_snapshot(t) >= t->total) {
      break;
    }
    rounds++;
    if(progressed) {
      no_progress = 0;
    } else {
      no_progress++;
    }
    if(no_progress > 4 || rounds > 80) {
      if(!err[0]) {
        set_err(err, errlen, "No peer supplied the remaining pieces");
      }
      return -1;
    }
    if(!progressed) {
      int interval = t->interval;
      uint64_t done = tor_done_snapshot(t);
      if(t->meta.ntrackers > 0) {
        int ar = announce_all(&t->dl, &t->meta, t->peer_id, t->port,
                              t->meta.total_length - done, 0, &t->peers,
                              &interval, err, errlen);
        if(ar == 1) {
          return 1;
        }
        t->interval = interval;
      }
      if(!t->meta.is_private && t->peers.count < 8 && t->dht_tries < 6) {
        char derr[256] = "";
        int dr = dht_find_peers(&t->dl, t->meta.info_hash, &t->peers, derr,
                               sizeof(derr));
        if(dr == 1) {
          return 1;
        }
        t->dht_tries++;
        if(dr == 0) {
          t->dht_used = 1;
        }
      }
      if(cancel_sleep(&t->dl, 1000)) {
        return 1;
      }
    }
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* public entry point                                                  */
/* ------------------------------------------------------------------ */

static int
load_source_metadata(tor_ctx *t, const char *source, char *err,
                     size_t errlen) {
  membuf b = {0};
  int rc = -1;

  if(!strncasecmp(source, "http://", 7) ||
     !strncasecmp(source, "https://", 8)) {
    rc = http_get(&t->dl, source, TOR_MAX_METADATA, &b, err, errlen, 0);
    if(rc != 0) {
      return rc;
    }
    rc = meta_parse_torrent(b.data, b.len, &t->meta, err, errlen);
    mb_free(&b);
    return rc;
  }
  if(read_file_limit(source, TOR_MAX_METADATA, &b, err, errlen) != 0) {
    return -1;
  }
  rc = meta_parse_torrent(b.data, b.len, &t->meta, err, errlen);
  mb_free(&b);
  return rc;
}

static int
magnet_metadata(tor_ctx *t, const magnet_info *mi, char *err,
                size_t errlen) {
  if(mi->exact_source[0]) {
    tor_meta alt;
    membuf b = {0};
    int rc = http_get(&t->dl, mi->exact_source, TOR_MAX_METADATA, &b, err,
                      errlen, 0);
    if(rc != 0) {
      return rc;
    }
    rc = meta_parse_torrent(b.data, b.len, &alt, err, errlen);
    mb_free(&b);
    if(rc != 0) {
      return rc;
    }
    if(memcmp(alt.info_hash, mi->hash, 20) != 0) {
      set_err(err, errlen,
             "Magnet info hash does not match the .torrent it points to");
      meta_free(&alt);
      return -1;
    }
    for(int i = 0; i < t->meta.ntrackers; i++) {
      meta_add_tracker(&alt, (const unsigned char *)t->meta.trackers[i],
                       strlen(t->meta.trackers[i]));
    }
    meta_free(&t->meta);
    t->meta = alt;
    return 0;
  }

  int have_peers = 0;
  if(t->meta.ntrackers > 0) {
    int interval = 1800;
    int arc = announce_all(&t->dl, &t->meta, t->peer_id, t->port, 1, 1,
                           &t->peers, &interval, err, errlen);
    if(arc == 1) {
      return 1;
    }
    if(arc == 0) {
      t->interval = interval;
      t->started_announced = 1;
      have_peers = t->peers.count > 0;
    }
  }
  if(!have_peers) {
    char derr[256] = "";
    int dr = dht_find_peers(&t->dl, mi->hash, &t->peers, derr, sizeof(derr));
    if(dr == 1) {
      set_err(err, errlen, "Download cancelled");
      return 1;
    }
    if(dr == 0) {
      t->dht_used = 1;
      have_peers = t->peers.count > 0;
    } else if(t->peers.count == 0) {
      set_err(err, errlen, "%s", derr);
      return -1;
    }
  }
  if(!have_peers) {
    set_err(err, errlen, "No peers available for magnet metadata");
    return -1;
  }

  unsigned char *info = NULL;
  size_t info_len = 0;
  char perr[256] = "";
  for(int i = 0; i < t->peers.count; i++) {
    int rc = fetch_metadata_from_peer(&t->peers.items[i], mi->hash, t->peer_id,
                                      &info, &info_len, &t->dl, perr,
                                      sizeof(perr));
    if(rc == 1) {
      set_err(err, errlen, "Download cancelled");
      return 1;
    }
    if(rc == 0) {
      break;
    }
  }
  if(!info) {
    set_err(err, errlen, "%s",
           perr[0] ? perr : "No peer provided torrent metadata");
    return -1;
  }

  bpool pool = {0};
  bnode *info_node = bdecode_prefix(info, info_len, &pool, NULL);
  int rc = -1;
  if(!info_node || info_node->type != BN_DICT) {
    set_err(err, errlen, "Peer metadata is not a valid info dictionary");
  } else {
    rc = meta_parse_info(&t->meta, info_node, err, errlen);
  }
  bpool_free(&pool);
  free(info);
  return rc;
}

int
download_torrent(const char *source, const char *directory, const char *name,
                 int out_fd, download_progress_fn progress, void *context,
                 char *err, size_t errlen) {
  tor_ctx t;
  char localerr[256];
  int rc = -1;
  int magnet = 0;

  if(!err) {
    err = localerr;
    errlen = sizeof(localerr);
  }
  if(errlen) {
    err[0] = '\0';
  }
  if(!source || !directory || !name || out_fd < 0) {
    set_err(err, errlen, "Invalid torrent download arguments");
    return -1;
  }

  memset(&t, 0, sizeof(t));
  t.dir_fd = -1;
  t.stage_fd = -1;
  t.out_fd = out_fd;
  t.interval = 1800;
  t.port = 6881;
  t.dl.progress = progress;
  t.dl.progress_ctx = context;
  {
    int inited = 0;
    if(pthread_mutex_init(&t.dl.lock, NULL) == 0) {
      inited = 1;
    }
    if(inited == 1 && pthread_mutex_init(&t.lock, NULL) == 0) {
      inited = 2;
    }
    if(inited == 2 && pthread_cond_init(&t.cond, NULL) == 0) {
      inited = 3;
    }
    if(inited != 3) {
      if(inited >= 2) {
        pthread_mutex_destroy(&t.lock);
      }
      if(inited >= 1) {
        pthread_mutex_destroy(&t.dl.lock);
      }
      set_err(err, errlen, "Cannot initialize torrent download synchronization");
      return -1;
    }
  }
  random_bytes(t.peer_id, sizeof(t.peer_id));
  memcpy(t.peer_id, "-SQ0100-", 8);

  if(dl_check(&t.dl, 1)) {
    set_err(err, errlen, "Download cancelled");
    return 1;
  }

  magnet = !strncasecmp(source, "magnet:?", 8);
  if(magnet) {
    magnet_info mi;
    if(magnet_parse(source, &mi, err, errlen) != 0) {
      goto out;
    }
    memcpy(t.meta.info_hash, mi.hash, 20);
    for(int i = 0; i < mi.ntrackers; i++) {
      meta_add_tracker(&t.meta, (const unsigned char *)mi.trackers[i],
                       strlen(mi.trackers[i]));
    }
    rc = magnet_metadata(&t, &mi, err, errlen);
    if(rc != 0) {
      goto out;
    }
  } else {
    rc = load_source_metadata(&t, source, err, errlen);
    if(rc != 0) {
      goto out;
    }
  }

  if(select_file(&t.meta, name, &t.sel, err, errlen) != 0) {
    rc = -1;
    goto out;
  }
  t.sel_len = t.sel->length;
  if(t.sel_len == 0) {
    set_err(err, errlen, "Selected torrent image is empty");
    rc = -1;
    goto out;
  }
  t.npieces = t.meta.pieces_len / 20;
  t.pstate = calloc((size_t)t.npieces, 1);
  t.claims = calloc((size_t)t.npieces, 1);
  t.claimed_ms = calloc((size_t)t.npieces, sizeof(*t.claimed_ms));
  t.fails = calloc((size_t)t.npieces, sizeof(*t.fails));
  if(!t.pstate || !t.claims || !t.claimed_ms || !t.fails) {
    set_err(err, errlen, "Out of memory preparing torrent download");
    rc = -1;
    goto out;
  }
  for(uint64_t i = 0; i < t.npieces; i++) {
    if(piece_intersection(&t, i)) {
      t.pstate[i] = PS_PENDING;
      t.pending_count++;
    }
  }
  if(t.pending_count == 0) {
    set_err(err, errlen, "Selected torrent image is not covered by pieces");
    rc = -1;
    goto out;
  }
  t.total = t.sel_len;
  t.dl.total = t.total;
  t.dl.done = 0;
  if(dl_check(&t.dl, 1)) {
    set_err(err, errlen, "Download cancelled");
    rc = 1;
    goto out;
  }

  if(stage_open(&t, directory, err, errlen) != 0) {
    rc = -1;
    goto out;
  }

  if(t.meta.ntrackers > 0) {
    int arc = announce_all(&t.dl, &t.meta, t.peer_id, t.port,
                           t.meta.total_length, t.started_announced ? 0 : 1,
                           &t.peers, &t.interval, err, errlen);
    if(arc == 1) {
      rc = 1;
      set_err(err, errlen, "Download cancelled");
      goto out;
    }
  }
  if(t.peers.count == 0 && !t.meta.is_private) {
    char derr[256] = "";
    int dr = dht_find_peers(&t.dl, t.meta.info_hash, &t.peers, derr,
                           sizeof(derr));
    if(dr == 1) {
      rc = 1;
      set_err(err, errlen, "Download cancelled");
      goto out;
    }
    if(dr == 0) {
      t.dht_used = 1;
      if(errlen) {
        err[0] = '\0';
      }
    }
  }
  if(t.peers.count == 0) {
    set_err(err, errlen, "Torrent has no reachable peers (trackers and DHT)");
    rc = -1;
    goto out;
  }

  rc = torrent_fetch_pieces(&t, err, errlen);
  if(rc != 0) {
    goto out;
  }
  rc = copy_to_output(&t, err, errlen);
  if(rc != 0) {
    goto out;
  }
  t.dl.done = t.done;
  t.dl.total = t.total;
  dl_check(&t.dl, 1);
  rc = 0;

out:
  stage_close(&t);
  peers_free(&t.peers);
  free(t.pstate);
  free(t.claims);
  free(t.claimed_ms);
  free(t.fails);
  meta_free(&t.meta);
  pthread_cond_destroy(&t.cond);
  pthread_mutex_destroy(&t.lock);
  pthread_mutex_destroy(&t.dl.lock);
  if(rc == 1 && errlen) {
    snprintf(err, errlen, "%s", "Download cancelled");
  }
  return rc;
}
