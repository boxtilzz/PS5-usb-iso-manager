/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Bounded concurrent HTTP range download.  See download_range.h for the
 * contract, the probe/If-Range protocol and why the native PS5 transport
 * deliberately falls back to the existing sequential path. */
#include "download_range.h"
#include "util.h"

#include <errno.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#if DOWNLOAD_RANGE_MAX_WORKERS < 1 || DOWNLOAD_RANGE_CHUNK_BYTES == 0
#error "DOWNLOAD_RANGE_MAX_WORKERS / DOWNLOAD_RANGE_CHUNK_BYTES misconfigured"
#endif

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

#if !defined(DOWNLOAD_HTTP_HAVE_LIBCURL)
/* No transport here can set Range/If-Range headers and run verified
 * concurrent transfers (native PS5 libSceHttp as serialised in
 * download_http.c, or the no-curl host stub).  Writing nothing and
 * reporting fallback keeps the proven sequential download_http()
 * behaviour byte-for-byte; inventing "parallel" workers that the
 * serialised native stack would run one at a time would be fake
 * concurrency with real consistency risks. */
int
download_range_http(const char *url, int out_fd, uint64_t expected_size,
                    const char *expected_sha256,
                    download_progress_fn progress, void *context,
                    char *err, size_t errlen) {
  (void)url;
  (void)out_fd;
  (void)expected_size;
  (void)expected_sha256;
  (void)progress;
  (void)context;
  set_err(err, errlen, "");
  return DOWNLOAD_RANGE_FALLBACK;
}
#else /* DOWNLOAD_HTTP_HAVE_LIBCURL */

#include <curl/curl.h>
#include <pthread.h>
#include <stdatomic.h>

#if defined(DOWNLOAD_HTTP_EMBED_CA_BLOB)
extern const char download_http_ca_blob[];
extern const unsigned int download_http_ca_blob_len;
#endif

#define RANGE_MAX_URL      16383
#define RANGE_MAX_REDIRECTS 10
#define RANGE_FLOW_TIMEOUT_SEC 15L
#define RANGE_LOW_SPEED_LIMIT  1024L
#define RANGE_LOW_SPEED_TIME   30L
#define ETAG_MAX 256 /* quoted opaque tag plus NUL */
#define HDR_LINE_MAX 1024

typedef struct range_shared range_shared_t;

typedef struct {
  range_shared_t *sh;
  int             fd; /* -1: probe, discard/count only */
  uint64_t        want_start, want_end, want_len, total_expected;
  /* last response's captured headers (reset at each status line) */
  int             status;
  char            etag[ETAG_MAX];
  int             has_etag, etag_bad;
  uint64_t        cr_start, cr_end, cr_total;
  int             has_cr, cr_bad;
  uint64_t        content_length;
  int             has_cl, cl_bad;
  char            content_encoding[64];
  int             has_ce;
  char            accept_ranges[64];
  int             has_ar;
  int             hdr_truncated; /* a tracked header did not fit */
  /* transfer outcome */
  uint64_t        got;
  int             bad_status, too_much, aborted, write_errno;
} range_req_t;

struct range_shared {
  const char          *url;
  int                  is_https;
  int                  fd;
  uint64_t             total;
  uint64_t             chunk_bytes, nchunks;
  char                 etag[ETAG_MAX]; /* probe validator (strong) */
  download_progress_fn progress;
  void                *progress_context;
  _Atomic uint64_t     next_chunk;
  _Atomic int          stop;
  pthread_mutex_t      lock; /* guards done, failed, first_error */
  uint64_t             done;
  int                  failed;
  char                 first_error[256];
};

/* validation results for one completed response */
enum {
  VR_OK = 0,
  VR_HEADERS,       /* tracked header too long to capture/verify */
  VR_STATUS,        /* not exactly 206 */
  VR_CONTENT_RANGE, /* missing, malformed or not the exact range/total */
  VR_CONTENT_LENGTH,
  VR_ENCODING,
  VR_ETAG_MISSING,
  VR_ETAG_CHANGED,
  VR_SHORT,         /* fewer bytes than the requested range */
  VR_TOO_MUCH       /* more bytes than the requested range */
};

/* Same URL policy as the sequential transport in download_http.c:
 * http/https only, non-empty authority, no userinfo, fragment,
 * backslash or control/space bytes anywhere. */
static int
range_url_check(const char *url, int *is_https) {
  const char *auth, *end;
  size_t      slen;

  if(!url || !is_https) {
    return -1;
  }
  for(const unsigned char *p = (const unsigned char *)url; *p; p++) {
    if(*p <= 0x20 || *p == 0x7f || *p == '#' || *p == '\\') {
      return -1;
    }
  }
  if(strncasecmp(url, "http://", 7) == 0) {
    *is_https = 0;
    slen = 7;
  } else if(strncasecmp(url, "https://", 8) == 0) {
    *is_https = 1;
    slen = 8;
  } else {
    return -1;
  }
  auth = url + slen;
  end = auth;
  while(*end && *end != '/' && *end != '?' && *end != '#') {
    if(*end == '@') {
      return -1;
    }
    end++;
  }
  return end == auth ? -1 : 0;
}

static int
sha256_format_ok(const char *sha) {
  if(!sha || strlen(sha) != 64) {
    return 0;
  }
  for(size_t i = 0; i < 64; i++) {
    char c = sha[i];
    int ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
             (c >= 'A' && c <= 'F');
    if(!ok) {
      return 0;
    }
  }
  return 1;
}

static void
shared_fail(range_shared_t *sh, const char *fmt, ...) {
  va_list ap;

  pthread_mutex_lock(&sh->lock);
  if(!sh->failed) {
    va_start(ap, fmt);
    vsnprintf(sh->first_error, sizeof(sh->first_error), fmt, ap);
    va_end(ap);
    sh->failed = 1;
  }
  pthread_mutex_unlock(&sh->lock);
  atomic_store(&sh->stop, 1);
}

/* Report newly written bytes to the caller's progress callback (which
 * owns cancellation state in download.c).  Serialised on sh->lock so
 * concurrent workers report a monotone total.  Returns 1 when the
 * caller asks to stop. */
static int
shared_report(range_shared_t *sh, uint64_t delta) {
  int stop = 0;

  if(delta == 0) {
    return atomic_load(&sh->stop) != 0;
  }
  pthread_mutex_lock(&sh->lock);
  sh->done += delta;
  if(sh->done > sh->total) {
    sh->done = sh->total;
  }
  if(sh->progress &&
     sh->progress(sh->progress_context, sh->done, sh->total) != 0) {
    stop = 1;
  }
  pthread_mutex_unlock(&sh->lock);
  if(stop) {
    atomic_store(&sh->stop, 1);
  }
  return stop;
}

static int
pwrite_all_at(int fd, const void *buf, size_t len, uint64_t offset) {
  const char *p = (const char *)buf;

  while(len > 0) {
    ssize_t n = pwrite(fd, p, len, (off_t)(offset));
    if(n < 0 && errno == EINTR) {
      continue;
    }
    if(n <= 0) {
      if(n == 0) {
        errno = EIO;
      }
      return -1;
    }
    p += (size_t)n;
    len -= (size_t)n;
    offset += (uint64_t)n;
  }
  return 0;
}

/* ------------------------------------------------------------------ */
/* header capture                                                      */

static void
req_reset_response(range_req_t *ctx) {
  ctx->status = 0;
  ctx->etag[0] = '\0';
  ctx->has_etag = ctx->etag_bad = 0;
  ctx->cr_start = ctx->cr_end = ctx->cr_total = 0;
  ctx->has_cr = ctx->cr_bad = 0;
  ctx->content_length = 0;
  ctx->has_cl = ctx->cl_bad = 0;
  ctx->content_encoding[0] = '\0';
  ctx->has_ce = 0;
  ctx->accept_ranges[0] = '\0';
  ctx->has_ar = 0;
  ctx->hdr_truncated = 0;
}

static int
parse_u64_token(const char **pp, uint64_t *out) {
  const char *p = *pp;
  uint64_t    v = 0;
  int         ndigits = 0;

  while(*p >= '0' && *p <= '9') {
    unsigned int d = (unsigned int)(*p - '0');
    if(v > (UINT64_MAX - d) / 10u) {
      return -1;
    }
    v = v * 10u + d;
    p++;
    ndigits++;
  }
  if(ndigits == 0) {
    return -1;
  }
  *pp = p;
  *out = v;
  return 0;
}

static void
skip_blanks(const char **pp) {
  while(**pp == ' ' || **pp == '\t') {
    (*pp)++;
  }
}

/* Strict "bytes <start>-<end>/<total>" with a numeric total (a '*'
 * total proves nothing).  Values are compared numerically by the
 * caller; the wire format itself may vary only in blank placement. */
static void
parse_content_range(range_req_t *ctx, const char *value) {
  const char *p = value;
  uint64_t    start, end, total;

  ctx->has_cr = 1;
  skip_blanks(&p);
  if(strncasecmp(p, "bytes", 5) != 0) {
    ctx->cr_bad = 1;
    return;
  }
  p += 5;
  if(*p != ' ' && *p != '\t') {
    ctx->cr_bad = 1;
    return;
  }
  skip_blanks(&p);
  if(parse_u64_token(&p, &start) != 0) {
    ctx->cr_bad = 1;
    return;
  }
  skip_blanks(&p);
  if(*p != '-') {
    ctx->cr_bad = 1;
    return;
  }
  p++;
  skip_blanks(&p);
  if(parse_u64_token(&p, &end) != 0) {
    ctx->cr_bad = 1;
    return;
  }
  skip_blanks(&p);
  if(*p != '/') {
    ctx->cr_bad = 1;
    return;
  }
  p++;
  skip_blanks(&p);
  if(parse_u64_token(&p, &total) != 0) {
    ctx->cr_bad = 1;
    return;
  }
  skip_blanks(&p);
  if(*p != '\0' || end < start) {
    ctx->cr_bad = 1;
    return;
  }
  ctx->cr_start = start;
  ctx->cr_end = end;
  ctx->cr_total = total;
}

static void
parse_content_length(range_req_t *ctx, const char *value) {
  const char *p = value;
  uint64_t    v;

  ctx->has_cl = 1;
  skip_blanks(&p);
  if(parse_u64_token(&p, &v) != 0) {
    ctx->cl_bad = 1;
    return;
  }
  skip_blanks(&p);
  if(*p != '\0') {
    ctx->cl_bad = 1;
    return;
  }
  ctx->content_length = v;
}

/* Copy a trimmed header value; -1 when it does not fit (the value is
 * truncated and flagged, never silently used). */
static int
copy_value(char *dst, size_t dstlen, const char *value) {
  size_t len;

  skip_blanks(&value);
  len = strlen(value);
  while(len > 0 && (value[len - 1] == ' ' || value[len - 1] == '\t' ||
                     value[len - 1] == '\r')) {
    len--;
  }
  if(len >= dstlen) {
    return -1;
  }
  memcpy(dst, value, len);
  dst[len] = '\0';
  return 0;
}

static int
tracked_header(const char *line) {
  static const char *const names[] = {
    "etag:", "content-range:", "content-length:", "content-encoding:",
    "accept-ranges:",
  };

  for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if(!strncasecmp(line, names[i], strlen(names[i]))) {
      return 1;
    }
  }
  return 0;
}

static size_t
range_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  range_req_t *ctx = (range_req_t *)userdata;
  size_t       len = size * nmemb;
  char         line[HDR_LINE_MAX];
  size_t       n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;

  memcpy(line, ptr, n);
  line[n] = '\0';
  while(n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
    line[--n] = '\0';
  }
  if(len >= sizeof(line) - 1 && tracked_header(line)) {
    ctx->hdr_truncated = 1;
  }

  if(!strncmp(line, "HTTP/", 5)) {
    const char *sp = strchr(line, ' ');
    req_reset_response(ctx);
    ctx->status = sp ? atoi(sp + 1) : 0;
  } else if(!strncasecmp(line, ":status:", 8)) {
    req_reset_response(ctx);
    ctx->status = atoi(line + 8);
  } else if(!strncasecmp(line, "ETag:", 5)) {
    ctx->has_etag = 1;
    if(copy_value(ctx->etag, sizeof(ctx->etag), line + 5) != 0) {
      ctx->etag_bad = 1;
      ctx->hdr_truncated = 1;
    }
  } else if(!strncasecmp(line, "Content-Range:", 14)) {
    parse_content_range(ctx, line + 14);
  } else if(!strncasecmp(line, "Content-Length:", 15)) {
    parse_content_length(ctx, line + 15);
  } else if(!strncasecmp(line, "Content-Encoding:", 17)) {
    ctx->has_ce = 1;
    if(copy_value(ctx->content_encoding, sizeof(ctx->content_encoding),
                  line + 17) != 0) {
      ctx->hdr_truncated = 1;
    }
  } else if(!strncasecmp(line, "Accept-Ranges:", 14)) {
    ctx->has_ar = 1;
    if(copy_value(ctx->accept_ranges, sizeof(ctx->accept_ranges),
                  line + 14) != 0) {
      ctx->hdr_truncated = 1;
    }
  }
  return len;
}

static int
etag_is_strong(const char *v) {
  size_t len;

  if(!v) {
    return 0;
  }
  len = strlen(v);
  if(len < 3 || v[0] != '"' || v[len - 1] != '"') {
    return 0; /* weak (W/".."), bare or empty validators prove nothing */
  }
  for(size_t i = 1; i + 1 < len; i++) {
    unsigned char c = (unsigned char)v[i];
    if(c <= 0x20 || c > 0x7e || c == '"') {
      return 0;
    }
  }
  return 1;
}

static int
validate_response(const range_req_t *ctx, const char *expect_etag) {
  if(ctx->hdr_truncated || ctx->etag_bad) {
    return VR_HEADERS;
  }
  if(ctx->status != 206) {
    return VR_STATUS;
  }
  if(!ctx->has_cr || ctx->cr_bad || ctx->cr_start != ctx->want_start ||
     ctx->cr_end != ctx->want_end || ctx->cr_total != ctx->total_expected) {
    return VR_CONTENT_RANGE;
  }
  if(ctx->has_cl && (ctx->cl_bad || ctx->content_length != ctx->want_len)) {
    return VR_CONTENT_LENGTH;
  }
  if(ctx->has_ce && strcasecmp(ctx->content_encoding, "identity") != 0) {
    return VR_ENCODING;
  }
  if(expect_etag) {
    if(!ctx->has_etag) {
      return VR_ETAG_MISSING;
    }
    if(strcmp(ctx->etag, expect_etag) != 0) {
      return VR_ETAG_CHANGED;
    }
  }
  if(ctx->too_much) {
    return VR_TOO_MUCH;
  }
  if(ctx->got != ctx->want_len) {
    return VR_SHORT;
  }
  return VR_OK;
}

/* ------------------------------------------------------------------ */
/* curl plumbing                                                       */

static size_t
range_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  range_req_t *ctx = (range_req_t *)userdata;
  size_t       chunk = size * nmemb;

  if(ctx->sh && atomic_load(&ctx->sh->stop)) {
    ctx->aborted = 1;
    return 0;
  }
  if(ctx->status == 301 || ctx->status == 302 || ctx->status == 303 ||
     ctx->status == 307 || ctx->status == 308) {
    return chunk; /* redirect body: discard, never counted or written */
  }
  if(ctx->status != 206) {
    ctx->bad_status = 1;
    return 0;
  }
  if(chunk > ctx->want_len - ctx->got) {
    ctx->too_much = 1;
    return 0;
  }
  if(ctx->fd >= 0) {
    uint64_t at = ctx->want_start + ctx->got;
    if(pwrite_all_at(ctx->fd, ptr, chunk, at) != 0) {
      ctx->write_errno = errno;
      return 0;
    }
    ctx->got += (uint64_t)chunk;
    if(shared_report(ctx->sh, (uint64_t)chunk)) {
      ctx->aborted = 1;
      return 0;
    }
  } else {
    ctx->got += (uint64_t)chunk; /* probe byte(s): counted, discarded */
  }
  return chunk;
}

static int
range_xfer_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
              curl_off_t ultotal, curl_off_t ulnow) {
  range_req_t *ctx = (range_req_t *)clientp;

  (void)dltotal;
  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  if(ctx->sh && atomic_load(&ctx->sh->stop)) {
    return 1;
  }
  return 0;
}

static pthread_once_t range_curl_once = PTHREAD_ONCE_INIT;

static void
range_curl_global_init(void) {
  download_platform_net_init();
  curl_global_init(CURL_GLOBAL_DEFAULT);
}

/* Configure one transfer exactly like the sequential curl transport in
 * download_http.c (TLS verification, TLS 1.2 floor, redirect protocol
 * policy, stall bound), plus Range / If-Range / identity encoding.
 * *headers receives the slist to free after the transfer. */
static int
range_configure(CURL *curl, const char *url, int is_https,
                const char *range_str, const char *if_range_etag,
                char *errbuf, range_req_t *ctx,
                struct curl_slist **headers) {
  char agent[64];
  struct curl_slist *list = NULL;
  char if_range_hdr[ETAG_MAX + 16];

  *headers = NULL;
  snprintf(agent, sizeof(agent), "PS5-Etcher/%s", ETCHER_VERSION);
  if(if_range_etag) {
    snprintf(if_range_hdr, sizeof(if_range_hdr), "If-Range: %s",
             if_range_etag);
    list = curl_slist_append(list, if_range_hdr);
    if(!list) {
      return -1;
    }
  }
  list = curl_slist_append(list, "Accept-Encoding: identity");
  if(!list) {
    curl_slist_free_all(list);
    return -1;
  }
  *headers = list;

  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
  curl_easy_setopt(curl, CURLOPT_RANGE, range_str);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, agent);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, (long)RANGE_MAX_REDIRECTS);
#if LIBCURL_VERSION_NUM >= 0x073d00 /* 7.61.0 */
  curl_easy_setopt(curl, CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0: *_STR variants exist */
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR,
                   is_https ? "https" : "http,https");
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS_STR, "http,https");
#else
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS,
                   (long)(is_https ? (long)CURLPROTO_HTTPS
                                   : (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS)));
  curl_easy_setopt(curl, CURLOPT_PROTOCOLS,
                   (long)(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(curl, CURLOPT_SSLVERSION, (long)CURL_SSLVERSION_TLSv1_2);
#if defined(DOWNLOAD_HTTP_EMBED_CA_BLOB) && \
    LIBCURL_VERSION_NUM >= 0x074d00 /* 7.77.0: CURLOPT_CAINFO_BLOB */
  {
    struct curl_blob blob;
    blob.data = (void *)download_http_ca_blob;
    blob.len = download_http_ca_blob_len;
    blob.flags = 0;
    curl_easy_setopt(curl, CURLOPT_CAINFO_BLOB, &blob);
  }
#endif
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, RANGE_FLOW_TIMEOUT_SEC);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, RANGE_LOW_SPEED_LIMIT);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, RANGE_LOW_SPEED_TIME);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, list);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, range_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, ctx);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, range_header_cb);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, ctx);
  curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, range_xfer_cb);
  curl_easy_setopt(curl, CURLOPT_XFERINFODATA, ctx);
  return 0;
}

/* One chunk on an existing (per-worker) easy handle.  Returns 0 on
 * success, 1 when cancellation stopped it, -1 after recording the
 * first error in the shared state. */
static int
fetch_chunk(CURL *curl, range_shared_t *sh, uint64_t index) {
  uint64_t            start = index * sh->chunk_bytes;
  uint64_t            len = sh->chunk_bytes;
  char                range_str[64];
  char                errbuf[CURL_ERROR_SIZE];
  range_req_t         ctx;
  struct curl_slist  *headers = NULL;
  CURLcode            rc;
  int                 vr;

  if(len > sh->total - start) {
    len = sh->total - start;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.sh = sh;
  ctx.fd = sh->fd;
  ctx.want_start = start;
  ctx.want_end = start + len - 1;
  ctx.want_len = len;
  ctx.total_expected = sh->total;
  req_reset_response(&ctx);

  snprintf(range_str, sizeof(range_str), "%llu-%llu",
           (unsigned long long)start, (unsigned long long)(start + len - 1));

  curl_easy_reset(curl);
  errbuf[0] = '\0'; /* never copied into an error: may embed a host name */
  if(range_configure(curl, sh->url, sh->is_https, range_str, sh->etag,
                     errbuf, &ctx, &headers) != 0) {
    shared_fail(sh, "parallel download: init failed");
    return -1;
  }
  rc = curl_easy_perform(curl);
  curl_slist_free_all(headers);

  if(atomic_load(&sh->stop) &&
     (ctx.aborted || rc == CURLE_WRITE_ERROR ||
      rc == CURLE_ABORTED_BY_CALLBACK)) {
    return 1;
  }
  vr = validate_response(&ctx, sh->etag);
  if(vr != VR_OK) {
    switch(vr) {
    case VR_HEADERS:
      shared_fail(sh, "parallel download: response headers could not be verified");
      break;
    case VR_STATUS:
      shared_fail(sh, "parallel download: server did not return the requested byte range (status %d)",
                  ctx.status);
      break;
    case VR_CONTENT_RANGE:
      shared_fail(sh, "parallel download: Content-Range does not match the requested range");
      break;
    case VR_CONTENT_LENGTH:
      shared_fail(sh, "parallel download: Content-Length does not match the requested range");
      break;
    case VR_ENCODING:
      shared_fail(sh, "parallel download: unexpected content encoding");
      break;
    case VR_ETAG_MISSING:
      shared_fail(sh, "parallel download: server omitted the validator on a byte range");
      break;
    case VR_ETAG_CHANGED:
      shared_fail(sh, "parallel download: content validator changed during the download");
      break;
    case VR_TOO_MUCH:
      shared_fail(sh, "parallel download: server sent more than the requested byte range");
      break;
    default:
      shared_fail(sh, "parallel download: incomplete byte range");
      break;
    }
    return -1;
  }
  if(rc != CURLE_OK) {
    if(ctx.write_errno) {
      shared_fail(sh, "parallel download: write failed (%d)", ctx.write_errno);
    } else {
      shared_fail(sh, "parallel download: transfer failed (%d)", (int)rc);
    }
    return -1;
  }
  return 0;
}

static void *
range_worker(void *argument) {
  range_shared_t *sh = (range_shared_t *)argument;
  CURL           *curl = curl_easy_init();

  if(!curl) {
    shared_fail(sh, "parallel download: init failed");
    return NULL;
  }
  while(!atomic_load(&sh->stop)) {
    uint64_t index = atomic_fetch_add(&sh->next_chunk, 1);
    if(index >= sh->nchunks) {
      break;
    }
    if(fetch_chunk(curl, sh, index) != 0) {
      break; /* stop is set by shared_report/shared_fail; re-check below */
    }
  }
  curl_easy_cleanup(curl);
  return NULL;
}

/* 1-byte probe before anything is written.  Returns 0 when the server
 * proved range support for exactly expected_size bytes under a stable
 * strong ETag (copied into sh->etag); DOWNLOAD_RANGE_FALLBACK for any
 * other outcome (the caller then streams sequentially, which yields
 * the authoritative result/error); 1 when already cancelled. */
static int
range_probe(range_shared_t *sh) {
  CURL               *curl;
  char                errbuf[CURL_ERROR_SIZE];
  range_req_t         ctx;
  struct curl_slist  *headers = NULL;
  CURLcode            rc;
  int                 vr;

  curl = curl_easy_init();
  if(!curl) {
    return DOWNLOAD_RANGE_FALLBACK;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.sh = sh;
  ctx.fd = -1;
  ctx.want_start = 0;
  ctx.want_end = 0;
  ctx.want_len = 1;
  ctx.total_expected = sh->total;
  req_reset_response(&ctx);

  errbuf[0] = '\0';
  if(range_configure(curl, sh->url, sh->is_https, "0-0", NULL, errbuf, &ctx,
                     &headers) != 0) {
    curl_easy_cleanup(curl);
    return DOWNLOAD_RANGE_FALLBACK;
  }
  rc = curl_easy_perform(curl);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);

  if(atomic_load(&sh->stop)) {
    return 1;
  }
  /* The captured response decides, not the transfer code alone: a
   * range-ignoring server is cut off by the write callback after its
   * first bytes, and validate_response() then rejects its non-206 (or
   * otherwise inexact) response and the caller falls back.  Likewise
   * a probe whose 1 byte and headers arrived intact before a later
   * transport error is still a usable proof of range support. */
  (void)rc;
  vr = validate_response(&ctx, NULL);
  if(vr != VR_OK) {
    return DOWNLOAD_RANGE_FALLBACK;
  }
  if(!etag_is_strong(ctx.etag)) {
    return DOWNLOAD_RANGE_FALLBACK;
  }
  if(ctx.has_ar && strcasecmp(ctx.accept_ranges, "bytes") != 0) {
    return DOWNLOAD_RANGE_FALLBACK;
  }
  snprintf(sh->etag, sizeof(sh->etag), "%s", ctx.etag);
  return 0;
}

int
download_range_http(const char *url, int out_fd, uint64_t expected_size,
                    const char *expected_sha256,
                    download_progress_fn progress, void *context,
                    char *err, size_t errlen) {
  range_shared_t sh;
  pthread_t      threads[DOWNLOAD_RANGE_MAX_WORKERS];
  int            created[DOWNLOAD_RANGE_MAX_WORKERS];
  uint64_t       workers;
  int            probe_rc;
  int            ret;
  int            is_https = 0;

  set_err(err, errlen, "");
  /* Eligibility first: nothing is probed or written for links without
   * a trusted size+digest (ordinary custom links), too-small images,
   * or an unusable descriptor. */
  if(out_fd < 0 || expected_size < DOWNLOAD_RANGE_MIN_BYTES ||
     !sha256_format_ok(expected_sha256) || !url ||
     strlen(url) > RANGE_MAX_URL || range_url_check(url, &is_https) != 0) {
    return DOWNLOAD_RANGE_FALLBACK;
  }

  memset(&sh, 0, sizeof(sh));
  sh.is_https = is_https;
  sh.url = url;
  sh.fd = out_fd;
  sh.total = expected_size;
  sh.chunk_bytes = DOWNLOAD_RANGE_CHUNK_BYTES;
  sh.nchunks = expected_size / sh.chunk_bytes +
               (expected_size % sh.chunk_bytes != 0);
  sh.progress = progress;
  sh.progress_context = context;
  atomic_init(&sh.next_chunk, 0);
  atomic_init(&sh.stop, 0);
  pthread_mutex_init(&sh.lock, NULL);

  /* Honour an already-requested cancellation before spending a probe. */
  if(progress && progress(context, 0, expected_size) != 0) {
    pthread_mutex_destroy(&sh.lock);
    set_err(err, errlen, "parallel download: canceled");
    return 1;
  }

  pthread_once(&range_curl_once, range_curl_global_init);
  probe_rc = range_probe(&sh);
  if(probe_rc != 0) {
    pthread_mutex_destroy(&sh.lock);
    if(probe_rc == 1) {
      set_err(err, errlen, "parallel download: canceled");
    }
    return probe_rc; /* DOWNLOAD_RANGE_FALLBACK or 1; nothing written */
  }

  workers = sh.nchunks < (uint64_t)DOWNLOAD_RANGE_MAX_WORKERS
                ? sh.nchunks
                : (uint64_t)DOWNLOAD_RANGE_MAX_WORKERS;
  for(uint64_t i = 0; i < workers; i++) {
    created[i] = 0;
  }
  /* The calling thread also works, so progress is guaranteed even if
   * thread creation partially fails; uncreated slots just mean fewer
   * than the maximum workers claim the same chunk counter. */
  for(uint64_t i = 1; i < workers; i++) {
    if(pthread_create(&threads[i], NULL, range_worker, &sh) == 0) {
      created[i] = 1;
    }
  }
  range_worker(&sh);
  for(uint64_t i = 1; i < workers; i++) {
    if(created[i]) {
      pthread_join(threads[i], NULL);
    }
  }

  pthread_mutex_lock(&sh.lock);
  ret = sh.failed ? -1 : (atomic_load(&sh.stop) ? 1 : 0);
  if(ret == 0 && sh.done != sh.total) {
    ret = -1;
    snprintf(sh.first_error, sizeof(sh.first_error),
             "parallel download: incomplete byte range");
  }
  if(ret < 0) {
    set_err(err, errlen, "%s",
            sh.first_error[0] ? sh.first_error : "parallel download: failed");
  }
  pthread_mutex_unlock(&sh.lock);
  pthread_mutex_destroy(&sh.lock);
  if(ret == 1) {
    set_err(err, errlen, "parallel download: canceled");
  }
  return ret;
}

#endif /* DOWNLOAD_HTTP_HAVE_LIBCURL */
