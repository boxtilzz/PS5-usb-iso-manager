/* PS5 Etcher - HTTP(S) image download transport
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Implements download_http() and download_http_json() from
 * download_transport.h.  The caller owns
 * out_fd (never closed, seeked or truncated here), must discard whatever
 * was written unless 0 is returned, and must fsync the file itself before
 * publishing it.  A 0 return means one complete response body: status
 * exactly 200 (a 206 or any other status is an error before any body byte
 * is stored), an acceptable Content-Type, and either the full
 * Content-Length or a clean end of a chunked/close-delimited body.
 * progress (if non-NULL) is called with (bytes, total) after each chunk,
 * total == 0 when the length is unknown; a nonzero return cancels.
 *
 * Error text never contains the URL, a host name, redirect targets or
 * header values, so signed URLs and credentials cannot leak into
 * diagnostics through err.  Only fixed strings and numeric codes appear.
 *
 * Backends:
 *  - PS5 (__SCE__): native libSceHttp/libSceSsl/libSceNet.  TLS checks are
 *    explicitly enabled at template and request level (server verify, CN
 *    check, validity dates, known-CA check, SNI, SHA-1-cert rejection,
 *    TLS 1.2 floor); no accept-any verify callback is ever installed and
 *    nothing is ever disabled.  Redirects are followed manually, one hop
 *    at a time, and only to http/https URLs without userinfo/fragment.
 *  - Host: libcurl, but only when the build defines
 *    DOWNLOAD_HTTP_HAVE_LIBCURL (see download_http.mk).  Without it this
 *    file compiles to a stub returning -1, so bare host builds still work.
 *  - PS5 + downloadable deps: defining DOWNLOAD_HTTP_USE_LIBCURL together
 *    with DOWNLOAD_HTTP_HAVE_LIBCURL and DOWNLOAD_HTTP_EMBED_CA_BLOB
 *    selects the libcurl path on PS5 as well (deps built by
 *    tools/bootstrap-download-ps5.sh); the embedded CA blob is then the
 *    only trust store and is required at compile time.
 *
 * Both backends bound a stalled transfer (native: per-call receive
 * timeout; curl: connect timeout plus low-speed stall limit) and are
 * serialized on PS5 by an internal mutex because the native services are
 * brought up and torn down per download.
 */
#include "download_transport.h"
#include "util.h"

#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#if defined(__SCE__) && !defined(DOWNLOAD_HTTP_USE_LIBCURL)
#define DL_BACKEND_NATIVE 1
#elif defined(DOWNLOAD_HTTP_HAVE_LIBCURL)
#define DL_BACKEND_CURL 1
#else
#define DL_BACKEND_STUB 1
#endif

#if defined(DOWNLOAD_HTTP_USE_LIBCURL) && !defined(DOWNLOAD_HTTP_HAVE_LIBCURL)
#error "DOWNLOAD_HTTP_USE_LIBCURL requires DOWNLOAD_HTTP_HAVE_LIBCURL"
#endif
#if defined(__SCE__) && defined(DOWNLOAD_HTTP_USE_LIBCURL) && \
    !defined(DOWNLOAD_HTTP_EMBED_CA_BLOB)
#error "PS5 libcurl backend requires DOWNLOAD_HTTP_EMBED_CA_BLOB (tools/bootstrap-download-ps5.sh)"
#endif

#define DL_MAX_URL        16383
#define DL_MAX_REDIRECTS  10
#define DL_BUF_SIZE       (32 * 1024)

#define DL_RESOLVE_TIMEOUT_US (10u * 1000000u)
#define DL_CONNECT_TIMEOUT_US (15u * 1000000u)
#define DL_SEND_TIMEOUT_US    (15u * 1000000u)
/* Inactivity bound for one body read; also the worst-case latency with
 * which a cancel request made inside progress() is noticed while blocked
 * in a read (progress is only polled between chunks on this backend). */
#define DL_RECV_TIMEOUT_US    (20u * 1000000u)
#define DL_RESOLVE_RETRY      2

#define DL_CONNECT_TIMEOUT_SEC 15L
#define DL_LOW_SPEED_LIMIT     1024L /* bytes/s ... */
#define DL_LOW_SPEED_TIME      30L   /* ... sustained this long = stalled */

/* ------------------------------------------------------------------ */
/* shared helpers                                                      */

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

#if !DL_BACKEND_STUB
/* Write the whole buffer, retrying short writes and EINTR. */
static int
write_all(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;

  while(len > 0) {
    ssize_t n = write(fd, p, len);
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
  }
  return 0;
}
#endif /* !DL_BACKEND_STUB */

/* Accept only http:// or https:// URLs with a non-empty authority and no
 * userinfo, fragment, backslash or control/space bytes anywhere.  On
 * success *is_https is set and the authority span is returned. */
static int
url_check(const char *url, int *is_https, const char **authority,
          size_t *auth_len) {
  const char *p;
  const char *auth;
  const char *end;
  size_t      slen;

  if(!url || !is_https) {
    return -1;
  }
  for(p = url; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if(c <= 0x20 || c == 0x7f || c == '#' || c == '\\') {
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
      return -1; /* userinfo (credentials) in the URL */
    }
    end++;
  }
  if(end == auth) {
    return -1;
  }
  if(authority) {
    *authority = auth;
  }
  if(auth_len) {
    *auth_len = (size_t)(end - auth);
  }
  return 0;
}

#if !DL_BACKEND_STUB
static int
call_progress(download_progress_fn progress, void *context, uint64_t bytes,
              uint64_t total) {
  if(!progress) {
    return 0;
  }
  return progress(context, bytes, total) != 0;
}

/* Decide whether a Content-Type header value must be rejected.  Missing
 * is accepted (some mirrors omit it; downstream size/SHA/stage checks
 * remain authoritative).  HTML/text documents, JSON and XML error pages
 * are never disk images and are rejected even on a 200.  The check is
 * only a landing-page guard on a server-supplied label; it is not content
 * sniffing and it is not authenticity (the expected SHA-256 is). */
static int
content_type_rejected(const char *value) {
  char   base[96];
  size_t n = 0;
  size_t len;

  if(!value) {
    return 0;
  }
  while(*value == ' ' || *value == '\t') {
    value++;
  }
  if(!*value) {
    return 0;
  }
  while(value[n] && value[n] != ';' && value[n] != '\r' && value[n] != '\n' &&
        n < sizeof(base) - 1) {
    base[n] = (char)(value[n] >= 'A' && value[n] <= 'Z'
                         ? value[n] - 'A' + 'a'
                         : (unsigned char)value[n]);
    n++;
  }
  while(n > 0 && (base[n - 1] == ' ' || base[n - 1] == '\t')) {
    n--;
  }
  base[n] = '\0';
  if(n == 0 || !strchr(base, '/')) {
    return 1; /* malformed */
  }
  if(!strncmp(base, "text/", 5)) {
    return 1;
  }
  if(!strcmp(base, "application/xhtml+xml") ||
     !strcmp(base, "application/json") || !strcmp(base, "application/xml")) {
    return 1;
  }
  len = strlen(base);
  if((len > 5 && !strcmp(base + len - 5, "+json")) ||
     (len > 4 && !strcmp(base + len - 4, "+xml"))) {
    return 1;
  }
  return 0;
}

/* 1 when a Content-Type header value's base type (before any
 * "; ..." parameters, case-insensitive) is exactly
 * application/json.  Used only by the explicit JSON-purpose fetch
 * (download_http_json), which requires this header to be present;
 * the image-purpose filter above is unchanged. */
static int
content_type_is_json(const char *value) {
  char   base[64];
  size_t n = 0;

  if(!value) {
    return 0;
  }
  while(*value == ' ' || *value == '\t') {
    value++;
  }
  while(value[n] && value[n] != ';' && value[n] != '\r' && value[n] != '\n' &&
        n < sizeof(base) - 1) {
    base[n] = (char)(value[n] >= 'A' && value[n] <= 'Z'
                         ? value[n] - 'A' + 'a'
                         : (unsigned char)value[n]);
    n++;
  }
  while(n > 0 && (base[n - 1] == ' ' || base[n - 1] == '\t')) {
    n--;
  }
  base[n] = '\0';
  return !strcmp(base, "application/json");
}
#endif /* !DL_BACKEND_STUB */

/* Pure, backend-independent helpers (URL/header handling).  They live in
 * the shared section, not the native section, so a test translation unit
 * can exercise them from any backend configuration by including this
 * file; unused-attribute keeps curl/stub builds warning-free. */
static __attribute__((unused)) unsigned char *
xstrndup_range(const char *start, size_t len) {
  unsigned char *s = (unsigned char *)malloc(len + 1);

  if(!s) {
    return NULL;
  }
  memcpy(s, start, len);
  s[len] = '\0';
  return s;
}

/* Find "Name: value" (case-insensitive on both sides) at a line start in
 * a header block that is not NUL-terminated.  Returns a malloc'd trimmed
 * value or NULL when absent. */
static __attribute__((unused)) unsigned char *
header_value(const char *block, size_t block_len, const char *name) {
  size_t i = 0;
  size_t nlen = strlen(name);

  while(i < block_len) {
    size_t line_end = i;
    size_t k;

    while(line_end < block_len && block[line_end] != '\n') {
      line_end++;
    }
    if(line_end - i > nlen && block[i + nlen] == ':') {
      int match = 1;
      for(k = 0; k < nlen; k++) {
        char a = name[k];
        char b = block[i + k];
        if(a >= 'A' && a <= 'Z') {
          a = (char)(a - 'A' + 'a');
        }
        if(b >= 'A' && b <= 'Z') {
          b = (char)(b - 'A' + 'a');
        }
        if(a != b) {
          match = 0;
          break;
        }
      }
      if(match) {
        size_t v = i + nlen + 1;
        size_t vend = line_end;

        while(v < vend && (block[v] == ' ' || block[v] == '\t')) {
          v++;
        }
        while(vend > v &&
              (block[vend - 1] == ' ' || block[vend - 1] == '\t' ||
               block[vend - 1] == '\r')) {
          vend--;
        }
        return xstrndup_range(block + v, vend - v);
      }
    }
    i = line_end + 1;
  }
  return NULL;
}

static __attribute__((unused)) int
dl_is_redirect_status(int status) {
  return status == 301 || status == 302 || status == 303 || status == 307 ||
         status == 308;
}

/* Remove dot segments from the path of an absolute URL (RFC 3986
 * 5.2.4, segment-stack form).  The query (and any fragment suffix, which
 * url_check rejects upstream) is split off before sweeping and appended
 * byte-for-byte afterwards: a '?' in the path ends the path, so slashes
 * or dot segments inside the query are data, never path segments.
 * Returns a malloc'd URL. */
static __attribute__((unused)) char *
sweep_dots(const char *url) {
  const char *auth_end;
  const char *path;
  const char *path_end;
  const char *suffix;
  const char *p;
  char       *out;
  char       *w;
  const char *seg_start[64];
  size_t      seg_len[64];
  int         nseg = 0;
  int         trailing_slash;
  size_t      url_len = strlen(url);
  size_t      path_len;
  size_t      suffix_len;

  p = strstr(url, "://");
  if(!p) {
    return strdup(url);
  }
  auth_end = p + 3;
  while(*auth_end && *auth_end != '/' && *auth_end != '?') {
    auth_end++;
  }
  if(*auth_end != '/') {
    return strdup(url); /* no path: any query stays verbatim */
  }
  path = auth_end;
  path_end = path;
  while(*path_end && *path_end != '?' && *path_end != '#') {
    path_end++;
  }
  suffix = path_end;
  suffix_len = strlen(suffix);
  path_len = (size_t)(path_end - path);
  trailing_slash = path_len > 0 &&
                   (path[path_len - 1] == '/' ||
                    (path_len >= 2 && path[path_len - 2] == '/' &&
                     path[path_len - 1] == '.') ||
                    (path_len >= 3 && path[path_len - 3] == '/' &&
                     path[path_len - 2] == '.' && path[path_len - 1] == '.'));
  p = path;
  while(p < path_end) {
    const char *seg = p + 1;
    const char *send = seg;
    size_t      slen;

    while(send < path_end && *send != '/') {
      send++;
    }
    slen = (size_t)(send - seg);
    if(slen == 1 && seg[0] == '.') {
      /* skip */
    } else if(slen == 2 && seg[0] == '.' && seg[1] == '.') {
      if(nseg > 0) {
        nseg--;
      }
    } else if(nseg < 64) {
      seg_start[nseg] = seg;
      seg_len[nseg] = slen;
      nseg++;
    } else {
      return NULL; /* pathologically deep path */
    }
    p = send;
  }
  out = (char *)malloc(url_len + 2);
  if(!out) {
    return NULL;
  }
  w = out;
  memcpy(w, url, (size_t)(path - url));
  w += (size_t)(path - url);
  *w++ = '/';
  for(int i = 0; i < nseg; i++) {
    if(i > 0) {
      *w++ = '/';
    }
    memcpy(w, seg_start[i], seg_len[i]);
    w += seg_len[i];
  }
  if(trailing_slash && nseg > 0 && w[-1] != '/') {
    *w++ = '/';
  }
  memcpy(w, suffix, suffix_len);
  w += suffix_len;
  *w = '\0';
  return out;
}

/* Resolve a Location value against the current URL.  Only http/https
 * results without userinfo/fragment are produced; anything else (other
 * schemes, same-document references, embedded whitespace/control) fails.
 * The result must still pass url_check() at the call site (which also
 * rejects https -> http downgrades).  Queries from either the base or
 * the Location are preserved verbatim: merging uses only the base path
 * (before any '?'), and sweep_dots never interprets query bytes. */
static __attribute__((unused)) char *
resolve_redirect(const char *base, const char *loc) {
  const char *auth;
  size_t      auth_len;
  int         is_https = 0;
  char       *joined = NULL;
  char       *result = NULL;
  size_t      blen, llen;

  while(*loc == ' ' || *loc == '\t') {
    loc++;
  }
  llen = strlen(loc);
  while(llen > 0 && (loc[llen - 1] == ' ' || loc[llen - 1] == '\t' ||
                     loc[llen - 1] == '\r' || loc[llen - 1] == '\n')) {
    llen--;
  }
  if(llen == 0 || memchr(loc, '#', llen)) {
    return NULL; /* empty or fragment-carrying reference */
  }
  for(size_t i = 0; i < llen; i++) {
    unsigned char c = (unsigned char)loc[i];
    if(c <= 0x20 || c == 0x7f || c == '\\') {
      return NULL;
    }
  }
  if(url_check(base, &is_https, &auth, &auth_len) != 0) {
    return NULL;
  }

  /* Absolute URI?  A colon before any '/', '?' or '#' means a scheme. */
  {
    size_t i;
    int    has_scheme = 0;

    for(i = 0; i < llen; i++) {
      if(loc[i] == ':') {
        has_scheme = i > 0;
        break;
      }
      if(loc[i] == '/' || loc[i] == '?' || loc[i] == '#') {
        break;
      }
    }
    if(has_scheme) {
      int https = 0;
      char *copy = (char *)xstrndup_range(loc, llen);
      if(!copy) {
        return NULL;
      }
      if(url_check(copy, &https, NULL, NULL) != 0) {
        free(copy);
        return NULL;
      }
      return copy; /* absolute: query already verbatim, path untouched */
    }
  }

  blen = strlen(base);
  joined = (char *)malloc(blen + llen + 16);
  if(!joined) {
    return NULL;
  }
  if(llen >= 2 && loc[0] == '/' && loc[1] == '/') {
    /* scheme-relative: keep the base scheme */
    snprintf(joined, blen + llen + 16, "%s:%.*s", is_https ? "https" : "http",
             (int)llen, loc);
  } else if(loc[0] == '/') {
    snprintf(joined, blen + llen + 16, "%s://%.*s%.*s",
             is_https ? "https" : "http", (int)auth_len, auth, (int)llen,
             loc);
  } else if(loc[0] == '?') {
    const char *q = strchr(base, '?');
    size_t      keep = q ? (size_t)(q - base) : blen;
    memcpy(joined, base, keep);
    memcpy(joined + keep, loc, llen);
    joined[keep + llen] = '\0';
  } else {
    /* relative path: merge into the base *path* directory only.  The
     * base query (which may itself contain '/') is never searched for
     * the last slash, and a base with no path merges at the root. */
    const char *auth_end = auth + auth_len;
    const char *path_end = auth_end;
    size_t      keep;

    while(*path_end && *path_end != '?' && *path_end != '#') {
      path_end++;
    }
    if(path_end > auth_end) {
      const char *slash = path_end;

      while(slash > auth_end && slash[-1] != '/') {
        slash--;
      }
      keep = (size_t)(slash - base); /* includes the trailing '/' */
    } else {
      keep = (size_t)(auth_end - base);
      memcpy(joined, base, keep);
      joined[keep++] = '/';
      memcpy(joined + keep, loc, llen);
      joined[keep + llen] = '\0';
      result = sweep_dots(joined);
      free(joined);
      return result;
    }
    memcpy(joined, base, keep);
    memcpy(joined + keep, loc, llen);
    joined[keep + llen] = '\0';
  }
  result = sweep_dots(joined);
  free(joined);
  return result;
}

/* ------------------------------------------------------------------ */
#if DL_BACKEND_STUB

static int
download_http_stub_impl(const char *url, int out_fd,
                        download_progress_fn progress, void *context,
                        char *err, size_t errlen, int json_mode,
                        uint64_t max_bytes) {
  int is_https = 0;

  (void)url;
  (void)out_fd;
  (void)progress;
  (void)context;
  (void)max_bytes;
  set_err(err, errlen, "");
  if(url_check(url, &is_https, NULL, NULL) != 0 ||
     (json_mode && (!is_https || max_bytes == 0))) {
    set_err(err, errlen, "http download: invalid URL");
    return -1;
  }
  if(out_fd < 0) {
    set_err(err, errlen, "http download: invalid output descriptor");
    return -1;
  }
  set_err(err, errlen,
          "http download: libcurl backend not compiled in (host build "
          "without libcurl development files; see download_http.mk)");
  return -1;
}

int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  return download_http_stub_impl(url, out_fd, progress, context, err, errlen,
                                 0, 0);
}

int
download_http_json(const char *url, int out_fd, uint64_t max_bytes,
                   download_progress_fn progress, void *context, char *err,
                   size_t errlen) {
  return download_http_stub_impl(url, out_fd, progress, context, err, errlen,
                                 1, max_bytes);
}

#endif /* DL_BACKEND_STUB */

/* ------------------------------------------------------------------ */
#if DL_BACKEND_NATIVE

#include <pthread.h>

/* libSceHttp/libSceSsl/libSceNet: the PS5 SDK ships stub libraries only
 * (no headers), so the entry points used here are declared locally.
 * Signatures follow the PS4/PS5 sceHttp family as documented by the
 * OpenOrbis PS4 headers and cross-checked against the SDK stub exports. */
int sceNetInit(void);
int sceNetPoolCreate(const char *name, int size, int flags);
int sceNetPoolDestroy(int memid);
int sceSslInit(size_t poolSize);
int sceSslTerm(int sslCtxId);
int sceHttpInit(int netMemId, int sslCtxId, size_t poolSize);
int sceHttpTerm(int httpCtxId);
int sceHttpCreateTemplate(int httpCtxId, const char *userAgent, int httpVer,
                          int isAutoProxyConf);
int sceHttpDeleteTemplate(int tmplId);
int sceHttpCreateConnectionWithURL(int tmplId, const char *url,
                                   int isEnableKeepalive);
int sceHttpDeleteConnection(int connId);
int sceHttpCreateRequestWithURL(int connId, int method, const char *url,
                                uint64_t contentLength);
int sceHttpDeleteRequest(int reqId);
int sceHttpSendRequest(int reqId, const void *postData, size_t size);
int sceHttpReadData(int reqId, void *data, size_t size);
int sceHttpGetStatusCode(int reqId, int *statusCode);
int sceHttpGetResponseContentLength(int reqId, int *result,
                                    uint64_t *contentLength);
int sceHttpGetAllResponseHeaders(int reqId, char **header, size_t *headerSize);
int sceHttpSetAutoRedirect(int id, int isEnable);
int sceHttpSetInflateGZIPEnabled(int id, int isEnable);
int sceHttpSetConnectTimeOut(int id, unsigned int usec);
int sceHttpSetSendTimeOut(int id, unsigned int usec);
int sceHttpSetRecvTimeOut(int id, unsigned int usec);
int sceHttpSetResolveTimeOut(int id, unsigned int usec);
int sceHttpSetResolveRetry(int id, int retry);
int sceHttpsEnableOption(int id, unsigned int sslFlags);
int sceHttpsSetMinSslVersion(int id, int version);
int sceHttpsGetSslError(int id, int *errNum, unsigned int *detail);

#define DL_METHOD_GET    0
#define DL_HTTP_VERSION_1_1 2
/* HARDWARE-UNVERIFIED: sceHttpsSetMinSslVersion's signature (id, version)
 * is corroborated by the PS4 headers, but the version enum values are
 * extrapolated (Vita's SceHttpSslVersion ends at TLSV1=3; PS4/PS5
 * bindings extend it with 4=TLS1.1, 5=TLS1.2) and emulator research
 * stubs this setter, so neither the values nor which id levels accept
 * it are confirmed on PS5 hardware.  Its failure is fatal below on
 * purpose (fail closed: never proceed without the intended TLS floor);
 * confirm on hardware and adjust only with evidence, never by silently
 * ignoring this setter. */
#define DL_TLS_VERSION_1_2  5
/* sceHttpCreateTemplate's isAutoProxyConf argument.  1 is the value in
 * Sony's own samples (Vita net_http sample and the PS5 http2_get
 * sample) and matches the parameter name in PS4/PS5 headers; it asks
 * libSceHttp to use the console's configured network proxy, if any.
 * Whether payload templates honor console proxy settings on current
 * firmware is HARDWARE-UNVERIFIED.  Deliberately kept at the sample
 * value (a user-configured console proxy is that user's network path,
 * and HTTPS through it still verifies end-to-end); revisit only with
 * on-hardware evidence. */
#define DL_AUTO_PROXY_CONF 1

/* SCE_HTTPS_FLAG_* bits. Core mask 0xBD = server verify, CN check,
 * not-after, not-before, known-CA check, SNI.  The SHA-1 cert rejection
 * bit (0x2000) is added on top; sceHttpsEnableOption is retried without
 * it if a firmware rejects that bit, never with fewer core checks. */
#define DL_SSL_FLAGS_CORE 0xBDu
#define DL_SSL_FLAG_NOT_SHA1 0x2000u

static pthread_mutex_t dl_native_lock = PTHREAD_MUTEX_INITIALIZER;

/* Apply the security/timeout policy to a template or request id.  Every
 * setter is fatal on failure (fail closed).  Applicability notes:
 * sceHttpsEnableOption(id, flags) with the SCE_HTTPS_FLAG_* bits is
 * corroborated across Vita (flags-only form), PS4 headers and PS4
 * emulator research (generic template/connection/request id, public
 * mask 0x20ff covering our 0x20BD) -- still hardware-unverified on PS5.
 * sceHttpsSetMinSslVersion is NOT corroborated that far; see the
 * DL_TLS_VERSION_1_2 note above.  No setter here is ever made non-fatal
 * or replaced by a disable/accept-any variant as a "fix" without
 * on-hardware evidence. */
static int
native_apply_settings(int id, char *err, size_t errlen) {
  int rc;

  rc = sceHttpsEnableOption(id, DL_SSL_FLAGS_CORE | DL_SSL_FLAG_NOT_SHA1);
  if(rc < 0) {
    rc = sceHttpsEnableOption(id, DL_SSL_FLAGS_CORE);
  }
  if(rc < 0) {
    set_err(err, errlen, "http download: https options failed (%d)", rc);
    return -1;
  }
  rc = sceHttpsSetMinSslVersion(id, DL_TLS_VERSION_1_2);
  if(rc < 0) {
    set_err(err, errlen, "http download: https version failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetAutoRedirect(id, 0);
  if(rc < 0) {
    set_err(err, errlen, "http download: redirect policy failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetInflateGZIPEnabled(id, 0);
  if(rc < 0) {
    set_err(err, errlen, "http download: encoding policy failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetResolveTimeOut(id, DL_RESOLVE_TIMEOUT_US);
  if(rc < 0) {
    set_err(err, errlen, "http download: resolve timeout failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetResolveRetry(id, DL_RESOLVE_RETRY);
  if(rc < 0) {
    set_err(err, errlen, "http download: resolve retry failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetConnectTimeOut(id, DL_CONNECT_TIMEOUT_US);
  if(rc < 0) {
    set_err(err, errlen, "http download: connect timeout failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetSendTimeOut(id, DL_SEND_TIMEOUT_US);
  if(rc < 0) {
    set_err(err, errlen, "http download: send timeout failed (%d)", rc);
    return -1;
  }
  rc = sceHttpSetRecvTimeOut(id, DL_RECV_TIMEOUT_US);
  if(rc < 0) {
    set_err(err, errlen, "http download: receive timeout failed (%d)", rc);
    return -1;
  }
  return 0;
}

static void
native_note_ssl_error(int req_id, int is_https, char *err, size_t errlen,
                      int rc) {
  int          ssl_err = 0;
  unsigned int detail = 0;

  /* Numeric codes only: never a URL, host or certificate data. */
  if(is_https && sceHttpsGetSslError(req_id, &ssl_err, &detail) == 0 &&
     ssl_err != 0) {
    set_err(err, errlen, "http download: tls failed (%d, %d, %u)", rc, ssl_err,
            detail);
  } else {
    set_err(err, errlen, "http download: request failed (%d)", rc);
  }
}

static int
native_download_http_impl(const char *url, int out_fd,
                          download_progress_fn progress, void *context,
                          char *err, size_t errlen, int json_mode,
                          uint64_t max_bytes) {
  int           is_https = 0;
  int           net_mem = -1, ssl_ctx = -1, http_ctx = -1, tmpl = -1;
  int           conn = -1, req = -1;
  int           rc = -1;
  int           ret = -1; /* final result: -1 error, 0 ok, 1 canceled */
  int           result = 0;
  char         *current = NULL;
  char         *buf = NULL;
  char          agent[64];
  uint64_t      bytes = 0;
  uint64_t      total = 0;
  int           total_known = 0;
  int           status = 0;
  unsigned int  hop;

  set_err(err, errlen, "");
  if(url_check(url, &is_https, NULL, NULL) != 0 ||
     strlen(url) > DL_MAX_URL) {
    set_err(err, errlen, "http download: invalid URL");
    return -1;
  }
  if(out_fd < 0) {
    set_err(err, errlen, "http download: invalid output descriptor");
    return -1;
  }
  if(json_mode && (!is_https || max_bytes == 0)) {
    /* JSON purpose is HTTPS-only (redirects then cannot downgrade:
     * the hop check below refuses https -> http) and always bounded. */
    set_err(err, errlen, "http download: invalid URL");
    return -1;
  }

  pthread_mutex_lock(&dl_native_lock);

  current = strdup(url);
  buf = (char *)malloc(DL_BUF_SIZE);
  if(!current || !buf) {
    set_err(err, errlen, "http download: out of memory");
    goto out;
  }

  rc = sceNetInit();
  if(rc != 0) {
    set_err(err, errlen, "http download: network init failed (%d)", rc);
    goto out;
  }
  net_mem = sceNetPoolCreate("etcher-dl", 256 * 1024, 0);
  if(net_mem < 0) {
    set_err(err, errlen, "http download: network pool failed (%d)", net_mem);
    goto out;
  }
  ssl_ctx = sceSslInit(512 * 1024);
  if(ssl_ctx < 0) {
    set_err(err, errlen, "http download: tls init failed (%d)", ssl_ctx);
    goto out;
  }
  http_ctx = sceHttpInit(net_mem, ssl_ctx, 512 * 1024);
  if(http_ctx < 0) {
    set_err(err, errlen, "http download: http init failed (%d)", http_ctx);
    goto out;
  }
  snprintf(agent, sizeof(agent), "PS5-Etcher/%s", ETCHER_VERSION);
  tmpl = sceHttpCreateTemplate(http_ctx, agent, DL_HTTP_VERSION_1_1,
                               DL_AUTO_PROXY_CONF);
  if(tmpl < 0) {
    set_err(err, errlen, "http download: template failed (%d)", tmpl);
    goto out;
  }
  if(native_apply_settings(tmpl, err, errlen) != 0) {
    goto out;
  }

  for(hop = 0; hop <= DL_MAX_REDIRECTS; hop++) {
    unsigned char *location = NULL;
    unsigned char *ctype = NULL;
    char          *hdr = NULL;
    size_t         hdr_len = 0;
    int            https_hop = 0;

    (void)url_check(current, &https_hop, NULL, NULL);
    conn = sceHttpCreateConnectionWithURL(tmpl, current, 0);
    if(conn < 0) {
      set_err(err, errlen, "http download: connection failed (%d)", conn);
      goto out;
    }
    req = sceHttpCreateRequestWithURL(conn, DL_METHOD_GET, current, 0);
    if(req < 0) {
      set_err(err, errlen, "http download: request create failed (%d)", req);
      goto conn_out;
    }
    if(native_apply_settings(req, err, errlen) != 0) {
      goto req_out;
    }
    rc = sceHttpSendRequest(req, NULL, 0);
    if(rc < 0) {
      native_note_ssl_error(req, https_hop, err, errlen, rc);
      goto req_out;
    }
    rc = sceHttpGetStatusCode(req, &status);
    if(rc < 0) {
      set_err(err, errlen, "http download: status failed (%d)", rc);
      goto req_out;
    }

    if(dl_is_redirect_status(status)) {
      char *next;
      int next_https;

      if(hop == DL_MAX_REDIRECTS) {
        set_err(err, errlen, "http download: too many redirects");
        goto req_out;
      }
      rc = sceHttpGetAllResponseHeaders(req, &hdr, &hdr_len);
      if(rc < 0 || !hdr) {
        set_err(err, errlen, "http download: redirect headers failed (%d)",
                rc);
        goto req_out;
      }
      location = header_value(hdr, hdr_len, "location");
      if(!location) {
        set_err(err, errlen, "http download: missing redirect target");
        goto req_out;
      }
      next = resolve_redirect(current, (const char *)location);
      free(location);
      location = NULL;
      sceHttpDeleteRequest(req);
      req = -1;
      sceHttpDeleteConnection(conn);
      conn = -1;
      if(!next || url_check(next, &next_https, NULL, NULL) != 0 ||
         strlen(next) > DL_MAX_URL || (https_hop && !next_https)) {
        free(next);
        set_err(err, errlen, "http download: refused redirect");
        goto out;
      }
      free(current);
      current = next;
      continue;
    }

    if(status != 200) {
      /* Covers 204/206 and every error status: we never send Range, so
       * a partial-content answer is not the requested complete body. */
      set_err(err, errlen, "http download: http status %d", status);
      goto req_out;
    }

    rc = sceHttpGetAllResponseHeaders(req, &hdr, &hdr_len);
    if(rc == 0 && hdr) {
      ctype = header_value(hdr, hdr_len, "content-type");
    }
    if(json_mode) {
      /* Explicit JSON purpose: the header must be present and be
       * application/json, instead of the image-purpose rejection. */
      if(!ctype || !content_type_is_json((const char *)ctype)) {
        free(ctype);
        set_err(err, errlen, "http download: unexpected content type");
        goto req_out;
      }
    } else if(ctype && content_type_rejected((const char *)ctype)) {
      free(ctype);
      set_err(err, errlen, "http download: unexpected content type");
      goto req_out;
    }
    free(ctype);

    rc = sceHttpGetResponseContentLength(req, &result, &total);
    if(rc < 0) {
      native_note_ssl_error(req, https_hop, err, errlen, rc);
      goto req_out;
    }
    total_known = (result == 0); /* 0 = exists, 1 = not found, 2 = chunked */
    if(!total_known) {
      total = 0;
    }
    if(json_mode && total_known && total > max_bytes) {
      set_err(err, errlen, "http download: body exceeds size limit");
      goto req_out;
    }

    if(call_progress(progress, context, bytes, total_known ? total : 0)) {
      set_err(err, errlen, "http download: canceled");
      ret = 1;
      goto req_out;
    }

    for(;;) {
      int n = sceHttpReadData(req, buf, DL_BUF_SIZE);

      if(n < 0) {
        native_note_ssl_error(req, https_hop, err, errlen, n);
        goto req_out;
      }
      if(n == 0) {
        break;
      }
      if(total_known && bytes + (uint64_t)n > total) {
        set_err(err, errlen, "http download: body exceeds content length");
        goto req_out;
      }
      if(json_mode && bytes + (uint64_t)n > max_bytes) {
        set_err(err, errlen, "http download: body exceeds size limit");
        goto req_out;
      }
      if(write_all(out_fd, buf, (size_t)n) != 0) {
        set_err(err, errlen, "http download: write failed (%d)", errno);
        goto req_out;
      }
      bytes += (uint64_t)n;
      if(call_progress(progress, context, bytes, total_known ? total : 0)) {
        set_err(err, errlen, "http download: canceled");
        ret = 1;
        goto req_out;
      }
    }

    if(total_known && bytes != total) {
      set_err(err, errlen, "http download: incomplete body");
      goto req_out;
    }
    ret = 0;
    goto req_out;

  req_out:
    sceHttpDeleteRequest(req);
    req = -1;
  conn_out:
    sceHttpDeleteConnection(conn);
    conn = -1;
    goto out;
  }

  set_err(err, errlen, "http download: too many redirects");

out:
  if(req >= 0) {
    sceHttpDeleteRequest(req);
  }
  if(conn >= 0) {
    sceHttpDeleteConnection(conn);
  }
  if(tmpl >= 0) {
    sceHttpDeleteTemplate(tmpl);
  }
  if(http_ctx >= 0) {
    sceHttpTerm(http_ctx);
  }
  if(ssl_ctx >= 0) {
    sceSslTerm(ssl_ctx);
  }
  if(net_mem >= 0) {
    sceNetPoolDestroy(net_mem);
  }
  free(current);
  free(buf);
  pthread_mutex_unlock(&dl_native_lock);
  return ret;
}

int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  return native_download_http_impl(url, out_fd, progress, context, err,
                                   errlen, 0, 0);
}

int
download_http_json(const char *url, int out_fd, uint64_t max_bytes,
                   download_progress_fn progress, void *context, char *err,
                   size_t errlen) {
  return native_download_http_impl(url, out_fd, progress, context, err,
                                   errlen, 1, max_bytes);
}

#endif /* DL_BACKEND_NATIVE */

/* ------------------------------------------------------------------ */
#if DL_BACKEND_CURL

#include <curl/curl.h>
#include <pthread.h>

#if defined(DOWNLOAD_HTTP_EMBED_CA_BLOB)
extern const char     download_http_ca_blob[];
extern const unsigned int download_http_ca_blob_len;
#endif

typedef struct {
  int                  fd;
  download_progress_fn progress;
  void                *context;
  uint64_t             bytes;
  uint64_t             total;
  int                  total_known;
  int                  canceled;
  int                  status;
  int                  status_rejected;
  int                  ct_rejected;
  int                  write_failed;
  char                 content_type[128];
  int                  has_content_type;
  int                  json_mode;
  uint64_t             max_bytes;
} dl_curl_ctx_t;

static pthread_once_t dl_curl_once = PTHREAD_ONCE_INIT;

static void
dl_curl_global_init(void) {
  curl_global_init(CURL_GLOBAL_DEFAULT);
}

static size_t
dl_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  dl_curl_ctx_t *ctx = (dl_curl_ctx_t *)userdata;
  size_t         len = size * nmemb;
  char           line[512];
  size_t         n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;

  memcpy(line, ptr, n);
  line[n] = '\0';
  while(n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
    line[--n] = '\0';
  }

  if(!strncmp(line, "HTTP/", 5)) {
    const char *sp = strchr(line, ' ');
    ctx->status = sp ? atoi(sp + 1) : 0;
    ctx->total_known = 0;
    ctx->total = 0;
    ctx->has_content_type = 0;
    ctx->content_type[0] = '\0';
  } else if(!strncasecmp(line, ":status:", 8)) {
    ctx->status = atoi(line + 8);
    ctx->total_known = 0;
    ctx->total = 0;
    ctx->has_content_type = 0;
    ctx->content_type[0] = '\0';
  } else if(ctx->status == 200 || (ctx->status >= 300 && ctx->status < 400)) {
    if(!strncasecmp(line, "Content-Type:", 13)) {
      const char *v = line + 13;
      size_t      vl;
      while(*v == ' ' || *v == '\t') {
        v++;
      }
      vl = strlen(v);
      if(vl >= sizeof(ctx->content_type)) {
        vl = sizeof(ctx->content_type) - 1;
      }
      memcpy(ctx->content_type, v, vl);
      ctx->content_type[vl] = '\0';
      ctx->has_content_type = 1;
    } else if(!strncasecmp(line, "Content-Length:", 15)) {
      char *endp = NULL;
      unsigned long long v = strtoull(line + 15, &endp, 10);
      if(endp != line + 15) {
        ctx->total = (uint64_t)v;
        ctx->total_known = 1;
      }
    }
  }
  return len;
}

static size_t
dl_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  dl_curl_ctx_t *ctx = (dl_curl_ctx_t *)userdata;
  size_t         chunk = size * nmemb;

  if(ctx->canceled) {
    return 0;
  }
  if(ctx->status != 0 && ctx->status != 200) {
    ctx->status_rejected = ctx->status;
    return 0;
  }
  if(ctx->json_mode) {
    /* Explicit JSON purpose: header must be present and be
     * application/json, instead of the image-purpose rejection. */
    if(!ctx->has_content_type ||
       !content_type_is_json(ctx->content_type)) {
      ctx->ct_rejected = 1;
      return 0;
    }
    if((ctx->total_known && ctx->total > ctx->max_bytes) ||
       ctx->bytes + (uint64_t)chunk > ctx->max_bytes) {
      ctx->write_failed = ENOSPC;
      return 0;
    }
  } else if(ctx->has_content_type &&
            content_type_rejected(ctx->content_type)) {
    ctx->ct_rejected = 1;
    return 0;
  }
  if(ctx->total_known && ctx->bytes + (uint64_t)chunk > ctx->total) {
    ctx->write_failed = ENOSPC;
    return 0;
  }
  if(write_all(ctx->fd, ptr, chunk) != 0) {
    ctx->write_failed = errno;
    return 0;
  }
  ctx->bytes += (uint64_t)chunk;
  if(call_progress(ctx->progress, ctx->context, ctx->bytes,
                   ctx->total_known ? ctx->total : 0)) {
    ctx->canceled = 1;
    return 0;
  }
  return chunk;
}

static int
dl_xfer_cb(void *clientp, curl_off_t dltotal, curl_off_t dlnow,
           curl_off_t ultotal, curl_off_t ulnow) {
  dl_curl_ctx_t *ctx = (dl_curl_ctx_t *)clientp;

  (void)dlnow;
  (void)ultotal;
  (void)ulnow;
  if(!ctx->total_known && dltotal > 0) {
    ctx->total = (uint64_t)dltotal;
    ctx->total_known = 1;
  }
  if(ctx->canceled) {
    return 1;
  }
  if(call_progress(ctx->progress, ctx->context, ctx->bytes,
                   ctx->total_known ? ctx->total : 0)) {
    ctx->canceled = 1;
    return 1;
  }
  return 0;
}

static int
curl_download_http_impl(const char *url, int out_fd,
                        download_progress_fn progress, void *context,
                        char *err, size_t errlen, int json_mode,
                        uint64_t max_bytes) {
  dl_curl_ctx_t ctx;
  CURL         *curl = NULL;
  CURLcode      rc;
  long          http_code = 0;
  char          agent[64];
  char          errbuf[CURL_ERROR_SIZE];
  int           is_https = 0;

  set_err(err, errlen, "");
  if(url_check(url, &is_https, NULL, NULL) != 0 ||
     strlen(url) > DL_MAX_URL) {
    set_err(err, errlen, "http download: invalid URL");
    return -1;
  }
  if(out_fd < 0) {
    set_err(err, errlen, "http download: invalid output descriptor");
    return -1;
  }
  if(json_mode && (!is_https || max_bytes == 0)) {
    /* JSON purpose is HTTPS-only (the redirect policy below then
     * allows https hops only) and always bounded. */
    set_err(err, errlen, "http download: invalid URL");
    return -1;
  }

  memset(&ctx, 0, sizeof(ctx));
  ctx.fd = out_fd;
  ctx.progress = progress;
  ctx.context = context;
  ctx.json_mode = json_mode;
  ctx.max_bytes = max_bytes;

  pthread_once(&dl_curl_once, dl_curl_global_init);

  curl = curl_easy_init();
  if(!curl) {
    set_err(err, errlen, "http download: init failed");
    return -1;
  }

  errbuf[0] = '\0'; /* never copied into err: may embed a host name */
  snprintf(agent, sizeof(agent), "PS5-Etcher/%s", ETCHER_VERSION);

  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
  curl_easy_setopt(curl, CURLOPT_USERAGENT, agent);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
  curl_easy_setopt(curl, CURLOPT_MAXREDIRS, (long)DL_MAX_REDIRECTS);
#if LIBCURL_VERSION_NUM >= 0x073d00 /* 7.61.0 */
  curl_easy_setopt(curl, CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x075500 /* 7.85.0: *_STR variants exist */
  curl_easy_setopt(curl, CURLOPT_REDIR_PROTOCOLS_STR, is_https ? "https" : "http,https");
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
  /* Lower bits are the minimum acceptable TLS version (1.2). */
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
  curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, DL_CONNECT_TIMEOUT_SEC);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, DL_LOW_SPEED_LIMIT);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, DL_LOW_SPEED_TIME);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, dl_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, dl_header_cb);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, dl_xfer_cb);
  curl_easy_setopt(curl, CURLOPT_XFERINFODATA, &ctx);
  /* Identity only: do not advertise compression, do not expect curl to
   * decode a body (host and native backends behave alike). */

  rc = curl_easy_perform(curl);
  curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
  curl_easy_cleanup(curl);

  if(ctx.canceled) {
    set_err(err, errlen, "http download: canceled");
    return 1;
  }
  if(ctx.ct_rejected ||
     (!ctx.json_mode && ctx.has_content_type &&
      content_type_rejected(ctx.content_type)) ||
     (ctx.json_mode && !ctx.has_content_type)) {
    /* JSON mode: a missing Content-Type (e.g. an empty body, where
     * the write callback never ran) is as unacceptable as a wrong
     * one; image mode keeps its missing-is-accepted behaviour. */
    set_err(err, errlen, "http download: unexpected content type");
    return -1;
  }
  if(ctx.status_rejected != 0) {
    set_err(err, errlen, "http download: http status %d",
            ctx.status_rejected);
    return -1;
  }
  if(rc != CURLE_OK) {
    if(ctx.write_failed) {
      set_err(err, errlen, "http download: write failed (%d)",
              ctx.write_failed);
    } else {
      /* Numeric code only; errbuf is deliberately not propagated. */
      set_err(err, errlen, "http download: transfer failed (%d)", (int)rc);
    }
    return -1;
  }
  if(http_code != 200) {
    set_err(err, errlen, "http download: http status %ld", http_code);
    return -1;
  }
  if(ctx.total_known && ctx.bytes != ctx.total) {
    set_err(err, errlen, "http download: incomplete body");
    return -1;
  }
  return 0;
}

int
download_http(const char *url, int out_fd, download_progress_fn progress,
              void *context, char *err, size_t errlen) {
  return curl_download_http_impl(url, out_fd, progress, context, err, errlen,
                                 0, 0);
}

int
download_http_json(const char *url, int out_fd, uint64_t max_bytes,
                   download_progress_fn progress, void *context, char *err,
                   size_t errlen) {
  return curl_download_http_impl(url, out_fd, progress, context, err, errlen,
                                 1, max_bytes);
}

#endif /* DL_BACKEND_CURL */
