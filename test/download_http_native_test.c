/* SPDX-License-Identifier: GPL-3.0-or-later */
/* PS5 Etcher - native (libSceHttp/libSceSsl) download transport, host test.
 *
 * Run via test/run-download-http-native.sh.  The real
 * src/download_http.c is compiled with __SCE__ defined (selecting
 * DL_BACKEND_NATIVE) against the scripted Sce stubs below, so the
 * exact native code path -- settings application, manual redirects,
 * status/TLS/DNS error reporting -- runs on the host with no console
 * and no network.  Scenarios cover the field failure (a GitHub
 * release 302 whose header block exceeds the firmware default
 * response-header ceiling), DNS failure, TLS certificate failures,
 * rejected HTTP statuses, and a GitHub-shaped redirect happy path.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* --- scripted Sce stub state (used by the stubs below) --- */

typedef struct {
  int         status;
  const char *headers;
  const char *body;
  int         send_rc; /* sceHttpSendRequest return code */
} stub_hop_t;

static stub_hop_t stub_hops[4];
static int        stub_active_hop;
static int        stub_conn_calls;
static size_t     stub_read_pos;
static int        stub_ssl_err;
static unsigned int stub_ssl_detail;
static int        stub_minssl_rc;
static int        stub_minssl_calls;
static int        stub_header_max_calls;
static size_t     stub_header_max_last;

static void
stub_reset(void) {
  memset(stub_hops, 0, sizeof(stub_hops));
  stub_active_hop = 0;
  stub_conn_calls = 0;
  stub_read_pos = 0;
  stub_ssl_err = 0;
  stub_ssl_detail = 0;
  stub_minssl_rc = 0;
  stub_minssl_calls = 0;
  stub_header_max_calls = 0;
  stub_header_max_last = 0;
}

#define __SCE__ 1
#include "../src/download_http.c"
#undef __SCE__

/* --- Sce stubs (signatures as declared in download_http.c) --- */

int sceNetInit(void) { return 0; }
int sceNetPoolCreate(const char *name, int size, int flags) {
  (void)name; (void)size; (void)flags;
  return 1;
}
int sceNetPoolDestroy(int memid) { (void)memid; return 0; }
int sceSslInit(size_t poolSize) { (void)poolSize; return 2; }
int sceSslTerm(int sslCtxId) { (void)sslCtxId; return 0; }
int sceHttpInit(int netMemId, int sslCtxId, size_t poolSize) {
  (void)netMemId; (void)sslCtxId; (void)poolSize;
  return 3;
}
int sceHttpTerm(int httpCtxId) { (void)httpCtxId; return 0; }
int sceHttpCreateTemplate(int httpCtxId, const char *userAgent, int httpVer,
                          int isAutoProxyConf) {
  (void)httpCtxId; (void)userAgent; (void)httpVer; (void)isAutoProxyConf;
  return 10;
}
int sceHttpDeleteTemplate(int tmplId) { (void)tmplId; return 0; }
int sceHttpCreateConnectionWithURL(int tmplId, const char *url,
                                   int isEnableKeepalive) {
  (void)tmplId; (void)url; (void)isEnableKeepalive;
  stub_active_hop = stub_conn_calls++;
  if(stub_active_hop > 3) {
    stub_active_hop = 3;
  }
  stub_read_pos = 0;
  return 100 + stub_active_hop;
}
int sceHttpDeleteConnection(int connId) { (void)connId; return 0; }
int sceHttpCreateRequestWithURL(int connId, int method, const char *url,
                                uint64_t contentLength) {
  (void)connId; (void)method; (void)url; (void)contentLength;
  return 200 + stub_active_hop;
}
int sceHttpDeleteRequest(int reqId) { (void)reqId; return 0; }
int sceHttpSendRequest(int reqId, const void *postData, size_t size) {
  (void)reqId; (void)postData; (void)size;
  return stub_hops[stub_active_hop].send_rc;
}
int sceHttpReadData(int reqId, void *data, size_t size) {
  const char *body = stub_hops[stub_active_hop].body;
  size_t      len, n;

  (void)reqId;
  if(!body) {
    return 0;
  }
  len = strlen(body);
  if(stub_read_pos >= len) {
    return 0;
  }
  n = len - stub_read_pos < size ? len - stub_read_pos : size;
  memcpy(data, body + stub_read_pos, n);
  stub_read_pos += n;
  return (int)n;
}
int sceHttpGetStatusCode(int reqId, int *statusCode) {
  (void)reqId;
  *statusCode = stub_hops[stub_active_hop].status;
  return 0;
}
int sceHttpGetResponseContentLength(int reqId, int *result,
                                    uint64_t *contentLength) {
  const char *body = stub_hops[stub_active_hop].body;

  (void)reqId;
  *result = 0; /* content length exists */
  *contentLength = body ? strlen(body) : 0;
  return 0;
}
int sceHttpGetAllResponseHeaders(int reqId, char **header, size_t *headerSize) {
  const char *h = stub_hops[stub_active_hop].headers;

  (void)reqId;
  *header = (char *)h;
  *headerSize = h ? strlen(h) : 0;
  return 0;
}
int sceHttpSetResponseHeaderMaxSize(int id, size_t size) {
  (void)id;
  stub_header_max_calls++;
  stub_header_max_last = size;
  return 0;
}
int sceHttpSetAutoRedirect(int id, int isEnable) {
  (void)id; (void)isEnable;
  return 0;
}
int sceHttpSetInflateGZIPEnabled(int id, int isEnable) {
  (void)id; (void)isEnable;
  return 0;
}
int sceHttpSetConnectTimeOut(int id, unsigned int usec) {
  (void)id; (void)usec;
  return 0;
}
int sceHttpSetSendTimeOut(int id, unsigned int usec) {
  (void)id; (void)usec;
  return 0;
}
int sceHttpSetRecvTimeOut(int id, unsigned int usec) {
  (void)id; (void)usec;
  return 0;
}
int sceHttpSetResolveTimeOut(int id, unsigned int usec) {
  (void)id; (void)usec;
  return 0;
}
int sceHttpSetResolveRetry(int id, int retry) {
  (void)id; (void)retry;
  return 0;
}
int sceHttpsEnableOption(int id, unsigned int sslFlags) {
  (void)id; (void)sslFlags;
  return 0;
}
int sceHttpsSetMinSslVersion(int id, int version) {
  (void)id; (void)version;
  stub_minssl_calls++;
  return stub_minssl_rc;
}
int sceHttpsGetSslError(int id, int *errNum, unsigned int *detail) {
  (void)id;
  *errNum = stub_ssl_err;
  *detail = stub_ssl_detail;
  return 0;
}

/* --- test scaffolding --- */

static void
fail(const char *what) {
  fprintf(stderr, "FAIL: %s\n", what);
  exit(1);
}

static void
expect(int cond, const char *what) {
  if(!cond) {
    fail(what);
  }
  printf("ok: %s\n", what);
}

static uint64_t prog_bytes, prog_total;

static int
record_progress(void *ctx, uint64_t bytes, uint64_t total) {
  (void)ctx;
  prog_bytes = bytes;
  prog_total = total;
  return 0;
}

/* Run one scripted download into a tmpfile; returns the transport
 * result and fills err / the received bytes (when non-NULL). */
static int
run_download(const char *url, char *err, size_t errlen, char *got, size_t gotcap) {
  FILE *f = tmpfile();
  int   fd, rc;

  if(!f) {
    fail("tmpfile");
  }
  fd = fileno(f);
  prog_bytes = prog_total = 0;
  err[0] = '\0';
  rc = download_http(url, fd, record_progress, NULL, err, errlen);
  if(got && gotcap) {
    ssize_t n;
    if(lseek(fd, 0, SEEK_SET) < 0) {
      fail("lseek tmpfile");
    }
    n = read(fd, got, gotcap - 1);
    got[n > 0 ? (size_t)n : 0] = '\0';
  }
  fclose(f);
  return rc;
}

int
main(void) {
  char err[256];
  char got[128];
  int  rc;

  /* Response headers too large: the GitHub 302 failure.  The header
   * ceiling must have been raised (template + request) and the error
   * must name the cause with the code in hex, not a bare decimal. */
  stub_reset();
  stub_hops[0].status = 200;
  stub_hops[0].headers = "";
  stub_hops[0].body = "";
  stub_hops[0].send_rc = (int)0x80431073u;
  rc = run_download("https://github.com/example/releases/download/v1/x.iso",
                    err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "response headers too large") != NULL &&
             strstr(err, "0x80431073") != NULL,
         "oversized response headers decode to an actionable message");
  expect(stub_header_max_calls >= 1 && stub_header_max_last >= 8192,
         "response header ceiling is raised above the firmware default");

  /* DNS failure decodes to a DNS/network hint. */
  stub_reset();
  stub_hops[0].send_rc = (int)0x80436002u;
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "DNS lookup failed") != NULL &&
             strstr(err, "0x80436002") != NULL,
         "DNS failure decodes to a DNS/network hint");

  /* TLS: unknown CA (bit 0x20) and certificate verification failure. */
  stub_reset();
  stub_hops[0].send_rc = (int)0x80435060u;
  stub_ssl_err = 0x20;
  stub_ssl_detail = 7;
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "certificate verification failed") != NULL &&
             strstr(err, "unknown CA") != NULL &&
             strstr(err, "0x80435060") != NULL,
         "TLS unknown-CA failure is named with its code");

  /* TLS: expired + name mismatch bits are both reported. */
  stub_reset();
  stub_hops[0].send_rc = (int)0x80431075u;
  stub_ssl_err = 0x08 | 0x04;
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "expired") != NULL &&
             strstr(err, "does not match") != NULL,
         "TLS expired/mismatched certificate bits are decoded");

  /* HTTP statuses keep the numeric code and add the actionable hint. */
  stub_reset();
  stub_hops[0].status = 404;
  stub_hops[0].headers = "";
  stub_hops[0].body = "";
  rc = run_download("https://example.com/gone.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "http status 404") != NULL &&
             strstr(err, "not found") != NULL,
         "HTTP 404 keeps its code and explains itself");

  stub_reset();
  stub_hops[0].status = 407;
  stub_hops[0].headers = "";
  stub_hops[0].body = "";
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "http status 407") != NULL &&
             strstr(err, "proxy authentication") != NULL,
         "HTTP 407 names the proxy-authentication check");

  stub_reset();
  stub_hops[0].status = 401;
  stub_hops[0].headers = "";
  stub_hops[0].body = "";
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "http status 401") != NULL &&
             strstr(err, "authentication") != NULL,
         "HTTP 401 names the credential limitation");

  /* GitHub-shaped happy path: 302 (absolute, signed-query target) ->
   * 200 body.  The unverified TLS-version setter failing must not
   * abort a verified download (certificate flags remain separate). */
  stub_reset();
  stub_minssl_rc = -1;
  stub_hops[0].status = 302;
  stub_hops[0].headers =
      "HTTP/1.1 302 Found\r\n"
      "Location: https://release-assets.example.com/final.iso?sig=a%3Db%26c\r\n"
      "Content-Length: 0\r\n\r\n";
  stub_hops[0].body = "";
  stub_hops[1].status = 200;
  stub_hops[1].headers =
      "HTTP/1.1 200 OK\r\n"
      "Content-Type: application/octet-stream\r\n\r\n";
  stub_hops[1].body = "HELLO-IMAGE-BYTES";
  rc = run_download("https://github.com/example/releases/download/v1/x.iso",
                    err, sizeof(err), got, sizeof(got));
  expect(rc == 0, "redirect happy path succeeds despite TLS-floor setter failure");
  expect(!strcmp(got, "HELLO-IMAGE-BYTES") && prog_total == 17 &&
             prog_bytes == 17,
         "redirected body and progress total are exact");
  expect(stub_minssl_calls >= 1, "TLS version floor was attempted (best-effort)");
  expect(stub_header_max_calls >= 2,
         "header ceiling applied at template and request levels");

  /* https -> http downgrade redirect is refused by name. */
  stub_reset();
  stub_hops[0].status = 302;
  stub_hops[0].headers =
      "HTTP/1.1 302 Found\r\n"
      "Location: http://example.com/downgrade.iso\r\n"
      "Content-Length: 0\r\n\r\n";
  stub_hops[0].body = "";
  rc = run_download("https://example.com/x.iso", err, sizeof(err), NULL, 0);
  expect(rc == -1 && strstr(err, "refused redirect") != NULL &&
             strstr(err, "downgrade") != NULL,
         "https downgrade redirect is refused by name");

  printf("download http native test: all passed\n");
  return 0;
}
