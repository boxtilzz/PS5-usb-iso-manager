/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "download_transport.h"

/* Bounded concurrent HTTP byte-range download for images whose total
 * size and SHA-256 are both already trusted (pinned) by the caller.
 *
 * This module only fills the caller-owned staged file; it never
 * publishes anything.  The caller (download.c) still fsyncs, re-checks
 * the exact size and hashes the whole staged file against the pinned
 * SHA-256 before linking it into place ("hash-before-publish"), so a
 * server that somehow served inconsistent bytes cannot get a wrong
 * image published through this path.
 *
 * Return contract (mirrors download_transport.h, plus one code):
 *   0                              success: exactly expected_size bytes
 *                                  were written at their file offsets
 *                                  (via pwrite; the fd offset is not
 *                                  moved) and the staged file is complete
 *   1                              cancelled via progress()
 *  -1                              error: staged bytes must be discarded
 *   DOWNLOAD_RANGE_FALLBACK        parallel download is not eligible or
 *                                  not safely available for this URL on
 *                                  this backend, and NOTHING was written
 *                                  to out_fd.  The caller must immediately
 *                                  use the existing sequential streaming
 *                                  download (download_http()); that path
 *                                  then produces the authoritative result
 *                                  or error exactly as before.
 *
 * Eligibility is decided by a throwaway 1-byte range probe before any
 * byte is written: the server must answer 206 with an exact
 * Content-Range for bytes 0-0 of expected_size and a stable *strong*
 * ETag.  Every data chunk is then requested with Range + If-Range
 * carrying that ETag and must answer 206 with the exact requested
 * Content-Range, the same ETag, a matching Content-Length when present
 * and exactly the requested number of bytes; anything else is an error
 * (never a silent mix of versions).  Redirects are followed by libcurl
 * under the same protocol policy as the sequential transport (an
 * https URL may only redirect to https; http may redirect to http or
 * https), and Range/If-Range are re-sent on every hop by libcurl.
 *
 * Workers write disjoint ranges with pwrite() to the shared staged fd,
 * claim chunks from a shared counter and are stopped through the
 * caller's progress callback (which owns cancellation state).  Error
 * text contains no URL, host or header values.
 *
 * Backend availability: a safe verified range transfer needs a
 * transport that can set Range/If-Range per request and run several
 * transfers concurrently.  That is the libcurl transport
 * (DOWNLOAD_HTTP_HAVE_LIBCURL: the host build, and a PS5 build using
 * the optional cross-built libcurl backend).  The native PS5
 * libSceHttp transport cannot currently do this safely: it is
 * serialised on an internal mutex, brings the network/SSL/HTTP stack
 * up and down per transfer, and has no hardware-verified way here to
 * add Range/If-Range request headers concurrently; the stub host
 * backend has no transport at all.  On those backends this function
 * returns DOWNLOAD_RANGE_FALLBACK immediately and the working
 * sequential path is used unchanged -- no fake concurrency is
 * invented. */
#define DOWNLOAD_RANGE_FALLBACK 2

#ifndef DOWNLOAD_RANGE_MAX_WORKERS
#define DOWNLOAD_RANGE_MAX_WORKERS 4
#endif
#ifndef DOWNLOAD_RANGE_CHUNK_BYTES
#define DOWNLOAD_RANGE_CHUNK_BYTES (4ull * 1024 * 1024)
#endif
#ifndef DOWNLOAD_RANGE_MIN_BYTES
#define DOWNLOAD_RANGE_MIN_BYTES (8ull * 1024 * 1024)
#endif

/* expected_size must be the caller's trusted total (the Content-Range
 * total of every response must equal it exactly) and expected_sha256
 * a 64-hex trusted digest (format-checked here; the digest comparison
 * itself remains the caller's hash-before-publish step).  When either
 * is missing/untrusted -- e.g. an ordinary custom link, which has no
 * pinned size -- the result is DOWNLOAD_RANGE_FALLBACK. */
int download_range_http(const char *url, int out_fd, uint64_t expected_size,
                        const char *expected_sha256,
                        download_progress_fn progress, void *context,
                        char *err, size_t errlen);
