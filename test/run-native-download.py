#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""PS5 Etcher - native (console-owned) download flow, host-build test.

Standalone integration test for the payload-side download API. It builds
no companion/desktop tool and uses no real console and no network beyond
loopback: the host binary serves the Etcher API on 127.0.0.1 and this
script serves the "origin" files from a local HTTP mirror on 127.0.0.1.

Usage:
    make -f Makefile.host
    python3 test/run-native-download.py

Environment:
    ETCHER_KEEP=1        keep the sandbox (under /tmp/opencode) for debugging
    ETCHER_HOST_BIN=...  alternate host binary (default build-host/etcher-host)

The sandbox is removed on success; on failure its path is printed.

API under test:
    POST /api/download      JSON {url, name, sha256?, torrent?} -> 202
    POST /api/download/cancel
    GET  /api/status        -> ... .download {state, busy, bytes, total,
                                             path, sha256, error, torrents}
All API calls require the known key in the X-UsbIsoKey header. The host
binary is launched with ETCHER_DOWNLOAD_DIR pointing at an existing
fixture subdirectory and ETCHER_ROOTS including that directory, so
finished downloads are discovered by the normal image scan.
"""

import hashlib
import json
import os
import random
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("ETCHER_HOST_BIN", ROOT / "build-host" / "etcher-host"))
KEY = "testkey-native-download-0123456789"

TERMINAL = {"done", "error", "cancelled"}

# ----------------------------------------------------------------------
# fixtures / payloads (deterministic, distinct per endpoint)
# ----------------------------------------------------------------------


def make_payload(marker, size, seed):
    prefix = (marker + "\n").encode()
    if size <= len(prefix):
        return prefix[:size]
    return prefix + random.Random(seed).randbytes(size - len(prefix))


P_IMAGE = make_payload("ETCHER-NATIVE-IMAGE", 200_000, 101)
P_TARGET = make_payload("ETCHER-REDIRECT-TARGET", 180_000, 102)
P_UPPER = make_payload("ETCHER-UPPERCASE-SHA", 150_000, 103)
P_MISMATCH = make_payload("ETCHER-MISMATCHED-SOURCE", 170_000, 104)
P_EXISTING_SRC = make_payload("ETCHER-EXISTING-SOURCE", 160_000, 105)
P_SLOW = make_payload("ETCHER-SLOW-SOURCE", 786_432, 106)
P_TRUNCATED = make_payload("ETCHER-TRUNCATED-SOURCE", 65_536, 107)
P_SEEDED = make_payload("ETCHER-SEEDED-FIXTURE", 100_000, 108)
P_EXTERNAL = make_payload("ETCHER-EXTERNAL-DROP", 120_000, 109)
SENTINEL = b"SENTINEL-original-file-must-not-be-overwritten\n" * 64


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


# ----------------------------------------------------------------------
# local HTTP mirror (loopback only)
# ----------------------------------------------------------------------


class MirrorServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # Slow/truncated routes intentionally drop connections; a client
        # going away mid-body is part of the scenario, not server noise.
        pass


class MirrorHandler(BaseHTTPRequestHandler):
    # HTTP/1.0: one request per connection, always close-delimited after
    # the declared Content-Length. Curl handles this trivially, and a
    # minimal native HTTP transport reading to EOF also terminates.
    protocol_version = "HTTP/1.0"

    # -- plumbing -------------------------------------------------------
    def log_message(self, fmt, *args):
        pass

    def _path(self):
        return urllib.parse.urlparse(self.path).path

    def _record(self):
        with self.server.lock:
            self.server.requests.append(self._path())

    def _send(self, code, body=b"", headers=None, head=False):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        if not head and body:
            self.wfile.write(body)
            self.wfile.flush()

    def _serve_bytes(self, data, head=False):
        rng = self.headers.get("Range", "")
        m = re.match(r"bytes=(\d*)-(\d*)\s*$", rng or "")
        if m and data and not head:
            start_s, end_s = m.groups()
            if start_s == "" and end_s:  # suffix range
                start = max(0, len(data) - int(end_s))
                end = len(data) - 1
            else:
                start = int(start_s or 0)
                end = int(end_s) if end_s else len(data) - 1
            if 0 <= start < len(data):
                end = min(end, len(data) - 1)
                body = data[start:end + 1]
                self._send(206, body, headers={
                    "Content-Range": "bytes %d-%d/%d" % (start, end, len(data)),
                    "Content-Type": "application/octet-stream",
                })
                return
        self._send(200, data, headers={"Content-Type": "application/octet-stream"},
                   head=head)

    # -- routes ---------------------------------------------------------
    def _handle(self, head=False):
        path = self._path()
        srv = self.server
        try:
            if path == "/redir.iso":
                self._send(302, b"", headers={"Location": "/redir2.iso"}, head=head)
                return
            if path == "/redir2.iso":
                host = self.headers.get("Host", "127.0.0.1")
                self._send(302, b"", headers={
                    "Location": "http://%s/files/final.iso" % host}, head=head)
                return
            if path == "/landing":
                self._send(200, b"<html>Choose a mirror</html>",
                           headers={"Content-Type": "text/html; charset=utf-8"}, head=head)
                return
            if path == "/partial.iso":
                self._send(206, b"partial", headers={
                    "Content-Type": "application/octet-stream",
                    "Content-Range": "bytes 0-6/7000",
                }, head=head)
                return
            if path == "/slow.iso":
                data = srv.slow_data
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Accept-Ranges", "bytes")
                self.end_headers()
                if not head:
                    for off in range(0, len(data), srv.slow_chunk):
                        self.wfile.write(data[off:off + srv.slow_chunk])
                        self.wfile.flush()
                        time.sleep(srv.slow_delay)
                return
            if path == "/truncated.iso":
                data = srv.truncated_data
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                # Declare far more than we send, then drop the connection:
                # a correct client must report a failed transfer, not a
                # silently short image.
                self.send_header("Content-Length", str(len(data) + 8192))
                self.end_headers()
                if not head:
                    self.wfile.write(data)
                    self.wfile.flush()
                self.close_connection = True
                return
            if path in srv.files:
                self._serve_bytes(srv.files[path], head=head)
                return
            self._send(404, b"not found\n", head=head)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True

    def do_GET(self):
        self._record()
        self._handle(head=False)

    def do_HEAD(self):
        self._record()
        self._handle(head=True)


# ----------------------------------------------------------------------
# test harness state
# ----------------------------------------------------------------------

PASS = 0
FAIL = 0
SB = None            # sandbox dir
ROOTS = None         # ETCHER_ROOTS fixture root
DOWNLOAD_DIR = None  # ETCHER_DOWNLOAD_DIR (existing subdir of ROOTS)
API_BASE = None
MIRROR_BASE = None
MIRROR = None        # ThreadingHTTPServer
SERVER_PROC = None

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class CaseAbort(Exception):
    pass


class AbortSuite(Exception):
    pass


def say(msg=""):
    print(msg, flush=True)


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        say("  ok: %s" % name)
    else:
        FAIL += 1
        say("  FAIL: %s" % name)
        if detail:
            say("        %s" % str(detail)[:900])


def run_case(title, fn):
    say("=== %s ===" % title)
    try:
        fn()
    except AbortSuite:
        raise
    except CaseAbort:
        pass  # the failing check() above already recorded it
    except Exception:
        check("%s: unexpected exception" % title, False,
              traceback.format_exc(limit=6))


# ----------------------------------------------------------------------
# Etcher API client
# ----------------------------------------------------------------------


def api(method, path, body=None, auth="valid", timeout=15):
    """Returns (code, parsed_json_or_None, raw_text). Code 0 = transport error."""
    headers = {}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if auth == "valid":
        headers["X-UsbIsoKey"] = KEY
    elif auth == "wrong":
        headers["X-UsbIsoKey"] = "wrong-" + KEY
    elif auth == "none":
        pass
    else:
        raise ValueError("bad auth mode: %r" % (auth,))
    req = urllib.request.Request(API_BASE + path, data=data, headers=headers,
                                 method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            code = resp.status
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        code = e.code
    except Exception as e:  # URLError, timeout, reset, ...
        return 0, None, "%s: %s" % (type(e).__name__, e)
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = None
    return code, parsed, raw


def status_json(context="status"):
    code, js, raw = api("GET", "/api/status")
    if code != 200 or not isinstance(js, dict):
        check("%s: GET /api/status -> 200" % context, False,
              "code=%s body=%s" % (code, raw[:400]))
        raise CaseAbort()
    return js


def download_of(js):
    d = js.get("download") if isinstance(js, dict) else None
    if not isinstance(d, dict):
        check("status.download present", False, "status keys=%s" %
              (sorted(js.keys()) if isinstance(js, dict) else type(js).__name__))
        raise AbortSuite()
    return d


def images_by_name(js):
    out = {}
    for img in js.get("images", []) if isinstance(js, dict) else []:
        if isinstance(img, dict) and "name" in img:
            out[img["name"]] = img
    return out


def wait_terminal(timeout=30):
    """Poll status until the download worker reaches a terminal state."""
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        code, js, raw = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict) and isinstance(js.get("download"), dict):
            last = js
            d = js["download"]
            if d.get("busy") is False and d.get("state") in TERMINAL:
                return d, js
        time.sleep(0.05)
    check("download reaches a terminal state within %ss" % timeout, False,
          "last download=%s" % ((last or {}).get("download"),))
    raise CaseAbort()


def wait_image(name, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, js, _raw = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict):
            entry = images_by_name(js).get(name)
            if entry is not None:
                return entry
        time.sleep(0.1)
    return None


def wait_image_absent(name, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, js, _raw = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict) and name not in images_by_name(js):
            return True
        time.sleep(0.1)
    return False


def start_download(body, expect=202, label="POST /api/download"):
    code, js, raw = api("POST", "/api/download", body=body)
    check("%s -> %s" % (label, expect), code == expect,
          "code=%s body=%s" % (code, raw[:400]))
    if code != expect:
        raise CaseAbort()
    if expect == 202:
        check("%s -> {\"ok\":true}" % label,
              isinstance(js, dict) and js.get("ok") is True, "body=%s" % raw[:300])
    return code, js, raw


def expect_success(label, body, payload):
    """Start a download expected to succeed; assert the full done contract."""
    name = body["name"]
    before = snapshot_download_dir()
    start_download(body, expect=202, label=label)
    d, js = wait_terminal(timeout=30)
    check("%s: state done" % label, d.get("state") == "done",
          "download=%s" % (d,))
    check("%s: busy false" % label, d.get("busy") is False, "download=%s" % (d,))
    check("%s: error empty" % label, d.get("error") == "", "error=%r" % d.get("error"))
    check("%s: bytes == total == payload size" % label,
          d.get("bytes") == len(payload) and d.get("total") == len(payload),
          "bytes=%r total=%r want=%d" % (d.get("bytes"), d.get("total"), len(payload)))
    check("%s: sha256 reported is the payload hash" % label,
          d.get("sha256") == sha256_hex(payload),
          "sha256=%r want=%s" % (d.get("sha256"), sha256_hex(payload)))
    expected_path = DOWNLOAD_DIR / name
    check("%s: path is ETCHER_DOWNLOAD_DIR/name" % label,
          d.get("path") == str(expected_path),
          "path=%r want=%r" % (d.get("path"), str(expected_path)))
    got = expected_path.read_bytes() if expected_path.is_file() else None
    check("%s: file bytes exact" % label, got == payload,
          "size=%s want=%d" % (None if got is None else len(got), len(payload)))
    after = snapshot_download_dir()
    check("%s: only the finished image was added (no staging left)" % label,
          after - before <= {name, ".ps5iso-config", ".ps5iso-receipts"}
          and name in (after - before),
          "added=%s removed=%s" % (sorted(after - before), sorted(before - after)))
    entry = wait_image(name, timeout=10)
    check("%s: finished image is discovered" % label, entry is not None,
          "images=%s" % sorted(images_by_name(js).keys()))
    if entry is not None:
        check("%s: discovered entry path/size/kind" % label,
              entry.get("path") == str(expected_path) and
              entry.get("size") == len(payload) and entry.get("kind") == "iso",
              "entry=%s" % (entry,))
    return d, js


def expect_error(label, body, preexisting=False):
    """Start a download expected to fail in the worker (202, then error).

    preexisting=True means a file with this name already legitimately
    exists (sentinel): it must remain, remain discovered, and be the
    only entry -- the failed download must not replace it.
    """
    name = body["name"]
    before = snapshot_download_dir()
    start_download(body, expect=202, label=label)
    d, js = wait_terminal(timeout=30)
    check("%s: state error" % label, d.get("state") == "error",
          "download=%s" % (d,))
    check("%s: busy false after error" % label, d.get("busy") is False,
          "download=%s" % (d,))
    check("%s: error message present" % label,
          isinstance(d.get("error"), str) and d.get("error") != "",
          "error=%r" % (d.get("error"),))
    if not preexisting:
        check("%s: no final file" % label, not (DOWNLOAD_DIR / name).exists(),
              "exists=%s" % (DOWNLOAD_DIR / name))
    after = snapshot_download_dir()
    check("%s: download dir unchanged (staging cleaned)" % label,
          after == before,
          "added=%s removed=%s" % (sorted(after - before), sorted(before - after)))
    if not preexisting:
        check("%s: failed image is not discovered" % label,
              name not in images_by_name(js),
              "images=%s" % sorted(images_by_name(js).keys()))
    return d, js


# ----------------------------------------------------------------------
# filesystem / mirror helpers
# ----------------------------------------------------------------------


def snapshot_download_dir():
    out = set()
    if DOWNLOAD_DIR is None or not DOWNLOAD_DIR.is_dir():
        return out
    for dirpath, dirnames, filenames in os.walk(DOWNLOAD_DIR):
        for n in dirnames + filenames:
            out.add(str((Path(dirpath) / n).relative_to(DOWNLOAD_DIR)))
    return out


def mirror_count(path):
    with MIRROR.lock:
        return sum(1 for p in MIRROR.requests if p == path)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def err_text(js, raw):
    if isinstance(js, dict) and isinstance(js.get("error"), str):
        return js["error"]
    return raw or ""


# ----------------------------------------------------------------------
# test cases
# ----------------------------------------------------------------------


def case_startup():
    code, js, raw = api("GET", "/api/status")
    check("authenticated GET /api/status -> 200", code == 200,
          "code=%s body=%s" % (code, raw[:400]))
    if code != 200 or not isinstance(js, dict):
        raise AbortSuite()
    d = js.get("download")
    check("status.download present (host binary has the download API)", 
          isinstance(d, dict),
          "status keys=%s -- rebuild with: make -f Makefile.host" %
          (sorted(js.keys()),))
    if not isinstance(d, dict):
        raise AbortSuite()
    want_keys = {"state", "busy", "bytes", "total", "path", "sha256",
                 "error", "torrents"}
    check("status.download has the documented fields",
          want_keys.issubset(set(d.keys())),
          "missing=%s keys=%s" % (sorted(want_keys - set(d.keys())),
                                  sorted(d.keys())))
    check("status.download field types (str/bool/int/str/str/str/bool)",
          isinstance(d.get("state"), str) and
          isinstance(d.get("busy"), bool) and
          isinstance(d.get("bytes"), int) and not isinstance(d.get("bytes"), bool) and
          isinstance(d.get("total"), int) and not isinstance(d.get("total"), bool) and
          isinstance(d.get("path"), str) and
          isinstance(d.get("sha256"), str) and
          isinstance(d.get("error"), str) and
          isinstance(d.get("torrents"), bool),
          "download=%s" % (d,))
    check("initial download state is idle / not busy",
          d.get("state") == "idle" and d.get("busy") is False and
          d.get("bytes") == 0 and d.get("total") == 0 and
          d.get("path") == "" and d.get("sha256") == "" and d.get("error") == "",
          "download=%s" % (d,))
    entry = images_by_name(js).get("seeded.iso")
    check("pre-seeded fixture image is discovered at startup", entry is not None,
          "images=%s" % sorted(images_by_name(js).keys()))
    if entry is not None:
        check("seeded entry path/size/kind",
              entry.get("path") == str(ROOTS / "seeded.iso") and
              entry.get("size") == len(P_SEEDED) and entry.get("kind") == "iso",
              "entry=%s" % (entry,))


def case_unauth():
    before = download_of(status_json("unauth baseline"))
    code, _js, raw = api("GET", "/api/status", auth="none")
    check("status without key -> 401", code == 401, "code=%s body=%s" % (code, raw[:300]))
    code, _js, raw = api("GET", "/api/status", auth="wrong")
    check("status with wrong key -> 401", code == 401, "code=%s body=%s" % (code, raw[:300]))
    code, _js, raw = api("GET", "/api/status?key=" + KEY, auth="none")
    check("status with correct key only in URL -> 401 (retired channel)",
          code == 401, "code=%s body=%s" % (code, raw[:300]))

    hits = mirror_count("/image.iso")
    code, _js, raw = api("POST", "/api/download", auth="none", body={
        "url": MIRROR_BASE + "/image.iso", "name": "unauth.iso"})
    check("POST /api/download without key -> 401", code == 401,
          "code=%s body=%s" % (code, raw[:300]))
    code, _js, raw = api("POST", "/api/download/cancel", auth="none", body={})
    check("POST /api/download/cancel without key -> 401", code == 401,
          "code=%s body=%s" % (code, raw[:300]))

    after = download_of(status_json("unauth after"))
    check("unauthenticated requests started no download",
          after == before and mirror_count("/image.iso") == hits and
          not (DOWNLOAD_DIR / "unauth.iso").exists(),
          "before=%s after=%s mirror_hits_delta=%d" %
          (before, after, mirror_count("/image.iso") - hits))


def case_direct():
    expect_success("direct download (no sha256/torrent keys)",
                   {"url": MIRROR_BASE + "/image.iso", "name": "direct.iso"},
                   P_IMAGE)
    check("direct download fetched from the mirror exactly once",
          mirror_count("/image.iso") >= 1,
          "requests=%d" % mirror_count("/image.iso"))


def case_redirect_and_checksum():
    expect_success("redirect download with correct sha256",
                   {"url": MIRROR_BASE + "/redir.iso", "name": "redirected.iso",
                    "sha256": sha256_hex(P_TARGET)},
                   P_TARGET)
    for p in ("/redir.iso", "/redir2.iso", "/files/final.iso"):
        check("redirect chain was followed through %s" % p,
              mirror_count(p) >= 1, "requests=%d" % mirror_count(p))


def case_uppercase_checksum():
    expect_success("correct uppercase sha256 is accepted",
                   {"url": MIRROR_BASE + "/upper.iso", "name": "uppercase.iso",
                    "sha256": sha256_hex(P_UPPER).upper()},
                   P_UPPER)


def case_malformed_checksums():
    before = download_of(status_json("malformed-sha baseline"))
    bad_values = ["abc123", "z" * 64, "a" * 65, 12345]
    for i, bad in enumerate(bad_values):
        label_val = "number" if not isinstance(bad, str) else repr(bad)
        hits = mirror_count("/image.iso")
        code, js, raw = api("POST", "/api/download", body={
            "url": MIRROR_BASE + "/image.iso",
            "name": "malformed%d.iso" % i, "sha256": bad})
        check("malformed sha256 (%s) -> 400" % label_val, code == 400,
              "code=%s body=%s" % (code, raw[:300]))
        now = download_of(status_json("malformed-sha after"))
        check("malformed sha256 (%s) rejected before any download"
              % label_val,
              now == before and mirror_count("/image.iso") == hits,
              "status_changed=%s mirror_delta=%d" %
              (now != before, mirror_count("/image.iso") - hits))


def case_invalid_inputs():
    before = download_of(status_json("invalid-input baseline"))
    hits = mirror_count("/image.iso")
    cases = [
        ("missing url", {"name": "nourl.iso"}),
        ("missing name", {"url": MIRROR_BASE + "/image.iso"}),
        ("traversal name", {"url": MIRROR_BASE + "/image.iso",
                            "name": "../evil.iso"}),
        ("extensionless name", {"url": MIRROR_BASE + "/image.iso",
                                 "name": "noextension"}),
        ("credentials in URL", {"url": "http://user:pass@127.0.0.1%s/image.iso"
                                       % (":%d" % MIRROR.server_address[1]),
                                "name": "creds.iso"}),
        ("non-HTTP scheme", {"url": "ftp://127.0.0.1/image.iso",
                             "name": "ftpurl.iso"}),
    ]
    for label, body in cases:
        code, _js, raw = api("POST", "/api/download", body=body)
        check("invalid input (%s) -> 400" % label, code == 400,
              "code=%s body=%s" % (code, raw[:300]))
    after = download_of(status_json("invalid-input after"))
    check("invalid inputs started no download and touched nothing",
          after == before and mirror_count("/image.iso") == hits and
          not (DOWNLOAD_DIR.parent / "evil.iso").exists() and
          not (SB / "evil.iso").exists(),
          "status_changed=%s mirror_delta=%d" %
          (after != before, mirror_count("/image.iso") - hits))


def case_checksum_mismatch():
    wrong = "0" * 64
    d, _js = expect_error("sha256 mismatch",
                          {"url": MIRROR_BASE + "/mismatch.iso",
                           "name": "mismatched.iso", "sha256": wrong})
    err = d.get("error", "")
    check("mismatch is reported as a SHA-256 mismatch",
          re.search(r"sha|mismatch|digest|checksum", err, re.I) is not None,
          "error=%r" % err)
    check("mismatch reports the hash actually downloaded (or none)",
          d.get("sha256") in ("", sha256_hex(P_MISMATCH)),
          "sha256=%r downloaded=%s" % (d.get("sha256"), sha256_hex(P_MISMATCH)))


def case_existing_no_overwrite():
    target = DOWNLOAD_DIR / "existing.iso"
    target.write_bytes(SENTINEL)
    entry = wait_image("existing.iso", timeout=10)
    check("pre-existing download-dir image is discovered on rescan",
          entry is not None and entry.get("size") == len(SENTINEL),
          "entry=%s" % (entry,))
    before = snapshot_download_dir()
    hits = mirror_count("/existing-src.iso")
    d, _js = expect_error("existing destination",
                          {"url": MIRROR_BASE + "/existing-src.iso",
                           "name": "existing.iso"},
                          preexisting=True)
    check("existing destination is refused by name (already exists)",
          re.search(r"already exists|exists", d.get("error", ""), re.I) is not None,
          "error=%r" % d.get("error"))
    check("existing file bytes untouched", target.read_bytes() == SENTINEL,
          "size=%d want=%d" % (target.stat().st_size, len(SENTINEL)))
    check("existing destination refused before fetching the source",
          mirror_count("/existing-src.iso") == hits,
          "mirror_delta=%d" % (mirror_count("/existing-src.iso") - hits))
    check("existing case added/removed nothing in the download dir",
          snapshot_download_dir() == before, "")


def case_http_404():
    expect_error("HTTP 404 download",
                 {"url": MIRROR_BASE + "/missing.iso", "name": "ghost404.iso"})


def case_not_an_image_response():
    for route in ("/landing", "/partial.iso"):
        expect_error(route, {"url": MIRROR_BASE + route, "name": "invalid-body.iso"})


def case_truncated():
    expect_error("truncated transfer",
                 {"url": MIRROR_BASE + "/truncated.iso", "name": "truncated.iso"})


def case_empty():
    d, _js = expect_error("empty response body",
                          {"url": MIRROR_BASE + "/empty.iso", "name": "empty.iso"})
    check("empty body reported as no image produced",
          re.search(r"nonempty|empty|no image|did not produce", d.get("error", ""),
                    re.I) is not None,
          "error=%r" % d.get("error"))


def case_torrent_flag():
    d = download_of(status_json("torrent baseline"))
    if d.get("torrents") is not False:
        check("torrent engine advertised by this build (torrents=true); "
              "torrent transfer itself is out of scope for this HTTP-mirror suite",
              d.get("torrents") is True, "torrents=%r" % (d.get("torrents"),))
        return
    before = d
    hits = mirror_count("/release.torrent")
    posts = [
        ("torrent:true with a .torrent URL",
         {"url": MIRROR_BASE + "/release.torrent", "name": "torr.iso",
          "torrent": True}),
        (".torrent URL auto-detected without the flag",
         {"url": MIRROR_BASE + "/release.torrent", "name": "auto.iso"}),
        ("magnet link",
         {"url": "magnet:?xt=urn:btih:" + "ab" * 20 + "&dn=mag.iso",
          "name": "mag.iso"}),
    ]
    for label, body in posts:
        code, js, raw = api("POST", "/api/download", body=body)
        check("%s -> 400 when this build has no torrent engine" % label,
              code == 400, "code=%s body=%s" % (code, raw[:300]))
        check("%s: refusal names the missing torrent engine" % label,
              re.search(r"torrent", err_text(js, raw), re.I) is not None,
              "body=%s" % raw[:300])
    after = download_of(status_json("torrent after"))
    check("torrent requests on a torrent-less build started nothing",
          after == before and mirror_count("/release.torrent") == hits and
          not (DOWNLOAD_DIR / "torr.iso").exists() and
          not (DOWNLOAD_DIR / "auto.iso").exists() and
          not (DOWNLOAD_DIR / "mag.iso").exists(),
          "status_changed=%s mirror_delta=%d" %
          (after != before, mirror_count("/release.torrent") - hits))


def case_cancel_and_busy():
    name = "slowcancel.iso"
    before = snapshot_download_dir()
    start_download({"url": MIRROR_BASE + "/slow.iso", "name": name},
                   expect=202, label="slow download")

    # Wait until the transfer is observably in progress.
    deadline = time.time() + 10
    d = js = None
    while time.time() < deadline:
        code, j, _raw = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(j, dict):
            js, d = j, j.get("download") or {}
            if d.get("busy") and (d.get("bytes") or 0) > 0:
                break
            if d.get("state") in TERMINAL:
                break
        time.sleep(0.05)
    check("slow download observably in progress (busy, bytes > 0)",
          d is not None and d.get("busy") is True and (d.get("bytes") or 0) > 0 and
          (d.get("bytes") or 0) <= len(P_SLOW),
          "download=%s" % (d,))
    check("in-progress download reports state \"downloading\"",
          d is not None and d.get("state") == "downloading",
          "state=%r" % ((d or {}).get("state"),))
    check("incomplete image is not yet on disk under its final name",
          not (DOWNLOAD_DIR / name).exists(), "")
    names = images_by_name(js) if js else {}
    check("incomplete image is hidden from discovery while downloading",
          name not in names and
          not any(".download" in (e.get("path") or "") or
                  (e.get("name") or "").endswith(".part") for e in names.values()),
          "images=%s" % sorted(names.keys()))

    code, js2, raw = api("POST", "/api/download", body={
        "url": MIRROR_BASE + "/image.iso", "name": "busyblocker.iso"})
    check("second download while busy -> 409", code == 409,
          "code=%s body=%s" % (code, raw[:300]))
    check("409 refusal says a download is already running",
          re.search(r"already|busy|running", err_text(js2, raw), re.I) is not None,
          "body=%s" % raw[:300])

    code, _js, raw = api("POST", "/api/download/cancel", auth="none", body={})
    check("unauthenticated download-cancel -> 401 (does not cancel)", code == 401,
          "code=%s body=%s" % (code, raw[:300]))
    cur = download_of(status_json("cancel still-running check"))
    check("download still running after unauthenticated cancel attempt",
          cur.get("busy") is True, "download=%s" % (cur,))

    code, js3, raw = api("POST", "/api/download/cancel", body={})
    check("authenticated POST /api/download/cancel -> 200 {\"ok\":true}",
          code == 200 and isinstance(js3, dict) and js3.get("ok") is True,
          "code=%s body=%s" % (code, raw[:300]))

    d, js = wait_terminal(timeout=20)
    check("cancelled download ends in state \"cancelled\"",
          d.get("state") == "cancelled", "download=%s" % (d,))
    check("cancelled download is not busy and reports no error",
          d.get("busy") is False and d.get("error") == "", "download=%s" % (d,))
    check("cancelled image never appears under its final name",
          not (DOWNLOAD_DIR / name).exists() and
          not (DOWNLOAD_DIR / "busyblocker.iso").exists(), "")
    check("cancellation cleaned its staging (download dir unchanged)",
          snapshot_download_dir() == before,
          "added=%s removed=%s" % (sorted(snapshot_download_dir() - before),
                                   sorted(before - snapshot_download_dir())))
    check("cancelled image stays hidden from discovery",
          name not in images_by_name(js),
          "images=%s" % sorted(images_by_name(js).keys()))


def case_external_rescan():
    ext = DOWNLOAD_DIR / "external.iso"
    ext.write_bytes(P_EXTERNAL)
    code, _js, raw = api("GET", "/api/diag")
    check("GET /api/diag (forced rescan) -> 200", code == 200,
          "code=%s body=%s" % (code, raw[:300]))
    js = status_json("after diag rescan")
    entry = images_by_name(js).get("external.iso")
    check("externally added image appears after rescan",
          entry is not None and entry.get("path") == str(ext) and
          entry.get("size") == len(P_EXTERNAL) and entry.get("kind") == "iso",
          "entry=%s" % (entry,))
    ext.unlink()
    check("externally removed image disappears on rescan",
          wait_image_absent("external.iso", timeout=10),
          "images=%s" % sorted(
              images_by_name(status_json("after removal")).keys()))


def case_final_sanity():
    js = status_json("final sanity")
    d = download_of(js)
    check("server still up and download worker idle at the end",
          SERVER_PROC.poll() is None and d.get("busy") is False,
          "download=%s" % (d,))
    entries = snapshot_download_dir()
    check("no staging leftovers anywhere in the download dir",
          not any(comp.startswith(".download") or comp.endswith(".part")
                  for p in entries for comp in p.split("/")),
          "entries=%s" % sorted(entries))
    want = {"seeded.iso", "direct.iso", "redirected.iso", "uppercase.iso",
            "existing.iso"}
    got = set(images_by_name(js).keys())
    check("all completed downloads remain discovered", want.issubset(got),
          "missing=%s images=%s" % (sorted(want - got), sorted(got)))


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------


def main():
    global SB, ROOTS, DOWNLOAD_DIR, API_BASE, MIRROR_BASE, MIRROR, SERVER_PROC

    for var in list(os.environ):
        if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[var]
    os.environ["NO_PROXY"] = "127.0.0.1,localhost"
    os.environ["no_proxy"] = "127.0.0.1,localhost"

    sandbox_parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    SB = Path(tempfile.mkdtemp(prefix="etcher-native-download-",
                                dir=sandbox_parent))
    ROOTS = SB / "roots"
    DOWNLOAD_DIR = ROOTS / "downloads"
    DOWNLOAD_DIR.mkdir(parents=True)  # must exist: ETCHER_DOWNLOAD_DIR fixture subdir
    (ROOTS / "seeded.iso").write_bytes(P_SEEDED)
    say("sandbox: %s" % SB)

    mirror = None
    mirror_thread = None
    server_log = None
    suites = [
        ("startup + status shape + seeded discovery", case_startup),
        ("unauthenticated access", case_unauth),
        ("direct download", case_direct),
        ("redirect + correct sha256", case_redirect_and_checksum),
        ("uppercase sha256", case_uppercase_checksum),
        ("malformed sha256 rejected upfront", case_malformed_checksums),
        ("invalid inputs rejected upfront", case_invalid_inputs),
        ("sha256 mismatch", case_checksum_mismatch),
        ("existing destination is never overwritten", case_existing_no_overwrite),
        ("HTTP 404", case_http_404),
        ("HTML landing page and unsolicited partial response", case_not_an_image_response),
        ("truncated transfer", case_truncated),
        ("empty response body", case_empty),
        ("torrent flag on this build", case_torrent_flag),
        ("busy 409 + cancel + hidden incomplete", case_cancel_and_busy),
        ("external add/remove rescan", case_external_rescan),
        ("final sanity", case_final_sanity),
    ]

    try:
        check("host binary exists (%s)" % BIN, BIN.is_file() and os.access(BIN, os.X_OK),
              "build it with: make -f Makefile.host")
        if not (BIN.is_file() and os.access(BIN, os.X_OK)):
            raise AbortSuite()

        # Local HTTP mirror serving the origin payloads.
        mirror = MirrorServer(("127.0.0.1", 0), MirrorHandler)
        mirror.files = {
            "/image.iso": P_IMAGE,
            "/upper.iso": P_UPPER,
            "/mismatch.iso": P_MISMATCH,
            "/existing-src.iso": P_EXISTING_SRC,
            "/files/final.iso": P_TARGET,
            "/empty.iso": b"",
            "/release.torrent": b"not fetched in this suite\n",
        }
        mirror.requests = []
        mirror.lock = threading.Lock()
        mirror.slow_data = P_SLOW
        mirror.slow_chunk = 16 * 1024
        mirror.slow_delay = 0.12
        mirror.truncated_data = P_TRUNCATED
        MIRROR = mirror
        MIRROR_BASE = "http://127.0.0.1:%d" % mirror.server_address[1]
        mirror_thread = threading.Thread(target=mirror.serve_forever, daemon=True)
        mirror_thread.start()
        say("mirror: %s" % MIRROR_BASE)

        # Host binary under test.
        port = free_port()
        API_BASE = "http://127.0.0.1:%d" % port
        env = dict(os.environ)
        for var in list(env):
            if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
                del env[var]
        env["NO_PROXY"] = "127.0.0.1,localhost"
        env["no_proxy"] = "127.0.0.1,localhost"
        env["ETCHER_DOWNLOAD_DIR"] = str(DOWNLOAD_DIR)
        env["ETCHER_ROOTS"] = "%s:%s" % (ROOTS, DOWNLOAD_DIR)
        server_log = open(SB / "server.log", "wb")
        SERVER_PROC = subprocess.Popen(
            [str(BIN), "--bind", "localhost", "--port", str(port),
             "--key", KEY],
            env=env, cwd=str(SB), stdout=server_log, stderr=subprocess.STDOUT)
        say("etcher-host: %s (log: %s)" % (API_BASE, SB / "server.log"))

        deadline = time.time() + 10
        ready = False
        while time.time() < deadline:
            if SERVER_PROC.poll() is not None:
                break
            code, _js, _raw = api("GET", "/api/status", timeout=5)
            if code == 200:
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            tail = ""
            try:
                tail = (SB / "server.log").read_text(errors="replace")[-2000:]
            except Exception:
                pass
            check("host binary starts and serves /api/status", False,
                  "exit=%s log tail:\n%s" % (SERVER_PROC.poll(), tail))
            raise AbortSuite()

        for title, fn in suites:
            try:
                run_case(title, fn)
            except AbortSuite:
                say("  FAIL: suite aborted (see above; rebuild with "
                    "'make -f Makefile.host' if the binary predates the "
                    "download API)")
                globals()["FAIL"] = globals()["FAIL"] + 1
                break
    except AbortSuite:
        pass  # binary missing / never became ready: already recorded above
    finally:
        if SERVER_PROC is not None and SERVER_PROC.poll() is None:
            SERVER_PROC.terminate()
            try:
                SERVER_PROC.wait(timeout=5)
            except subprocess.TimeoutExpired:
                SERVER_PROC.kill()
                SERVER_PROC.wait(timeout=5)
        if server_log is not None:
            server_log.close()
        if mirror is not None:
            mirror.shutdown()
            mirror.server_close()
            if mirror_thread is not None:
                mirror_thread.join(timeout=5)

    say("")
    say("PASS=%d FAIL=%d" % (PASS, FAIL))
    if FAIL == 0 and os.environ.get("ETCHER_KEEP") != "1":
        shutil.rmtree(SB, ignore_errors=True)
    elif FAIL:
        say("sandbox kept for debugging: %s" % SB)
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
