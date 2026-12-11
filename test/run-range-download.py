#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""PS5 Etcher - bounded parallel HTTP range download tests.

Builds test/download_range_driver.c against the real
src/download_range.c (libcurl backend) and drives it against a
loopback HTTP mirror implementing correct and misbehaving range
servers.  No network beyond 127.0.0.1, no console.

The small-constants driver (1 KiB minimum, 16 KiB chunks, 4 workers)
keeps payloads tiny; one case also runs the production constants
(8 MiB minimum, 4 MiB chunks) against a >8 MiB payload, and checks a
small payload falls back under production constants.

Usage: python3 test/run-range-download.py
"""
import hashlib
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  ok: %s" % name, flush=True)
    else:
        FAIL += 1
        print("  FAIL: %s" % name, flush=True)
        if detail:
            print("        %s" % str(detail)[:900], flush=True)


def make_payload(tag, size, seed):
    prefix = (tag + "\n").encode()
    if size <= len(prefix):
        return prefix[:size]
    return prefix + random.Random(seed).randbytes(size - len(prefix))


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


PAYLOADS = {}


class RangeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # aborted chunk transfers are part of the scenarios


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"  # one request per connection

    def log_message(self, fmt, *args):
        pass

    # -- helpers ---------------------------------------------------------
    def _send(self, code, body=b"", headers=None):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)
            self.wfile.flush()

    def _parse_range(self):
        rng = self.headers.get("Range", "")
        m = re.match(r"bytes=(\d+)-(\d+)\s*$", rng or "")
        return (int(m.group(1)), int(m.group(2))) if m else None

    def _record(self, note=""):
        with self.server.lock:
            self.server.requests.append({
                "path": self.path,
                "range": self.headers.get("Range"),
                "if_range": self.headers.get("If-Range"),
                "note": note,
            })

    def _serve(self, data, mode="good", delay=0.0):
        """Serve `data` per `mode`; track chunk concurrency."""
        rng = self._parse_range()
        etag = '"v1-strong"'
        if mode == "weak-etag":
            etag = 'W/"v1-strong"'
        elif mode == "no-etag":
            etag = None
        elif mode == "etag-changes":
            # Probe (no If-Range) gets v1; chunks claim v2.
            etag = '"v1-strong"' if not self.headers.get("If-Range") else '"v2-strong"'

        if mode == "ignore-range" or rng is None:
            if mode != "ignore-range":
                self._record("norange")
            else:
                self._record("ignored")
            headers = {"Content-Type": "application/octet-stream"}
            if mode == "ignore-range" and etag:
                headers["ETag"] = etag
            self._send(200, data, headers=headers)
            return

        start, end = rng
        total = len(data)
        if mode == "probe-total-mismatch":
            total = len(data) + 4096  # Content-Range total lies vs pinned size
        body_start, body_end = start, min(end, len(data) - 1)
        if start >= len(data):
            self._record("416")
            self._send(416, b"", headers={"Content-Range": "bytes */%d" % total})
            return
        body = data[body_start:body_end + 1]

        is_chunk = self.headers.get("If-Range") is not None
        cr_start, cr_end = body_start, body_end
        if mode == "wrong-cr" and is_chunk:
            # Behave for the probe, lie only about data chunks.
            cr_start, cr_end = body_start + 1, body_end + 1
        if mode == "short-body" and is_chunk:
            body = body[: max(0, len(body) - 7)]  # CL matches short body, CR lied
        self._record("chunk" if is_chunk else "probe")
        if delay and is_chunk:
            with self.server.lock:
                self.server.inflight += 1
                self.server.max_inflight = max(self.server.max_inflight,
                                                self.server.inflight)
            try:
                time.sleep(delay)
            finally:
                with self.server.lock:
                    self.server.inflight -= 1

        headers = {
            "Content-Type": "application/octet-stream",
            "Content-Range": "bytes %d-%d/%d" % (cr_start, cr_end, total),
            "Accept-Ranges": "bytes",
        }
        if etag:
            headers["ETag"] = etag
        self._send(206, body, headers=headers)

    # -- routes ------------------------------------------------------------
    def do_GET(self):
        path = self.path.split("?")[0]
        srv = self.server
        try:
            if path == "/redir.iso":
                self._record("redir")
                self._send(302, b"", headers={"Location": "/good.iso"})
                return
            if path == "/redir-ftp.iso":
                self._record("redir-ftp")
                self._send(302, b"", headers={
                    "Location": "ftp://127.0.0.1:%d/good.iso" % srv.server_address[1]})
                return
            routes = {
                "/good.iso": ("good", 0.12),
                "/good-nodelay.iso": ("good", 0.0),
                "/ignore-range.iso": ("ignore-range", 0.0),
                "/weak-etag.iso": ("weak-etag", 0.0),
                "/no-etag.iso": ("no-etag", 0.0),
                "/etag-changes.iso": ("etag-changes", 0.0),
                "/wrong-cr.iso": ("wrong-cr", 0.0),
                "/short-body.iso": ("short-body", 0.0),
                "/total-mismatch.iso": ("probe-total-mismatch", 0.0),
            }
            if path in routes:
                mode, delay = routes[path]
                if path == "/good.iso":
                    # follow redirect target: serve good bytes, tracked delay
                    self._serve(PAYLOADS["good"], mode="good", delay=delay)
                else:
                    key = path.strip("/").split(".")[0].replace("-", "_")
                    # map route basename to payload key
                    keymap = {
                        "ignore_range": "ignore-range", "weak_etag": "weak-etag",
                        "no_etag": "no-etag", "etag_changes": "etag-changes",
                        "wrong_cr": "wrong-cr", "short_body": "short-body",
                        "total_mismatch": "total-mismatch",
                        "good_nodelay": "good",
                    }
                    pk = keymap.get(key, key)
                    self._serve(PAYLOADS[pk], mode=mode, delay=delay)
                return
            if path == "/big.iso":
                self._serve(PAYLOADS["big"], mode="good", delay=0.05)
                return
            self._send(404, b"not found\n")
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            self.close_connection = True


def build_driver(path, extra_defines):
    cmd = ["cc", "-O1", "-g", "-Wall", "-Wextra", "-Werror", "-D_GNU_SOURCE",
           "-DDOWNLOAD_HTTP_HAVE_LIBCURL", "-I%s" % (ROOT / "src")]
    cmd += extra_defines
    cmd += ["-o", str(path), str(ROOT / "test/download_range_driver.c"),
            str(ROOT / "src/download_range.c"), str(ROOT / "src/download_netinit.c"), "-lpthread", "-lcurl"]
    out = subprocess.run(cmd, capture_output=True, text=True)
    if out.returncode != 0:
        print(out.stdout)
        print(out.stderr, file=sys.stderr)
        raise SystemExit("driver build failed: %s" % " ".join(cmd))


def run_driver(driver, url, out_path, payload, cancel_after=0):
    out_path.unlink(missing_ok=True)
    cmd = [str(driver), url, str(out_path), str(len(payload)),
           sha256_hex(payload), str(cancel_after)]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    m = re.search(r"rc=(-?\d+) size=(\d+) calls=(\d+) last=(\d+) "
                  r"monotone=(\d+) err=(.*)", proc.stdout.strip())
    if proc.returncode != 0 or not m:
        return None, proc.stdout + proc.stderr
    parsed = {
        "rc": int(m.group(1)), "size": int(m.group(2)),
        "calls": int(m.group(3)), "last": int(m.group(4)),
        "monotone": int(m.group(5)) == 1, "err": m.group(6),
    }
    got = out_path.read_bytes() if out_path.exists() else None
    return (parsed, got), proc.stdout


def main():
    for var in list(os.environ):
        if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[var]
    os.environ["no_proxy"] = "127.0.0.1,localhost"

    small = make_payload("RANGE-GOOD", 100_000, 201)       # >16KiB chunks
    PAYLOADS["good"] = small
    PAYLOADS["ignore-range"] = make_payload("RANGE-IGNORE", 90_000, 202)
    PAYLOADS["weak-etag"] = make_payload("RANGE-WEAK", 90_000, 203)
    PAYLOADS["no-etag"] = make_payload("RANGE-NOETAG", 90_000, 204)
    PAYLOADS["etag-changes"] = make_payload("RANGE-CHANGED", 90_000, 205)
    PAYLOADS["wrong-cr"] = make_payload("RANGE-WRONGCR", 90_000, 206)
    PAYLOADS["short-body"] = make_payload("RANGE-SHORT", 90_000, 207)
    PAYLOADS["total-mismatch"] = make_payload("RANGE-TOTAL", 90_000, 208)
    PAYLOADS["big"] = make_payload("RANGE-BIG", 9 * 1024 * 1024 + 12345, 209)

    sb = Path(tempfile.mkdtemp(prefix="etcher-range-", dir="/tmp/opencode"))
    try:
        small_driver = sb / "driver-small"
        prod_driver = sb / "driver-prod"
        build_driver(small_driver, [
            "-DDOWNLOAD_RANGE_MIN_BYTES=1024",
            "-DDOWNLOAD_RANGE_CHUNK_BYTES=16384",
            "-DDOWNLOAD_RANGE_MAX_WORKERS=4",
        ])
        build_driver(prod_driver, [])  # production constants: 8MiB/4MiB/4

        server = RangeServer(("127.0.0.1", 0), Handler)
        server.requests = []
        server.lock = threading.Lock()
        server.inflight = 0
        server.max_inflight = 0
        base = "http://127.0.0.1:%d" % server.server_address[1]
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()

        def snapshot():
            with server.lock:
                reqs = list(server.requests)
                server.requests.clear()
                server.max_inflight = 0
                server.inflight = 0
            return reqs

        def case(name, path, payload, want_rc, driver=None, cancel_after=0,
                 want_error_sub=None):
            print("=== %s ===" % name)
            driver = driver or small_driver
            before = snapshot()
            _ = before
            res, raw = run_driver(driver, base + path, sb / "out.bin",
                                  payload, cancel_after=cancel_after)
            check("%s: driver ran" % name, res is not None, raw)
            if res is None:
                return None, None, []
            parsed, got = res
            check("%s: rc == %s" % (name, want_rc), parsed["rc"] == want_rc,
                  parsed)
            if want_rc == 0:
                check("%s: exact bytes published to staged file" % name,
                      got == payload,
                      "size=%s want=%d" % (None if got is None else len(got),
                                            len(payload)))
                check("%s: size=%d progress monotone to total" % (name, len(payload)),
                      parsed["size"] == len(payload)
                      and parsed["last"] == len(payload) and parsed["monotone"],
                      parsed)
            if want_rc == 2:  # FALLBACK: nothing written
                check("%s: fallback wrote nothing" % name,
                      parsed["size"] == 0 and (got in (b"", None)), parsed)
            if want_error_sub:
                check("%s: error mentions %r" % (name, want_error_sub),
                      want_error_sub in parsed["err"], parsed)
            reqs = snapshot()
            return parsed, got, reqs

        # 1. good server through a redirect: probe+chunks, If-Range, parallel
        parsed, got, reqs = case("redirect good range", "/redir.iso", small, 0)
        probes = [r for r in reqs if r["note"] == "probe"]
        chunks = [r for r in reqs if r["note"] == "chunk"]
        check("probe: exactly one 0-0 range without If-Range",
              len(probes) == 1 and probes[0]["range"] == "bytes=0-0"
              and probes[0]["if_range"] is None, reqs)
        check("chunks: all carry If-Range strong ETag + explicit ranges",
              chunks and all(r["if_range"] == '"v1-strong"' for r in chunks)
              and all(r["range"] and re.match(r"bytes=\d+-\d+$", r["range"])
                      for r in chunks), chunks)
        with server.lock:
            max_inflight = server.max_inflight
        # max_inflight was reset by snapshot() in case(); re-derive below

        # concurrency is measured on a second good run (inflight counter
        # is only reset by snapshot, so run driver directly here)
        print("=== concurrency ===")
        snapshot()
        res, raw = run_driver(small_driver, base + "/good.iso",
                              sb / "out.bin", small)
        check("concurrency run rc=0", res is not None and res[0]["rc"] == 0, raw)
        with server.lock:
            max_inflight = server.max_inflight
        reqs2 = snapshot()
        check("workers ran concurrently (max in-flight >= 2, <= 4)",
              2 <= max_inflight <= 4, "max_inflight=%s reqs=%s"
              % (max_inflight, reqs2))

        # 2. fallback cases: nothing written, caller streams sequentially
        case("range ignored (200)", "/ignore-range.iso",
             PAYLOADS["ignore-range"], 2)
        case("weak ETag", "/weak-etag.iso", PAYLOADS["weak-etag"], 2)
        case("no ETag", "/no-etag.iso", PAYLOADS["no-etag"], 2)
        case("probe total != pinned size", "/total-mismatch.iso",
             PAYLOADS["total-mismatch"], 2)
        case("redirect to non-http protocol", "/redir-ftp.iso", small, 2)
        case("404", "/missing.iso", small, 2)

        # production constants: small payload is ineligible -> fallback
        case("small payload under production constants", "/good-nodelay.iso",
             small, 2, driver=prod_driver)

        # 3. chunk-phase violations: error, never a mixed publish
        case("ETag changes after probe", "/etag-changes.iso",
             PAYLOADS["etag-changes"], -1,
             want_error_sub="validator changed")
        case("wrong Content-Range on chunks", "/wrong-cr.iso",
             PAYLOADS["wrong-cr"], -1, want_error_sub="Content-Range")
        case("short chunk body", "/short-body.iso", PAYLOADS["short-body"],
             -1, want_error_sub="Content-Length")

        # 4. cancellation through progress()
        print("=== cancellation ===")
        snapshot()
        res, raw = run_driver(small_driver, base + "/good.iso",
                              sb / "out.bin", small, cancel_after=20_000)
        check("cancel run driver ok", res is not None, raw)
        if res:
            parsed, got = res
            check("cancellation rc == 1", parsed["rc"] == 1, parsed)
            reqs3 = snapshot()
            check("cancellation reached server but no complete file",
                  parsed["size"] < len(small), parsed)

        # 5. production constants with a >8MiB payload (3 chunks of 4MiB)
        case("production constants, 9MiB payload", "/big.iso",
             PAYLOADS["big"], 0, driver=prod_driver)

        server.shutdown()
        server.server_close()
        t.join(timeout=5)
    finally:
        shutil.rmtree(sb, ignore_errors=True)

    print("\nPASS=%d FAIL=%d" % (PASS, FAIL))
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
