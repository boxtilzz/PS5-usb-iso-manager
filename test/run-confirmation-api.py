#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""PS5 Etcher - targeted confirmation-token API fixture (host build).

Covers the preview -> confirm contract in isolation, on regular-file
fixtures only (loopback server, sandbox ETCHER_DEV_DIR/ETCHER_ROOTS):

  * POST /api/flash/preview takes every flash option except confirm
    (strict object) and returns 200 {token, device, size, sector, ...};
    POST /api/reset/preview takes only {device} and returns the same
    shape.
  * POST /api/flash and POST /api/reset then take only
    {token, confirm}. A wrong confirm is rejected at that final stage.
  * POST /api/reset/inspect takes only {device}, starts a read-only
    inspect job (202), and is independent of erase.
  * For flash, dry=true in preview stays dry through the final call:
    the job completes dry and no byte is written.
  * A token is bound to its operation/target/source/geometry: a
    same-name, same-size replacement (new node at the same path)
    between preview and final is rejected for both flash and reset,
    as is a flash token presented to reset (and vice versa), a
    replayed token, and an expired token (TTL 30s).
  * Malformed requests reject: wrong JSON types, duplicate keys,
    unknown/extra fields, confirm/token in the wrong stage, and
    missing required fields -- at preview for options, at final for
    {token, confirm}.

Usage:
    make -f Makefile.host
    python3 test/run-confirmation-api.py

Environment:
    ETCHER_HOST_BIN=...              alternate host binary
    ETCHER_KEEP=1                    keep the sandbox for debugging
    ETCHER_CONFIRM_SKIP_EXPIRY=1     skip the 32s expiry wait (the
                                     replay/rejection checks still run)

This file is the targeted fixture for the confirmation contract; the
broader end-to-end suites are test/run.sh, test/run-pc-recovery.py and
test/run-usb-reset.py.
"""

import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("ETCHER_HOST_BIN", ROOT / "build-host" / "etcher-host"))
KEY = "testkey-confirm-api-0123456789ab"

SECTOR = 512
IMAGE_BYTES = 2 * 1024 * 1024             # 4096 sectors
DEVICE_BYTES = 8 * 1024 * 1024            # 16384 sectors
PART_FIRST, PART_SECTORS = 2048, 2048
TERMINAL = ("done", "error", "cancelled")
REJECT_CODES = (400, 401, 403, 404, 409, 410, 413, 422)

PASS = 0
FAIL = 0
API_BASE = None
_replace_counter = 0


class AbortSuite(Exception):
    pass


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


# ----------------------------------------------------------------------
# fixtures: a recognised MBR+FAT32 image and regular-file mock disks
# ----------------------------------------------------------------------

def build_image(fill=0x55, serial=b"\x59\x43\x52\x50"):
    img = bytearray(bytes([fill]) * IMAGE_BYTES)
    # Sector 0: MBR with one FAT32 partition (2048..4095) + disk sig.
    img[440:444] = b"\x78\x56\x34\x12"
    struct.pack_into("<B3sB3sII", img, 446, 0x00, b"\x00\x02\x00", 0x0C,
                     b"\xfe\xff\xff", PART_FIRST, PART_SECTORS)
    img[510:512] = b"\x55\xaa"
    # FAT32 boot sector at the partition start (BPB only; flash/dry
    # paths key off the MBR + boot-sector shape, as in run.sh's mbr.iso).
    bs = bytearray(SECTOR)
    bs[0:3] = b"\xeb\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, SECTOR)
    bs[13] = 8
    struct.pack_into("<H", bs, 14, 32)
    bs[16] = 2
    bs[21] = 0xF8
    struct.pack_into("<H", bs, 24, 63)
    struct.pack_into("<H", bs, 26, 255)
    struct.pack_into("<I", bs, 28, PART_FIRST)
    struct.pack_into("<I", bs, 32, PART_SECTORS)
    struct.pack_into("<I", bs, 36, 32)
    struct.pack_into("<I", bs, 44, 2)
    struct.pack_into("<H", bs, 48, 1)
    struct.pack_into("<H", bs, 50, 6)
    bs[64] = 0x80
    bs[66] = 0x29
    bs[67:71] = serial
    bs[71:82] = b"TESTIMG    "
    bs[82:90] = b"FAT32   "
    bs[510:512] = b"\x55\xaa"
    off = PART_FIRST * SECTOR
    img[off:off + SECTOR] = bs
    assert len(img) == IMAGE_BYTES
    return bytes(img)


def replace_file(path, data, mtime=None):
    """Swap `path` for a new node via rename: same name/size, new inode.

    Writing a temp file in the same directory and renaming it over
    the target guarantees a different inode than the original (both
    nodes existed simultaneously), which an unlink+recreate cannot.
    """
    global _replace_counter
    _replace_counter += 1
    before = path.stat()
    tmp = path.with_name(".replace-%s-%d-%d" % (path.name, os.getpid(),
                                                 _replace_counter))
    tmp.write_bytes(data)
    if mtime is not None:
        os.utime(tmp, (mtime, mtime))
    os.replace(tmp, path)
    after = path.stat()
    check("fixture: %s replaced same-name/same-size (new node)" % path.name,
          after.st_ino != before.st_ino and after.st_size == before.st_size
          and path.read_bytes() == data,
          "ino %s->%s size %s->%s" % (before.st_ino, after.st_ino,
                                       before.st_size, after.st_size))


def first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n if len(a) != len(b) else None


# ----------------------------------------------------------------------
# API client (loopback + existing X-UsbIsoKey header auth)
# ----------------------------------------------------------------------

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(method, path, body=None, raw=None, auth=True, timeout=15):
    headers, data = {}, None
    if raw is not None:
        data = raw if isinstance(raw, bytes) else raw.encode()
        headers["Content-Type"] = "application/json"
    elif body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if auth:
        headers["X-UsbIsoKey"] = KEY
    req = urllib.request.Request(API_BASE + path, data=data,
                                 headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            text, code = resp.read().decode("utf-8", "replace"), resp.status
    except urllib.error.HTTPError as e:
        text, code = e.read().decode("utf-8", "replace"), e.code
    except Exception as e:
        return 0, None, "%s: %s" % (type(e).__name__, e)
    try:
        parsed = json.loads(text) if text else None
    except Exception:
        parsed = None
    return code, parsed, text


def err_of(js, raw):
    return js.get("error", "") if isinstance(js, dict) else raw


def get_job():
    code, js, _raw = api("GET", "/api/status", timeout=10)
    if code == 200 and isinstance(js, dict) and isinstance(js.get("job"), dict):
        return js["job"]
    return {}


def job_key(job):
    return (job.get("state"), job.get("busy"), job.get("mode"),
            job.get("device"), job.get("source"))


def check_job_unchanged(label, before, after=None):
    if after is None:
        after = get_job()
    check(label, job_key(before) == job_key(after),
          "before=%s after=%s" % (job_key(before), job_key(after)))


def wait_job(timeout=60):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = get_job()
        if last and last.get("busy") is False and last.get("state") in TERMINAL:
            return last
        time.sleep(0.05)
    check("job reaches a terminal state", False, "last=%s" % (last,))
    raise AbortSuite()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ----------------------------------------------------------------------
# contract verbs
# ----------------------------------------------------------------------

def check_preview(label, code, js, raw, device_path, device_bytes=DEVICE_BYTES):
    token = js.get("token") if isinstance(js, dict) else None
    check(label + " -> 200 {token,device,size,sector,...}",
          code == 200 and isinstance(token, str) and bool(token) and
          isinstance(js, dict) and
          device_path.name in str(js.get("device", "")) and
          js.get("size") in (device_bytes, device_bytes // SECTOR) and
          js.get("sector") == SECTOR,
          "code=%s body=%s" % (code, raw[:400]))
    return token


def preview_flash(opts):
    return api("POST", "/api/flash/preview", body=opts)


def preview_reset(device_path):
    return api("POST", "/api/reset/preview", body={"device": str(device_path)})


def final_flash(token, confirm):
    return api("POST", "/api/flash", body={"token": token, "confirm": confirm})


def final_reset(token, confirm):
    return api("POST", "/api/reset", body={"token": token, "confirm": confirm})


def flash_opts(image_path, device_path, **over):
    opts = {"source": str(image_path), "device": str(device_path),
            "mode": "image", "uuid": "keep", "fill": False,
            "reserve": False, "overwrite": False, "verify": True,
            "dry": True}
    opts.update(over)
    return opts


def expect_reject(label, code, js, raw, codes=REJECT_CODES):
    check(label, code in codes, "code=%s body=%s" % (code, raw[:400]))


def reject_or_job_error(label, code, js, raw, before_job):
    """A preview->final replacement must not be accepted.

    It may be refused synchronously at the final call (no job), or
    accepted into a job that then refuses before writing (error
    state). Either is a rejection; a done job is not. Callers still
    assert the replacement bytes are unchanged afterwards."""
    if code in REJECT_CODES:
        check(label + " rejected at final", True,
              "code=%s body=%s" % (code, raw[:200]))
        check_job_unchanged(label + ": no job started", before_job)
    elif code == 202:
        job = wait_job()
        check(label + " -> job error (replacement not accepted)",
              job.get("state") == "error" and job.get("busy") is False,
              "job=%s" % (job,))
    else:
        check(label + " rejected (final 4xx or job error)", False,
              "code=%s body=%s" % (code, raw[:300]))


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------

def main():
    global API_BASE
    for var in list(os.environ):
        if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[var]
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

    print("=== fixtures: regular-file image + mock disks ===")
    image_bytes = build_image()
    check("fixture image is 2MiB, MBR 55AA + FAT32 boot sector",
          len(image_bytes) == IMAGE_BYTES and
          image_bytes[510:512] == b"\x55\xaa" and
          image_bytes[PART_FIRST * SECTOR + 82:
                      PART_FIRST * SECTOR + 90] == b"FAT32   ", "")

    parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    sb = Path(tempfile.mkdtemp(prefix="etcher-confirm-", dir=parent)).resolve()
    images_dir = sb / "images"
    dev_dir = sb / "dev"
    images_dir.mkdir(parents=True)
    dev_dir.mkdir(parents=True)
    image_path = images_dir / "img.iso"
    image_path.write_bytes(image_bytes)
    da0, da1 = dev_dir / "da0", dev_dir / "da1"
    pattern_a = b"A" * DEVICE_BYTES
    pattern_b = b"B" * DEVICE_BYTES
    da0.write_bytes(pattern_a)
    da1.write_bytes(pattern_b)
    fake_mounts = sb / "fake-mounts"
    fake_mounts.write_bytes(b"")          # hermetic: nothing mounted
    print("sandbox: %s" % sb)
    check("targets are sandbox regular files da0/da1",
          da0.is_file() and da1.is_file() and not da0.is_symlink()
          and da0.stat().st_size == DEVICE_BYTES, "")

    proc = server_log = None
    try:
        check("host binary exists (%s)" % BIN,
              BIN.is_file() and os.access(BIN, os.X_OK),
              "build it with: make -f Makefile.host")
        if not (BIN.is_file() and os.access(BIN, os.X_OK)):
            raise AbortSuite()

        port = free_port()
        API_BASE = "http://127.0.0.1:%d" % port
        env = dict(os.environ)
        for var in list(env):
            if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
                del env[var]
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
        env["ETCHER_ROOTS"] = str(images_dir)
        env["ETCHER_DOWNLOAD_DIR"] = str(images_dir)
        env["ETCHER_DEV_DIR"] = str(dev_dir)
        env["ETCHER_FAKE_MOUNTS"] = str(fake_mounts)
        server_log = open(sb / "server.log", "wb")
        proc = subprocess.Popen(
            [str(BIN), "--bind", "localhost", "--port", str(port), "--key", KEY],
            env=env, cwd=str(sb), stdout=server_log, stderr=subprocess.STDOUT)
        print("etcher-host: %s (log: %s)" % (API_BASE, sb / "server.log"))

        ready, deadline = False, time.time() + 10
        while time.time() < deadline and proc.poll() is None:
            code, _js, _raw = api("GET", "/api/status", timeout=5)
            if code == 200:
                ready = True
                break
            time.sleep(0.05)
        if not ready:
            tail = ""
            try:
                tail = (sb / "server.log").read_text(errors="replace")[-2000:]
            except Exception:
                pass
            check("host binary starts and serves /api/status", False,
                  "exit=%s log tail:\n%s" % (proc.poll(), tail))
            raise AbortSuite()

        code, st, raw = api("GET", "/api/status")
        drives = {}
        if isinstance(st, dict):
            drives = {d.get("name"): d for d in st.get("drives") or []
                      if isinstance(d, dict)}
        check("mock da0 discovered at sandbox path with known size",
              code == 200 and drives.get("da0", {}).get("path") == str(da0)
              and drives.get("da0", {}).get("size") == DEVICE_BYTES,
              "code=%s drives=%s" % (code, drives.get("da0")))

        print("=== preview endpoints need the key; shape is token+geometry ===")
        for path, body in (("/api/flash/preview",
                            flash_opts(image_path, da0)),
                           ("/api/reset/preview", {"device": str(da0)}),
                           ("/api/reset/inspect", {"device": str(da0)})):
            code, _js, raw = api("POST", path, body=body, auth=False)
            check("POST %s without key -> 401" % path, code == 401,
                  "code=%s body=%s" % (code, raw[:200]))
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        check_preview("flash preview da0", code, js, raw, da0)
        code, js, raw = preview_reset(da0)
        check_preview("reset preview da0", code, js, raw, da0)
        job = get_job()
        check("previews start no job and write nothing (idle, da0==pattern)",
              job.get("state") == "idle" and job.get("busy") is False
              and da0.read_bytes() == pattern_a, "job=%s" % (job,))

        print("=== flash dry: preview(dry=true) -> final {token,confirm} stays dry ===")
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        token = check_preview("flash dry preview", code, js, raw, da0)
        if code != 200 or not token:
            raise AbortSuite()
        code, js, raw = final_flash(token, "ERASE da0")
        check("flash dry final -> 202 {ok:true}",
              code == 202 and isinstance(js, dict) and js.get("ok") is True,
              "code=%s body=%s" % (code, raw[:400]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        check("dry job done, dry_run=true, no error",
              job.get("state") == "done" and job.get("busy") is False and
              job.get("dry_run") is True and job.get("error") in ("", None),
              "job=%s" % (job,))
        check("dry flash wrote nothing; source unchanged",
              da0.read_bytes() == pattern_a
              and image_path.read_bytes() == image_bytes, "")

        print("=== replay: a consumed flash token cannot be reused ===")
        before_job = get_job()
        code, js, raw = final_flash(token, "ERASE da0")
        expect_reject("replayed flash token -> 4xx", code, js, raw)
        check("replay wrote nothing", da0.read_bytes() == pattern_a, "")
        check_job_unchanged("replay started no new job", before_job)

        print("=== wrong operation: tokens are bound to flash vs reset ===")
        # flash token -> reset endpoint (even with reset's confirm)
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        ftoken = (js or {}).get("token") if isinstance(js, dict) else None
        check("flash preview for wrong-op case", code == 200 and ftoken,
              "code=%s body=%s" % (code, raw[:300]))
        before_job = get_job()
        code, js, raw = final_reset(ftoken, "RESET da0")
        expect_reject("flash token at /api/reset -> 4xx", code, js, raw)
        check("flash-token-at-reset wrote nothing",
              da0.read_bytes() == pattern_a, "")
        check_job_unchanged("flash-token-at-reset started no job", before_job)
        # reset token -> flash endpoint (even with flash's confirm)
        code, js, raw = preview_reset(da0)
        rtoken = (js or {}).get("token") if isinstance(js, dict) else None
        check("reset preview for wrong-op case", code == 200 and rtoken,
              "code=%s body=%s" % (code, raw[:300]))
        before_job = get_job()
        code, js, raw = final_flash(rtoken, "ERASE da0")
        expect_reject("reset token at /api/flash -> 4xx", code, js, raw)
        check("reset-token-at-flash wrote nothing",
              da0.read_bytes() == pattern_a, "")
        check_job_unchanged("reset-token-at-flash started no job", before_job)
        # right endpoint, wrong operation's confirm string
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        ftoken = (js or {}).get("token") if isinstance(js, dict) else None
        code, js, raw = final_flash(ftoken, "RESET da0")
        err = err_of(js, raw)
        check("flash final with RESET confirm -> 400 mismatch (ERASE da0)",
              code == 400 and "confirmation mismatch" in err
              and "ERASE da0" in err,
              "code=%s body=%s" % (code, raw[:300]))
        code, js, raw = preview_reset(da0)
        rtoken = (js or {}).get("token") if isinstance(js, dict) else None
        code, js, raw = final_reset(rtoken, "ERASE da0")
        err = err_of(js, raw)
        check("reset final with ERASE confirm -> 400 mismatch (RESET da0)",
              code == 400 and "confirmation mismatch" in err
              and "RESET da0" in err,
              "code=%s body=%s" % (code, raw[:300]))
        # right operation, confirm naming a different target
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        ftoken = (js or {}).get("token") if isinstance(js, dict) else None
        code, js, raw = final_flash(ftoken, "ERASE da1")
        err = err_of(js, raw)
        check("flash token for da0 with ERASE da1 -> 400 mismatch (ERASE da0)",
              code == 400 and "confirmation mismatch" in err
              and "ERASE da0" in err,
              "code=%s body=%s" % (code, raw[:300]))
        check("wrong-op attempts wrote nothing to da0 or da1",
              da0.read_bytes() == pattern_a and da1.read_bytes() == pattern_b, "")

        print("=== same-name/same-size target replacement: flash ===")
        da0.write_bytes(pattern_a)
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        token = check_preview("flash preview before replacement",
                              code, js, raw, da0)
        if code != 200 or not token:
            raise AbortSuite()
        before_job = get_job()
        replacement = b"R" * DEVICE_BYTES
        replace_file(da0, replacement)
        code, js, raw = final_flash(token, "ERASE da0")
        reject_or_job_error("flash token after target replacement",
                            code, js, raw, before_job)
        check("replacement target unchanged by rejected flash",
              da0.read_bytes() == replacement,
              "first_diff=%s" % first_diff(da0.read_bytes(), replacement))
        # A fresh preview bound to the replacement node works (dry).
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        token2 = check_preview("flash preview on replacement",
                               code, js, raw, da0)
        code, js, raw = final_flash(token2, "ERASE da0")
        check("fresh-token dry flash on replacement -> 202", code == 202,
              "code=%s body=%s" % (code, raw[:300]))
        if code == 202:
            job = wait_job()
            check("fresh-token dry job done/dry; replacement still untouched",
                  job.get("state") == "done" and job.get("dry_run") is True
                  and da0.read_bytes() == replacement, "job=%s" % (job,))

        print("=== same-name/same-size target replacement: reset ===")
        code, js, raw = preview_reset(da0)
        token = check_preview("reset preview before replacement",
                              code, js, raw, da0)
        if code != 200 or not token:
            raise AbortSuite()
        before_job = get_job()
        replacement = b"S" * DEVICE_BYTES
        replace_file(da0, replacement, mtime=da0.stat().st_mtime + 3600)
        code, js, raw = final_reset(token, "RESET da0")
        reject_or_job_error("reset token after target replacement",
                            code, js, raw, before_job)
        check("replacement target unchanged by rejected reset",
              da0.read_bytes() == replacement,
              "first_diff=%s" % first_diff(da0.read_bytes(), replacement))
        code, js, raw = preview_reset(da0)
        check_preview("reset preview on replacement (fresh token issued)",
                      code, js, raw, da0)
        da0.write_bytes(pattern_a)

        print("=== same-name/same-size source replacement: flash ===")
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        token = check_preview("flash preview before source replacement",
                              code, js, raw, da0)
        if code != 200 or not token:
            raise AbortSuite()
        before_job = get_job()
        replacement_image = build_image(fill=0x66, serial=b"\xde\xad\xbe\xef")
        replace_file(image_path, replacement_image,
                     mtime=image_path.stat().st_mtime + 3600)
        code, js, raw = final_flash(token, "ERASE da0")
        reject_or_job_error("flash token after source replacement",
                            code, js, raw, before_job)
        check("source replacement rejected: target and replacement untouched",
              da0.read_bytes() == pattern_a
              and image_path.read_bytes() == replacement_image, "")
        replace_file(image_path, image_bytes)
        code, js, raw = preview_flash(flash_opts(image_path, da0))
        token = (js or {}).get("token") if isinstance(js, dict) else None
        code, js, raw = final_flash(token, "ERASE da0")
        check("fresh-token dry flash after source restore -> 202",
              code == 202, "code=%s body=%s" % (code, raw[:300]))
        if code == 202:
            job = wait_job()
            check("restored-source dry job done/dry; da0 unchanged",
                  job.get("state") == "done" and job.get("dry_run") is True
                  and da0.read_bytes() == pattern_a, "job=%s" % (job,))

        print("=== malformed: strict types/objects/duplicates reject ===")
        before_job = get_job()
        schema_codes = (400, 422)

        def malformed(label, path, body=None, raw=None, codes=schema_codes):
            code, js, text = api("POST", path, body=body, raw=raw)
            expect_reject(label, code, js, text, codes)

        opts = flash_opts(image_path, da0)
        malformed("flash preview with confirm -> 400 (confirm is final-only)",
                  "/api/flash/preview", dict(opts, confirm="ERASE da0"))
        malformed("flash preview unknown field -> reject",
                  "/api/flash/preview", dict(opts, bogus=True))
        malformed("flash preview verify as string -> reject",
                  "/api/flash/preview", dict(opts, verify="true"))
        malformed("flash preview fill as number 1 -> reject",
                  "/api/flash/preview", dict(opts, fill=1))
        malformed("flash preview dry as string -> reject",
                  "/api/flash/preview", dict(opts, dry="yes"))
        malformed("flash preview source as number -> reject",
                  "/api/flash/preview", dict(opts, source=123))
        malformed("flash preview device null -> reject",
                  "/api/flash/preview", dict(opts, device=None))
        malformed("flash preview sha256 as number -> reject",
                  "/api/flash/preview", dict(opts, sha256=12345))
        malformed("flash preview missing source -> reject",
                  "/api/flash/preview",
                  {k: v for k, v in opts.items() if k != "source"})
        malformed("flash preview missing device -> reject",
                  "/api/flash/preview",
                  {k: v for k, v in opts.items() if k != "device"})
        malformed("flash preview duplicate device keys -> reject",
                  "/api/flash/preview",
                  '{"source":%s,"device":%s,"device":%s,"dry":true}'
                  % (json.dumps(str(image_path)), json.dumps(str(da0)),
                     json.dumps(str(da0))))
        malformed("flash preview malformed JSON -> reject",
                  "/api/flash/preview", raw="{not json")
        malformed("reset preview with confirm -> reject (device only)",
                  "/api/reset/preview",
                  {"device": str(da0), "confirm": "RESET da0"})
        malformed("reset preview device as number -> reject",
                  "/api/reset/preview", {"device": 123})
        malformed("reset preview missing device -> reject",
                  "/api/reset/preview", {})
        malformed("reset preview duplicate device keys -> reject",
                  "/api/reset/preview",
                  '{"device":%s,"device":%s}'
                  % (json.dumps(str(da0)), json.dumps(str(da0))))
        malformed("inspect with extra dry field -> reject (device only)",
                  "/api/reset/inspect", {"device": str(da0), "dry": True})
        malformed("inspect device as number -> reject",
                  "/api/reset/inspect", {"device": 123})
        malformed("flash final token as number -> reject",
                  "/api/flash", {"token": 123, "confirm": "ERASE da0"})
        malformed("flash final missing token -> reject",
                  "/api/flash", {"confirm": "ERASE da0"})
        malformed("reset final token as number -> reject",
                  "/api/reset", {"token": 123, "confirm": "RESET da0"})
        # Finals that need a live token (fresh preview per case).
        _c, _j, _r = preview_flash(flash_opts(image_path, da0))
        live = (_j or {}).get("token") if isinstance(_j, dict) else None
        malformed("flash final missing confirm -> reject",
                  "/api/flash", {"token": live})
        _c, _j, _r = preview_flash(flash_opts(image_path, da0))
        live = (_j or {}).get("token") if isinstance(_j, dict) else None
        malformed("flash final extra device field -> reject (token,confirm only)",
                  "/api/flash",
                  {"token": live, "confirm": "ERASE da0", "device": str(da0)})
        _c, _j, _r = preview_flash(flash_opts(image_path, da0))
        live = (_j or {}).get("token") if isinstance(_j, dict) else None
        malformed("flash final duplicate token keys -> reject",
                  "/api/flash",
                  '{"token":%s,"token":%s,"confirm":"ERASE da0"}'
                  % (json.dumps(live), json.dumps(live)))
        _c, _j, _r = preview_flash(flash_opts(image_path, da0))
        live = (_j or {}).get("token") if isinstance(_j, dict) else None
        malformed("flash final confirm as bool -> reject",
                  "/api/flash", {"token": live, "confirm": True})
        _c, _j, _r = preview_reset(da0)
        live = (_j or {}).get("token") if isinstance(_j, dict) else None
        malformed("reset final extra source field -> reject (token,confirm only)",
                  "/api/reset",
                  {"token": live, "confirm": "RESET da0",
                   "source": str(image_path)})
        check("malformed batch wrote nothing (da0/da1/source unchanged)",
              da0.read_bytes() == pattern_a and da1.read_bytes() == pattern_b
              and image_path.read_bytes() == image_bytes,
              "da0_diff=%s" % first_diff(da0.read_bytes(), pattern_a))
        check_job_unchanged("malformed batch started no job", before_job)

        print("=== inspect then erase: inspect is read-only, reset still works ===")
        code, js, raw = api("POST", "/api/reset/inspect",
                            body={"device": str(da0)})
        check("inspect -> 202", code == 202,
              "code=%s body=%s" % (code, raw[:300]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        text = " ".join(str(job.get(k) or "")
                        for k in ("message", "phase", "error")).lower()
        check("inspect job done/no error and read-only (inspect or dry)",
              job.get("state") == "done" and job.get("busy") is False and
              job.get("error") in ("", None) and
              (job.get("mode") == "inspect" or job.get("dry_run") is True
               or "inspect" in text),
              "job=%s" % (job,))
        check("inspect wrote nothing", da0.read_bytes() == pattern_a, "")

        code, js, raw = preview_reset(da0)
        token = check_preview("reset preview after inspect", code, js, raw, da0)
        code, js, raw = final_reset(token, "RESET da0")
        check("reset after inspect -> 202", code == 202,
              "code=%s body=%s" % (code, raw[:300]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        disk = da0.read_bytes()
        check("reset job done/mode reset and device is now an empty GPT",
              job.get("state") == "done" and job.get("mode") == "reset"
              and disk[SECTOR:SECTOR + 8] == b"EFI PART"
              and disk != pattern_a, "job=%s" % (job,))
        before_job = get_job()
        code, js, raw = final_reset(token, "RESET da0")
        expect_reject("replayed reset token -> 4xx", code, js, raw)
        check("replayed reset token wrote nothing (GPT byte-identical)",
              da0.read_bytes() == disk, "")
        check_job_unchanged("replayed reset started no new job", before_job)
        da0.write_bytes(pattern_a)

        print("=== expiry: token dies after 30s TTL ===")
        if os.environ.get("ETCHER_CONFIRM_SKIP_EXPIRY") == "1":
            print("  skip: ETCHER_CONFIRM_SKIP_EXPIRY=1")
        else:
            code, js, raw = preview_flash(flash_opts(image_path, da0))
            token = check_preview("flash preview for expiry", code, js, raw, da0)
            if code != 200 or not token:
                raise AbortSuite()
            before_job = get_job()
            print("  waiting 32s for the 30s token TTL ...", flush=True)
            time.sleep(32)
            code, js, raw = final_flash(token, "ERASE da0")
            expect_reject("expired flash token -> 4xx", code, js, raw)
            check("expired token wrote nothing", da0.read_bytes() == pattern_a,
                  "")
            check_job_unchanged("expired token started no job", before_job)
            code, js, raw = preview_flash(flash_opts(image_path, da0))
            token = (js or {}).get("token") if isinstance(js, dict) else None
            check("fresh preview after expiry issues a token",
                  code == 200 and bool(token),
                  "code=%s body=%s" % (code, raw[:300]))
            code, js, raw = final_flash(token, "ERASE da0")
            check("fresh-token dry flash after expiry -> 202", code == 202,
                  "code=%s body=%s" % (code, raw[:300]))
            if code == 202:
                job = wait_job()
                check("post-expiry dry job done/dry; da0 unchanged",
                      job.get("state") == "done"
                      and job.get("dry_run") is True
                      and da0.read_bytes() == pattern_a, "job=%s" % (job,))

        check("server still alive at the end", proc.poll() is None,
              "exit=%s" % proc.poll())
    except AbortSuite:
        pass
    except Exception:
        check("unexpected exception", False, traceback.format_exc(limit=6))
    finally:
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
        if server_log is not None:
            server_log.close()

    print("")
    print("PASS=%d FAIL=%d" % (PASS, FAIL))
    if FAIL == 0 and os.environ.get("ETCHER_KEEP") != "1":
        shutil.rmtree(sb, ignore_errors=True)
    elif FAIL:
        print("sandbox kept for debugging: %s" % sb)
        try:
            print("server.log tail:\n%s"
                  % (sb / "server.log").read_text(errors="replace")[-2000:])
        except Exception:
            pass
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
