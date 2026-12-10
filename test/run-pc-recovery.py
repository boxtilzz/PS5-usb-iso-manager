#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""PS5 Etcher - PC recovery media: native download -> detect -> exact flash.

End-to-end regression for the complete PC flow on the host build:

  1. The payload itself downloads a synthetic PC-recovery raw image
     (GPT + EFI System Partition holding a FAT32 boot sector) from a
     local HTTP mirror on 127.0.0.1, with a reference SHA-256.
  2. The finished download is discovered by the normal image scan.
  3. It is flashed to a mock USB disk (a regular file in a sandbox
     ETCHER_DEV_DIR) with uuid=keep, fill=false, reserve=false,
     overwrite=false, verify=true: POST /api/flash/preview (every
     flash option except confirm) returns a bound token, then
     POST /api/flash with only {token, confirm: "ERASE da0"} starts
     the job. A wrong confirmation at that final step is refused.
  4. The device must then hold the image byte-for-byte -- protective
     MBR, GPT primary/backup headers and entries, partition GUIDs and
     the FAT32 boot sector all preserved (no ID rewrite, no GPT
     relocation/grow, no hidden reserve) -- and every byte past the
     end of the image must be exactly as it was before the flash.

Hermetic by construction: both HTTP servers bind 127.0.0.1 only, proxy
environment variables are stripped, the "disk" is a sandbox regular
file, and the mount table is an empty sandbox file
(ETCHER_FAKE_MOUNTS). No real disks, no external network, no external
downloads, and no host tools (the image is built in pure Python).

Usage:
    make -f Makefile.host
    python3 test/run-pc-recovery.py

Environment:
    ETCHER_HOST_BIN=...  alternate host binary (default build-host/etcher-host)
    ETCHER_KEEP=1        keep the sandbox (under /tmp/opencode) for debugging

The mirror/API helpers follow test/run-native-download.py, trimmed to
this single flow. Only this file is added; nothing else is modified.
"""

import hashlib
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("ETCHER_HOST_BIN", ROOT / "build-host" / "etcher-host"))
KEY = "testkey-pc-recovery-0123456789ab"

SECTOR = 512
IMAGE_SECTORS = 8192                      # 4 MiB, sector-aligned on purpose
IMAGE_BYTES = IMAGE_SECTORS * SECTOR
DEVICE_SECTORS = 16384                    # 8 MiB mock USB stick
DEVICE_BYTES = DEVICE_SECTORS * SECTOR
PART_FIRST, PART_LAST = 2048, 4095        # single GPT partition (LBA)
PART_SECTORS = PART_LAST - PART_FIRST + 1
IMG_LAST = IMAGE_SECTORS - 1              # backup GPT header LBA (in-image)
ENTRIES_LBA, BACKUP_ENTRIES_LBA = 2, IMG_LAST - 32
NUM_ENTRIES, ENTRY_SIZE = 128, 128
FIRST_USABLE, LAST_USABLE = 34, BACKUP_ENTRIES_LBA - 1
NAME = "pc-recovery.raw"

DISK_GUID = uuid.UUID("11111111-2222-3333-4444-555555555555").bytes_le
PART_GUID = uuid.UUID("66666666-7777-4888-8999-aaaaaaaaaaaa").bytes_le
ESP_TYPE_GUID = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
MBR_SIG = b"\x78\x56\x34\x12"             # protective-MBR disk signature
FAT_SERIAL = b"\x59\x43\x52\x50"          # FAT32 volume serial (distinctive)
PART_NAME = "PC-RECOVERY"

PASS = 0
FAIL = 0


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
# synthetic PC-recovery image (pure Python, deterministic)
# ----------------------------------------------------------------------

def _gpt_header(my_lba, alt_lba, entries_lba, entries_crc):
    hdr = bytearray(SECTOR)
    hdr[0:8] = b"EFI PART"
    struct.pack_into("<I", hdr, 8, 0x00010000)      # revision 1.0
    struct.pack_into("<I", hdr, 12, 92)             # header size
    struct.pack_into("<Q", hdr, 24, my_lba)
    struct.pack_into("<Q", hdr, 32, alt_lba)
    struct.pack_into("<Q", hdr, 40, FIRST_USABLE)
    struct.pack_into("<Q", hdr, 48, LAST_USABLE)
    hdr[56:72] = DISK_GUID
    struct.pack_into("<Q", hdr, 72, entries_lba)
    struct.pack_into("<I", hdr, 80, NUM_ENTRIES)
    struct.pack_into("<I", hdr, 84, ENTRY_SIZE)
    struct.pack_into("<I", hdr, 88, entries_crc)
    struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr[:92])) & 0xFFFFFFFF)
    return bytes(hdr)


def _fat32_boot_sector():
    bs = bytearray(SECTOR)
    bs[90:510] = (b"PC-RECOVERY-BOOTCODE;" * 20)[:420]
    bs[0:3] = b"\xeb\x58\x90"
    bs[3:11] = b"MSWIN4.1"
    struct.pack_into("<H", bs, 11, SECTOR)          # bytes/sector
    bs[13] = 8                                      # sectors/cluster
    struct.pack_into("<H", bs, 14, 32)              # reserved sectors
    bs[16] = 2                                      # FATs
    struct.pack_into("<H", bs, 17, 0)               # root entries (FAT32)
    struct.pack_into("<H", bs, 19, 0)               # total16
    bs[21] = 0xF8                                   # media
    struct.pack_into("<H", bs, 22, 0)               # fat16 size
    struct.pack_into("<H", bs, 24, 63)              # sectors/track
    struct.pack_into("<H", bs, 26, 255)             # heads
    struct.pack_into("<I", bs, 28, PART_FIRST)      # hidden sectors
    struct.pack_into("<I", bs, 32, PART_SECTORS)    # total32
    struct.pack_into("<I", bs, 36, 32)              # fat32 size
    struct.pack_into("<I", bs, 44, 2)               # root cluster
    struct.pack_into("<H", bs, 48, 1)               # FSInfo sector
    struct.pack_into("<H", bs, 50, 6)               # backup boot sector
    bs[64] = 0x80                                   # drive number
    bs[66] = 0x29                                   # extended boot sig
    bs[67:71] = FAT_SERIAL
    bs[71:82] = b"PCRECOVERY "                      # volume label (11)
    bs[82:90] = b"FAT32   "                         # fs type (8)
    bs[510:512] = b"\x55\xaa"
    return bytes(bs)


def build_image():
    img = bytearray(random.Random(0x50435259).randbytes(IMAGE_BYTES))

    # Sector 0: protective MBR.
    mbr = bytearray(SECTOR)
    mbr[440:444] = MBR_SIG
    struct.pack_into("<B3sB3sII", mbr, 446, 0x00, b"\x00\x02\x00", 0xEE,
                     b"\xfe\xff\xff", 1, IMAGE_SECTORS - 1)
    mbr[510:512] = b"\x55\xaa"
    img[0:SECTOR] = mbr

    # Partition entries (entry 0 only), primary + backup copies.
    entries = bytearray(NUM_ENTRIES * ENTRY_SIZE)
    ent = bytearray(ENTRY_SIZE)
    ent[0:16] = ESP_TYPE_GUID
    ent[16:32] = PART_GUID
    struct.pack_into("<QQQ", ent, 32, PART_FIRST, PART_LAST, 0)
    raw_name = PART_NAME.encode("utf-16-le")
    ent[56:56 + len(raw_name)] = raw_name
    entries[0:ENTRY_SIZE] = ent
    entries_crc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF

    img[SECTOR:2 * SECTOR] = _gpt_header(1, IMG_LAST, ENTRIES_LBA, entries_crc)
    img[ENTRIES_LBA * SECTOR:ENTRIES_LBA * SECTOR + len(entries)] = entries
    img[IMG_LAST * SECTOR:(IMG_LAST + 1) * SECTOR] = \
        _gpt_header(IMG_LAST, 1, BACKUP_ENTRIES_LBA, entries_crc)
    img[BACKUP_ENTRIES_LBA * SECTOR:
        BACKUP_ENTRIES_LBA * SECTOR + len(entries)] = entries

    # FAT32 boot sector at the partition start; the rest of the
    # partition keeps its deterministic payload bytes.
    img[PART_FIRST * SECTOR:(PART_FIRST + 1) * SECTOR] = _fat32_boot_sector()
    marker = b"PCRECOVERY-PAYLOAD\x00\x01\x02\x03"
    off = PART_FIRST * SECTOR + 4096
    img[off:off + len(marker)] = marker
    assert len(img) == IMAGE_BYTES, "slice assignment changed the image size"
    return bytes(img)


def device_pattern():
    """Pre-flash mock-device contents: one distinctive byte per sector."""
    return b"".join(bytes([(i * 31 + 17) & 0xFF]) * SECTOR
                    for i in range(DEVICE_SECTORS))


def _hdr_crc_ok(hdr):
    size = struct.unpack_from("<I", hdr, 12)[0]
    if size < 92 or size > SECTOR:
        return False
    check_buf = bytearray(hdr[:size])
    struct.pack_into("<I", check_buf, 16, 0)
    return zlib.crc32(bytes(check_buf)) & 0xFFFFFFFF == \
        struct.unpack_from("<I", hdr, 16)[0]


def verify_structure(buf, label):
    """Independent parse of the raw/boot structures that must survive."""
    p = "%s: " % label
    check(p + "protective MBR signature 55AA",
          buf[510:512] == b"\x55\xaa", "%s" % buf[510:512].hex())
    check(p + "protective MBR disk signature preserved (uuid=keep)",
          buf[440:444] == MBR_SIG, "%s" % buf[440:444].hex())
    check(p + "protective MBR partition type 0xEE preserved",
          buf[446 + 4] == 0xEE, "type=%#x" % buf[446 + 4])

    hdr = buf[SECTOR:2 * SECTOR]
    check(p + "GPT primary header present, CRC valid",
          hdr[:8] == b"EFI PART" and _hdr_crc_ok(hdr), "%s" % hdr[:8])
    u32 = lambda o: struct.unpack_from("<I", hdr, o)[0]
    u64 = lambda o: struct.unpack_from("<Q", hdr, o)[0]
    check(p + "GPT disk GUID preserved (uuid=keep)",
          hdr[56:72] == DISK_GUID, "%s" % hdr[56:72].hex())
    check(p + "GPT geometry preserved (alt/%d usable %d..%d, entries @%d x%dx%d)"
          % (IMG_LAST, FIRST_USABLE, LAST_USABLE, ENTRIES_LBA,
             NUM_ENTRIES, ENTRY_SIZE),
          u64(24) == 1 and u64(32) == IMG_LAST and
          u64(40) == FIRST_USABLE and u64(48) == LAST_USABLE and
          u64(72) == ENTRIES_LBA and u32(80) == NUM_ENTRIES and
          u32(84) == ENTRY_SIZE,
          "my=%d alt=%d first=%d last=%d entries=%d num=%d esz=%d" %
          (u64(24), u64(32), u64(40), u64(48), u64(72), u32(80), u32(84)))
    check(p + "GPT backup NOT relocated to device end (%d)"
          % (DEVICE_SECTORS - 1),
          u64(32) == IMG_LAST and
          buf[(DEVICE_SECTORS - 1) * SECTOR:
              (DEVICE_SECTORS - 1) * SECTOR + 8] != b"EFI PART", "")

    ents_len = NUM_ENTRIES * ENTRY_SIZE
    ents = buf[ENTRIES_LBA * SECTOR:ENTRIES_LBA * SECTOR + ents_len]
    check(p + "GPT entry-array CRC valid",
          zlib.crc32(ents) & 0xFFFFFFFF == u32(88), "")
    ent = ents[:ENTRY_SIZE]
    first, last = struct.unpack_from("<QQ", ent, 32)
    pname = ent[56:128].decode("utf-16-le", "replace").rstrip("\x00")
    check(p + "GPT partition type/unique GUIDs + LBA span + name preserved",
          ent[0:16] == ESP_TYPE_GUID and ent[16:32] == PART_GUID and
          (first, last) == (PART_FIRST, PART_LAST) and pname == PART_NAME,
          "type=%s uniq=%s span=%d..%d name=%r" %
          (ent[0:16].hex(), ent[16:32].hex(), first, last, pname))

    bhdr = buf[IMG_LAST * SECTOR:(IMG_LAST + 1) * SECTOR]
    bents = buf[BACKUP_ENTRIES_LBA * SECTOR:
                BACKUP_ENTRIES_LBA * SECTOR + ents_len]
    check(p + "GPT backup header+entries at in-image end, CRCs valid, "
              "entries identical to primary",
          bhdr[:8] == b"EFI PART" and _hdr_crc_ok(bhdr) and
          struct.unpack_from("<Q", bhdr, 24)[0] == IMG_LAST and
          struct.unpack_from("<Q", bhdr, 72)[0] == BACKUP_ENTRIES_LBA and
          bents == ents,
          "%s my=%d entries=%d" % (bhdr[:8],
                                   struct.unpack_from("<Q", bhdr, 24)[0],
                                   struct.unpack_from("<Q", bhdr, 72)[0]))

    bs = buf[PART_FIRST * SECTOR:(PART_FIRST + 1) * SECTOR]
    check(p + "FAT32 boot sector preserved (jump/OEM/55AA/serial/label/type)",
          bs[0:3] == b"\xeb\x58\x90" and bs[3:11] == b"MSWIN4.1" and
          bs[510:512] == b"\x55\xaa" and bs[67:71] == FAT_SERIAL and
          bs[71:82] == b"PCRECOVERY " and bs[82:90] == b"FAT32   ", "")
    check(p + "FAT32 BPB preserved (512B/sector, spc8, rsv32, 2 FATs, hidden/total)",
          struct.unpack_from("<H", bs, 11)[0] == SECTOR and bs[13] == 8 and
          struct.unpack_from("<H", bs, 14)[0] == 32 and bs[16] == 2 and
          struct.unpack_from("<I", bs, 28)[0] == PART_FIRST and
          struct.unpack_from("<I", bs, 32)[0] == PART_SECTORS, "")


# ----------------------------------------------------------------------
# local HTTP mirror (loopback only, serves the one image)
# ----------------------------------------------------------------------

class MirrorHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, fmt, *args):
        pass

    def _send(self, code, body=b"", headers=None, head=False):
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Accept-Ranges", "bytes")
        self.end_headers()
        if not head and body:
            self.wfile.write(body)

    def _handle(self, head=False):
        path = urllib.parse.urlparse(self.path).path
        with self.server.lock:
            self.server.requests.append(path)
        if path != "/" + NAME:
            self._send(404, b"not found\n", head=head)
            return
        data = self.server.image
        m = re.match(r"bytes=(\d*)-(\d*)\s*$", self.headers.get("Range", "") or "")
        if m and data and not head:
            start_s, end_s = m.groups()
            if start_s == "" and end_s:
                start, end = max(0, len(data) - int(end_s)), len(data) - 1
            else:
                start = int(start_s or 0)
                end = int(end_s) if end_s else len(data) - 1
            end = min(end, len(data) - 1)
            self._send(206, data[start:end + 1], headers={
                "Content-Range": "bytes %d-%d/%d" % (start, end, len(data)),
                "Content-Type": "application/octet-stream"}, head=head)
            return
        self._send(200, data, headers={
            "Content-Type": "application/octet-stream"}, head=head)

    def do_GET(self):
        self._handle()

    def do_HEAD(self):
        self._handle(head=True)


# ----------------------------------------------------------------------
# API client + waiters (trimmed from test/run-native-download.py)
# ----------------------------------------------------------------------

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))
API_BASE = None
MIRROR_BASE = None
MIRROR = None


def api(method, path, body=None, timeout=15):
    headers, data = {}, None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    headers["X-UsbIsoKey"] = KEY
    req = urllib.request.Request(API_BASE + path, data=data,
                                 headers=headers, method=method)
    try:
        with OPENER.open(req, timeout=timeout) as resp:
            raw, code = resp.read().decode("utf-8", "replace"), resp.status
    except urllib.error.HTTPError as e:
        raw, code = e.read().decode("utf-8", "replace"), e.code
    except Exception as e:
        return 0, None, "%s: %s" % (type(e).__name__, e)
    try:
        parsed = json.loads(raw) if raw else None
    except Exception:
        parsed = None
    return code, parsed, raw


def preview_token(endpoint, body):
    """POST a preview body (no confirm); return (code, js, raw, token)."""
    code, js, raw = api("POST", endpoint, body=body)
    token = js.get("token") if isinstance(js, dict) else None
    return code, js, raw, token


def check_preview(label, code, js, raw, device_name, device_bytes):
    token = js.get("token") if isinstance(js, dict) else None
    check(label + ": preview -> 200 {token,device,size,sector,...}",
          code == 200 and isinstance(token, str) and bool(token) and
          device_name in str(js.get("device", "")) and
          js.get("size") in (device_bytes, device_bytes // SECTOR) and
          js.get("sector") == SECTOR,
          "code=%s body=%s" % (code, raw[:400]))
    return token


def flash_start(preview_body, confirm):
    """Preview (options except confirm), then final {token, confirm} only.

    Returns the final (code, js, raw), or the preview result verbatim
    if preview itself rejects (bad target/size/options may now reject
    at preview instead of start)."""
    assert "confirm" not in preview_body, "confirm belongs only in the final call"
    code, js, raw, token = preview_token("/api/flash/preview", preview_body)
    if code != 200 or not token:
        return code, js, raw
    return api("POST", "/api/flash", body={"token": token, "confirm": confirm})


def status():
    code, js, raw = api("GET", "/api/status")
    check("GET /api/status -> 200", code == 200 and isinstance(js, dict),
          "code=%s body=%s" % (code, raw[:400]))
    if code != 200 or not isinstance(js, dict):
        raise AbortSuite()
    return js


def by_name(items, name):
    for it in items or []:
        if isinstance(it, dict) and it.get("name") == name:
            return it
    return None


def wait_download(timeout=30):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        code, js, _ = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict) and isinstance(js.get("download"), dict):
            last = js["download"]
            if last.get("busy") is False and last.get("state") in ("done", "error", "cancelled"):
                return last
        time.sleep(0.05)
    check("download reaches a terminal state", False, "last=%s" % (last,))
    raise AbortSuite()


def wait_job(timeout=60):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        code, js, _ = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict) and isinstance(js.get("job"), dict):
            last = js["job"]
            if last.get("busy") is False and last.get("state") in ("done", "error", "cancelled"):
                return last
        time.sleep(0.05)
    check("flash job reaches a terminal state", False, "last=%s" % (last,))
    raise AbortSuite()


def wait_image(name, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        code, js, _ = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict):
            entry = by_name(js.get("images"), name)
            if entry is not None:
                return entry
        time.sleep(0.1)
    return None


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n if len(a) != len(b) else None


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------

def main():
    global API_BASE, MIRROR_BASE, MIRROR

    for var in list(os.environ):
        if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[var]
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

    print("=== fixture: synthetic GPT/FAT32 PC-recovery image ===")
    image = build_image()
    ref_sha = hashlib.sha256(image).hexdigest()
    check("fixture is sector-aligned (%d bytes)" % IMAGE_BYTES,
          len(image) == IMAGE_BYTES and len(image) % SECTOR == 0, "")
    verify_structure(image, "fixture image")
    if FAIL:
        print("fixture itself is invalid; aborting before starting servers")
        return 1

    parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    sb = Path(tempfile.mkdtemp(prefix="etcher-pc-recovery-", dir=parent))
    roots = sb / "roots"
    download_dir = roots / "downloads"
    dev_dir = sb / "dev"
    download_dir.mkdir(parents=True)
    dev_dir.mkdir(parents=True)
    device_path = dev_dir / "da0"
    expected_device = device_pattern()
    device_path.write_bytes(expected_device)
    fake_mounts = sb / "fake-mounts"
    fake_mounts.write_bytes(b"")          # hermetic: nothing is mounted
    downloaded = download_dir / NAME
    print("sandbox: %s" % sb)

    mirror = mirror_thread = server_log = proc = None
    try:
        check("host binary exists (%s)" % BIN,
              BIN.is_file() and os.access(BIN, os.X_OK),
              "build it with: make -f Makefile.host")
        if not (BIN.is_file() and os.access(BIN, os.X_OK)):
            raise AbortSuite()

        mirror = ThreadingHTTPServer(("127.0.0.1", 0), MirrorHandler)
        mirror.daemon_threads = True
        mirror.image = image
        mirror.requests = []
        mirror.lock = threading.Lock()
        MIRROR = mirror
        MIRROR_BASE = "http://127.0.0.1:%d" % mirror.server_address[1]
        mirror_thread = threading.Thread(target=mirror.serve_forever, daemon=True)
        mirror_thread.start()
        print("mirror (loopback only): %s" % MIRROR_BASE)

        port = free_port()
        API_BASE = "http://127.0.0.1:%d" % port
        env = dict(os.environ)
        for var in list(env):
            if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
                del env[var]
        env["NO_PROXY"] = env["no_proxy"] = "127.0.0.1,localhost"
        env["ETCHER_DOWNLOAD_DIR"] = str(download_dir)
        env["ETCHER_ROOTS"] = "%s:%s" % (roots, download_dir)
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

        print("=== discovery before download ===")
        st = status()
        check("downloaded image not yet discovered",
              by_name(st.get("images"), NAME) is None,
              "images=%s" % [i.get("name") for i in st.get("images", [])])
        drive = by_name(st.get("drives"), "da0")
        check("mock USB da0 discovered (path/size/accessible/not protected)",
              drive is not None and drive.get("path") == str(device_path) and
              drive.get("size") == DEVICE_BYTES and drive.get("accessible") is True and
              drive.get("protected") is False and drive.get("size_known") is True,
              "drive=%s" % (drive,))

        print("=== native download with reference SHA-256 ===")
        code, js, raw = api("POST", "/api/download", body={
            "url": MIRROR_BASE + "/" + NAME, "name": NAME, "sha256": ref_sha})
        check("POST /api/download (reference sha256) -> 202 {ok:true}",
              code == 202 and isinstance(js, dict) and js.get("ok") is True,
              "code=%s body=%s" % (code, raw[:400]))
        if code != 202:
            raise AbortSuite()
        d = wait_download()
        check("download done / not busy / no error",
              d.get("state") == "done" and d.get("busy") is False and d.get("error") == "",
              "download=%s" % (d,))
        check("download bytes==total==image size, sha256==reference, path in download dir",
              d.get("bytes") == len(image) and d.get("total") == len(image) and
              d.get("sha256") == ref_sha and d.get("path") == str(downloaded),
              "download=%s want_sha=%s" % (d, ref_sha))
        got = downloaded.read_bytes() if downloaded.is_file() else None
        check("downloaded file bytes exact (sha256==reference)",
              got == image and hashlib.sha256(got or b"").hexdigest() == ref_sha,
              "size=%s want=%d first_diff=%s" %
              (None if got is None else len(got), len(image),
               None if got is None else first_diff(got, image)))
        with mirror.lock:
            hits = list(mirror.requests)
        check("mirror served the image from loopback (>=1 hit, this path only)",
              hits.count("/" + NAME) >= 1 and
              all(h == "/" + NAME for h in hits), "requests=%s" % (hits,))

        print("=== downloaded image is detected ===")
        entry = wait_image(NAME)
        check("image discovered after download (path/size/kind=img)",
              entry is not None and entry.get("path") == str(downloaded) and
              entry.get("size") == len(image) and entry.get("kind") == "img",
              "entry=%s" % (entry,))
        if entry is None:
            raise AbortSuite()

        print("=== flash guards: wrong confirmation refused ===")
        check("mock device still holds its pre-flash pattern",
              device_path.read_bytes() == expected_device, "")
        # Preview options: every flash option except confirm. The
        # confirm string is sent only to the final /api/flash call.
        flash_opts = {
            "source": entry.get("path"), "device": str(device_path),
            "mode": "image", "uuid": "keep", "fill": False, "reserve": False,
            "overwrite": False, "verify": True, "sha256": ref_sha,
        }
        pcode, pjs, praw, _token = preview_token("/api/flash/preview", flash_opts)
        token = check_preview("flash da0", pcode, pjs, praw, "da0", DEVICE_BYTES)
        if pcode != 200 or not token:
            raise AbortSuite()
        code, js, raw = api("POST", "/api/flash", body={
            "token": token, "confirm": "ERASE wrong0"})
        err = js.get("error", "") if isinstance(js, dict) else raw
        check("wrong confirmation at final -> 400 confirmation mismatch (ERASE da0 expected)",
              code == 400 and "confirmation mismatch" in err and "ERASE da0" in err,
              "code=%s body=%s" % (code, raw[:400]))
        check("wrong confirmation wrote nothing",
              device_path.read_bytes() == expected_device, "")

        print("=== flash: uuid=keep fill=false reserve=false overwrite=false verify=true ===")
        # Fresh preview+token for the real attempt (a token may be
        # consumed/invalidated by the wrong-confirm attempt above).
        code, js, raw = flash_start(flash_opts, "ERASE da0")
        check("POST /api/flash/preview+final (correct confirmation) -> 202 {ok:true}",
              code == 202 and isinstance(js, dict) and js.get("ok") is True,
              "code=%s body=%s" % (code, raw[:400]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        check("job done / not busy / no error",
              job.get("state") == "done" and job.get("busy") is False and
              job.get("error") in ("", None), "job=%s" % (job,))
        check("job echoes exact options (keep/false/false/false/verify, not dry)",
              job.get("mode") == "image" and job.get("uuid_mode") == "keep" and
              job.get("fill") is False and job.get("reserve") is False and
              job.get("overwrite_all") is False and job.get("verify") is True and
              job.get("dry_run") is False,
              "mode=%r uuid=%r fill=%r reserve=%r overwrite_all=%r verify=%r dry=%r" %
              (job.get("mode"), job.get("uuid_mode"), job.get("fill"),
               job.get("reserve"), job.get("overwrite_all"), job.get("verify"),
               job.get("dry_run")))
        check("job reports no ID patching / no relocation / no reserve",
              job.get("ids_patched") is False and job.get("gpt_relocated") is False and
              job.get("reserve_used") is False and job.get("reserve_bytes") == 0,
              "ids_patched=%r gpt_relocated=%r reserve_used=%r reserve_bytes=%r" %
              (job.get("ids_patched"), job.get("gpt_relocated"),
               job.get("reserve_used"), job.get("reserve_bytes")))
        check("job reference SHA checked against the downloaded source",
              job.get("sha_checked") is True and job.get("sha256") == ref_sha and
              job.get("sha256_ref") == ref_sha,
              "sha_checked=%r sha256=%r ref=%r" %
              (job.get("sha_checked"), job.get("sha256"), job.get("sha256_ref")))
        check("job sizes/source are the downloaded image and mock device",
              job.get("source_size") == len(image) and
              job.get("device_size") == DEVICE_BYTES and
              Path(job.get("source", "")).resolve() == downloaded.resolve() and
              job.get("device") == str(device_path),
              "source_size=%r device_size=%r source=%r device=%r" %
              (job.get("source_size"), job.get("device_size"),
               job.get("source"), job.get("device")))
        analysis = job.get("analysis") if isinstance(job.get("analysis"), dict) else {}
        check("job analysis: GPT, 1 partition, ids_patched=false, not relocated, no reserve",
              analysis.get("table") == "gpt" and analysis.get("partitions") == 1 and
              analysis.get("ids_patched") is False and
              analysis.get("gpt_relocated") is False and analysis.get("reserve") == 0,
              "analysis=%s" % (analysis,))
        check("job message claims a verified write with untouched unused space",
              "verified" in (job.get("message") or "").lower() and
              "untouched" in (job.get("message") or "").lower(),
              "message=%r" % (job.get("message"),))

        print("=== device contents after flash ===")
        disk = device_path.read_bytes()
        check("device size unchanged", len(disk) == DEVICE_BYTES,
              "size=%d want=%d" % (len(disk), DEVICE_BYTES))
        prefix_ok = disk[:len(image)] == image
        check("FULL image equality: device[:image] == downloaded image byte-for-byte",
              prefix_ok,
              "first_diff=%s" % (first_diff(disk[:len(image)], image),))
        check("untouched tail: device[image:] == pre-flash pattern byte-for-byte",
              disk[len(image):] == expected_device[len(image):],
              "first_diff=%s" %
              (first_diff(disk[len(image):], expected_device[len(image):]),))
        verify_structure(disk, "device")

        print("=== clean Linux recovery preset: preserve the image and replace the tail ===")
        preset = dict(flash_opts, pc_recovery=True, uuid="random", fill=True,
                      reserve=True, overwrite=False, verify=False, sha256="")
        # Dry stays dry through the new flow: dry=true is a preview
        # option bound into the token, and the final call carries only
        # {token, confirm} -- it can never flip the job to a write.
        code, js, raw = flash_start(dict(preset, dry=True), "ERASE da0")
        check("preset dry run (preview dry=true -> final {token,confirm}) -> 202",
              code == 202, raw[:400])
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        check("preset dry run stays dry and writes nothing",
              job.get("state") == "done" and job.get("dry_run") is True
              and device_path.read_bytes() == disk, repr(job))
        code, js, raw = flash_start(preset, "ERASE da0")
        check("clean recovery preset -> 202", code == 202, raw[:400])
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        check("preset forces full wipe and verify with UUIDs and GPT unmodified",
              job.get("state") == "done" and job.get("uuid_mode") == "keep" and
              job.get("overwrite_all") is True and job.get("verify") is True and
              job.get("dry_run") is False and job.get("gpt_relocated") is False and
              job.get("sha_checked") is True and job.get("sha256_ref") == ref_sha,
              repr(job))
        disk = device_path.read_bytes()
        check("preset keeps every byte of the downloaded boot image",
              disk[:len(image)] == image)
        check("all remaining sectors replaced instead of retaining old sectors",
              all(disk[i:i + 512] != expected_device[i:i + 512]
                  for i in range(len(image), DEVICE_BYTES, 512)))

        check("source image unmodified by flashing",
              downloaded.read_bytes() == image, "")
        st = status()
        check("still discovered / download idle / server alive at the end",
              by_name(st.get("images"), NAME) is not None and
              st.get("download", {}).get("busy") is False and proc.poll() is None,
              "download=%s" % (st.get("download"),))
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
        if mirror is not None:
            mirror.shutdown()
            mirror.server_close()
            if mirror_thread is not None:
                mirror_thread.join(timeout=5)

    print("")
    print("PASS=%d FAIL=%d" % (PASS, FAIL))
    if FAIL == 0 and os.environ.get("ETCHER_KEEP") != "1":
        shutil.rmtree(sb, ignore_errors=True)
    elif FAIL:
        print("sandbox kept for debugging: %s" % sb)
        try:
            print("server.log tail:\n%s" %
                  (sb / "server.log").read_text(errors="replace")[-2000:])
        except Exception:
            pass
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
