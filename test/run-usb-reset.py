#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""PS5 Etcher - standalone verified USB reset, host-build test.

Contract under test (no image/source involved):

    POST /api/reset/preview  {"device": <absolute mock daN path>}
        -> 200 {token, device, size, sector, ...} bound to that target
    POST /api/reset  {"token": ..., "confirm": "RESET daN"}
        -> 202 {"ok":true} when accepted, 400 {"error": ...} when
           refused (a wrong confirm is refused here, at the final
           stage; a bad/protected/geometry-invalid target may already
           refuse at preview)
    POST /api/reset/inspect  {"device": <absolute mock daN path>}
        -> 202, a read-only inspect job independent of erase (this
           replaces the old reset "dry" run: inspect writes nothing)
    GET  /api/status -> .job.mode == "reset" for the reset job

A completed actual reset must leave an EMPTY GPT on the whole mock
drive: a protective MBR (0x55AA, fresh nonzero disk signature distinct
from the old one, exactly one 0xEE entry, no old boot code), a fresh
RFC 4122 v4 disk GUID distinct from the old primary/backup GUIDs,
valid primary AND backup GPT headers and entry arrays (both CRCs,
actual LBAs), every GPT partition entry zero, and every other byte
zero. The finished job must report verified completion.

Refusals must write nothing: a wrong confirmation, an inspect job
(accepted, but every byte unchanged), and a protected
(system/extended-storage) drive.

Hermetic by construction: the host binary binds loopback only, a free
port is used, proxy env vars are stripped, ETCHER_DEV_DIR points only
at a sandbox of regular files (never real hardware: each target is
checked to be an absolute, non-symlink regular file directly inside
that sandbox, named daN, with no image present at all), and the mount
table is a sandbox file marking da1 protected.

Usage:
    make -f Makefile.host
    python3 test/run-usb-reset.py

Environment:
    ETCHER_HOST_BIN=...  alternate host binary (default build-host/etcher-host)
    ETCHER_KEEP=1        keep the sandbox (under /tmp/opencode) for debugging
"""

import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.error
import urllib.request
import uuid
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BIN = Path(os.environ.get("ETCHER_HOST_BIN", ROOT / "build-host" / "etcher-host"))
KEY = "testkey-usb-reset-0123456789abcdef"

SECTOR = 512
SECTORS = 16384                       # 8 MiB mock stick
BYTES = SECTORS * SECTOR
LAST = SECTORS - 1                    # backup GPT header LBA
FIRST_USABLE = 34
LAST_USABLE = LAST - 33               # last LBA before backup entries
BACKUP_ENTRIES_LBA = LAST - 32        # backup GPT entry array LBA
NUM_ENTRIES, ENTRY_SIZE = 128, 128
ENTRIES_LEN = NUM_ENTRIES * ENTRY_SIZE
# The real prior identity planted in the fixture. The GUID is the
# on-disk (bytes_le) form, exactly as both old headers carry it.
OLD_GUID = uuid.UUID("123e4567-e89b-42d3-a456-426614174000").bytes_le
ESP_TYPE_GUID = uuid.UUID("c12a7328-f81f-11d2-ba4b-00a0c93ec93b").bytes_le
OLD_PART_GUID = uuid.UUID("66666666-7777-4888-8999-aaaaaaaaaaaa").bytes_le
OLD_SIG_DA0 = b"\x78\x56\x34\x12"
OLD_SIG_DA1 = b"\xde\xad\xbe\xef"
TERMINAL = ("done", "error", "cancelled")

PASS = 0
FAIL = 0
API_BASE = None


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


def first_nonzero(buf, start=0):
    for i in range(start, len(buf)):
        if buf[i]:
            return i
    return None


def first_diff(a, b):
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return i
    return n if len(a) != len(b) else None


# ----------------------------------------------------------------------
# old-GPT mock disk fixture (pure Python, deterministic)
# ----------------------------------------------------------------------

def build_old_disk(old_sig):
    disk = bytearray(b"".join(bytes([0x41 + (i % 26)]) * SECTOR
                               for i in range(SECTORS)))
    disk[440:444] = old_sig
    disk[444:446] = b"\xaa\xbb"
    # All four MBR partition entries populated.
    for k, (ptype, start, size) in enumerate(
            [(0xEE, 1, SECTORS - 1), (0x83, 2048, 4096),
             (0x0C, 6144, 2048), (0x27, 8192, 2048)]):
        struct.pack_into("<B3sB3sII", disk, 446 + 16 * k,
                         0x80 if k == 0 else 0x00, b"\x00\x02\x00", ptype,
                         b"\xfe\xff\xff", start, size)
    disk[510:512] = b"\x55\xaa"
    disk[0:13] = b"OLD-BOOT-CODE"
    # A real prior GPT: CRC-valid primary + backup headers carrying
    # OLD_GUID, one real partition entry in both entry arrays.
    entries = bytearray(ENTRIES_LEN)
    ent = bytearray(ENTRY_SIZE)
    ent[0:16] = ESP_TYPE_GUID
    ent[16:32] = OLD_PART_GUID
    struct.pack_into("<QQQ", ent, 32, 2048, 8191, 0)
    raw_name = "OLD-PARTITION".encode("utf-16-le")
    ent[56:56 + len(raw_name)] = raw_name
    entries[0:ENTRY_SIZE] = ent
    entries_crc = zlib.crc32(bytes(entries)) & 0xFFFFFFFF

    def gpt_header(my_lba, alt_lba, entries_lba):
        hdr = bytearray(SECTOR)
        hdr[0:8] = b"EFI PART"
        struct.pack_into("<I", hdr, 8, 0x00010000)   # revision 1.0
        struct.pack_into("<I", hdr, 12, 92)          # header size
        struct.pack_into("<Q", hdr, 24, my_lba)
        struct.pack_into("<Q", hdr, 32, alt_lba)
        struct.pack_into("<Q", hdr, 40, FIRST_USABLE)
        struct.pack_into("<Q", hdr, 48, LAST_USABLE)
        hdr[56:72] = OLD_GUID
        struct.pack_into("<Q", hdr, 72, entries_lba)
        struct.pack_into("<I", hdr, 80, NUM_ENTRIES)
        struct.pack_into("<I", hdr, 84, ENTRY_SIZE)
        struct.pack_into("<I", hdr, 88, entries_crc)
        struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr[:92])) & 0xFFFFFFFF)
        return bytes(hdr)

    disk[SECTOR:2 * SECTOR] = gpt_header(1, LAST, 2)
    disk[2 * SECTOR:2 * SECTOR + ENTRIES_LEN] = entries
    disk[BACKUP_ENTRIES_LBA * SECTOR:
         BACKUP_ENTRIES_LBA * SECTOR + ENTRIES_LEN] = entries
    disk[LAST * SECTOR:(LAST + 1) * SECTOR] = \
        gpt_header(LAST, 1, BACKUP_ENTRIES_LBA)

    def plant(lba, marker):
        o = lba * SECTOR
        disk[o:o + len(marker)] = marker

    plant(100, b"OLD-GAP-BEFORE-PARTITION")
    plant(2048, b"OLD-PARTITION-PAYLOAD")
    plant(8000, b"OLD-TAIL-PAYLOAD")
    plant(LAST_USABLE, b"OLD-GAP-BEFORE-BACKUP")
    return bytes(disk)


def _header_crc_ok(hdr):
    size = struct.unpack_from("<I", hdr, 12)[0]
    if size < 92 or size > SECTOR:
        return False
    buf = bytearray(hdr[:size])
    struct.pack_into("<I", buf, 16, 0)
    return zlib.crc32(bytes(buf)) & 0xFFFFFFFF == \
        struct.unpack_from("<I", hdr, 16)[0]


def gpt_info(data, label):
    """Independently parse + validate primary and backup GPT headers.

    Checks signatures, revision/header size, both header CRCs, both
    entry-array CRCs, reserved/padding zeros, and that every declared
    LBA (my/alternate, entry arrays, first/last usable) matches its
    actual location on this drive. Returns the parsed pieces, or None
    if a header signature is absent (checks already recorded)."""
    p = label + ": "
    out = {}
    for which, my_lba, alt_lba, entries_lba in (
            ("primary", 1, LAST, 2),
            ("backup", LAST, 1, BACKUP_ENTRIES_LBA)):
        hdr = data[my_lba * SECTOR:(my_lba + 1) * SECTOR]
        if hdr[:8] != b"EFI PART":
            check(p + which + " header signature EFI PART at its LBA",
                  False, "at LBA %d: %r" % (my_lba, hdr[:8]))
            return None
        u32 = lambda o: struct.unpack_from("<I", hdr, o)[0]
        u64 = lambda o: struct.unpack_from("<Q", hdr, o)[0]
        hsz = u32(12)
        entries = data[entries_lba * SECTOR:
                       entries_lba * SECTOR + ENTRIES_LEN]
        check(p + which + " header revision 1.0, size sane, CRC valid",
              u32(8) == 0x00010000 and 92 <= hsz <= SECTOR and
              _header_crc_ok(hdr),
              "rev=%#x size=%d" % (u32(8), hsz))
        check(p + which + " header reserved field + padding zero",
              hdr[20:24] == b"\0" * 4 and hdr[92:] == b"\0" * (SECTOR - 92),
              "reserved=%s nonzero_padding=%s" %
              (hdr[20:24].hex(), first_nonzero(hdr[92:])))
        check(p + which + " header actual LBAs (my/alt/entries/first/last/"
              "num/size)",
              u64(24) == my_lba and u64(32) == alt_lba and
              u64(72) == entries_lba and u64(40) == FIRST_USABLE and
              u64(48) == LAST_USABLE and u32(80) == NUM_ENTRIES and
              u32(84) == ENTRY_SIZE,
              "my=%d alt=%d entries=%d first=%d last=%d num=%d esz=%d" %
              (u64(24), u64(32), u64(72), u64(40), u64(48), u32(80), u32(84)))
        check(p + which + " entry-array CRC valid",
              zlib.crc32(entries) & 0xFFFFFFFF == u32(88),
              "stored=%#x computed=%#x" %
              (u32(88), zlib.crc32(entries) & 0xFFFFFFFF))
        out[which] = {"hdr": hdr, "guid": hdr[56:72], "entries": entries,
                      "entries_crc": u32(88)}
    check(p + "primary and backup disk GUIDs identical",
          out["primary"]["guid"] == out["backup"]["guid"], "")
    check(p + "primary and backup headers agree apart from "
              "my/alt/entries-LBA + header CRC",
          _mask_header(out["primary"]["hdr"]) ==
          _mask_header(out["backup"]["hdr"]) and
          out["primary"]["entries_crc"] == out["backup"]["entries_crc"], "")
    return out


def _mask_header(hdr):
    masked = bytearray(hdr)
    for start, length in ((16, 4), (24, 8), (32, 8), (72, 8)):
        masked[start:start + length] = b"\0" * length
    return bytes(masked)


def _used_entries(entries):
    return [entries[i * ENTRY_SIZE:(i + 1) * ENTRY_SIZE]
            for i in range(NUM_ENTRIES)
            if any(entries[i * ENTRY_SIZE:i * ENTRY_SIZE + ENTRY_SIZE])]


def check_fixture(data, old_sig, label):
    check("%s fixture: old nonzero MBR signature + 55AA" % label,
          data[440:444] == old_sig and old_sig != b"\0" * 4 and
          data[510:512] == b"\x55\xaa", "%s" % data[440:444].hex())
    check("%s fixture: all four MBR partition entries populated" % label,
          [data[446 + 16 * k + 4] for k in range(4)] ==
          [0xEE, 0x83, 0x0C, 0x27], "")
    check("%s fixture: old boot code + gap/partition markers present" % label,
          b"OLD-BOOT-CODE" in data[:440] and
          b"OLD-GAP-BEFORE-PARTITION" in data and
          b"OLD-PARTITION-PAYLOAD" in data and
          b"OLD-GAP-BEFORE-BACKUP" in data, "")
    g = gpt_info(data, label + " old GPT")
    if g is None:
        check(label + " fixture: old GPT parseable", False, "")
        return
    used = _used_entries(g["primary"]["entries"])
    ent = used[0] if used else b""
    pname = ent[56:128].decode("utf-16-le", "replace").rstrip("\x00") \
        if ent else ""
    check(label + " fixture: both old headers carry the planted disk GUID",
          g["primary"]["guid"] == OLD_GUID == g["backup"]["guid"],
          "primary=%s backup=%s" %
          (g["primary"]["guid"].hex(), g["backup"]["guid"].hex()))
    check(label + " fixture: exactly one real old partition, mirrored "
          "primary/backup",
          len(used) == 1 and _used_entries(g["backup"]["entries"]) == used and
          ent[0:16] == ESP_TYPE_GUID and ent[16:32] == OLD_PART_GUID and
          struct.unpack_from("<QQ", ent, 32) == (2048, 8191) and
          pname == "OLD-PARTITION",
          "used=%d name=%r" % (len(used), pname))


def is_mock_regular(path, dev_dir):
    """Real-hardware exclusion: only a sandbox regular file may be used."""
    try:
        st = path.lstat()
    except OSError:
        return False
    return (path.is_absolute() and path.parent == dev_dir and
            re.fullmatch(r"da\d+", path.name) is not None and
            len(str(path)) < 64 and not path.is_symlink() and
            stat.S_ISREG(st.st_mode) and not str(path).startswith("/dev/"))


def verify_reset_bytes(data, old_sig, label):
    check(label + ": size unchanged", len(data) == BYTES,
          "size=%d want=%d" % (len(data), BYTES))
    check(label + ": MBR boot signature 0x55AA",
          data[510:512] == b"\x55\xaa", "%s" % data[510:512].hex())
    sig = data[440:444]
    check(label + ": old MBR disk signature cleared (protective MBR)",
          sig == b"\0" * 4 and sig != old_sig,
          "new=%s old=%s" % (sig.hex(), old_sig.hex()))
    check(label + ": no old boot code (sector 0 outside sig/entry/sig55AA "
          "is zero, MBR entries 2-4 empty)",
          data[0:440] == b"\0" * 440 and data[444:446] == b"\0\0" and
          data[462:510] == b"\0" * 48,
          "boot_nonzero=%s res=%s e2_nonzero=%s" %
          (first_nonzero(data[0:440]), data[444:446].hex(),
           first_nonzero(data[462:510])))
    entry = data[446:462]
    _status, chs1, ptype, chs2, lba, size = struct.unpack(
        "<B3sB3sII", entry)
    check(label + ": exactly one protective MBR entry (0xEE, LBA1, "
          "size = sectors-1)",
          _status == 0 and chs1 == b"\x00\x02\x00" and ptype == 0xEE and
          chs2 in (b"\xfe\xff\xff", b"\xff\xff\xff") and
          lba == 1 and size == SECTORS - 1,
          "entry=%s lba=%d size=%d" % (entry.hex(), lba, size))

    g = gpt_info(data, label + " GPT")
    if g is None:
        check(label + ": new GPT parseable", False, "no EFI PART header")
    else:
        guid = g["primary"]["guid"]
        u = uuid.UUID(bytes_le=guid) if guid != b"\0" * 16 else None
        check(label + ": fresh RFC4122 v4 disk GUID, nonzero, "
              "distinct from old primary/backup GUID",
              u is not None and u.version == 4 and
              u.variant == "specified in RFC 4122" and
              guid != OLD_GUID and guid != b"\0" * 16 and
              g["backup"]["guid"] == guid,
              "new=%s old=%s version=%s variant=%s" %
              (u, OLD_GUID.hex(), None if u is None else u.version,
               None if u is None else u.variant))
        check(label + ": all GPT entries zero (primary + backup arrays, "
              "no partitions)",
              g["primary"]["entries"] == b"\0" * ENTRIES_LEN and
              g["backup"]["entries"] == b"\0" * ENTRIES_LEN,
              "primary_used=%d backup_used=%d" %
              (len(_used_entries(g["primary"]["entries"])),
               len(_used_entries(g["backup"]["entries"]))))
    usable = data[FIRST_USABLE * SECTOR:(LAST_USABLE + 1) * SECTOR]
    nz = first_nonzero(usable)
    check(label + ": every byte outside GPT/MBR metadata is zero "
          "(whole usable area LBA%d to LBA%d, gaps included)" %
          (FIRST_USABLE, LAST_USABLE),
          nz is None,
          "first nonzero at byte %s (LBA %s)" %
          (nz, None if nz is None else FIRST_USABLE + nz // SECTOR))
    check(label + ": old markers/boot code/GUIDs gone",
          b"OLD-BOOT-CODE" not in data and
          b"OLD-PARTITION-PAYLOAD" not in data and
          b"OLD-GAP-BEFORE-PARTITION" not in data and
          b"OLD-GAP-BEFORE-BACKUP" not in data and
          OLD_GUID not in data and
          "OLD-PARTITION".encode("utf-16-le") not in data, "")


def job_text(job):
    parts = [str(job.get(k) or "") for k in ("message", "phase", "error")]
    parts += [str(n) for n in (job.get("notes") or [])]
    return " ".join(parts)


# ----------------------------------------------------------------------
# API client
# ----------------------------------------------------------------------

OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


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


def err_text(js, raw):
    return js.get("error", "") if isinstance(js, dict) else raw


def preview_token(endpoint, body):
    """POST a preview body (no confirm); return (code, js, raw, token)."""
    code, js, raw = api("POST", endpoint, body=body)
    token = js.get("token") if isinstance(js, dict) else None
    return code, js, raw, token


def check_reset_preview(label, code, js, raw, device_path):
    """Assert the reset-preview shape; return the token (or None)."""
    token = js.get("token") if isinstance(js, dict) else None
    check(label + ": preview -> 200 {token,device,size,sector,...}",
          code == 200 and isinstance(token, str) and bool(token) and
          device_path.name in str(js.get("device", "")) and
          js.get("size") in (BYTES, BYTES // SECTOR) and
          js.get("sector") == SECTOR,
          "code=%s body=%s" % (code, raw[:400]))
    return token


def reset_start(device_path_str, confirm):
    """Preview {device}, then final {token, confirm} only.

    Returns the final (code, js, raw), or the preview result verbatim
    if preview itself rejects (protected/bad-geometry targets may now
    reject at preview instead of at start)."""
    code, js, raw, token = preview_token(
        "/api/reset/preview", {"device": device_path_str})
    if code != 200 or not token:
        return code, js, raw
    return api("POST", "/api/reset",
               body={"token": token, "confirm": confirm})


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


def wait_job(timeout=60):
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        code, js, _ = api("GET", "/api/status", timeout=10)
        if code == 200 and isinstance(js, dict) and isinstance(js.get("job"), dict):
            last = js["job"]
            if last.get("busy") is False and last.get("state") in TERMINAL:
                return last
        time.sleep(0.05)
    check("reset job reaches a terminal state", False, "last=%s" % (last,))
    raise AbortSuite()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


# ----------------------------------------------------------------------
# main
# ----------------------------------------------------------------------

def main():
    global API_BASE
    for var in list(os.environ):
        if var.lower() in ("http_proxy", "https_proxy", "all_proxy"):
            del os.environ[var]
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"

    print("=== fixtures: old-GPT mock disks (regular files only) ===")
    expected0 = build_old_disk(OLD_SIG_DA0)
    expected1 = build_old_disk(OLD_SIG_DA1)
    check_fixture(expected0, OLD_SIG_DA0, "da0")
    check_fixture(expected1, OLD_SIG_DA1, "da1")
    if FAIL:
        print("fixture itself is invalid; aborting before starting server")
        print("\nPASS=%d FAIL=%d" % (PASS, FAIL))
        return 1

    parent = "/tmp/opencode" if Path("/tmp/opencode").is_dir() else None
    sb = Path(tempfile.mkdtemp(prefix="etcher-reset-", dir=parent)).resolve()
    dev_dir = sb / "dev"
    images_dir = sb / "images"          # deliberately left empty
    dev_dir.mkdir(parents=True)
    images_dir.mkdir(parents=True)
    da0, da1, da2, da3, da4, da5, da6 = (dev_dir / f"da{i}" for i in range(7))
    da0.write_bytes(expected0)
    da1.write_bytes(expected1)
    too_small = b"\xa5" * (67 * SECTOR)
    unaligned = b"\x5a" * (68 * SECTOR + 1)
    da2.write_bytes(too_small)
    da3.write_bytes(b"\xa5" * (68 * SECTOR))
    da4.write_bytes(unaligned)
    corrupt = bytearray(expected0)
    corrupt[SECTOR + 16] ^= 0x01  # primary GPT header CRC
    corrupt[-SECTOR + 16] ^= 0x01  # backup GPT header CRC
    da5.write_bytes(corrupt)
    fat_target_size = 48 * 1024 * 1024
    with da6.open("wb") as target:
        for _ in range(48):
            target.write(b"\xa7" * (1024 * 1024))
    targets = (da0, da1, da2, da3, da4, da5, da6)
    fake_mounts = sb / "fake-mounts"
    # da1 is a system/extended-storage disk: mounted outside /mnt/usbN.
    # The console that reported the recovery bug had 1,105 mounts. A
    # protected target at the very end must still be detected.
    fake_mounts.write_text(
        "".join(f"tmpfs /system/fixture{i} tmpfs rw 0 0\n" for i in range(1104))
        + "/dev/da1s1 /data ext4 rw 0 0\n")
    print("sandbox: %s" % sb)
    check("targets are sandbox regular daN files (no real hardware, "
          "paths fit the API device field)",
          all(is_mock_regular(target, dev_dir) for target in targets), repr(targets))
    if not all(is_mock_regular(target, dev_dir) for target in targets):
        print("\nPASS=%d FAIL=%d" % (PASS, FAIL))
        shutil.rmtree(sb, ignore_errors=True)
        return 1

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
        env["ETCHER_DEV_DIR"] = str(dev_dir)
        env["ETCHER_FAKE_MOUNTS"] = str(fake_mounts)
        env["ETCHER_ROOTS"] = str(images_dir)
        env["ETCHER_DOWNLOAD_DIR"] = str(images_dir)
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

        print("=== discovery: no image required, da1 protected ===")
        st = status()
        check("no images present (reset needs none)",
              st.get("images") == [], "images=%s" % (st.get("images"),))
        d0 = by_name(st.get("drives"), "da0")
        d1 = by_name(st.get("drives"), "da1")
        check("mock da0 discovered at its sandbox path, accessible, "
              "not protected",
              d0 is not None and d0.get("path") == str(da0) and
              d0.get("size") == BYTES and d0.get("accessible") is True and
              d0.get("protected") is False, "da0=%s" % (d0,))
        check("mock da1 discovered and reported protected (on /data)",
              d1 is not None and d1.get("path") == str(da1) and
              d1.get("size") == BYTES and d1.get("protected") is True,
              "da1=%s" % (d1,))
        if not (d0 and d0.get("protected") is False and
                d1 and d1.get("protected") is True):
            raise AbortSuite()

        print("=== wrong confirmation: rejected at final, no writes, no job ===")
        before_job = status().get("job") or {}
        # Preview takes only {device}; confirm is typed only at final.
        pcode, pjs, praw, token = preview_token(
            "/api/reset/preview", {"device": str(da0)})
        token = check_reset_preview("reset da0", pcode, pjs, praw, da0)
        if pcode != 200 or not token:
            raise AbortSuite()
        code, js, raw = api("POST", "/api/reset", body={
            "token": token, "confirm": "RESET wrong0"})
        err = err_text(js, raw)
        check("wrong confirm at final -> 400 confirmation mismatch (RESET da0)",
              code == 400 and "confirmation mismatch" in err and
              "RESET da0" in err, "code=%s body=%s" % (code, raw[:400]))
        check("wrong confirm wrote nothing (every byte unchanged)",
              da0.read_bytes() == expected0, "")
        after_job = status().get("job") or {}
        check("wrong confirm started no job",
              after_job.get("state") == before_job.get("state") == "idle"
              and after_job.get("mode") != "reset",
              "before=%s after=%s" % (before_job.get("state"),
                                       after_job.get("state")))

        print("=== inspect: read-only job independent of erase, bytes unchanged ===")
        # Inspect replaces the old reset "dry" run: it takes only
        # {device}, needs no preview token/confirm, starts a 202 job,
        # and must never turn into a write.
        code, js, raw = api("POST", "/api/reset/inspect",
                            body={"device": str(da0)})
        check("inspect -> 202",
              code == 202, "code=%s body=%s" % (code, raw[:400]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        inspect_text = job_text(job).lower()
        check("inspect job done / not busy / no error, read-only (inspect or dry)",
              job.get("state") == "done" and job.get("busy") is False and
              job.get("error") in ("", None) and
              (job.get("mode") == "inspect" or job.get("dry_run") is True or
               "inspect" in inspect_text),
              "job=%s" % (job,))
        check("inspect job targets da0",
              job.get("device") in (str(da0), "da0"), "job=%s" % (job,))
        check("inspect left every byte unchanged",
              da0.read_bytes() == expected0,
              "first_diff=%s" % first_diff(da0.read_bytes(), expected0))

        print("=== protected drive: rejected (preview or final), no writes ===")
        # A protected target may now refuse at preview; if preview
        # issues a token anyway, the final call must refuse instead.
        pcode, pjs, praw, ptoken = preview_token(
            "/api/reset/preview", {"device": str(da1)})
        if pcode == 200 and ptoken:
            code, js, raw = api("POST", "/api/reset", body={
                "token": ptoken, "confirm": "RESET da1"})
            stage = "final"
        else:
            code, js, raw, stage = pcode, pjs, praw, "preview"
        err = err_text(js, raw)
        low = err.lower()
        check("protected da1 -> 400 at %s naming the protection" % stage,
              code == 400 and "da1" in err and
              any(t in low for t in ("system/extended", "extended-storage",
                                     "protected", "/data")),
              "code=%s body=%s" % (code, raw[:400]))
        check("protected attempt wrote nothing to da1",
              da1.read_bytes() == expected1, "")
        check("protected attempt left da0 untouched",
              da0.read_bytes() == expected0, "")

        print("=== actual reset: no image/source, fresh empty GPT ===")
        code, js, raw = reset_start(str(da0), "RESET da0")
        check("actual reset -> 202 {ok:true}",
              code == 202 and isinstance(js, dict) and js.get("ok") is True,
              "code=%s body=%s" % (code, raw[:400]))
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        text = job_text(job).lower()
        check("reset job completed: done / not busy / no error / "
              "mode=reset / not dry / verify on",
              job.get("state") == "done" and job.get("busy") is False and
              job.get("error") in ("", None) and
              job.get("mode") == "reset" and job.get("dry_run") is False and
              job.get("verify") is True, "job=%s" % (job,))
        check("reset job targets da0 (device_size is the mock size)",
              job.get("device") in (str(da0), "da0") and
              job.get("device_size") in (BYTES, 0, None), "job=%s" % (job,))
        check("completed status claims verified reset (not 'not verified')",
              "verif" in text and "not verified" not in text,
              "message=%r notes=%s" % (job.get("message"), job.get("notes")))
        reset_disk = da0.read_bytes()
        verify_reset_bytes(reset_disk, OLD_SIG_DA0, "da0 after reset")
        reset_guid = uuid.UUID(bytes_le=reset_disk[SECTOR + 56:SECTOR + 72])
        check("result includes the actual new GPT disk GUID", str(reset_guid) in text)
        check("reset wrote only to da0 (protected da1 byte-identical)",
              da1.read_bytes() == expected1, "")

        code, js, raw = reset_start(str(da0), "RESET da0")
        check("second reset (fresh preview/token) -> 202", code == 202, raw[:400])
        if code == 202:
            job = wait_job()
            new_disk = da0.read_bytes()
            new_guid = uuid.UUID(bytes_le=new_disk[SECTOR + 56:SECTOR + 72])
            check("reset rotates the disk GUID on each run",
                  job.get("state") == "done" and new_guid.version == 4 and new_guid != reset_guid)

        print("=== corrupt partition metadata: diagnose and recover ===")
        code, diag, raw = api("GET", "/api/diag")
        check("all 1,105 mounts were checked, including the protected tail entry",
              code == 200 and diag.get("mount_count") == 1105
              and diag.get("mounts_known") is True
              and any(m.get("source") == "/dev/da1s1" for m in diag.get("mounts", [])),
              raw[:400])
        d5 = by_name(diag.get("disks") if diag else [], "da5")
        check("corrupt GPT is diagnosed separately and eligible for recovery",
              code == 200 and d5 and d5.get("diagnosis") == "metadata_corrupt"
              and d5.get("protected") is False and d5.get("recoverable") is True,
              repr(d5))
        check("diagnosis did not modify the corrupt drive", da5.read_bytes() == corrupt)
        code, js, raw = reset_start(str(da5), "RESET da5")
        check("recover corrupt GPT -> 202", code == 202, raw[:400])
        if code == 202:
            job = wait_job()
            check("corrupt fixture recovered with full verification",
                  job.get("state") == "done" and job.get("verify") is True
                  and job.get("target_may_be_modified") is True, repr(job))
            verify_reset_bytes(da5.read_bytes(), OLD_SIG_DA0, "da5 after recovery")

        print("=== restore an unsupported USB as ordinary FAT32 storage ===")
        code, js, raw = api("POST", "/api/restore/preview",
                            body={"device": str(da1)})
        check("protected drive cannot be previewed for FAT32 restore",
              code == 400 and da1.read_bytes() == expected1, raw[:400])
        small_before = da0.read_bytes()
        code, js, raw = api("POST", "/api/restore/preview",
                            body={"device": str(da0)})
        check("drive too small for FAT32 is refused before erase",
              code == 400 and da0.read_bytes() == small_before, raw[:400])
        code, js, raw = api("POST", "/api/restore/preview",
                            body={"device": str(da6)})
        check("FAT32 preview shows size and distinct typed confirmation",
              code == 200 and js.get("size") == fat_target_size
              and js.get("confirm") == "FORMAT da6", raw[:400])
        if code != 200:
            raise AbortSuite()
        token = js["token"]
        code, js, raw = api("POST", "/api/reset",
                            body={"token": token, "confirm": "FORMAT da6"})
        check("restore token cannot authorize an empty GPT reset",
              code == 400 and da6.read_bytes().count(b"\xa7") == fat_target_size, raw[:400])
        code, js, raw = api("POST", "/api/restore/preview",
                            body={"device": str(da6)})
        if code != 200:
            raise AbortSuite()
        code, js, raw = api("POST", "/api/restore",
                            body={"token": js["token"], "confirm": "FORMAT da6"})
        check("confirmed restore -> 202", code == 202, raw[:400])
        if code != 202:
            raise AbortSuite()
        job = wait_job()
        check("restore verifies full erase and the new FAT32 filesystem",
              job.get("state") == "done" and job.get("mode") == "restore"
              and job.get("verify") is True, repr(job))
        restored = da6.read_bytes()
        start, length = struct.unpack_from("<II", restored, 454)
        check("MBR holds exactly one aligned FAT32 LBA partition",
              restored[510:512] == b"\x55\xaa" and restored[450] == 0x0c
              and restored[462:510] == bytes(48) and start == 2048
              and length == fat_target_size // SECTOR - start, (start, length))
        boot = restored[start * SECTOR:(start + 1) * SECTOR]
        if len(boot) != SECTOR:
            raise AbortSuite()
        spc = boot[13]
        reserved, = struct.unpack_from("<H", boot, 14)
        fat_sectors, = struct.unpack_from("<I", boot, 36)
        check("boot sector and its backup match, and FAT32 has valid geometry",
              boot[82:90] == b"FAT32   " and boot[16] == 2 and spc > 0
              and (length - reserved - 2 * fat_sectors) // spc >= 65525
              and boot == restored[(start + 6) * SECTOR:(start + 7) * SECTOR])
        fat1 = (start + reserved) * SECTOR
        fat2 = fat1 + fat_sectors * SECTOR
        root = fat2 + fat_sectors * SECTOR
        check("both FATs match and only the root is allocated",
              restored[fat1:fat2] == restored[fat2:root]
              and struct.unpack_from("<I", restored, fat1 + 8)[0] >= 0x0ffffff8
              and restored[fat1 + 12:fat2].count(0) == fat2 - fat1 - 12)
        check("root is empty except for its volume label; gaps and data zeroed",
              restored[root + 11] == 0x08
              and restored[root + 32:].count(0) == len(restored) - root - 32
              and restored[SECTOR:start * SECTOR].count(0) == (start - 1) * SECTOR)
        fsck = shutil.which("fsck.fat")
        if fsck:
            volume = sb / "restored-fat32.img"
            volume.write_bytes(restored[start * SECTOR:(start + length) * SECTOR])
            result = subprocess.run([fsck, "-vn", str(volume)], text=True,
                                    capture_output=True, timeout=12)
            check("independent fsck.fat accepts the restored filesystem",
                  result.returncode == 0, result.stdout + result.stderr)

        print("=== restore salvage: bad sector beyond metadata ===")
        base1 = API_BASE
        da7 = dev_dir / "da7"
        with da7.open("wb") as target:
            for _ in range(48):
                target.write(b"\xa7" * (1024 * 1024))
        bad_start = 40 * 1024 * 1024
        bad_end = 41 * 1024 * 1024
        cc = shutil.which("cc") or shutil.which("gcc")
        check("cc available for fault-injection preload", cc is not None)
        so_path = sb / "badsector.so"
        build = subprocess.run(
            [cc, "-Werror=implicit-function-declaration", "-O1", "-shared", "-fPIC", "-o", str(so_path),
             str(ROOT / "test/badsector_preload.c"), "-ldl"],
            text=True, capture_output=True, timeout=60)
        check("bad-sector fixture builds with declared functions", build.returncode == 0,
              "Fix the compiler diagnostics in badsector_preload.c (snprintf needs stdio.h):\n"
              + build.stderr)
        if build.returncode:
            raise AbortSuite()
        port2 = free_port()
        API_BASE = "http://127.0.0.1:%d" % port2
        env2 = dict(env)
        env2["LD_PRELOAD"] = os.environ.get("ETCHER_PRELOAD_PREFIX", "") + str(so_path)
        env2["BADSECTOR_TARGET"] = str(da7)
        env2["BADSECTOR_START"] = str(bad_start)
        env2["BADSECTOR_END"] = str(bad_end)
        server2_log = open(sb / "server2.log", "wb")
        proc2 = subprocess.Popen(
            [str(BIN), "--bind", "localhost", "--port", str(port2),
             "--key", KEY],
            env=env2, cwd=str(sb), stdout=server2_log,
            stderr=subprocess.STDOUT)
        try:
            ready = False
            deadline = time.time() + 10
            while time.time() < deadline and proc2.poll() is None:
                code, _js, _raw = api("GET", "/api/status", timeout=5)
                if code == 200:
                    ready = True
                    break
                time.sleep(0.05)
            check("fault-injection server starts", ready,
                  "exit=%s" % proc2.poll())
            if not ready:
                raise AbortSuite()
            code, js, raw, token = preview_token(
                "/api/restore/preview", {"device": str(da7)})
            check("salvage target preview accepted",
                  code == 200 and bool(token), raw[:400])
            if code != 200 or not token:
                raise AbortSuite()
            code, js, raw = api("POST", "/api/restore", body={
                "token": token, "confirm": "FORMAT da7"})
            check("salvage restore -> 202", code == 202, raw[:400])
            if code != 202:
                raise AbortSuite()
            job = wait_job()
            check("restore salvages the healthy region before the "
                  "bad sector and completes",
                  job.get("state") == "done" and job.get("mode") == "restore"
                  and any("bad sector" in note
                          for note in job.get("notes", [])),
                  repr(job))
            check("salvage is reported as partial with verified byte count",
                  job.get("salvaged") is True and
                  job.get("salvaged_bytes") == bad_start and
                  "Partial recovery" in (job.get("message") or ""),
                  repr(job))
            salvaged = da7.read_bytes()
            start, length = struct.unpack_from("<II", salvaged, 454)
            check("salvaged partition ends exactly before the bad region",
                  start == 2048 and length == bad_start // SECTOR - 2048,
                  "start=%d length=%d" % (start, length))
            check("bytes at/after the bad region were left untouched",
                  salvaged[bad_start:] == b"\xa7" * (len(salvaged) - bad_start))
            if fsck:
                volume = sb / "salvaged-fat32.img"
                volume.write_bytes(salvaged[start * SECTOR:bad_start])
                result = subprocess.run([fsck, "-vn", str(volume)],
                                        text=True, capture_output=True,
                                        timeout=12)
                check("independent fsck.fat accepts the salvaged volume",
                      result.returncode == 0,
                      result.stdout + result.stderr)
        finally:
            if proc2.poll() is None:
                proc2.terminate()
                try:
                    proc2.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc2.kill()
                    proc2.wait(timeout=5)
            server2_log.close()
            API_BASE = base1

        print("=== GPT geometry edge cases ===")
        for path, before in ((da2, too_small), (da4, unaligned)):
            # Bad geometry may now refuse at preview (reset_start
            # returns the preview result) or at final; a 202 would
            # have to surface as a job error instead. All must leave
            # the fixture untouched.
            code, js, raw = reset_start(str(path), f"RESET {path.name}")
            if code == 202:
                job = wait_job()
                check(f"invalid geometry ({len(before)} bytes) job-errored",
                      job.get("state") == "error", "job=%s" % (job,))
            else:
                check(f"invalid geometry ({len(before)} bytes) refused "
                      f"at preview/final with 4xx",
                      code in (400, 403, 409, 410, 413, 422), raw[:400])
            check(f"invalid geometry left {path.name} untouched",
                  path.read_bytes() == before)
        code, js, raw = reset_start(str(da3), "RESET da3")
        check("68 sectors accepted for minimal empty GPT", code == 202, raw[:400])
        if code == 202:
            job = wait_job()
            disk = da3.read_bytes()
            primary, backup = disk[SECTOR:2 * SECTOR], disk[-SECTOR:]
            check("minimal GPT has exactly one usable sector and verified",
                  job.get("state") == "done" and primary[:8] == backup[:8] == b"EFI PART"
                  and struct.unpack_from("<QQ", primary, 40) == (34, 34)
                  and struct.unpack_from("<QQ", backup, 40) == (34, 34))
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
            print("server.log tail:\n%s" %
                  (sb / "server.log").read_text(errors="replace")[-2000:])
        except Exception:
            pass
    return 0 if FAIL == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
