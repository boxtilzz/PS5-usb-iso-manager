#!/usr/bin/env bash
# PS5 Etcher - end-to-end test suite (host build)
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
PORT=5099
KEY=testkey-0123456789abcdef
mkdir -p "${TMPDIR:-/tmp/opencode}"
SB="$(mktemp -d "${TMPDIR:-/tmp/opencode}/etcher-test-XXXXXX")"
mkdir -p "$SB/images" "$SB/dev"
printf '%s\n' "sandbox: $SB"

PASS=0
FAIL=0
SRV_PID=""

say()  { printf '%s\n' "$*"; }
ok()   { PASS=$((PASS+1)); say "  ok: $*"; }
bad()  { FAIL=$((FAIL+1)); say "  FAIL: $*"; }

cleanup() {
  [ -n "$SRV_PID" ] && kill "$SRV_PID" 2>/dev/null
  wait 2>/dev/null
  [ "${ETCHER_KEEP:-0}" = 1 ] || rm -rf "$SB"
}
trap cleanup EXIT

wait_http() {
  for _ in $(seq 1 50); do
    if curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.2
  done
  return 1
}

wait_job() {
  for _ in $(seq 1 900); do
    local st
    st=$(curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" |
         python3 -c 'import json,sys; print(json.load(sys.stdin)["job"]["state"])')
    # "idle" is terminal for our purposes: flash_start() sets the job to
    # "preparing" synchronously before returning 202, so an idle job here
    # means the request never started a job -- report it at once instead
    # of polling until the 900-iteration timeout.
    case "$st" in
      preparing|filling|writing|sealing|verifying) sleep 0.2 ;;
      *) echo "$st"; return 0 ;;
    esac
    sleep 0.2
  done
  echo "timeout"
  return 1
}

flash() {
  local dev="$1" src="$2" extra="$3"
  python3 - "$dev" "$src" "$extra" "$KEY" "$PORT" <<'EOF'
import json, sys, urllib.error, urllib.request
dev, src, extra, key, port = sys.argv[1:6]
body = {"source": src, "device": dev, "verify": True}
if extra:
    body.update(json.loads(extra))
# New contract: preview carries every flash option except confirm and
# returns a one-use token bound to source/device/options/geometry;
# the final call takes only {token, confirm}. A "confirm" override in
# extra is therefore used only at the final stage, never in preview.
confirm = body.pop("confirm", "ERASE " + dev.split("/")[-1])
headers = {"Content-Type": "application/json", "X-UsbIsoKey": key}
try:
    req = urllib.request.Request("http://127.0.0.1:%s/api/flash/preview" % port,
        data=json.dumps(body).encode(), headers=headers)
    with urllib.request.urlopen(req) as r:
        preview = json.loads(r.read().decode())
except urllib.error.HTTPError as e:
    # Bad target/size/options may now reject at preview instead of start.
    print(e.code, e.read().decode())
    raise SystemExit(0)
token = preview.get("token") if isinstance(preview, dict) else None
if not token:
    print("200 preview without token:", preview)
    raise SystemExit(0)
final = {"token": token, "confirm": confirm}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash" % port,
    data=json.dumps(final).encode(), headers=headers)
try:
    r = urllib.request.urlopen(req)
    print(r.status)
except urllib.error.HTTPError as e:
    print(e.code, e.read().decode())
EOF
}

# ------------------------------------------------------------------
say "=== fixtures ==="

SFDISK="$(command -v sfdisk || echo /usr/sbin/sfdisk)"
TRUNCATE="$(command -v truncate || echo /usr/bin/truncate)"
MKFSVFAT="$(command -v mkfs.vfat || echo /usr/sbin/mkfs.vfat)"
MKFSEXFAT="$(command -v mkfs.exfat || echo /usr/sbin/mkfs.exfat)"
MKFSNTFS="$(command -v mkfs.ntfs || echo /usr/sbin/mkfs.ntfs)"
for t in "$SFDISK" "$TRUNCATE" "$MKFSVFAT"; do
  [ -x "$t" ] || { say "missing tool: $t (apt-get install fdisk dosfstools)"; exit 1; }
done

# 6MB GPT image with two FAT32 partitions, then a plain MBR image
"$TRUNCATE" -s 6M "$SB/images/gpt.iso"
"$MKFSVFAT" -C -F 32 "$SB/part.vfat" 2048 >/dev/null
"$SFDISK" "$SB/images/gpt.iso" >/dev/null <<EOF
label: gpt
unit: sectors
start=2048, size=4096, type=U
start=6144, size=4096, type=U
EOF
dd if="$SB/part.vfat" of="$SB/images/gpt.iso" bs=512 seek=2048 conv=notrunc status=none
dd if="$SB/part.vfat" of="$SB/images/gpt.iso" bs=512 seek=6144 conv=notrunc status=none

truncate -s 2M "$SB/images/mbr.iso"
"$MKFSVFAT" -C -F 16 "$SB/part2.vfat" 1024 >/dev/null
"$SFDISK" "$SB/images/mbr.iso" >/dev/null <<EOF
label: dos
unit: sectors
start=2048, size=2048, type=0c
EOF
dd if="$SB/part2.vfat" of="$SB/images/mbr.iso" bs=512 seek=2048 conv=notrunc status=none

# exFAT and NTFS superfloppy images for ID-rewrite tests
"$TRUNCATE" -s 3M "$SB/images/exfat.iso"
"$MKFSEXFAT" "$SB/images/exfat.iso" >/dev/null 2>&1 || true
"$TRUNCATE" -s 4M "$SB/images/ntfs.iso"
"$MKFSNTFS" -F -f -q "$SB/images/ntfs.iso" >/dev/null 2>&1 || true

python3 - "$SB" <<'EOF'
import sys, os
sb = sys.argv[1]
with open(os.path.join(sb, "images/gpt.iso"), "r+b") as f:
    f.seek(0x8001)
    f.write(b"CD001")  # hybrid ISO marker

# fake PS5 PUP (1MB minus a non-sector tail so padding is exercised)
pup_len = 1024 * 1024 - 300
data = b"PS5UPD" + os.urandom(pup_len - 6)
with open(os.path.join(sb, "images/PS5UPDATE.PUP"), "wb") as f:
    f.write(data)

# too-big image (9MB)
with open(os.path.join(sb, "images/big.iso"), "wb") as f:
    f.write(os.urandom(9 * 1024 * 1024))

# .xz variants of mbr.iso for staging regressions (section 6l below):
# single stream, two concatenated streams (decoded = mbr.iso), and a
# valid stream plus garbage tail that must be refused while staging.
import lzma
raw = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
open(os.path.join(sb, "images/mbr.iso.xz"), "wb").write(
    lzma.compress(raw, format=lzma.FORMAT_XZ))
half = len(raw) // 2
open(os.path.join(sb, "images/mbr.iso.xz.concat"), "wb").write(
    lzma.compress(raw[:half], format=lzma.FORMAT_XZ) +
    lzma.compress(raw[half:], format=lzma.FORMAT_XZ))
open(os.path.join(sb, "images/mbr.iso.xz.garbage"), "wb").write(
    lzma.compress(raw, format=lzma.FORMAT_XZ) + b"GARBAGE-TAIL")

# devices: da0/da1 = 8MB pre-filled with 0x41, da2 = 1MB (too small for PUP)
for name, size in (("da0", 8), ("da1", 8), ("da2", 1), ("da3", 8),
                   ("da4", 1024), ("da5", 8)):
    with open(os.path.join(sb, "dev", name), "wb") as f:
        f.write(b"\x41" * (size * 1024 * 1024))

import hashlib
h = hashlib.sha256(open(os.path.join(sb, "images/PS5UPDATE.PUP"), "rb").read()).hexdigest()
open(os.path.join(sb, "pup.sha256"), "w").write(h)
EOF
ok "fixtures created"

export ETCHER_ROOTS="$SB/images"
export ETCHER_DEV_DIR="$SB/dev"
# Hermetic mount table: the file-backed sandbox devices are not mounted
# anywhere, and this keeps the suite independent of the host's real
# /proc/self/mounts contents (mount-parser behaviour is covered by
# separate unit tests). An empty table = no da* disk is mounted.
: > "$SB/fake-mounts"
export ETCHER_FAKE_MOUNTS="$SB/fake-mounts"

say "=== server ==="
"${ETCHER_HOST_BIN:-$ROOT/build-host/etcher-host}" --port "$PORT" --key "$KEY" >"$SB/server.log" 2>&1 &
SRV_PID=$!
wait_http && ok "server reachable" || { bad "server did not start"; cat "$SB/server.log"; exit 1; }

say "=== 1. access control (header-only auth) ==="
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/status")
[ "$code" = 401 ] && ok "status without key -> 401" || bad "no-key status: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status")
[ "$code" = 200 ] && ok "status with X-UsbIsoKey header -> 200" || bad "header-key status: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H "X-UsbIsoKey: wrong" -X POST -d '{}' "http://127.0.0.1:$PORT/api/flash")
[ "$code" = 401 ] && ok "flash with wrong header key -> 401" || bad "wrong header key flash: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:$PORT/api/flash/preview")
[ "$code" = 401 ] && ok "flash preview without key -> 401" || bad "no-key flash preview: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d '{}' "http://127.0.0.1:$PORT/api/reset/preview")
[ "$code" = 401 ] && ok "reset preview without key -> 401" || bad "no-key reset preview: $code"
# Retired credential channels: the correct key in the URL or in the JSON
# body (and no header) must no longer authenticate anything.
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/status?key=$KEY")
[ "$code" = 401 ] && ok "status with correct key only in URL -> 401 (retired)" || bad "URL-key status: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Content-Type: application/json' -d "{\"key\":\"$KEY\"}" "http://127.0.0.1:$PORT/api/flash")
[ "$code" = 401 ] && ok "flash with correct key only in body -> 401 (retired)" || bad "body-key flash: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/diag")
[ "$code" = 401 ] && ok "diag without key -> 401" || bad "no-key diag: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/api/cancel" -X POST -d '{}')
[ "$code" = 401 ] && ok "cancel without key -> 401" || bad "no-key cancel: $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$PORT/")
[ "$code" = 200 ] && ok "static UI served without key" || bad "UI: $code"

say "=== 2. discovery ==="
python3 - "$PORT" "$KEY" <<'EOF'
import json, sys, time, urllib.request
port, key = sys.argv[1], sys.argv[2]
def fetch_status():
    return json.load(urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%s/api/status" % port,
        headers={"X-UsbIsoKey": key})))
# Scan is async: wait for readiness instead of racing it (slower
# filesystems made this flaky).
st = fetch_status()
for _ in range(100):
    if st.get("scan", {}).get("ready"):
        break
    time.sleep(0.1)
    st = fetch_status()
imgs = {i["name"]: i for i in st["images"]}
assert {"gpt.iso", "mbr.iso", "PS5UPDATE.PUP", "big.iso"} <= set(imgs), imgs
assert imgs["PS5UPDATE.PUP"]["kind"] == "pup"
drives = {d["name"]: d for d in st["drives"]}
assert {"da0", "da1", "da2", "da3", "da4"} <= set(drives), drives
assert drives["da0"]["size_known"] and drives["da0"]["size"] == 8*1024*1024
print("discovered", len(imgs), "images and", len(drives), "drives")
EOF
[ $? -eq 0 ] && ok "images + drives discovered" || bad "discovery"

say "=== 3. safety: wrong confirm token (at final, after preview) ==="
python3 - "$PORT" "$KEY" "$SB" <<'EOF'
import json, sys, urllib.request, urllib.error
port, key, sb = sys.argv[1], sys.argv[2], sys.argv[3]
headers = {"Content-Type": "application/json", "X-UsbIsoKey": key}
# Preview carries the flash options except confirm, and must return a
# bound token plus the target geometry before any confirmation is typed.
preview_body = {"source": sb + "/images/mbr.iso", "device": sb + "/dev/da0",
                "verify": True}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash/preview" % port,
    data=json.dumps(preview_body).encode(), headers=headers)
with urllib.request.urlopen(req) as r:
    assert r.status == 200, r.status
    preview = json.loads(r.read().decode())
token = preview.get("token")
assert isinstance(token, str) and token, preview
assert "da0" in str(preview.get("device")), preview
assert preview.get("size") and preview.get("sector"), preview
print("preview ok: token issued for", preview.get("device"),
      "size=%s sector=%s" % (preview.get("size"), preview.get("sector")))
# The final call takes only {token, confirm}; a wrong confirm is
# rejected here (not at preview, which never sees a confirm string).
body = {"token": token, "confirm": "ERASE wrong"}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash" % port,
    data=json.dumps(body).encode(), headers=headers)
try:
    urllib.request.urlopen(req)
    sys.exit("UNEXPECTED 200")
except urllib.error.HTTPError as e:
    assert e.code == 400, e.code
    txt = e.read().decode()
    print("rejected:", txt)
    # The refusal must accurately say *why*: a confirmation mismatch
    # naming the exact token expected for this device -- not some
    # other (e.g. auth or generic) failure dressed up as a bad request.
    assert "confirmation mismatch" in txt, txt
    assert "ERASE da0" in txt, txt
EOF
[ $? -eq 0 ] && ok "wrong confirm token rejected (400 confirmation mismatch, expected ERASE da0)" || bad "confirm token"
python3 - "$SB" <<'EOF'
import sys, os
disk = open(os.path.join(sys.argv[1], "dev/da0"), "rb").read()
assert disk == b"\x41" * len(disk), "device was modified despite bad confirm!"
print("device untouched after wrong confirm")
EOF
[ $? -eq 0 ] && ok "wrong confirm wrote nothing" || bad "wrong confirm modified device"

say "=== 3. positive control: exact confirm token accepted (dry run) ==="
# Identical source/device to the rejected attempt above; only the
# confirmation differs (flash() sends the correct "ERASE da0"). A dry
# run proves acceptance without writing, isolating the token as the
# sole reason the attempt above was refused.
out=$(flash "$SB/dev/da0" "$SB/images/mbr.iso" '{"dry":true}')
echo "$out" | grep -q 202 && ok "correct confirm accepted, dry run ($out)" || bad "positive control: $out"
st=$(wait_job)
[ "$st" = done ] && ok "positive-control dry run finished: $st" || bad "positive control state: $st"
python3 - "$SB" <<'EOF'
import sys, os
before = open(os.path.join(sys.argv[1], "dev/da0"), "rb").read(4096)
assert before[:4096].count(0x41) == 4096, "device was modified during dry run!"
print("device untouched by dry run")
EOF
[ $? -eq 0 ] && ok "dry run wrote nothing" || bad "dry run modified device"

say "=== 3a. malformed supplied SHA-256 rejected upfront (no job, no writes) ==="
python3 - "$PORT" "$KEY" "$SB" <<'EOF'
import json, sys, urllib.request, urllib.error
port, key, sb = sys.argv[1], sys.argv[2], sys.argv[3]

def get_job():
    req = urllib.request.Request("http://127.0.0.1:%s/api/status" % port,
                                 headers={"X-UsbIsoKey": key})
    return json.load(urllib.request.urlopen(req))["job"]

before = get_job()
cases = [
    ("short hex", "abcd1234"),
    ("64 non-hex chars", "z" * 64),
    ("65 hex chars", "a" * 65),
    ("overlong 128 hex chars", "ab" * 64),
    ("number value", 12345),
    ("null value", None),
    ("bool value", True),
]
for label, val in cases:
    # Malformed options belong to the preview request (which takes
    # every flash option except confirm), not to the final call.
    body = {"source": sb + "/images/mbr.iso", "device": sb + "/dev/da5",
            "sha256": val}
    req = urllib.request.Request("http://127.0.0.1:%s/api/flash/preview" % port,
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "X-UsbIsoKey": key})
    try:
        urllib.request.urlopen(req)
        sys.exit("UNEXPECTED success for malformed sha256 case: " + label)
    except urllib.error.HTTPError as e:
        assert e.code == 400, (label, e.code)
        txt = e.read().decode()
        # Well-formed-but-wrong hexes name sha256; type/over-capacity
        # values fail the strict object parser with its generic
        # "Invalid flash options" refusal. Either is a 400 before any
        # job starts, which is the property under test here.
        assert "sha256" in txt or "Invalid flash options" in txt, (label, txt)
        print("malformed sha256 (%s) -> 400: %s" % (label, txt.strip()))

after = get_job()
# Rejected at the API layer: no job was started, so the job snapshot is
# unchanged (in particular it did not flip to error/preparing/busy).
assert after["state"] == before["state"], (before["state"], after["state"])
assert after["state"] not in ("preparing", "filling", "writing",
                              "sealing", "verifying"), after["state"]
assert after["source"] == before["source"] and after["device"] == before["device"], (before, after)
print("no job started by malformed-checksum requests (state still %s)" % after["state"])
EOF
[ $? -eq 0 ] && ok "malformed sha256 -> 400 upfront, no job started" || bad "malformed sha256 regression"
python3 - "$SB" <<'EOF'
import sys, os
disk = open(os.path.join(sys.argv[1], "dev/da5"), "rb").read()
assert disk == b"\x41" * len(disk), "device was modified despite malformed sha256!"
print("device untouched after malformed sha256 attempts")
EOF
[ $? -eq 0 ] && ok "malformed sha256 wrote nothing" || bad "malformed sha256 modified device"
# Positive control: empty string means "not supplied" (the web UI always
# sends the field) and must still be accepted -- here as a dry run.
out=$(flash "$SB/dev/da5" "$SB/images/mbr.iso" '{"dry":true,"sha256":""}')
echo "$out" | grep -q 202 && ok "empty sha256 (omitted) accepted, dry run ($out)" || bad "empty sha256: $out"
st=$(wait_job)
[ "$st" = done ] && ok "empty-sha256 dry run finished: $st" || bad "empty sha256 state: $st"

say "=== 3b. checksum mismatch refuses to write (preview or job) ==="
out=$(flash "$SB/dev/da5" "$SB/images/mbr.iso" \
  '{"fill":false,"uuid":"keep","sha256":"0000000000000000000000000000000000000000000000000000000000000000"}')
if echo "$out" | grep -q 202; then
  ok "accepted, checked at runtime ($out)"
  st=$(wait_job)
  [ "$st" = error ] && ok "sha mismatch -> error: $st" || bad "sha mismatch state: $st"
  curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" |
    python3 -c 'import json,sys; j=json.load(sys.stdin)["job"];
assert "SHA-256 mismatch" in j["error"], j["error"];
assert j["sha_checked"] is False, j["sha_checked"]' \
    && ok "job reports mismatch and sha_checked=false" || bad "sha mismatch report"
else
  # Preview may stage/hash the source and refuse it there instead.
  echo "$out" | grep -Eq '^(400|403|409|410|413|422)( |$)' \
    && ok "sha mismatch rejected at preview ($out)" || bad "sha mismatch preview: $out"
  echo "$out" | grep -qi 'sha' && ok "preview rejection names the checksum" \
    || bad "preview sha rejection does not name sha256: $out"
fi
python3 - "$SB" <<'EOF'
import sys, os
disk = open(os.path.join(sys.argv[1], "dev/da5"), "rb").read()
assert disk == b"\x41" * len(disk), "device was modified despite hash mismatch"
print("device untouched after mismatch")
EOF
[ $? -eq 0 ] && ok "mismatch wrote nothing" || bad "mismatch modified device"

say "=== 3c. matching checksum + fill off ==="
want=$(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' \
        "$SB/images/mbr.iso")
out=$(flash "$SB/dev/da5" "$SB/images/mbr.iso" \
  '{"fill":false,"uuid":"keep","sha256":"'"$want"'"}')
echo "$out" | grep -q 202 && ok "matching-sha flash accepted" || bad "sha match: $out"
st=$(wait_job)
[ "$st" = done ] && ok "matching-sha job: $st" || bad "sha match state: $st"
curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" |
  python3 -c 'import json,sys; j=json.load(sys.stdin)["job"];
assert j["sha_checked"] is True, j["sha_checked"];
assert j["sha256"] == sys.argv[1], j["sha256"]' "$want" \
  && ok "sha_checked=true for a verified source" || bad "sha_checked reporting"
python3 - "$SB" <<'EOF'
import sys, os
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da5"), "rb").read()
assert disk[:len(src)] == src, "image content differs"
tail = disk[len(src):]
assert tail == b"\x41" * len(tail), "fill=off overwrote unused space"
print("fill=off left %d bytes untouched" % len(tail))
EOF
[ $? -eq 0 ] && ok "fill=off respected" || bad "fill=off honoured"

say "=== 4. GPT image flash + fill + reserve + verify ==="
out=$(flash "$SB/dev/da0" "$SB/images/gpt.iso" \
  '{"fill":true,"reserve":true,"overwrite":false,"uuid":"random"}')
echo "$out" | grep -q 202 && ok "flash accepted" || bad "flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "job state: $st" || bad "job state: $st"

python3 - "$SB" <<'EOF'
import struct, sys, os, uuid, hashlib
sb = sys.argv[1]

src  = open(os.path.join(sb, "images/gpt.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da0"), "rb").read()
img_size = len(src)
dev_size = len(disk)
assert img_size == 6*1024*1024 and dev_size == 8*1024*1024

def gpt_parse(buf):
    assert buf[512:520] == b"EFI PART", "no GPT on device"
    hdr_size = struct.unpack_from("<I", buf, 512+12)[0]
    crc = struct.unpack_from("<I", buf, 512+16)[0]
    check = bytearray(buf[512:512+hdr_size]); check[16:20] = b"\0\0\0\0"
    import zlib
    assert zlib.crc32(check) & 0xffffffff == crc, "primary header CRC"
    num, esz = struct.unpack_from("<II", buf, 512+80)
    elba = struct.unpack_from("<Q", buf, 512+72)[0]
    ents = buf[elba*512:elba*512+num*esz]
    ecrc = struct.unpack_from("<I", buf, 512+88)[0]
    assert zlib.crc32(ents) & 0xffffffff == ecrc, "entry array CRC"
    alt = struct.unpack_from("<Q", buf, 512+32)[0]
    used = [ents[i*esz:(i+1)*esz] for i in range(num)
            if any(ents[i*esz:i*esz+16])]
    return alt, hdr_size, num, esz, used

src_alt, src_hsz, src_num, src_esz, src_used = gpt_parse(src)
dev_alt, dev_hsz, dev_num, dev_esz, dev_used = gpt_parse(disk)

# disk GUID rewritten
sg = src[512+56:512+72]; dg = disk[512+56:512+72]
assert sg != dg, "disk GUID not randomized"

# partition GUIDs rewritten
for se, de in zip(src_used, dev_used):
    assert se[16:32] != de[16:32], "partition GUID not randomized"

# backup GPT relocated to the real end of the drive
bhdr = disk[dev_alt*512: dev_alt*512+512]
assert bhdr[:8] == b"EFI PART", "backup GPT not at end of drive"
assert struct.unpack_from("<Q", bhdr, 24)[0] == dev_alt
bhsz = struct.unpack_from("<I", bhdr, 12)[0]
check = bytearray(bhdr[:bhsz])
check[16:20] = b"\0\0\0\0"
import zlib
assert zlib.crc32(check) & 0xffffffff == struct.unpack_from("<I", bhdr, 16)[0]

# old in-image backup zeroed
assert src[src_alt*512: src_alt*512+512] != disk[src_alt*512: src_alt*512+512]

# image payload preserved (spot: ISO marker + FAT boot sector)
assert disk[0x8001:0x8006] == b"CD001"
assert disk[2048*512: 2048*512+512] != b"\0"*512

# hidden reserved partition (MSR) covering the leftover
MSR = uuid.UUID("e3c9e316-0b5c-4db8-817d-f92df00215ae").bytes_le
found = [e for e in dev_used if e[0:16] == MSR]
assert found, "no hidden reserved partition"
ent = found[0]
start, end = struct.unpack_from("<QQ", ent, 32)
assert start*512 >= img_size, "reserve overlaps image"
# must reach the backup GPT entry array (32 sectors before the header)
ents_lba = dev_alt - 32
assert (end+1)*512 == ents_lba*512, "reserve does not reach end of usable space"

# leftover is random: no 0x41-filled block outside the image
tail = disk[img_size: dev_alt*512]
assert b"\x41"*4096 not in tail[:1024*1024], "leftover not overwritten"

print("GPT checks passed: GUIDs rewritten, backup at LBA %d, reserve %.1f MB"
      % (dev_alt, (end-start+1)*512/1048576))
EOF
[ $? -eq 0 ] && ok "GPT flash verified byte-level" || bad "GPT verification"

say "=== 5. MBR image flash (no reserve, uuid keep) ==="
out=$(flash "$SB/dev/da1" "$SB/images/mbr.iso" \
  '{"fill":true,"reserve":false,"uuid":"keep"}')
echo "$out" | grep -q 202 && ok "flash accepted" || bad "flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "job state: $st" || bad "job state: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da1"), "rb").read()
assert disk[510:512] == b"\x55\xaa"
# disk signature NOT changed (uuid keep)
assert src[440:444] == disk[440:444], "signature changed despite uuid=keep"
# FAT volume serial not changed
assert src[2048*512+67:2048*512+71] == disk[2048*512+67:2048*512+71]
# partition 1 boot sector identical to source
assert disk[2048*512: 2048*512+512] == src[2048*512: 2048*512+512]
# leftover random
tail = disk[len(src):]
assert b"\x41"*4096 not in tail[:1024*1024], "leftover not overwritten"
print("MBR keep-uuid flash verified")
EOF
[ $? -eq 0 ] && ok "MBR uuid=keep respected" || bad "MBR uuid=keep"

say "=== 6. PS5 recovery stick (PUP mode) ==="
out=$(flash "$SB/dev/da1" "$SB/images/PS5UPDATE.PUP" \
  '{"mode":"pup","fill":true,"reserve":true,"uuid":"random"}')
echo "$out" | grep -q 202 && ok "PUP flash accepted" || bad "PUP flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "job state: $st" || bad "job state: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os, hashlib
sb = sys.argv[1]
disk = open(os.path.join(sb, "dev/da1"), "rb").read()
dev_size = len(disk)

# MBR: single FAT32 partition + hidden type 0x27 remainder
assert disk[510:512] == b"\x55\xaa"
p0 = disk[446:462]; p1 = disk[462:478]
assert p0[4] == 0x0C, "partition 1 not FAT32"
start, size = struct.unpack_from("<II", p0, 8)
assert start == 2048
assert p1[4] == 0x27, "no hidden reserved partition"
hstart, hsize = struct.unpack_from("<II", p1, 8)
assert hstart == start + size
assert (hstart + hsize)*512 == dev_size, "hidden partition does not cover rest"

bs_off = start*512
assert disk[bs_off:bs_off+8][:3] == b"\xeb\x3c\x90"
bps, = struct.unpack_from("<H", disk, bs_off+11)
spc = disk[bs_off+13]
assert bps == 512 and spc == 8
fat_size, = struct.unpack_from("<I", disk, bs_off+36)
root_cluster, = struct.unpack_from("<I", disk, bs_off+44)
assert root_cluster == 2
serial = disk[bs_off+67:bs_off+71]
assert serial != b"\x00\x00\x00\x00", "volume serial not randomized"

data_start = start + 32 + 2*fat_size
def cluster(c):
    return (data_start + (c-2)*spc) * 512

def dir_entries(c):
    base = cluster(c)
    out = []
    for i in range(0, spc*512, 32):
        e = disk[base+i:base+i+32]
        if e[0] == 0: break
        out.append(e)
    return out

# /PS5 and /PS5/UPDATE exist; the PUP entry points at cluster 5
entries = dir_entries(2)
names = [e[0:11].decode("ascii","replace").rstrip() for e in entries]
assert "PS5" in names, names
ps5_entry = next(e for e in entries
                 if e[0:11].rstrip() == b"PS5" and e[11] == 0x10)
ps5_cluster, = struct.unpack_from("<H", ps5_entry, 26)

upd_entries = dir_entries(ps5_cluster)
unames = [e[0:11].decode("ascii","replace").rstrip() for e in upd_entries]
upd_entry = next(e for e in upd_entries
                 if e[0:11].rstrip() == b"UPDATE" and e[11] == 0x10)
upd_cluster, = struct.unpack_from("<H", upd_entry, 26)

fentries = dir_entries(upd_cluster)
fnames = [e[0:11].decode("ascii","replace").rstrip() for e in fentries]
assert any(n.startswith("PS5UPD") for n in fnames), fnames
fe = [e for e in fentries if e[0:11].startswith(b"PS5UPD")][0]
fclus, = struct.unpack_from("<H", fe, 26)
fsize, = struct.unpack_from("<I", fe, 28)
assert fsize == 1024*1024 - 300, fsize

# the long name must be a real LFN entry: attr 0x0F, correct checksum and
# the full "PS5UPDATE.PUP" text (a PS5 will not find the file otherwise)
def sfn_ck(n11):
    c = 0
    for b in n11:
        c = (((c & 1) << 7) + (c >> 1) + b) & 0xFF
    return c

idx = fentries.index(fe)
assert idx >= 1, "no directory entry before the PUP SFN"
lfn = fentries[idx-1]
assert lfn[11] == 0x0F, "long-name entry has attr %#x" % lfn[11]
assert lfn[0] == 0x41, "long-name entry is not a single last slot"
assert struct.unpack_from("<H", lfn, 26)[0] == 0, "LFN cluster field"
assert lfn[13] == sfn_ck(fe[0:11]), "LFN checksum does not match the SFN"
offs = [1,3,5,7,9,14,16,18,20,22,24,28,30]
chars = b""
for o in offs:
    pair = lfn[o:o+2]
    if pair == b"\x00\x00":
        break
    assert pair[1] == 0, "LFN char not UTF-16"
    chars += pair[:1]
assert chars.decode("ascii") == "PS5UPDATE.PUP", chars

# unused tail of the final PUP cluster must be zero-filled
cluster_bytes = spc * 512
used = fsize % cluster_bytes
assert used != 0, "fixture does not exercise PUP padding"
tail_off = cluster(fclus) + fsize
tail_len = cluster_bytes - used
assert disk[tail_off:tail_off+tail_len] == b"\x00" * tail_len, \
    "PUP cluster tail is not zero-filled"

# extract the file through the FAT chain and compare its hash
fat_off = (start + 32) * 512
data, chain = b"", []
c = fclus
while True:
    data += disk[cluster(c): cluster(c)+spc*512]
    chain.append(c)
    nxt, = struct.unpack_from("<I", disk, fat_off + 4*c)
    if nxt >= 0x0FFFFFF8: break
    c = nxt
data = data[:fsize]

want = open(os.path.join(sb, "pup.sha256")).read().strip()
assert hashlib.sha256(data).hexdigest() == want, "PUP bytes differ"

# nothing but 0x41 may remain anywhere outside written metadata:
# check a deep slack cluster inside the partition and the hidden area
probe = disk[cluster(fclus + 200): cluster(fclus + 200) + 512]
assert b"\x41"*512 != probe, "partition slack not overwritten"

print("recovery stick verified: PUP hash matches, hidden span %d MB"
      % (hsize*512//1048576))
EOF
[ $? -eq 0 ] && ok "PUP recovery stick verified via FAT32 parse" || bad "PUP verification"

say "=== 6b. exFAT + NTFS volume ID rewrite ==="
if [ -s "$SB/images/exfat.iso" ]; then
  out=$(flash "$SB/dev/da3" "$SB/images/exfat.iso" '{"fill":true,"uuid":"random"}')
  echo "$out" | grep -q 202 && ok "exFAT flash accepted" || bad "exFAT flash: $out"
  st=$(wait_job)
  [ "$st" = done ] && ok "exFAT job: $st" || bad "exFAT job: $st"
  python3 - "$SB" <<'EOF'
import sys, os
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/exfat.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da3"), "rb").read()
bps = 512 << (disk[108] - 9)
assert disk[3:11] == b"EXFAT   "
s_serial = src[100:104]; d_serial = disk[100:104]
assert s_serial != d_serial, "exFAT serial not changed"

def exfat_ck(buf):
    c = 0
    for b in buf:
        c = (((c >> 1) | ((c & 1) << 31)) + b) & 0xffffffff
    return c

ck_sector = disk[11*bps: 12*bps]
first = ck_sector[:4]
want = exfat_ck(disk[0:11*bps]).to_bytes(4, "little")
assert first == want, "exFAT main checksum invalid after rewrite"
assert ck_sector == first * (len(ck_sector)//4), "checksum sector not uniform"
ck2 = disk[23*bps: 24*bps]
assert ck2[:4] == exfat_ck(disk[12*bps: 23*bps]).to_bytes(4, "little"), \
    "exFAT backup checksum invalid"
print("exFAT serial rewritten, checksums valid")
EOF
  [ $? -eq 0 ] && ok "exFAT ID rewrite verified" || bad "exFAT ID rewrite"
else
  say "  skip: mkfs.exfat unavailable"
fi

if [ -s "$SB/images/ntfs.iso" ]; then
  out=$(flash "$SB/dev/da3" "$SB/images/ntfs.iso" '{"fill":true,"uuid":"random"}')
  echo "$out" | grep -q 202 && ok "NTFS flash accepted" || bad "NTFS flash: $out"
  st=$(wait_job)
  [ "$st" = done ] && ok "NTFS job: $st" || bad "NTFS job: $st"
  python3 - "$SB" <<'EOF'
import sys, os
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/ntfs.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da3"), "rb").read()
assert disk[3:11] == b"NTFS    "
assert src[0x48:0x50] != disk[0x48:0x50], "NTFS serial not changed"
# backup boot sector (last sector of the volume) mirrors the serial
assert disk[len(src)-512+0x48: len(src)-512+0x50] == disk[0x48:0x50], \
    "NTFS backup boot sector serial mismatch"
print("NTFS serial rewritten on primary + backup boot sector")
EOF
  [ $? -eq 0 ] && ok "NTFS ID rewrite verified" || bad "NTFS ID rewrite"
else
  say "  skip: mkfs.ntfs unavailable"
fi

say "=== 6c. custom GUID ==="
out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso" \
  '{"fill":false,"uuid":"custom","guid":"123e4567-e89b-42d3-a456-426614174000"}')
echo "$out" | grep -q 202 && ok "custom-GUID flash accepted" || bad "custom GUID: $out"
st=$(wait_job)
[ "$st" = done ] && ok "custom GUID job: $st" || bad "custom GUID job: $st"
python3 - "$SB" <<'EOF'
import sys, os, struct
sb = sys.argv[1]
src  = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da3"), "rb").read()
# on-disk MBR signature = little-endian of 0x123e4567
assert disk[440:444] == bytes([0x67, 0x45, 0x3e, 0x12]), \
    "MBR signature is not the custom GUID prefix"
print("custom GUID applied to MBR disk signature")
EOF
[ $? -eq 0 ] && ok "custom GUID verified" || bad "custom GUID"

say "=== 6d. custom GUID derives partition + filesystem IDs (GPT) ==="
out=$(flash "$SB/dev/da0" "$SB/images/gpt.iso" \
  '{"fill":false,"uuid":"custom","guid":"123e4567-e89b-42d3-a456-426614174000"}')
echo "$out" | grep -q 202 && ok "custom-GUID GPT flash accepted" || bad "custom GPT: $out"
st=$(wait_job)
[ "$st" = done ] && ok "custom GUID GPT job: $st" || bad "custom GUID GPT job: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os, uuid
sb = sys.argv[1]
disk = open(os.path.join(sb, "dev/da0"), "rb").read()
want = uuid.UUID("123e4567-e89b-42d3-a456-426614174000").bytes_le
assert disk[512+56:512+72] == want, "GPT disk GUID is not the custom GUID"
ents_lba = struct.unpack_from("<Q", disk, 512+72)[0]
esz = struct.unpack_from("<I", disk, 512+84)[0]
first = disk[ents_lba*512:ents_lba*512+esz]
assert any(first[:16]), "first GPT entry is not a used partition"
want_part = bytearray(want); want_part[15] += 1
assert first[16:32] == bytes(want_part), \
    "partition GUID is not derived from the custom GUID"
num, esz = struct.unpack_from("<II", disk, 512+80)
used = [disk[ents_lba*512+i*esz:ents_lba*512+(i+1)*esz] for i in range(num)
        if any(disk[ents_lba*512+i*esz:ents_lba*512+i*esz+16])]
assert len(used) >= 2, "expected two used partitions in fixture"
want_part2 = bytearray(want); want_part2[15] += 2
assert used[1][16:32] == bytes(want_part2), \
    "second partition GUID is not derived distinctly"
print("custom GPT disk GUID and derived partition GUIDs verified")
EOF
[ $? -eq 0 ] && ok "custom GUID derived IDs verified" || bad "custom GUID derived IDs"

say "=== 6e. custom GUID derives exFAT volume serial ==="
out=$(flash "$SB/dev/da3" "$SB/images/exfat.iso" \
  '{"fill":false,"uuid":"custom","guid":"123e4567-e89b-42d3-a456-426614174000"}')
echo "$out" | grep -q 202 && ok "custom-GUID exFAT flash accepted" || bad "custom exFAT: $out"
st=$(wait_job)
[ "$st" = done ] && ok "custom GUID exFAT job: $st" || bad "custom GUID exFAT job: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os, uuid
sb = sys.argv[1]
disk = open(os.path.join(sb, "dev/da3"), "rb").read()
want = uuid.UUID("123e4567-e89b-42d3-a456-426614174000").bytes_le
assert disk[3:11] == b"EXFAT   ", "no exFAT boot sector on device"
want_serial = struct.pack("<I", (struct.unpack("<I", want[:4])[0] + 1) & 0xffffffff)
assert disk[100:104] == want_serial, "exFAT serial is not derived from the custom GUID"
print("custom GUID derived exFAT serial verified")
EOF
[ $? -eq 0 ] && ok "custom GUID exFAT serial verified" || bad "custom GUID exFAT serial"

say "=== 6e2. custom GUID gives two FAT32 volumes distinct serials ==="
"$TRUNCATE" -s 160M "$SB/images/gpt2.iso"
"$MKFSVFAT" -C -F 32 "$SB/part32.vfat" 36864 >/dev/null
"$SFDISK" "$SB/images/gpt2.iso" >/dev/null <<EOF
label: gpt
unit: sectors
start=2048, size=73728, type=U
start=75776, size=73728, type=U
EOF
dd if="$SB/part32.vfat" of="$SB/images/gpt2.iso" bs=512 seek=2048 conv=notrunc status=none
dd if="$SB/part32.vfat" of="$SB/images/gpt2.iso" bs=512 seek=75776 conv=notrunc status=none
out=$(flash "$SB/dev/da4" "$SB/images/gpt2.iso" \
  '{"fill":false,"uuid":"custom","guid":"123e4567-e89b-42d3-a456-426614174000"}')
echo "$out" | grep -q 202 && ok "two-volume custom flash accepted" || bad "two-volume custom: $out"
st=$(wait_job)
[ "$st" = done ] && ok "two-volume custom job: $st" || bad "two-volume custom job: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os, uuid
sb = sys.argv[1]
disk = open(os.path.join(sb, "dev/da4"), "rb").read()
want = uuid.UUID("123e4567-e89b-42d3-a456-426614174000").bytes_le
base = struct.unpack("<I", want[:4])[0]
serials = []
for start in (2048, 75776):
    bs = start * 512
    assert disk[bs+82:bs+90] == b"FAT32   ", "expected FAT32 at %d" % start
    serials.append(disk[bs+67:bs+71])
want1 = struct.pack("<I", (base + 1) & 0xffffffff)
want2 = struct.pack("<I", (base + 2) & 0xffffffff)
assert serials[0] == want1, "first FAT serial not derived: %s != %s" % (serials[0].hex(), want1.hex())
assert serials[1] == want2, "second FAT serial not derived: %s != %s" % (serials[1].hex(), want2.hex())
assert serials[0] != serials[1], "FAT serials collide"
print("two FAT32 volumes carry distinct derived serials")
EOF
[ $? -eq 0 ] && ok "two-volume FAT serials distinct and derived" || bad "two-volume FAT serials"

say "=== 6f. sanitize forces whole-drive wipe + verify ==="
out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso" \
  '{"sanitize":true,"verify":false,"fill":false}')
echo "$out" | grep -q 202 && ok "sanitize flash accepted" || bad "sanitize: $out"
st=$(wait_job)
[ "$st" = done ] && ok "sanitize job: $st" || bad "sanitize job: $st"
python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import json, os, sys, urllib.request
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
st = json.load(urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:%s/api/status" % port,
    headers={"X-UsbIsoKey": key})))["job"]
assert st.get("sanitize") is True, "job does not report sanitize: %s" % st
assert st.get("verify") is True, "sanitize did not force verify on: %s" % st
assert st.get("overwrite_all") is True, "sanitize did not force overwrite: %s" % st
src = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da3"), "rb").read()
assert disk[:len(src)] == src, "image region differs from source"
tail = disk[len(src):]
assert tail, "no tail to sanitize"
for off in range(0, len(tail), 512):
    chunk = tail[off:off+512]
    assert any(chunk), "zero sector survived sanitize at +%d" % (len(src)+off)
    assert chunk != b"\x41" * 512, "pre-fill survived sanitize at +%d" % (len(src)+off)
print("sanitize wiped and verified the whole drive; tail is fill stream")
EOF
[ $? -eq 0 ] && ok "sanitize verified whole-drive wipe" || bad "sanitize whole-drive wipe"

say "=== 6g. SHA-only check + drive-vs-image compare (read-only) ==="
python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import hashlib, json, os, sys, time, urllib.request
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
H = {"X-UsbIsoKey": key, "Content-Type": "application/json"}
def api(method, path, body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%s%s" % (port, path),
        data=json.dumps(body).encode() if body is not None else None,
        headers=H, method=method)
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, json.loads(r.read().decode())
def wait_check(field):
    deadline = time.time() + 30
    while time.time() < deadline:
        _, st = api("GET", "/api/status")
        c = st[field]
        if not c["busy"]:
            return c
        time.sleep(0.05)
    raise AssertionError("timeout waiting for %s" % field)

src_path = os.path.join(sb, "images/mbr.iso")
want = hashlib.sha256(open(src_path, "rb").read()).hexdigest()
dev_path = os.path.join(sb, "dev/da3")  # sanitized mbr.iso from 6f

code, _ = api("POST", "/api/image/check", {"source": src_path, "sha256": want})
assert code == 202, code
c = wait_check("image_check")
assert c["state"] == 2 and c["computed"] == want, c

code, _ = api("POST", "/api/image/check",
              {"source": src_path, "sha256": "0" * 64})
assert code == 202, code
c = wait_check("image_check")
assert c["state"] == 3, c

code, _ = api("POST", "/api/image/check", {"source": src_path, "sha256": ""})
assert code == 202, code
c = wait_check("image_check")
assert c["state"] == 2 and c["computed"] == want and c["expected"] == "", c

code, _ = api("POST", "/api/drive/compare",
              {"source": src_path, "device": dev_path})
assert code == 202, code
c = wait_check("drive_check")
assert c["state"] == 2 and c["diff_sectors"] == 0, c

# Corrupt one byte inside the image region: compare must localize it.
with open(dev_path, "r+b") as f:
    f.seek(100000)
    orig = f.read(1)
    f.seek(100000)
    f.write(bytes([orig[0] ^ 0xFF]))
code, _ = api("POST", "/api/drive/compare",
              {"source": src_path, "device": dev_path})
assert code == 202, code
c = wait_check("drive_check")
assert c["state"] == 3 and c["first_diff"] == 100000 and c["diff_sectors"] >= 1, c

# Sector-level diff detail: LBA 195 (99840), 1 byte at +160, previews
# bracket the flipped byte (image=orig, drive=orig^0xFF).
assert c.get("diff_sectors_stored", 0) >= 1 and len(c.get("diffs", [])) >= 1, c
d = c["diffs"][0]
with open(src_path, "rb") as f:
    f.seek(100000)
    ibyte = f.read(1)[0]
assert d["lba"] == 195 and d["offset"] == 99840, d
assert d["diff_bytes"] == 1 and d["first"] == 160, d
assert d["img"][:2] == format(ibyte, "02x"), d
assert d["drv"][:2] == format(ibyte ^ 0xFF, "02x"), d
print("image check + drive compare verified (incl. sector diff detail)")
EOF
[ $? -eq 0 ] && ok "SHA-only check and drive compare verified" || bad "SHA check / drive compare"

say "=== 6h. custom GUID in place on an exact-fit GPT ==="
python3 - "$SB" <<'EOF'
import os, sys
with open(os.path.join(sys.argv[1], "dev/da1"), "r+b") as f:
    f.truncate(6 * 1024 * 1024)
EOF
out=$(flash "$SB/dev/da1" "$SB/images/gpt.iso" \
  '{"fill":false,"uuid":"custom","guid":"123e4567-e89b-42d3-a456-426614174000"}')
echo "$out" | grep -q 202 && ok "exact-fit custom flash accepted" || bad "exact-fit custom: $out"
st=$(wait_job)
[ "$st" = done ] && ok "exact-fit custom job: $st" || bad "exact-fit custom job: $st"
python3 - "$SB" <<'EOF'
import struct, sys, os, uuid
sb = sys.argv[1]
src = open(os.path.join(sb, "images/gpt.iso"), "rb").read()
disk = open(os.path.join(sb, "dev/da1"), "rb").read()
want = uuid.UUID("123e4567-e89b-42d3-a456-426614174000").bytes_le
assert disk[512+56:512+72] == want, "disk GUID is not the custom GUID"
src_alt = struct.unpack_from("<Q", src, 512+32)[0]
dev_alt = struct.unpack_from("<Q", disk, 512+32)[0]
assert dev_alt == src_alt, "backup GPT moved on an exact-fit drive"
bhdr = disk[dev_alt*512:dev_alt*512+512]
assert bhdr[56:72] == want, "backup header GUID is not the custom GUID"
print("exact-fit GPT rewritten in place with custom GUID")
EOF
[ $? -eq 0 ] && ok "exact-fit custom GUID verified" || bad "exact-fit custom GUID"

say "=== 6i. sidecar checksum next to the image auto-fills expected SHA ==="
python3 - "$SB" <<'EOF'
import hashlib, os, sys
sb = sys.argv[1]
src = os.path.join(sb, "images/mbr.iso")
h = hashlib.sha256(open(src, "rb").read()).hexdigest()
with open(os.path.join(sb, "images/SHA256SUMS"), "w") as f:
    f.write(h + "  mbr.iso\n")
EOF
out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso" '{}')
echo "$out" | grep -q 202 && ok "sidecar flash accepted" || bad "sidecar flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "sidecar flash job: $st" || bad "sidecar flash job: $st"
python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import hashlib, json, os, sys, time, urllib.request
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
H = {"X-UsbIsoKey": key, "Content-Type": "application/json"}
def api(method, path, body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%s%s" % (port, path),
        data=json.dumps(body).encode() if body is not None else None,
        headers=H, method=method)
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status, json.loads(r.read().decode())
def wait_idle_check():
    deadline = time.time() + 30
    while time.time() < deadline:
        _, st = api("GET", "/api/status")
        if not st["image_check"]["busy"]:
            return st
        time.sleep(0.05)
    raise AssertionError("image check timeout")

src_path = os.path.join(sb, "images/mbr.iso")
want = hashlib.sha256(open(src_path, "rb").read()).hexdigest()
_, st = api("GET", "/api/status")
assert st["job"].get("sha_checked") is True, st["job"]

code, _ = api("POST", "/api/image/check", {"source": src_path, "sha256": ""})
assert code == 202, code
st = wait_idle_check()
c = st["image_check"]
assert c["state"] == 2 and c["expected"] == want, c

# Corrupt the sidecar: the same check must now mismatch against it.
with open(os.path.join(sb, "images/SHA256SUMS"), "w") as f:
    f.write("0" * 64 + "  mbr.iso\n")
code, _ = api("POST", "/api/image/check", {"source": src_path, "sha256": ""})
assert code == 202, code
st = wait_idle_check()
c = st["image_check"]
assert c["state"] == 3 and c["expected"] == "0" * 64, c
os.unlink(os.path.join(sb, "images/SHA256SUMS"))
print("sidecar auto-fill verified")
EOF
[ $? -eq 0 ] && ok "sidecar checksum auto-fill verified" || bad "sidecar checksum auto-fill"

say "=== 6j. GRUB cmdline append on the FAT ESP (fits / refuses) ==="
python3 - "$SB" <<'EOF'
import os, struct, sys, zlib
sb = sys.argv[1]
# Minimal FAT32 volume (2048 sectors, spc=1) with /EFI/BOOT/GRUB.CFG.
vol = bytearray(2048 * 512)
spc, rsv, nfats = 1, 32, 2
fat_secs = 1
while True:
    data_secs = 2048 - rsv - nfats * fat_secs
    need = ((data_secs // spc + 2) * 4 + 511) // 512
    if need <= fat_secs:
        break
    fat_secs = need
bs = bytearray(512)
bs[0:3] = b"\xeb\x58\x90"; bs[3:11] = b"MSWIN4.1"
struct.pack_into("<H", bs, 11, 512); bs[13] = spc
struct.pack_into("<H", bs, 14, rsv); bs[16] = nfats
struct.pack_into("<H", bs, 24, 63); struct.pack_into("<H", bs, 26, 255)
struct.pack_into("<I", bs, 32, 2048)
struct.pack_into("<I", bs, 36, fat_secs)
struct.pack_into("<I", bs, 44, 2)
struct.pack_into("<H", bs, 48, 1); struct.pack_into("<H", bs, 50, 6)
bs[66] = 0x80
struct.pack_into("<I", bs, 67, 0x1234ABCD)
bs[82:90] = b"FAT32   "
bs[510] = 0x55; bs[511] = 0xAA
vol[0:512] = bs; vol[6 * 512:7 * 512] = bs
data_off = (rsv + nfats * fat_secs) * 512
def coff(c):
    return data_off + (c - 2) * spc * 512
fat = bytearray(fat_secs * 512)
def setfat(c, v):
    struct.pack_into("<I", fat, c * 4, v)
setfat(0, 0x0FFFFF8); setfat(1, 0x0FFFFFFF)
for c in (2, 3, 4, 5):
    setfat(c, 0x0FFFFFFF)
vol[rsv * 512:rsv * 512 + fat_secs * 512] = fat
vol[(rsv + fat_secs) * 512:(rsv + 2 * fat_secs) * 512] = fat
def dirent(name11, attr, cluster, size):
    e = bytearray(32); e[0:11] = name11; e[11] = attr
    struct.pack_into("<H", e, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", e, 26, cluster & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return e
vol[coff(2):coff(2) + 32] = dirent(b"EFI        ", 0x10, 3, 0)
vol[coff(3):coff(3) + 32] = dirent(b"BOOT       ", 0x10, 4, 0)
content = ("set timeout=5\n"
           "menuentry 'Test' {\n"
           "  linux /vmlinuz quiet splash\n"
           "  initrd /initrd.img\n"
           "}\n").encode()
content += b"#" * max(0, 480 - len(content)) + b"\n"
vol[coff(4):coff(4) + 32] = dirent(b"GRUB    CFG", 0x20, 5, len(content))
vol[coff(5):coff(5) + len(content)] = content
# GPT image: 8192 sectors, ESP partition at 2048..4095.
img = bytearray(8192 * 512)
img[2048 * 512:2048 * 512 + len(vol)] = vol
img[446 + 4] = 0xEE
struct.pack_into("<I", img, 446 + 8, 1)
struct.pack_into("<I", img, 446 + 12, 8191)
img[510] = 0x55; img[511] = 0xAA
entries = bytearray(128 * 128)
entries[0:16] = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,
                       0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
entries[16:32] = bytes(range(16))
struct.pack_into("<Q", entries, 32, 2048)
struct.pack_into("<Q", entries, 40, 4095)
img[2 * 512:2 * 512 + len(entries)] = entries
hdr = bytearray(512)
hdr[0:8] = b"EFI PART"
struct.pack_into("<I", hdr, 8, 0x00010000)
struct.pack_into("<I", hdr, 12, 92)
struct.pack_into("<Q", hdr, 24, 1)
struct.pack_into("<Q", hdr, 32, 8191)
struct.pack_into("<Q", hdr, 40, 34)
struct.pack_into("<Q", hdr, 48, 8158)
hdr[56:72] = bytes(range(16, 32))
struct.pack_into("<Q", hdr, 72, 2)
struct.pack_into("<I", hdr, 80, 128)
struct.pack_into("<I", hdr, 84, 128)
struct.pack_into("<I", hdr, 88, zlib.crc32(bytes(entries)) & 0xFFFFFFFF)
struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr[:92])) & 0xFFFFFFFF)
img[512:1024] = hdr
b_entries_off = 8159 * 512
img[b_entries_off:b_entries_off + len(entries)] = entries
bhdr = bytearray(hdr)
struct.pack_into("<Q", bhdr, 24, 8191)
struct.pack_into("<Q", bhdr, 32, 1)
struct.pack_into("<Q", bhdr, 72, 8159)
struct.pack_into("<I", bhdr, 16, 0)
struct.pack_into("<I", bhdr, 16, zlib.crc32(bytes(bhdr[:92])) & 0xFFFFFFFF)
img[8191 * 512:8192 * 512] = bhdr
with open(os.path.join(sb, "images/grub.iso"), "wb") as f:
    f.write(img)
with open(os.path.join(sb, "dev/da8"), "wb") as f:
    f.write(b"\x42" * (16 * 1024 * 1024))
print("grub fixture: grub.cfg %d bytes at FAT cluster 5" % len(content))
EOF
ok "grub fixture created"

out=$(flash "$SB/dev/da8" "$SB/images/grub.iso" '{"dry":true,"grub_params":"nomodeset console=ttyS0"}')
st=$(wait_job)
notes=$(curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" \
  | python3 -c 'import json,sys; print("\n".join(json.load(sys.stdin)["job"].get("notes", [])))')
echo "$notes" | grep -q "GRUB edited in" \
  && ok "dry run plans GRUB edit" || bad "dry run GRUB plan: $notes"

out=$(flash "$SB/dev/da8" "$SB/images/grub.iso" '{"grub_params":"nomodeset console=ttyS0","uuid":"keep"}')
st=$(wait_job)
[ "$st" = done ] && ok "grub flash job done" || bad "grub flash state: $st ($out)"
python3 - "$SB" <<'EOF'
import struct, sys
sb = sys.argv[1]
data = open(sb + "/dev/da8", "rb").read()
part = 2048 * 512
# root cluster 2 -> EFI(3) -> BOOT(4) -> GRUB.CFG(cluster 5): locate by
# scanning the single-cluster dirs at the fixture's fixed offsets.
rsv, nfats = 32, 2
fat_secs = struct.unpack_from("<I", data, part + 36)[0]
data_off = part + (rsv + nfats * fat_secs) * 512
def coff(c):
    return data_off + (c - 2) * 512
boot = data[coff(4):coff(4) + 32]
assert boot[0:11] == b"GRUB    CFG", boot[:11]
size = struct.unpack_from("<I", boot, 28)[0]
body = data[coff(5):coff(5) + size].decode()
assert "linux /vmlinuz quiet splash nomodeset console=ttyS0" in body, body
assert size > 480, size
print("grub.cfg edited on drive: size", size)
EOF
[ $? -eq 0 ] && ok "grub.cfg cmdline appended + dir size updated" || bad "grub.cfg edit on drive"

# Oversize params cannot fit the allocated cluster: refused, no write.
before=$(sha256sum "$SB/dev/da8" | cut -d' ' -f1)
xs=$(printf 'x%.0s' $(seq 1 200))
out=$(flash "$SB/dev/da8" "$SB/images/grub.iso" "{\"grub_params\":\"$xs\"}")
st=$(wait_job)
errtxt=$(curl -sf -H "X-UsbIsoKey: $KEY" "http://127.0.0.1:$PORT/api/status" \
  | python3 -c 'import json,sys; j=json.load(sys.stdin)["job"]; print(j.get("error","")+" "+" ".join(j.get("notes", [])))')
echo "$errtxt" | grep -q GRUB \
  && ok "oversize GRUB edit refused" || bad "oversize GRUB refusal: $errtxt"
after=$(sha256sum "$SB/dev/da8" | cut -d' ' -f1)
[ "$before" = "$after" ] && ok "refused GRUB edit wrote nothing" || bad "refused GRUB edit modified device"

say "=== 6k. boot editor scan + systemd-boot (Dakota) edits ==="
python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import json, os, struct, sys, time, urllib.request, urllib.error, zlib
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
H = {"X-UsbIsoKey": key, "Content-Type": "application/json"}
def api(method, path, body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%s%s" % (port, path),
        data=json.dumps(body).encode() if body is not None else None,
        headers=H, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")

# --- scan the GRUB fixture from 6j ---
gsrc = os.path.join(sb, "images/grub.iso")
code, d = api("POST", "/api/grub/scan", {"source": gsrc})
assert code == 200 and d.get("found") and d.get("kind") == "grub", (code, d)
assert d["timeout"] == 5 and len(d["entries"]) == 1, d
assert d["entries"][0]["title"] == "Test", d
assert "quiet" in d["entries"][0]["params"], d
print("ok: grub scan (kind/timeout/entry/params)")

# --- build a systemd-boot (Dakota-style) ESP image ---
vol = bytearray(2048 * 512)
spc, rsv, nfats = 1, 32, 2
fat_secs = 1
while True:
    data_secs = 2048 - rsv - nfats * fat_secs
    need = ((data_secs // spc + 2) * 4 + 511) // 512
    if need <= fat_secs:
        break
    fat_secs = need
bs = bytearray(512)
bs[0:3] = b"\xeb\x58\x90"; bs[3:11] = b"MSWIN4.1"
struct.pack_into("<H", bs, 11, 512); bs[13] = spc
struct.pack_into("<H", bs, 14, rsv); bs[16] = nfats
struct.pack_into("<I", bs, 32, 2048)
struct.pack_into("<I", bs, 36, fat_secs)
struct.pack_into("<I", bs, 44, 2)
struct.pack_into("<H", bs, 48, 1); struct.pack_into("<H", bs, 50, 6)
bs[66] = 0x80
struct.pack_into("<I", bs, 67, 0x1234ABCD)
bs[82:90] = b"FAT32   "
bs[510] = 0x55; bs[511] = 0xAA
vol[0:512] = bs; vol[6 * 512:7 * 512] = bs
data_off = (rsv + nfats * fat_secs) * 512
def coff(c):
    return data_off + (c - 2) * spc * 512
fat = bytearray(fat_secs * 512)
def setfat(c, v):
    struct.pack_into("<I", fat, c * 4, v)
setfat(0, 0x0FFFFF8); setfat(1, 0x0FFFFFFF)
for c in (2, 3, 4, 5, 6, 7):
    setfat(c, 0x0FFFFFFF)
vol[rsv * 512:rsv * 512 + fat_secs * 512] = fat
vol[(rsv + fat_secs) * 512:(rsv + 2 * fat_secs) * 512] = fat
def dirent(name11, attr, cluster, size):
    e = bytearray(32); e[0:11] = name11; e[11] = attr
    struct.pack_into("<H", e, 20, (cluster >> 16) & 0xFFFF)
    struct.pack_into("<H", e, 26, cluster & 0xFFFF)
    struct.pack_into("<I", e, 28, size)
    return e
vol[coff(2):coff(2) + 32] = dirent(b"LOADER     ", 0x10, 3, 0)
vol[coff(3):coff(3) + 32] = dirent(b"ENTRIES    ", 0x10, 4, 0)
# Entry names deliberately exceed 13 chars (multi-fragment LFNs,
# like real Dakota dakota-live.conf / 01-safe-live.conf): a reader
# that resets assembly on sequence 1 truncates them and loses the
# .conf suffix, missing every entry. The options line also exceeds
# 256 chars (real Dakota ~950) to guard the params field width.
loader_conf = b"default bluefin-live.conf\ntimeout 5\n"
a_conf = (b"title Bluefin\nlinux /vmlinuz\ninitrd /initrd.img\n"
          b"options root=/dev/nbd0 quiet pad=" + b"y" * 300 + b" splash\n")
b_conf = b"title Bluefin fallback\nlinux /vmlinuz\ninitrd /initrd.img\noptions root=/dev/sda2\n"
def lfn_file(lfn, alias11, attr, cluster, size):
    # .conf needs LFN (ext > 3 chars); emit LFN fragments + 8.3 alias.
    units = [ord(c) for c in lfn] + [0]
    while len(units) % 13:
        units.append(0xFFFF)
    frags = [units[i:i + 13] for i in range(0, len(units), 13)]
    ck = 0
    for ch in alias11:
        ck = (((ck & 1) << 7) + (ck >> 1) + ch) & 0xFF
    out = bytearray()
    pos = [(1, 10), (14, 25), (28, 31)]
    for fi in range(len(frags) - 1, -1, -1):
        e = bytearray(32)
        e[0] = (fi + 1) | (0x40 if fi == len(frags) - 1 else 0)
        e[11] = 0x0F
        e[13] = ck
        base = 0
        for (a, b) in pos:
            cnt = (b - a) // 2 + 1
            for k in range(cnt):
                v = frags[fi][base + k] if base + k < len(frags[fi]) else 0xFFFF
                struct.pack_into("<H", e, a + k * 2, v)
            base += cnt
        out += e
    out += dirent(alias11, attr, cluster, size)
    return bytes(out)
ent = lfn_file("loader.conf", b"LOADER~1CON", 0x20, 7, len(loader_conf))
vol[coff(3) + 32:coff(3) + 32 + len(ent)] = ent
vol[coff(7):coff(7) + len(loader_conf)] = loader_conf
entoff = coff(4)
for nm, alias, clus, content in (
        ("bluefin-live.conf", b"BLUEFI~1CON", 5, a_conf),
        ("bluefin-persist.conf", b"BLUEFI~2CON", 6, b_conf)):
    ent = lfn_file(nm, alias, 0x20, clus, len(content))
    vol[entoff:entoff + len(ent)] = ent
    entoff += len(ent)
    vol[coff(clus):coff(clus) + len(content)] = content
img = bytearray(8192 * 512)
img[2048 * 512:2048 * 512 + len(vol)] = vol
img[446 + 4] = 0xEE
struct.pack_into("<I", img, 446 + 8, 1)
struct.pack_into("<I", img, 446 + 12, 8191)
img[510] = 0x55; img[511] = 0xAA
entries = bytearray(128 * 128)
entries[0:16] = bytes([0x28,0x73,0x2A,0xC1,0x1F,0xF8,0xD2,0x11,
                       0xBA,0x4B,0x00,0xA0,0xC9,0x3E,0xC9,0x3B])
entries[16:32] = bytes(range(16))
struct.pack_into("<Q", entries, 32, 2048)
struct.pack_into("<Q", entries, 40, 4095)
img[2 * 512:2 * 512 + len(entries)] = entries
hdr = bytearray(512)
hdr[0:8] = b"EFI PART"
struct.pack_into("<I", hdr, 8, 0x00010000)
struct.pack_into("<I", hdr, 12, 92)
struct.pack_into("<Q", hdr, 24, 1); struct.pack_into("<Q", hdr, 32, 8191)
struct.pack_into("<Q", hdr, 40, 34); struct.pack_into("<Q", hdr, 48, 8158)
hdr[56:72] = bytes(range(16, 32))
struct.pack_into("<Q", hdr, 72, 2)
struct.pack_into("<I", hdr, 80, 128); struct.pack_into("<I", hdr, 84, 128)
struct.pack_into("<I", hdr, 88, zlib.crc32(bytes(entries)) & 0xFFFFFFFF)
struct.pack_into("<I", hdr, 16, zlib.crc32(bytes(hdr[:92])) & 0xFFFFFFFF)
img[512:1024] = hdr
img[8159 * 512:8159 * 512 + len(entries)] = entries
bhdr = bytearray(hdr)
struct.pack_into("<Q", bhdr, 24, 8191); struct.pack_into("<Q", bhdr, 32, 1)
struct.pack_into("<Q", bhdr, 72, 8159)
struct.pack_into("<I", bhdr, 16, 0)
struct.pack_into("<I", bhdr, 16, zlib.crc32(bytes(bhdr[:92])) & 0xFFFFFFFF)
img[8191 * 512:8192 * 512] = bhdr
src = os.path.join(sb, "images/sb.iso")
open(src, "wb").write(img)

code, d = api("POST", "/api/grub/scan", {"source": src})
assert code == 200 and d.get("found") and d.get("kind") == "systemd-boot", (code, d)
assert d["timeout"] == 5 and d["default"] == 0, d
titles = [e["title"] for e in d["entries"]]
assert titles == ["Bluefin", "Bluefin fallback"], d
ids = [e["id"] for e in d["entries"]]
assert ids == ["bluefin-live.conf", "bluefin-persist.conf"], d
assert "root=/dev/nbd0" in d["entries"][0]["params"], d
assert len(d["entries"][0]["params"]) > 300, d
print("ok: systemd-boot scan (kind/default/timeout/entries)")

# flash with edits: default -> entry 1, timeout 30, entry0 += nomodeset
dev = os.path.join(sb, "dev/da8")
body = {"source": src, "device": dev, "verify": True, "uuid": "keep",
        "grub_default": 1, "grub_timeout": 30,
        "grub_entry_params": "0:nomodeset"}
code, pv = api("POST", "/api/flash/preview", body)
assert code == 200 and pv.get("token"), (code, pv)
code, r = api("POST", "/api/flash", {"token": pv["token"], "confirm": "ERASE da8"})
assert code == 202, (code, r)
deadline = time.time() + 60
while time.time() < deadline:
    _, st = api("GET", "/api/status")
    if st["job"]["state"] in ("done", "error"):
        break
    time.sleep(0.1)
assert st["job"]["state"] == "done", st["job"]

disk = open(dev, "rb").read()
part = 2048 * 512
fatsz = struct.unpack_from("<I", disk, part + 36)[0]
doff = part + (32 + 2 * fatsz) * 512
def coff2(c):
    return doff + (c - 2) * 512
def readfile(c, n):
    return disk[coff2(c):coff2(c) + n].decode()
loader = readfile(7, 80)
assert "default bluefin-persist.conf" in loader and "timeout 30" in loader, loader
aout = readfile(5, 600)
assert "nomodeset" in aout, aout
print("ok: systemd-boot edits applied on drive (default/timeout/options)")
EOF
[ $? -eq 0 ] && ok "boot editor scan + systemd-boot edits verified" || bad "boot editor"

say "=== 6l. xz staging: decoded-bytes hash vs compressed reference hash ==="
# Regression: stage_source_copy reports the COMPRESSED .xz file digest
# (what a manual/sidecar reference binds to) in sha_src, while the
# write worker re-reads the DECODED staged copy. Pre-fix image_worker
# compared the decoded stream against the compressed digest and failed
# AFTER writing the image ("source changed while it was being
# written"), leaving an unsealed stick. Fix: workers compare against
# the staged-bytes digest returned by the staging layer. Concatenated
# xz streams must decode fully; a garbage tail after the stream must
# fail staging BEFORE the target is opened (device untouched).
XZSHA=$(sha256sum "$SB/images/mbr.iso.xz" | cut -d' ' -f1)
out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso.xz" "{\"sha256\":\"$XZSHA\"}")
echo "$out" | grep -q 202 && ok "xz flash accepted" || bad "xz flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "xz flash job: $st" || bad "xz flash job state: $st (decoded-vs-compressed digest comparison in image_worker)"
python3 - "$SB" <<'EOF'
import os, sys
sb = sys.argv[1]
raw = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
dev = open(os.path.join(sb, "dev/da3"), "rb").read(len(raw))
assert dev == raw, "device prefix != decoded mbr.iso"
print("xz device prefix == decoded image")
EOF
[ $? -eq 0 ] && ok "xz flash wrote the decoded image bytes" || bad "xz flash device bytes"

out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso.xz.concat" '{}')
echo "$out" | grep -q 202 && ok "concatenated xz flash accepted" || bad "concatenated xz flash: $out"
st=$(wait_job)
[ "$st" = done ] && ok "concatenated xz job: $st" || bad "concatenated xz job state: $st (second xz stream must decode, not be silently dropped)"
python3 - "$SB" <<'EOF'
import os, sys
sb = sys.argv[1]
raw = open(os.path.join(sb, "images/mbr.iso"), "rb").read()
dev = open(os.path.join(sb, "dev/da3"), "rb").read(len(raw))
assert dev == raw, "device prefix != concatenated decoded mbr.iso"
print("concatenated xz device prefix == full decoded image")
EOF
[ $? -eq 0 ] && ok "concatenated xz wrote both streams" || bad "concatenated xz device bytes"

python3 - "$SB" <<'EOF'
import os, sys
with open(os.path.join(sys.argv[1], "dev/da3"), "wb") as f:
    f.write(b"\x42" * (8 * 1024 * 1024))
EOF
GSHA=$(sha256sum "$SB/images/mbr.iso.xz.garbage" | cut -d' ' -f1)
before=$(sha256sum "$SB/dev/da3" | cut -d' ' -f1)
out=$(flash "$SB/dev/da3" "$SB/images/mbr.iso.xz.garbage" "{\"sha256\":\"$GSHA\"}")
if echo "$out" | grep -q 202; then
  st=$(wait_job)
  [ "$st" = error ] && ok "xz garbage tail rejected in staging: $st" || bad "xz garbage job state: $st"
else
  echo "$out" | grep -Eq '^(400|403|409|410|413|422)( |$)' \
    && ok "xz garbage tail rejected at preview ($out)" || bad "xz garbage preview: $out"
fi
after=$(sha256sum "$SB/dev/da3" | cut -d' ' -f1)
[ "$before" = "$after" ] && ok "xz garbage tail wrote nothing" || bad "xz garbage tail modified device (staging must fail before writable open)"

say "=== 7. oversize image is rejected (preview or job) ==="
# Bad size may reject at preview (no token/final) or, if preview lets
# it through, as a job error -- either way nothing may be written.
before=$(sha256sum "$SB/dev/da0" | cut -d' ' -f1)
out=$(flash "$SB/dev/da0" "$SB/images/big.iso" '{}')
if echo "$out" | grep -q 202; then
  ok "oversize accepted by preview, checked at runtime ($out)"
  st=$(wait_job)
  [ "$st" = error ] && ok "oversize rejected: $st" || bad "oversize job state: $st"
else
  echo "$out" | grep -Eq '^(400|403|409|410|413|422)( |$)' \
    && ok "oversize rejected at preview ($out)" || bad "oversize preview: $out"
fi
after=$(sha256sum "$SB/dev/da0" | cut -d' ' -f1)
[ "$before" = "$after" ] && ok "oversize wrote nothing" || bad "oversize modified device"

say "=== 8. drive too small for PUP (preview or job) ==="
before=$(sha256sum "$SB/dev/da2" | cut -d' ' -f1)
out=$(flash "$SB/dev/da2" "$SB/images/PS5UPDATE.PUP" '{"mode":"pup"}')
if echo "$out" | grep -q 202; then
  ok "too-small PUP accepted by preview, checked at runtime ($out)"
  st=$(wait_job)
  [ "$st" = error ] && ok "too-small drive rejected: $st" || bad "too small job state: $st"
else
  echo "$out" | grep -Eq '^(400|403|409|410|413|422)( |$)' \
    && ok "too-small drive rejected at preview ($out)" || bad "too small preview: $out"
fi
after=$(sha256sum "$SB/dev/da2" | cut -d' ' -f1)
[ "$before" = "$after" ] && ok "too-small PUP wrote nothing" || bad "too-small PUP modified device"

say "=== 9. cancel mid-erase ==="
python3 - "$SB" <<'EOF'
import os, sys
with open(os.path.join(sys.argv[1], "dev/da4"), "wb") as f:
    f.write(b"\x41" * (1024 * 1024 * 1024))
EOF
python3 - "$SB" "$PORT" "$KEY" <<'EOF'
import json, sys, time, urllib.request
sb, port, key = sys.argv[1], sys.argv[2], sys.argv[3]
auth = {"X-UsbIsoKey": key}
headers = dict(auth, **{"Content-Type": "application/json"})
preview_body = {"source": sb + "/images/mbr.iso", "device": sb + "/dev/da4",
                "overwrite": True}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash/preview" % port,
    data=json.dumps(preview_body).encode(), headers=headers)
token = json.load(urllib.request.urlopen(req))["token"]
body = {"token": token, "confirm": "ERASE da4"}
req = urllib.request.Request("http://127.0.0.1:%s/api/flash" % port,
    data=json.dumps(body).encode(), headers=headers)
urllib.request.urlopen(req)
time.sleep(0.15)
urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:%s/api/cancel" % port,
    data=json.dumps({}).encode(),
    headers=dict(auth, **{"Content-Type": "application/json"})))
state = ""
for _ in range(300):
    j = json.load(urllib.request.urlopen(urllib.request.Request(
        "http://127.0.0.1:%s/api/status" % port, headers=auth)))["job"]
    state = j["state"]
    if state in ("cancelled", "done", "error"):
        break
    time.sleep(0.2)
assert state == "cancelled", state
print("cancel accepted, state =", state)
EOF
[ $? -eq 0 ] && ok "cancel works" || bad "cancel"

say "=== 10. diag endpoint ==="
python3 - "$PORT" "$KEY" <<'EOF'
import json, re, sys, urllib.request
raw = urllib.request.urlopen(urllib.request.Request(
    "http://127.0.0.1:%s/api/diag" % sys.argv[1],
    headers={"X-UsbIsoKey": sys.argv[2]})).read()
try:
    d = json.loads(raw)
except Exception as e:
    m = re.search(r"position (\d+)", str(e))
    i = int(m.group(1)) if m else 0
    print("INVALID:", repr(raw[max(0, i-220):i+80]))
    sys.exit(1)
assert "mounts" in d and "disks" in d
print("diag ok:", len(d["mounts"]), "mounts,", len(d["disks"]), "disks")
EOF
[ $? -eq 0 ] && ok "diag" || bad "diag"

say "=== 10. static UI assets ==="
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/)
css=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/style.css)
js=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:$PORT/app.js)
[ "$code" = 200 ] && [ "$css" = 200 ] && [ "$js" = 200 ] \
  && ok "index/style/app served ($code/$css/$js)" || bad "assets $code/$css/$js"

say ""
say "PASS=$PASS FAIL=$FAIL"
[ "$FAIL" -eq 0 ]
