#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""App-folder image delete + startup staging sweep (BFpilot patterns).

Covers: orphaned .download-XXXXXX staging dirs removed at startup
(unknown-content and non-template dirs untouched), images listed
with app:true, delete requires the key, delete removes exactly the
scanned file (nested paths included), re-delete and foreign paths
are refused.  Regular files only.
"""
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, ProxyHandler, build_opener


ROOT = Path(__file__).resolve().parent.parent
# REG-12: run the binary the gate pass built (ETCHER_HOST_BIN), never
# a hardcoded build-host path (which silently runs the normal,
# non-instrumented binary during the ASan pass).
BIN = Path(os.environ.get("ETCHER_HOST_BIN", ROOT / "build-host" / "etcher-host"))


def assert_gate_binary():
    if not (BIN.is_file() and os.access(BIN, os.X_OK)):
        raise SystemExit(
            f"FAIL: gate binary not executable: {BIN} -- WHY: suites "
            "must run the binary built for this gate pass, asserted "
            "by path; HOW: run via test/check-host.sh or build it "
            "(make -f Makefile.host / Makefile.asan) and set "
            "ETCHER_HOST_BIN")
    if os.environ.get("ETCHER_SANITIZE") == "1" and "build-asan" not in str(BIN):
        raise SystemExit(
            f"FAIL: ASan gate must use the instrumented build-asan "
            f"binary, got {BIN} -- WHY: a hardcoded build-host path "
            "silently runs the non-instrumented normal binary; HOW: "
            "set ETCHER_HOST_BIN to build-asan/etcher-asan "
            "(test/check-host.sh does this per pass)")


KEY = "fixture-key"
WEB = build_opener(ProxyHandler({}))


def wait_until(check, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (URLError, OSError):
            pass
        time.sleep(0.05)
    raise AssertionError("timed out waiting for the fixture")


def main():
    assert_gate_binary()
    with tempfile.TemporaryDirectory(prefix="iso-delete-", dir="/tmp/opencode") as temp:
        root = Path(temp)
        (root / "a.iso").write_bytes(b"A" * 4096)
        (root / "sub").mkdir()
        (root / "sub" / "b.img").write_bytes(b"B" * 8192)
        (root / "link.iso").symlink_to(root / "a.iso")

        # Staging fixtures created before startup.
        s1 = root / ".download-abc123"
        s1.mkdir()
        (s1 / "image.part").write_bytes(b"partial")
        s2 = root / ".download-xyz789"
        s2.mkdir()
        (s2 / "payload.part").write_bytes(b"partial")
        s3 = root / ".download-keep1"
        s3.mkdir()
        (s3 / "important.txt").write_bytes(b"keep me")
        s4 = root / ".download-toolongname9"
        s4.mkdir()
        (s4 / "image.part").write_bytes(b"keep me too")

        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        def api(path, body=None, key=KEY):
            request = Request(f"http://127.0.0.1:{port}{path}",
                              data=json.dumps(body).encode() if body is not None else None,
                              headers={"X-UsbIsoKey": key, "Content-Type": "application/json"})
            try:
                reply = WEB.open(request, timeout=5)
            except HTTPError as error:
                reply = error
            with reply:
                return reply.status, json.load(reply)

        env = dict(os.environ, ETCHER_ROOTS=str(root))
        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([BIN, "--no-browser", "--port", str(port), "--key", KEY],
                                    env=env, stdout=log, stderr=log)
            try:
                def listed():
                    _, st = api("/api/status")
                    paths = {i["path"]: i for i in st.get("images", [])}
                    return paths if str(root / "a.iso") in paths else None

                images = wait_until(listed)
                assert images[str(root / "a.iso")]["app"] is True, images
                assert str(root / "link.iso") not in images, images
                print("ok: images listed, app flag set, symlink skipped")

                # Startup staging sweep.
                assert not s1.exists(), "image.part staging dir not swept"
                assert not s2.exists(), "payload.part staging dir not swept"
                assert (s3 / "important.txt").exists(), "unknown staging content must survive"
                assert (s4 / "image.part").exists(), "non-template dir must survive"
                print("ok: staging sweep removed only known staging dirs")

                # Delete requires the key.
                code, _ = api("/api/image/delete", {"path": str(root / "a.iso")}, key="wrong")
                assert code == 401, code
                assert (root / "a.iso").exists()
                print("ok: delete requires key")

                # Foreign / unlisted paths refused.
                code, err = api("/api/image/delete", {"path": "/etc/passwd"})
                assert code == 400 and "current image list" in err["error"], (code, err)
                code, err = api("/api/image/delete", {"path": str(root / "link.iso")})
                assert code == 400, (code, err)
                print("ok: unlisted/symlink paths refused")

                # Identity-bound confirm: the request must name the
                # exact file (ino/size/mtime_sec/mtime_nsec) from the
                # listing.
                def ident(p):
                    _, st = api("/api/status")
                    for i in st.get("images", []):
                        if i["path"] == str(p):
                            return {"path": i["path"], "ino": i["ino"],
                                    "size": i["size"],
                                    "mtime_sec": i["mtime_sec"],
                                    "mtime_nsec": i["mtime_nsec"]}
                    raise AssertionError(f"{p} not listed")

                aside = ident(root / "a.iso")
                code, err = api("/api/image/delete", {"path": str(root / "a.iso")})
                assert code == 400 and "identity required" in err["error"], (code, err)
                assert (root / "a.iso").exists()
                wrong = dict(aside, ino=aside["ino"] + 1)
                code, err = api("/api/image/delete", wrong)
                assert code == 400 and "changed since" in err["error"], (code, err)
                assert (root / "a.iso").exists()
                # Missing mtime_nsec alone must also refuse: the
                # approval tuple is incomplete (REG-11).
                nonsec = {k: v for k, v in aside.items() if k != "mtime_nsec"}
                code, err = api("/api/image/delete", nonsec)
                assert code == 400 and "identity required" in err["error"], (
                    "missing mtime_nsec must refuse with why/how: "
                    "approval must include mtime_nsec from the listing; "
                    f"got {(code, err)}")
                assert (root / "a.iso").exists()
                print("ok: delete confirm bound to file identity")

                # REG-11: same-second, same-size, same-ino edit. The
                # operator approved the OLD bytes (aside); after a
                # rescan the snapshot names the NEW bytes. Sending the
                # old approval must NOT delete the edited file.
                # WHY: the server compared only mtime_sec, so an edit
                # inside the same second looked identical.
                # HOW: require + compare mtime_nsec in h_image_delete.
                st0 = (root / "a.iso").stat()
                new_nsec = st0.st_mtime_ns % 1_000_000_000
                new_nsec = new_nsec + 1 if new_nsec < 999_999_999 else new_nsec - 1
                with (root / "a.iso").open("r+b") as f:
                    f.write(b"Z")
                os.utime(root / "a.iso",
                         ns=(st0.st_atime_ns,
                             aside["mtime_sec"] * 1_000_000_000 + new_nsec))
                code, _ = api("/api/rescan", {})
                assert code in (200, 202), code

                def rescanned():
                    _, st = api("/api/status")
                    for i in st.get("images", []):
                        if i["path"] == str(root / "a.iso"):
                            return i if i["mtime_nsec"] == new_nsec else None
                    return None

                wait_until(rescanned)
                code, err = api("/api/image/delete", aside)
                assert code == 400 and "changed since" in err["error"], (
                    "REG-11: stale delete approval (old mtime_nsec) "
                    f"accepted after same-second edit: {(code, err)}; "
                    "HOW: bind delete approval to mtime_nsec")
                assert (root / "a.iso").exists(), \
                    "edited file was deleted by a stale approval"
                assert (root / "a.iso").read_bytes()[:1] == b"Z"
                print("ok: same-second same-size edit invalidates delete approval")

                # Fresh approval on the edited identity (used below
                # as the real delete of a.iso).
                aside = ident(root / "a.iso")
                assert aside["mtime_nsec"] == new_nsec, aside

                # Real deletes, including nested path.
                code, r = api("/api/image/delete", aside)
                assert code == 200 and r.get("ok") and r.get("bytes") == 4096, (code, r)
                assert not (root / "a.iso").exists()
                code, r = api("/api/image/delete", ident(root / "sub" / "b.img"))
                assert code == 200 and r.get("ok"), (code, r)
                assert not (root / "sub" / "b.img").exists()
                print("ok: deletes removed files (root + nested)")

                # Second delete of same path refused.
                code, err = api("/api/image/delete", {"path": str(root / "a.iso")})
                assert code == 400, (code, err)
                print("ok: re-delete refused")

                def unlisted():
                    _, st = api("/api/status")
                    paths = {i["path"] for i in st.get("images", [])}
                    # NB: return True, not the (possibly empty) set.
                    return True if str(root / "a.iso") not in paths else None

                wait_until(unlisted)
                print("ok: status no longer lists deleted images")
                print("PASS")
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()


if __name__ == "__main__":
    main()
