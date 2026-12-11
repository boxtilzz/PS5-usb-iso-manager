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
BIN = ROOT / "build-host/etcher-host"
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
                # exact file (ino/size/mtime) from the listing.
                def ident(p):
                    _, st = api("/api/status")
                    for i in st.get("images", []):
                        if i["path"] == str(p):
                            return {"path": i["path"], "ino": i["ino"],
                                    "size": i["size"],
                                    "mtime_sec": i["mtime_sec"]}
                    raise AssertionError(f"{p} not listed")

                aside = ident(root / "a.iso")
                code, err = api("/api/image/delete", {"path": str(root / "a.iso")})
                assert code == 400 and "identity required" in err["error"], (code, err)
                assert (root / "a.iso").exists()
                wrong = dict(aside, ino=aside["ino"] + 1)
                code, err = api("/api/image/delete", wrong)
                assert code == 400 and "changed since" in err["error"], (code, err)
                assert (root / "a.iso").exists()
                print("ok: delete confirm bound to file identity")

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
