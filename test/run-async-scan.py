#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A blocked mount inquiry must not tie up diagnostics or quit."""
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


def wait_until(check, seconds=10):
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
    with tempfile.TemporaryDirectory(prefix="iso-scan-", dir="/tmp/opencode") as temp:
        root = Path(temp)
        devices = root / "dev"
        devices.mkdir()
        (devices / "da0").write_bytes(bytes(2 * 1024 * 1024))
        mounts = root / "mounts"
        os.mkfifo(mounts)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]

        def api(path, body=None, key=KEY):
            request = Request(f"http://127.0.0.1:{port}{path}",
                              data=json.dumps(body).encode() if body is not None else None,
                              headers={"X-UsbIsoKey": key, "Content-Type": "application/json"})
            try:
                reply = WEB.open(request, timeout=1)
            except HTTPError as error:
                reply = error
            with reply:
                return reply.status, json.load(reply)

        env = dict(os.environ, ETCHER_ASYNC_SCAN="1", ETCHER_DEV_DIR=str(devices),
                   ETCHER_FAKE_MOUNTS=str(mounts), ETCHER_ROOTS=str(root))
        with (root / "server.log").open("wb") as log:
            proc = subprocess.Popen([BIN, "--no-browser", "--port", str(port), "--key", KEY],
                                    env=env, stdout=log, stderr=log)
            try:
                first = wait_until(lambda: api("/api/status")[1])
                assert first["scan"]["busy"] and not first["scan"]["ready"], first["scan"]
                assert not api("/api/diag")[1]["mounts_known"]
                relaunch = subprocess.run([BIN, "--no-browser", "--port", str(port)],
                                           env=env, text=True, capture_output=True, timeout=5)
                assert relaunch.returncode == 0 and "already running" in relaunch.stderr, relaunch
                assert proc.poll() is None
                wait_until(lambda: api("/api/diag")[1]["scan"]["stalled"])
                code, err = api("/api/restore/preview", {"device": str(devices / "da0")})
                assert code == 409 and "not responding" in err["error"], (code, err)
                print("Stalled mount inquiry: diagnostics responsive and writes blocked")

                fifo = root / "stalled"
                mounts.rename(fifo)
                mounts.touch()
                os.close(wait_until(lambda: os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)))
                status = wait_until(lambda: (response if
                    (response := api("/api/status")[1])["scan"]["ready"] else None))
                assert status["drives"][0]["mounts_known"], status
                assert not status["scan"]["stalled"]
                print("USB scan recovered after the mount inquiry unblocked")

                mounts.unlink()
                os.mkfifo(mounts)
                assert api("/api/rescan", {})[0] == 202
                assert api("/api/quit", {}, "wrong")[0] == 401
                assert api("/api/quit", {})[0] == 202
                assert proc.wait(timeout=3) == 0
                with socket.socket() as sock:
                    assert sock.connect_ex(("127.0.0.1", port)) != 0
                print("Quit released the port with a blocked scan")
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    main()
