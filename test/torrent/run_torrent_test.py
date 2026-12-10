#!/usr/bin/env python3
# PS5 Etcher - end-to-end torrent backend tests (host)
# Copyright (C) 2026
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Spins up a local HTTP tracker and BitTorrent peer(s), then runs the C test
# driver against real sockets.  No desktop torrent client is involved.

import hashlib
import http.server
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse

BLOCK = 16384
DBG = bool(os.environ.get("PEERDEBUG"))


def dbg(*a):
    if DBG:
        print("[peer]", *a, file=sys.stderr, flush=True)


# --------------------------------------------------------------------------
# bencode
# --------------------------------------------------------------------------

def bencode(v):
    if isinstance(v, int):
        return b"i%de" % v
    if isinstance(v, str):
        v = v.encode()
    if isinstance(v, bytes):
        return str(len(v)).encode() + b":" + v
    if isinstance(v, list):
        return b"l" + b"".join(bencode(x) for x in v) + b"e"
    if isinstance(v, dict):
        out = b"d"
        for k in sorted(v.keys(), key=lambda x: x.encode() if isinstance(x, str) else x):
            kk = k.encode() if isinstance(k, str) else k
            out += bencode(kk) + bencode(v[k])
        return out + b"e"
    raise TypeError(type(v))


def bdecode(data, i=0):
    c = data[i:i + 1]
    if c == b"i":
        e = data.index(b"e", i)
        return int(data[i + 1:e]), e + 1
    if c == b"l":
        i += 1
        out = []
        while data[i:i + 1] != b"e":
            v, i = bdecode(data, i)
            out.append(v)
        return out, i + 1
    if c == b"d":
        i += 1
        out = {}
        while data[i:i + 1] != b"e":
            k, i = bdecode(data, i)
            v, i = bdecode(data, i)
            out[k] = v
        return out, i + 1
    if c.isdigit():
        colon = data.index(b":", i)
        n = int(data[i:colon])
        return data[colon + 1:colon + 1 + n], colon + 1 + n
    raise ValueError("bad bencode at %r" % data[i:i + 20])


# --------------------------------------------------------------------------
# torrent construction
# --------------------------------------------------------------------------

def make_torrent(files, piece_length, announce=None):
    """files: list of (path components list, data bytes).

    Returns (torrent_bytes, info_bytes, info_hash, concatenated_data).
    A one-entry list becomes a single-file torrent.
    """
    blob = b"".join(d for _, d in files)
    pieces = b"".join(hashlib.sha1(blob[i:i + piece_length]).digest()
                      for i in range(0, len(blob), piece_length))
    info = {b"piece length": piece_length, b"pieces": pieces, b"name": b"root"}
    if len(files) == 1:
        info[b"name"] = files[0][0][-1].encode()
        info[b"length"] = len(files[0][1])
    else:
        info[b"files"] = [
            {b"length": len(d), b"path": [p.encode() for p in parts]}
            for parts, d in files
        ]
    info_bytes = bencode(info)
    info_hash = hashlib.sha1(info_bytes).digest()
    torrent = {b"info": info}
    if announce:
        torrent[b"announce"] = announce.encode()
    return bencode(torrent), info_bytes, info_hash, blob


def compact_peer(port):
    return socket.inet_aton("127.0.0.1") + struct.pack(">H", port)


# --------------------------------------------------------------------------
# local HTTP tracker (+ optional .torrent URL)
# --------------------------------------------------------------------------

class TrackerHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        srv = self.server
        if self.path.startswith("/announce"):
            peers = b"".join(compact_peer(p) for p in srv.peer_ports)
            body = bencode({b"interval": 30, b"peers": peers})
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/file.torrent"):
            body = srv.torrent_bytes
            self.send_response(200)
            self.send_header("Content-Type", "application/x-bittorrent")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_response(404)
            self.end_headers()


class Tracker:
    def __init__(self):
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                    TrackerHandler)
        self.httpd.peer_ports = []
        self.httpd.torrent_bytes = b""
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever,
                                       daemon=True)
        self.thread.start()

    def url(self):
        return "http://127.0.0.1:%d/announce" % self.port

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


# --------------------------------------------------------------------------
# local BitTorrent peer
# --------------------------------------------------------------------------

def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        x = sock.recv(n - len(buf))
        if not x:
            raise EOFError
        buf += x
    return buf


def send_msg(sock, mid, payload=b""):
    sock.sendall(struct.pack(">I", len(payload) + 1) + bytes([mid]) + payload)


class RequestLog:
    """Thread-safe record of piece requests across peer servers.

    ``outstanding`` counts requests whose handler has not yet sent the
    piece response, so a delayed handler makes genuine client-side
    parallelism observable without relying on wall-clock timing.
    """

    def __init__(self):
        self.lock = threading.Lock()
        self.events = []  # (peer_port, piece_index)
        self.outstanding = 0
        self.max_outstanding = 0

    def request(self, port, idx):
        with self.lock:
            self.events.append((port, idx))
            self.outstanding += 1
            if self.outstanding > self.max_outstanding:
                self.max_outstanding = self.outstanding

    def response(self, port, idx):
        with self.lock:
            self.outstanding -= 1

    def ports_for_piece(self, idx):
        return {port for port, i in self.events if i == idx}

    def duplicated_pieces(self):
        by_piece = {}
        for port, idx in self.events:
            by_piece.setdefault(idx, set()).add(port)
        return {idx for idx, ports in by_piece.items() if len(ports) > 1}


class PeerServer:
    def __init__(self, info_hash, info_bytes, data, piece_length,
                 corrupt_at=None, corrupt_once=False, response_delay=0.0,
                 log=None, short_at=None):
        self.info_hash = info_hash
        self.info_bytes = info_bytes
        self.data = data
        self.piece_length = piece_length
        self.corrupt_at = corrupt_at
        self.corrupt_once = corrupt_once
        self.short_at = short_at
        self.response_delay = response_delay
        self.log = log
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,),
                             daemon=True).start()
        try:
            self.sock.close()
        except OSError:
            pass

    def _handle(self, conn):
        conn.settimeout(30)
        try:
            hs = recv_exact(conn, 68)
            dbg("handshake pstrlen", hs[0], "ext", bool(hs[25] & 0x10))
            if hs[0] != 19:
                return
            info_hash = hs[28:48]
            if info_hash != self.info_hash:
                return
            reserved = bytearray(hs[20:28])
            resp = bytearray(8)
            if reserved[5] & 0x10:
                resp[5] |= 0x10
            conn.sendall(bytes([19]) + b"BitTorrent protocol" + bytes(resp) +
                         info_hash + b"-PY0001-" + b"0" * 12)
            npieces = (len(self.data) + self.piece_length - 1) // self.piece_length
            bf = bytearray((npieces + 7) // 8)
            for i in range(npieces):
                bf[i // 8] |= 1 << (7 - i % 8)
            send_msg(conn, 5, bytes(bf))
            client_ut = 1
            while True:
                hdr = recv_exact(conn, 4)
                ln = struct.unpack(">I", hdr)[0]
                if ln == 0:
                    continue
                body = recv_exact(conn, ln)
                mid = body[0]
                payload = body[1:]
                dbg("msg", mid, "len", len(payload),
                    ("ext %d" % payload[0]) if mid == 20 and payload else "")
                if mid == 2:  # interested
                    send_msg(conn, 1)  # unchoke
                elif mid == 6:  # request
                    idx, beg, length = struct.unpack(">III", payload[:12])
                    start = idx * self.piece_length + beg
                    chunk = self.data[start:start + length]
                    if self.corrupt_at is not None and idx == self.corrupt_at \
                            and chunk:
                        chunk = bytes([chunk[0] ^ 0xff]) + chunk[1:]
                        if self.corrupt_once:
                            self.corrupt_at = None
                    if self.short_at is not None and idx == self.short_at \
                            and chunk:
                        chunk = chunk[:-1]
                    if self.log is not None:
                        self.log.request(self.port, idx)
                    try:
                        if self.response_delay:
                            time.sleep(self.response_delay)
                        send_msg(conn, 7, struct.pack(">II", idx, beg) + chunk)
                    finally:
                        if self.log is not None:
                            self.log.response(self.port, idx)
                elif mid == 20:  # extended
                    ext = payload[0]
                    data = payload[1:]
                    if ext == 0:
                        d, _ = bdecode(data)
                        dbg("client ext handshake", d)
                        m = d.get(b"m", {})
                        client_ut = m.get(b"ut_metadata", 1)
                        out = bencode({
                            b"m": {b"ut_metadata": 2},
                            b"metadata_size": len(self.info_bytes),
                            b"v": b"PS5EtcherTest/1.0",
                        })
                        send_msg(conn, 20, bytes([0]) + out)
                    elif ext == 2:
                        d, _ = bdecode(data)
                        dbg("metadata request", d, "client_ut", client_ut)
                        if d.get(b"msg_type") == 0:
                            piece = d[b"piece"]
                            off = piece * BLOCK
                            chunk = self.info_bytes[off:off + BLOCK]
                            md = bencode({b"msg_type": 1, b"piece": piece,
                                          b"total_size": len(self.info_bytes)})
                            dbg("metadata response piece", piece, "bytes", len(chunk))
                            send_msg(conn, 20, bytes([client_ut]) + md + chunk)
        except (EOFError, OSError, ValueError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# peer that accepts TCP but never sends a handshake
# --------------------------------------------------------------------------

class SilentPeer:
    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.conns = []
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
                self.conns.append(conn)
            except socket.timeout:
                continue
            except OSError:
                break

    def close(self):
        self.stop.set()
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# local mainline DHT node (returns one peer for get_peers)
# --------------------------------------------------------------------------

class DHTNode:
    def __init__(self, peer_port):
        self.peer_port = peer_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def _loop(self):
        self.sock.settimeout(0.5)
        while not self.stop.is_set():
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            dbg("dht recv", data)
            try:
                d, _ = bdecode(data)
            except ValueError as e:
                dbg("dht parse error", e)
                continue
            dbg("dht query", d)
            if d.get(b"q") != b"get_peers":
                continue
            tx = d.get(b"t", b"\0\0")
            msg = {
                b"r": {b"id": os.urandom(20),
                       b"values": [compact_peer(self.peer_port)]},
                b"t": tx,
                b"y": b"r",
            }
            self.sock.sendto(bencode(msg), addr)

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


# --------------------------------------------------------------------------
# test driver
# --------------------------------------------------------------------------

def run_case(binary, label, torrent_bytes, expected, requested_name,
             tracker, peers, magnet=False, source_url=False,
             cancel_after=None, expect_rc=0, expect_err=None,
             extra_env=None, verify=None):
    tmp = tempfile.mkdtemp(prefix="torrent-test-")
    stage = os.path.join(tmp, "stage")
    os.mkdir(stage)
    src = os.path.join(tmp, "source.torrent")
    out = os.path.join(tmp, "out.iso")
    with open(src, "wb") as f:
        f.write(torrent_bytes)

    if source_url:
        source = "http://127.0.0.1:%d/file.torrent" % tracker.port
    elif magnet:
        source = magnet
    else:
        source = src

    cmd = [binary, source, stage, requested_name, out]
    if cancel_after is not None:
        cmd.append(str(cancel_after))
    env = dict(os.environ)
    env["TORRENT_TEST_VERBOSE"] = "1"
    if extra_env:
        env.update(extra_env)
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=90, env=env)
    except subprocess.TimeoutExpired:
        print("FAIL %-28s timeout" % label)
        shutil.rmtree(tmp, ignore_errors=True)
        return False
    err = p.stderr.decode("utf-8", "replace")
    got_rc = p.returncode
    ok = got_rc == expect_rc
    detail = "rc=%d expected=%d" % (got_rc, expect_rc)
    if ok and expect_rc == 0:
        with open(out, "rb") as f:
            data = f.read()
        ok = data == expected
        if not ok:
            detail = "output mismatch (%d vs %d bytes)" % (len(data), len(expected))
    if ok and expect_rc != 0:
        ok = os.path.getsize(out) == 0
        if not ok:
            detail = "failed download left data in output"
    if ok and expect_err is not None:
        ok = expect_err in err
        if not ok:
            detail = "missing error %r in %r" % (expect_err, err)
    if ok and verify is not None:
        v = verify()
        if isinstance(v, tuple):
            ok, vdetail = bool(v[0]), v[1]
        else:
            ok, vdetail = bool(v), ""
        if not ok:
            detail = vdetail or "verify failed"
    print("%s %-28s %s" % ("PASS" if ok else "FAIL", label,
                          "" if ok else detail))
    if not ok:
        print(err)
    shutil.rmtree(tmp, ignore_errors=True)
    return ok


def main():
    if len(sys.argv) != 2:
        print("usage: run_torrent_test.py <torrent-test-binary>")
        return 2
    binary = os.path.abspath(sys.argv[1])
    results = []
    tracker = Tracker()
    piece_length = 16384

    try:
        # 1. single-file, multiple pieces, last piece partial
        data = os.urandom(200001)
        tb, ib, ih, blob = make_torrent([(["disk.iso"], data)], piece_length,
                                       tracker.url())
        tracker.httpd.torrent_bytes = tb
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "single-file", tb, data, "disk.iso",
                                tracker, [peer]))
        # 2. .torrent URL over plain HTTP
        results.append(run_case(binary, "torrent-url-http", tb, data,
                                "disk.iso", tracker, [peer], source_url=True))
        # 3. cancel mid-download
        results.append(run_case(binary, "cancel", tb, data, "disk.iso",
                                tracker, [peer], cancel_after=1, expect_rc=2,
                                expect_err="cancelled"))
        peer.close()

        # 4. multi-file: select by exact name
        f1 = os.urandom(1234)
        f2 = os.urandom(70000)
        f3 = os.urandom(4321)
        tb, ib, ih, blob = make_torrent(
            [(["readme.txt"], f1), (["image.iso"], f2), (["other.bin"], f3)],
            piece_length, tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "multi-select-name", tb, f2,
                                "image.iso", tracker, [peer]))
        peer.close()

        # 5. multi-file: ambiguous image extensions are rejected
        a = os.urandom(2000)
        b = os.urandom(3000)
        tb, ib, ih, blob = make_torrent(
            [(["a.iso"], a), (["b.iso"], b)], piece_length, tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "multi-ambiguous", tb, b"",
                                "disk.iso", tracker, [peer], expect_rc=1,
                                expect_err="multiple image candidates"))
        peer.close()

        # 6. multi-file: exact file name resolves ambiguity
        tb, ib, ih, blob = make_torrent(
            [(["a.iso"], a), (["b.iso"], b)], piece_length, tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "multi-select-exact", tb, b, "b.iso",
                                tracker, [peer]))
        peer.close()

        # 7. magnet: trackers + BEP 9 metadata exchange
        data = os.urandom(90000)
        tb, ib, ih, blob = make_torrent([(["magnet.iso"], data)], piece_length,
                                       tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        magnet = ("magnet:?xt=urn:btih:%s&dn=magnet.iso&tr=%s" %
                  (ih.hex(), urllib.parse.quote(tracker.url(), safe="")))
        results.append(run_case(binary, "magnet-bep9", tb, data, "magnet.iso",
                                tracker, [peer], magnet=magnet))
        peer.close()

        # 8. corrupt peer data must never reach the output
        data = os.urandom(50000)
        tb, ib, ih, blob = make_torrent([(["bad.iso"], data)], piece_length,
                                       tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length, corrupt_at=0)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "bad-piece-hash", tb, b"", "bad.iso",
                                tracker, [peer], expect_rc=1))
        peer.close()

        # 9. path traversal in torrent metadata is rejected
        data = os.urandom(10000)
        tb, ib, ih, blob = make_torrent([(["../evil.iso"], data)],
                                       piece_length, tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "path-traversal", tb, b"",
                                "evil.iso", tracker, [peer], expect_rc=1,
                                expect_err="unsafe"))
        peer.close()

        # 10. magnet with no tracker: peer discovery through DHT
        data = os.urandom(120000)
        tb, ib, ih, blob = make_torrent([(["dht.iso"], data)], piece_length,
                                       None)
        peer = PeerServer(ih, ib, blob, piece_length)
        dht = DHTNode(peer.port)
        magnet = "magnet:?xt=urn:btih:%s&dn=dht.iso" % ih.hex()
        results.append(run_case(
            binary, "magnet-dht", tb, data, "dht.iso", tracker, [peer],
            magnet=magnet,
            extra_env={"ETCHER_DHT_BOOTSTRAP": "127.0.0.1:%d" % dht.port}))
        dht.close()
        peer.close()

        # 11. trackerless .torrent: DHT fallback
        data = os.urandom(80000)
        tb, ib, ih, blob = make_torrent([(["nodht.iso"], data)],
                                       piece_length, None)
        peer = PeerServer(ih, ib, blob, piece_length)
        dht = DHTNode(peer.port)
        results.append(run_case(
            binary, "torrent-dht", tb, data, "nodht.iso", tracker, [peer],
            extra_env={"ETCHER_DHT_BOOTSTRAP": "127.0.0.1:%d" % dht.port}))
        dht.close()
        peer.close()

        # 12. magnet with xs= exact .torrent source (no metadata exchange)
        data = os.urandom(45000)
        tb, ib, ih, blob = make_torrent([(["xs.iso"], data)], piece_length,
                                       tracker.url())
        tracker.httpd.torrent_bytes = tb
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        magnet = ("magnet:?xt=urn:btih:%s&dn=xs.iso&xs=%s" %
                  (ih.hex(), urllib.parse.quote(
                      "http://127.0.0.1:%d/file.torrent" % tracker.port,
                      safe="")))
        results.append(run_case(binary, "magnet-xs", tb, data, "xs.iso",
                                tracker, [peer], magnet=magnet))
        peer.close()

        # 13. bad peer first, good peer second: must fail over and finish
        data = os.urandom(60000)
        tb, ib, ih, blob = make_torrent([(["failover.iso"], data)],
                                       piece_length, tracker.url())
        bad = PeerServer(ih, ib, blob, piece_length, corrupt_at=0,
                         corrupt_once=True)
        good = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [bad.port, good.port]
        results.append(run_case(binary, "peer-failover", tb, data,
                                "failover.iso", tracker, [bad, good]))
        good.close()
        bad.close()

        # 14. unreachable peer first, then a good one
        probe = socket.socket()
        probe.bind(("127.0.0.1", 0))
        dead_port = probe.getsockname()[1]
        probe.close()
        data = os.urandom(50000)
        tb, ib, ih, blob = make_torrent([(["deadpeer.iso"], data)],
                                       piece_length, tracker.url())
        good = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [dead_port, good.port]
        results.append(run_case(binary, "dead-peer-first", tb, data,
                                "deadpeer.iso", tracker, [good]))
        good.close()

        # 15. peer that accepts TCP but never handshakes, then a good one
        data = os.urandom(40000)
        tb, ib, ih, blob = make_torrent([(["silent.iso"], data)],
                                       piece_length, tracker.url())
        silent = SilentPeer()
        good = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [silent.port, good.port]
        results.append(run_case(binary, "silent-peer-first", tb, data,
                                "silent.iso", tracker, [silent, good]))
        good.close()
        silent.close()

        # 16. multi-file where the only image has a different extension
        f1 = os.urandom(777)
        f2 = os.urandom(33333)
        tb, ib, ih, blob = make_torrent(
            [(["notes.txt"], f1), (["image.iso"], f2)], piece_length,
            tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "multi-image-extension", tb, f2,
                                "download.img", tracker, [peer]))
        peer.close()

        # 17. HTTPS-only tracker in .torrent: DHT fallback must still work
        data = os.urandom(70000)
        tb, ib, ih, blob = make_torrent(
            [(["https-tracker.iso"], data)], piece_length,
            "https://127.0.0.1:1/announce")
        peer = PeerServer(ih, ib, blob, piece_length)
        dht = DHTNode(peer.port)
        results.append(run_case(
            binary, "https-tracker-dht", tb, data, "https-tracker.iso",
            tracker, [peer],
            extra_env={"ETCHER_DHT_BOOTSTRAP": "127.0.0.1:%d" % dht.port}))
        dht.close()
        peer.close()

        # 18. two peers with delayed responses must be asked concurrently:
        # at least two piece requests are outstanding at once and both
        # peers serve pieces (no wall-clock assertion)
        data = os.urandom(piece_length * 16)
        tb, ib, ih, blob = make_torrent([(["parallel.iso"], data)],
                                        piece_length, tracker.url())
        log = RequestLog()
        p1 = PeerServer(ih, ib, blob, piece_length, response_delay=0.5,
                        log=log)
        p2 = PeerServer(ih, ib, blob, piece_length, response_delay=0.5,
                        log=log)
        tracker.httpd.peer_ports = [p1.port, p2.port]

        def parallel_ok(log=log, ports={p1.port, p2.port}):
            if log.max_outstanding < 2:
                return False, "max concurrent requests=%d" % log.max_outstanding
            served = {port for port, _ in log.events}
            if not ports.issubset(served):
                return False, "peers serving pieces: %r" % (served,)
            return True, ""

        print("  parallel observed: max_concurrent=%d requests=%d (before run)"
              % (log.max_outstanding, len(log.events)))
        results.append(run_case(binary, "parallel-multi-peer", tb, data,
                                "parallel.iso", tracker, [p1, p2],
                                verify=parallel_ok))
        print("  parallel observed: max_concurrent=%d requests=%d"
              % (log.max_outstanding, len(log.events)))
        p1.close()
        p2.close()

        # 19. a peer that stalls 6s on every piece must not hold up the
        # download: the fast peer re-requests (endgame-duplicates) the
        # piece the slow peer is sitting on, and the output is exact
        data = os.urandom(piece_length * 6)
        tb, ib, ih, blob = make_torrent([(["slow-peer.iso"], data)],
                                        piece_length, tracker.url())
        log = RequestLog()
        slow = PeerServer(ih, ib, blob, piece_length, response_delay=6.0,
                          log=log)
        fast = PeerServer(ih, ib, blob, piece_length, log=log)
        tracker.httpd.peer_ports = [slow.port, fast.port]

        def slow_ok(log=log):
            dup = log.duplicated_pieces()
            if not dup:
                return False, "no piece was requested from both peers"
            return True, ""

        results.append(run_case(binary, "slow-peer-endgame", tb, data,
                                "slow-peer.iso", tracker, [slow, fast],
                                verify=slow_ok))
        print("  slow-peer observed: duplicated_pieces=%r requests=%d"
              % (sorted(log.duplicated_pieces()), len(log.events)))
        slow.close()
        fast.close()

        # 20. cancellation with multiple active peers stops promptly,
        # returns cancelled, and leaves no output data behind
        data = os.urandom(piece_length * 12)
        tb, ib, ih, blob = make_torrent([(["cancel-multi.iso"], data)],
                                        piece_length, tracker.url())
        p1 = PeerServer(ih, ib, blob, piece_length, response_delay=0.2)
        p2 = PeerServer(ih, ib, blob, piece_length, response_delay=0.2)
        tracker.httpd.peer_ports = [p1.port, p2.port]
        results.append(run_case(binary, "cancel-multi-peer", tb, data,
                                "cancel-multi.iso", tracker, [p1, p2],
                                cancel_after=1, expect_rc=2,
                                expect_err="cancelled"))
        p1.close()
        p2.close()

        # 21. a peer answering a block request with a short block is
        # rejected as malformed; nothing is committed from it
        data = os.urandom(50000)
        tb, ib, ih, blob = make_torrent([(["shortblock.iso"], data)],
                                        piece_length, tracker.url())
        peer = PeerServer(ih, ib, blob, piece_length, short_at=0)
        tracker.httpd.peer_ports = [peer.port]
        results.append(run_case(binary, "short-block", tb, b"",
                                "shortblock.iso", tracker, [peer],
                                expect_rc=1,
                                expect_err="Malformed piece block length"))
        peer.close()
    finally:
        tracker.stop()

    passed = sum(1 for r in results if r)
    print("\n%d/%d passed" % (passed, len(results)))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
