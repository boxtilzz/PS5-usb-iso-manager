#!/usr/bin/env bash
# PS5 Etcher - control/view listener role regression
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Verifies the network boundary of the backlog fix:
#   * the control listener is loopback-only and --bind all is rejected
#   * the opt-in view listener is a separate loopback-only socket
#   * view and control keys are not interchangeable
#   * view credentials cannot authorize control/write routes
#   * both listeners close on shutdown
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
# REG-12: gate-pass binary asserted by path (ETCHER_HOST_BIN).
BIN="${ETCHER_HOST_BIN:-$ROOT/build-host/etcher-host}"
CKEY="control-key-0123456789abcdef"
VKEY="view-key-0123456789abcdef0123456789abcdef"
SB="$(mktemp -d /tmp/opencode/view-listener-XXXXXX)"
SRV=""
FAILED=0

cleanup() {
  [ -n "$SRV" ] && kill "$SRV" 2>/dev/null
  wait 2>/dev/null
  rm -rf "$SB"
}
trap cleanup EXIT

say() { printf '%s\n' "$*"; }
ok()  { say "  ok: $*"; }
bad() { say "  FAIL: $*"; FAILED=1; }

if [ ! -x "$BIN" ] && [ -z "${ETCHER_HOST_BIN:-}" ]; then
  ( cd "$ROOT" && make -f Makefile.host ) || exit 1
fi
gate_binary_assert "$BIN"
echo "view-listener: binary=$BIN sanitize=${ETCHER_SANITIZE:-0}"
command -v curl >/dev/null 2>&1 || { say "curl is required"; exit 1; }
command -v python3 >/dev/null 2>&1 || { say "python3 is required"; exit 1; }

# Pick two unused loopback ports unless explicitly provided.  Suites may
# run concurrently, so fixed defaults invite collisions.
pick_port() {
  python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
}
CTRL_PORT="${CTRL_PORT:-}"
VIEW_PORT="${VIEW_PORT:-}"
[ -n "$CTRL_PORT" ] || CTRL_PORT=$(pick_port)
while [ -z "$VIEW_PORT" ] || [ "$VIEW_PORT" = "$CTRL_PORT" ]; do
  VIEW_PORT=$(pick_port)
done

mkdir -p "$SB/images" "$SB/dev"
export ETCHER_ROOTS="$SB/images"
export ETCHER_DEV_DIR="$SB/dev"

# IPv4 listener address for a local port, from the kernel table.  The
# host build is Linux-only; 0100007F is 127.0.0.1 and 00000000 is the
# wildcard address we must never see.
listen_addr() {
  local hex
  hex=$(printf '%04X' "$1")
  awk -v p=":$hex" '$4 == "0A" && index($2, p) { print $2; exit }' \
    /proc/net/tcp 2>/dev/null
}

expect_reject() {
  local desc="$1" needle="$2"
  shift 2
  local out rc
  out=$("$BIN" "$@" 2>&1)
  rc=$?
  if [ "$rc" -ne 0 ] && printf '%s' "$out" | grep -qF "$needle"; then
    ok "$desc"
  else
    bad "$desc (rc=$rc, output: $out)"
  fi
}

code() {
  curl -s -o /dev/null -w '%{http_code}' --max-time 5 "$@"
}

say "=== CLI boundary ==="
expect_reject "--bind all rejected with migration note" "no longer supported" \
  --bind all
expect_reject "--bind 0.0.0.0 rejected with migration note" "no longer supported" \
  --bind 0.0.0.0
expect_reject "--view-port requires --view-key" \
  "requires an explicit --view-key" --view-port "$VIEW_PORT"
expect_reject "--view-key requires --view-port" \
  "requires --view-port" --view-key "$VKEY"
expect_reject "view port must differ from control port" \
  "must differ from --port" --port "$CTRL_PORT" \
  --view-port "$CTRL_PORT" --view-key "$VKEY"
expect_reject "short view key rejected" "too short" \
  --view-port "$VIEW_PORT" --view-key short
expect_reject "view key must differ from control key" "view key must be" \
  --port "$CTRL_PORT" --view-port "$VIEW_PORT" \
  --key "$VKEY" --view-key "$VKEY"

say "=== start control + view ==="
"$BIN" --port "$CTRL_PORT" --view-port "$VIEW_PORT" \
  --key "$CKEY" --view-key "$VKEY" --no-browser >"$SB/server.log" 2>&1 &
SRV=$!

ready=0
for _ in $(seq 1 50); do
  if curl -sf -H "X-UsbIsoKey: $CKEY" \
       "http://127.0.0.1:$CTRL_PORT/api/status" >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [ "$ready" = 1 ]; then ok "control listener reachable"; else
  bad "server did not start"; cat "$SB/server.log"; exit 1
fi

for p in "$CTRL_PORT" "$VIEW_PORT"; do
  want="0100007F:$(printf '%04X' "$p")"
  got=$(listen_addr "$p")
  if [ "$got" = "$want" ]; then
    ok "port $p listens on 127.0.0.1 only"
  else
    bad "port $p listens on '$got' (want '$want')"
  fi
done

say "=== key roles ==="
c=$(code -H "X-UsbIsoKey: $CKEY" "http://127.0.0.1:$CTRL_PORT/api/status")
[ "$c" = 200 ] && ok "control key on control listener -> 200" \
               || bad "control key on control listener -> $c"
c=$(code -H "X-UsbIsoKey: $VKEY" "http://127.0.0.1:$CTRL_PORT/api/status")
[ "$c" = 401 ] && ok "view key on control listener -> 401" \
               || bad "view key on control listener -> $c"
c=$(code -H "X-UsbIsoKey: $VKEY" "http://127.0.0.1:$VIEW_PORT/api/status")
[ "$c" = 200 ] && ok "view key on view listener -> 200" \
               || bad "view key on view listener -> $c"
c=$(code -H "X-UsbIsoKey: $CKEY" "http://127.0.0.1:$VIEW_PORT/api/status")
[ "$c" = 401 ] && ok "control key on view listener -> 401" \
               || bad "control key on view listener -> $c"
c=$(code "http://127.0.0.1:$VIEW_PORT/api/status")
[ "$c" = 401 ] && ok "view listener without key -> 401" \
               || bad "view listener without key -> $c"

say "=== listener role flag ==="
if curl -s -H "X-UsbIsoKey: $CKEY" \
     "http://127.0.0.1:$CTRL_PORT/api/status" |
   python3 -c 'import json,sys; assert json.load(sys.stdin)["view_only"] is False'; then
  ok "control status reports view_only=false"
else
  bad "control status view_only flag"
fi
if curl -s -H "X-UsbIsoKey: $VKEY" \
     "http://127.0.0.1:$VIEW_PORT/api/status" |
   python3 -c 'import json,sys; assert json.load(sys.stdin)["view_only"] is True'; then
  ok "view status reports view_only=true"
else
  bad "view status view_only flag"
fi

say "=== control routes are control-only ==="
c=$(code -X POST -H "X-UsbIsoKey: $VKEY" \
     "http://127.0.0.1:$VIEW_PORT/api/cancel")
[ "$c" = 403 ] && ok "view key cannot POST cancel on view listener -> 403" \
               || bad "view POST cancel -> $c"
c=$(code -X POST -H "X-UsbIsoKey: $CKEY" \
     "http://127.0.0.1:$CTRL_PORT/api/cancel")
[ "$c" = 200 ] && ok "control key can POST cancel on control listener -> 200" \
               || bad "control POST cancel -> $c"

say "=== local-key route is control-only ==="
body=$(curl -s -H "X-UsbIso-Local: 1" \
       "http://127.0.0.1:$CTRL_PORT/api/local-key")
if printf '%s' "$body" | grep -qF "$CKEY"; then
  ok "control local-key returns the control key"
else
  bad "control local-key: $body"
fi
c=$(code -H "X-UsbIsoKey: $VKEY" -H "X-UsbIso-Local: 1" \
     "http://127.0.0.1:$VIEW_PORT/api/local-key")
[ "$c" = 401 ] && ok "view local-key cannot return the control key -> 401" \
               || bad "view local-key -> $c"

say "=== shutdown closes both listeners ==="
kill -TERM "$SRV"
wait "$SRV"
rc=$?
SRV=""
[ "$rc" = 0 ] && ok "clean exit after SIGTERM" || bad "exit after SIGTERM: $rc"
sleep 0.2
left=""
[ -n "$(listen_addr "$CTRL_PORT")" ] && left="$left $CTRL_PORT"
[ -n "$(listen_addr "$VIEW_PORT")" ] && left="$left $VIEW_PORT"
[ -z "$left" ] && ok "both listener ports released" \
               || bad "ports still listening:$left"

say ""
if [ "$FAILED" = 0 ]; then
  say "PASS"
else
  say "FAIL"
  cat "$SB/server.log"
  exit 1
fi
