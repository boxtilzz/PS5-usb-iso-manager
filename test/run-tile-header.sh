#!/usr/bin/env bash
# tile_canonical_eboot_ok header-read regression (host build).
#
# The PS5-only function in src/platform_ps5.c reads the 64-byte ELF
# header of the canonical eboot before registering the XMB tile.
# It used to issue ONE read(): an EINTR or a short read (32+32) made
# a perfectly valid ELF "not plausible" and the tile was refused.
# This suite extracts the real function text, compiles it on the
# host with a fault-injecting read(), and requires:
#   normal read           -> accepted (rc 0)
#   EINTR once, then data -> accepted (retry, bounded)
#   32-byte short reads   -> accepted (loop until full)
#   persistent EINTR      -> refused rc -1, bounded (no hang/spin)
#   EOF inside header     -> refused rc -1
# Regular-file fixtures only. Failure output says WHY + HOW TO FIX.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$HERE")"
# shellcheck source=test/gate-env.sh
. "$HERE/gate-env.sh"
# REG-12: instrumented in the ASan pass (asserted by path+symbol).
SANFLAGS="$(gate_sanitize_cflags)"
CC="${CC:-cc}"
mkdir -p "${TMPDIR:-/tmp/opencode}"
TMP="$(mktemp -d "${TMPDIR:-/tmp/opencode}/tile-header-XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

MAXEXPR=$(sed -n 's/^#define TILE_CANONICAL_MAX_BYTES[[:space:]]*//p' \
  "$ROOT/src/platform_ps5.c" | head -n 1 | sed 's|/\*.*$||; s/[[:space:]]*$//')
[ -n "$MAXEXPR" ] || { echo "FAIL: TILE_CANONICAL_MAX_BYTES not found in src/platform_ps5.c; HOW: keep the bound defined next to tile_canonical_eboot_ok"; exit 1; }

# Extract the real function (definition line through its closing brace).
sed -n '/^tile_canonical_eboot_ok/,/^}/p' "$ROOT/src/platform_ps5.c" \
  > "$TMP/fn.inc"
grep -q '^}' "$TMP/fn.inc" || {
  echo "FAIL: could not extract tile_canonical_eboot_ok from src/platform_ps5.c; WHY: suite must test the shipped function text. HOW: keep the function ending with a col-0 '}'"; exit 1; }

cat > "$TMP/test.c" <<EOF
#include <errno.h>
#include <stdint.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <signal.h>

#define TILE_CANONICAL_MAX_BYTES (${MAXEXPR})
static const char *g_path;
#define PLATFORM_ETCHER_INSTALLED_PATH g_path

static int g_mode; /* 0 normal, 1 eintr-once, 2 short32, 3 eintr-always */
static int g_calls;
static ssize_t fault_read(int fd, void *buf, size_t n) {
  g_calls++;
  if (g_mode == 3) { errno = EINTR; return -1; }
  if (g_mode == 1 && g_calls == 1) { errno = EINTR; return -1; }
  if (g_mode == 2 && n > 32) n = 32;
  return read(fd, buf, n);
}
#define read fault_read
static int
EOF
cat "$TMP/fn.inc" >> "$TMP/test.c"
cat >> "$TMP/test.c" <<'EOF'

static void write_fixture(const char *path, size_t total) {
  unsigned char eh[128];
  memset(eh, 0, sizeof(eh));
  eh[0] = 0x7f; eh[1] = 'E'; eh[2] = 'L'; eh[3] = 'F';
  eh[4] = 2; eh[5] = 1;
  eh[16] = 3; eh[17] = 0;   /* ET_DYN */
  eh[18] = 62; eh[19] = 0;  /* EM_X86_64 */
  int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
  if (fd < 0 || write(fd, eh, total) != (ssize_t)total || close(fd) != 0) {
    fprintf(stderr, "fixture write failed\n"); exit(2);
  }
}

static int run_case(const char *label, int mode, size_t total, int want) {
  char path[512], err[256];
  snprintf(path, sizeof(path), "%s/fixture-%d.bin", getenv("TILE_TMP"), mode);
  write_fixture(path, total);
  g_path = path; g_mode = mode; g_calls = 0;
  err[0] = '\0';
  alarm(10); /* bounded: a spinning retry loop fails loudly here */
  int rc = tile_canonical_eboot_ok(err, sizeof(err), NULL);
  alarm(0);
  int ok = (rc == want);
  printf("%s: mode=%d rc=%d want=%d (%s)%s\n", ok ? "ok" : "FAIL", mode, rc,
         want, label, ok ? "" : " -- WHY: header read mishandled; HOW: loop read() until 64 bytes, retry EINTR with a bound, refuse EOF/short files");
  return ok;
}

int main(void) {
  int fails = 0;
  fails += !run_case("normal full read accepted", 0, 128, 0);
  fails += !run_case("EINTR once then data accepted", 1, 128, 0);
  fails += !run_case("32-byte short reads accepted", 2, 128, 0);
  fails += !run_case("persistent EINTR refused, bounded", 3, 128, -1);
  fails += !run_case("EOF inside header refused", 0, 32, -1);
  printf("tile-header: %s\n", fails ? "FAIL" : "all passed");
  return fails != 0;
}
EOF

# shellcheck disable=SC2086
"$CC" -O1 -g $SANFLAGS -Wall -Wextra -Werror -o "$TMP/tile_header_test" "$TMP/test.c"
gate_instrumented_assert "$TMP/tile_header_test"
echo "tile-header: binary=$TMP/tile_header_test sanitize=${ETCHER_SANITIZE:-0}"
TILE_TMP="$TMP" "$TMP/tile_header_test"
