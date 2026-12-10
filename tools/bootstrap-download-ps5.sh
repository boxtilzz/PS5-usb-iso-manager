#!/usr/bin/env bash
# PS5 Etcher - reproducible cross-build of libcurl + mbedTLS for the PS5
# (optional download backend; the default PS5 backend is the native
# libSceHttp stack, see download_http.mk).
#
# Usage:  tools/bootstrap-download-ps5.sh [OUT_DIR]     (default: build-download)
# Needs:  PS5_PAYLOAD_SDK (default /opt/ps5-payload-sdk), cmake, make,
#         python3, curl or wget, sha256sum.  Runs on the build host only;
#         nothing is downloaded or executed on the console.
#
# Pinned inputs (SHA-256 verified before unpacking):
#   mbedTLS 3.6.8   curl 8.24.0   Mozilla CA bundle via curl.se cacert.pem
# cacert.pem is a rolling file, so its pin must be updated deliberately
# when curl.se rotates it (the script then stops, fail-closed).
#
# Outputs in OUT_DIR:
#   deps/include, deps/lib/libcurl.a + libmbed*.a (+ libeverest/libp256m)
#   ca_blob.c    (embedded CA bundle as a C string; the shared Makefile
#                 provides the ca_blob.o rule -- parent-owned, see
#                 download_http.mk)
#   rootfs/      (mbedTLS install tree the curl configure used)
# Then link with the flags printed at the end (download_http.mk) and
# -DDOWNLOAD_HTTP_USE_LIBCURL -DDOWNLOAD_HTTP_HAVE_LIBCURL
# -DDOWNLOAD_HTTP_EMBED_CA_BLOB.
set -euo pipefail

SDK="${PS5_PAYLOAD_SDK:-/opt/ps5-payload-sdk}"
OUT="${1:-build-download}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
MBEDTLS_VER=3.6.8
MBEDTLS_TAR="mbedtls-${MBEDTLS_VER}.tar.bz2"
MBEDTLS_URL="https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-${MBEDTLS_VER}/${MBEDTLS_TAR}"
MBEDTLS_SHA="bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b"
CURL_VER=8.24.0
CURL_TAR="curl-${CURL_VER}.tar.xz"
CURL_URL="https://github.com/curl/curl/releases/download/curl-${CURL_VER//./_}/${CURL_TAR}"
CURL_SHA="fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174"
CA_URL="https://curl.se/ca/cacert.pem"
# Mozilla bundle as of 2026-12-03 (update deliberately on rotation):
CA_SHA="e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12"

die() { echo "bootstrap-download-ps5: $*" >&2; exit 1; }
command -v cmake >/dev/null || die "cmake not found (apt-get install cmake)"
command -v python3 >/dev/null || die "python3 not found"
command -v sha256sum >/dev/null || die "sha256sum not found"
[ -x "$SDK/bin/prospero-cmake" ] || die "PS5_PAYLOAD_SDK=$SDK has no prospero-cmake"

fetch() { # url dest sha256
  local url=$1 dst=$2 sha=$3
  mkdir -p "$(dirname "$dst")"
  if [ -f "$dst" ] && [ "$(sha256sum "$dst" | cut -d' ' -f1)" = "$sha" ]; then
    return 0
  fi
  echo ">> fetching $url"
  if command -v curl >/dev/null; then
    curl -fsSL --retry 3 -o "$dst.tmp" "$url"
  else
    wget -q -O "$dst.tmp" "$url"
  fi
  echo "$sha  $dst.tmp" | sha256sum -c - >/dev/null ||
    die "SHA-256 mismatch for $url (dst.tmp left for inspection)"
  mv "$dst.tmp" "$dst"
}

mkdir -p "$OUT/dist" "$OUT/src" "$OUT/deps/lib" "$OUT/deps/include"
fetch "$MBEDTLS_URL" "$OUT/dist/$MBEDTLS_TAR" "$MBEDTLS_SHA"
fetch "$CURL_URL" "$OUT/dist/$CURL_TAR" "$CURL_SHA"
fetch "$CA_URL" "$OUT/dist/cacert.pem" "$CA_SHA"

extract() { # archive top-dir-name (extracted under $OUT/src)
  [ -d "$OUT/src/$2" ] || python3 -c \
    "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2])" \
    "$1" "$OUT/src"
}
extract "$OUT/dist/$MBEDTLS_TAR" "mbedtls-${MBEDTLS_VER}"
extract "$OUT/dist/$CURL_TAR" "curl-${CURL_VER}"

TOOLCHAIN="$SDK/toolchain/prospero.cmake"
JOBS="${PS5_BUILD_JOBS:-$(nproc)}"

echo ">> building mbedTLS ${MBEDTLS_VER}"
cmake -S "$OUT/src/mbedtls-${MBEDTLS_VER}" -B "$OUT/build/mbedtls" \
  -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
  -DENABLE_PROGRAMS=OFF -DENABLE_TESTING=OFF \
  -DUSE_SHARED_MBEDTLS_LIBRARY=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON \
  -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$OUT/build/mbedtls" -j"$JOBS" >/dev/null
make -C "$OUT/build/mbedtls" install DESTDIR="$OUT/rootfs" >/dev/null
HB="$OUT/rootfs/user/homebrew"

echo ">> building libcurl ${CURL_VER} (HTTP/HTTPS only, mbedTLS)"
cmake -S "$OUT/src/curl-${CURL_VER}" -B "$OUT/build/curl" \
  -DCMAKE_TOOLCHAIN_FILE="$TOOLCHAIN" \
  -DMBEDTLS_INCLUDE_DIR="$HB/include" \
  -DMBEDTLS_LIBRARY="$HB/lib/libmbedtls.a" \
  -DMBEDX509_LIBRARY="$HB/lib/libmbedx509.a" \
  -DMBEDCRYPTO_LIBRARY="$HB/lib/libmbedcrypto.a" \
  -DCURL_USE_MBEDTLS=ON -DHTTP_ONLY=ON \
  -DBUILD_CURL_EXE=OFF -DBUILD_TESTING=OFF \
  -DCURL_ZLIB=OFF -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF \
  -DCURL_USE_LIBPSL=OFF -DENABLE_ARES=OFF -DCURL_DISABLE_HSTS=ON \
  -DCMAKE_BUILD_TYPE=Release >/dev/null
cmake --build "$OUT/build/curl" -j"$JOBS" --target libcurl_static >/dev/null

echo ">> assembling $OUT/deps"
cp "$HB"/lib/libmbedtls.a "$HB"/lib/libmbedx509.a "$HB"/lib/libmbedcrypto.a \
   "$HB"/lib/libeverest.a "$HB"/lib/libp256m.a "$OUT/deps/lib/"
cp "$OUT/build/curl/lib/libcurl.a" "$OUT/deps/lib/"
cp -r "$HB/include/mbedtls" "$HB/include/psa" "$OUT/deps/include/" 2>/dev/null || \
  cp -r "$HB/include/." "$OUT/deps/include/"
cp -r "$OUT/src/curl-${CURL_VER}/include/curl" "$OUT/deps/include/"
mkdir -p "$OUT/deps/licenses"
cp "$OUT/src/curl-${CURL_VER}/COPYING" "$OUT/deps/licenses/curl-COPYING.txt"
cp "$OUT/src/mbedtls-${MBEDTLS_VER}/LICENSE" "$OUT/deps/licenses/mbedtls-LICENSE.txt"

echo ">> generating $OUT/ca_blob.c (embedded CA bundle)"
python3 - "$OUT/dist/cacert.pem" "$OUT/ca_blob.c" <<'PYEOF'
import sys
pem = open(sys.argv[1], "rb").read()
with open(sys.argv[2], "w") as f:
    f.write("/* generated by tools/bootstrap-download-ps5.sh - do not edit */\n")
    f.write("const char download_http_ca_blob[] =\n")
    for raw in pem.splitlines():
        out = []
        for ch in raw.decode("latin-1"):  # comments may hold non-ASCII
            o = ord(ch)
            if ch == "\\":
                out.append("\\\\")
            elif ch == '"':
                out.append('\\"')
            elif 32 <= o < 127:
                out.append(ch)
            else:
                out.append("\\%03o" % o)  # fixed-width octal: unambiguous
        f.write('  "%s\\n"\n' % "".join(out))
    f.write("  ;\n")
    f.write("const unsigned int download_http_ca_blob_len = %d;\n" % len(pem))
PYEOF

cat <<EOF
Done.  For the PS5 build (see download_http.mk):
  CFLAGS += -DDOWNLOAD_HTTP_USE_LIBCURL -DDOWNLOAD_HTTP_HAVE_LIBCURL \\
            -DDOWNLOAD_HTTP_EMBED_CA_BLOB -I$OUT/deps/include
  link:     $OUT/deps/lib/libcurl.a $OUT/deps/lib/libmbedtls.a \\
            $OUT/deps/lib/libmbedx509.a $OUT/deps/lib/libmbedcrypto.a \\
            $OUT/deps/lib/libeverest.a $OUT/deps/lib/libp256m.a \\
            $OUT/ca_blob.o   (compile ca_blob.c with prospero-clang first)
EOF
