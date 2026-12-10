# PS5 Etcher - download_http backend flags (snippet for the shared
# Makefiles; including this file changes nothing by itself).
#
# Host build (Makefile.host): add src/download_http.c to SRCS and append
#   $(DOWNLOAD_HTTP_HOST_CFLAGS) to CFLAGS and $(DOWNLOAD_HTTP_HOST_LDLIBS)
#   to LDLIBS.  With libcurl development files present this compiles the
#   libcurl backend (-lcurl).  Without them both variables stay empty and
#   download_http.c compiles to a stub that returns -1, so bare host
#   builds/tests keep working unchanged.
#
#   Debian/Ubuntu:  sudo apt-get install libcurl4-openssl-dev
#   (provides curl-config, <curl/curl.h> and the unversioned libcurl.so
#   linker symlink; pkg-config is not needed).  Fedora: libcurl-devel.
#
# PS5 build (Makefile): add src/download_http.c to SRCS and append
#   $(DOWNLOAD_HTTP_NATIVE_LDLIBS) to the link command.  No extra CFLAGS.
#   This is the default backend (native libSceHttp/libSceSsl/libSceNet).
#
# PS5 with the optional cross-built libcurl backend instead (only if
# on-hardware testing rejects the native stack, e.g. its CA store):
#   tools/bootstrap-download-ps5.sh build-download
# then append $(DOWNLOAD_HTTP_PS5_CURL_CFLAGS) and
# $(DOWNLOAD_HTTP_PS5_CURL_LDLIBS) in place of the native LDLIBS.
# The generated build-download/ca_blob.o is the embedded Mozilla CA
# bundle the transport verifies against; there is no other trust store.
# COORDINATION (parent-owned Makefile): the shared Makefile must provide
# the ca_blob.o rule, e.g.
#   build-download/ca_blob.o: build-download/ca_blob.c
#       $(CC) $(CFLAGS) -c -o $@ $<
# (bootstrap generates ca_blob.c only; it does not compile it).

DOWNLOAD_HTTP_NATIVE_LDLIBS := -lSceHttp -lSceSsl -lSceNet

DOWNLOAD_HTTP_HOST_CFLAGS :=
DOWNLOAD_HTTP_HOST_LDLIBS :=
ifeq ($(shell command -v curl-config >/dev/null 2>&1 && echo yes),yes)
DOWNLOAD_HTTP_HOST_CFLAGS := -DDOWNLOAD_HTTP_HAVE_LIBCURL $(shell curl-config --cflags)
DOWNLOAD_HTTP_HOST_LDLIBS := $(shell curl-config --libs)
endif

DOWNLOAD_HTTP_PS5_CURL_ROOT ?= build-download
DOWNLOAD_HTTP_PS5_CURL_DEPS ?= $(DOWNLOAD_HTTP_PS5_CURL_ROOT)/deps
DOWNLOAD_HTTP_PS5_CURL_CFLAGS := \
	-DDOWNLOAD_HTTP_USE_LIBCURL -DDOWNLOAD_HTTP_HAVE_LIBCURL \
	-DDOWNLOAD_HTTP_EMBED_CA_BLOB \
	-I$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/include
DOWNLOAD_HTTP_PS5_CURL_LDLIBS := \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libcurl.a \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libmbedtls.a \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libmbedx509.a \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libmbedcrypto.a \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libeverest.a \
	$(DOWNLOAD_HTTP_PS5_CURL_DEPS)/lib/libp256m.a \
	$(DOWNLOAD_HTTP_PS5_CURL_ROOT)/ca_blob.o
