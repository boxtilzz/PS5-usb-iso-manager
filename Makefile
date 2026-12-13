#   PS5 Etcher - build for a jailbroken PS5
#
#   export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
#   make                     -> ps5_iso_manager.elf
#   make test                -> send to the console via an ELF loader
#
#   Copyright (C) 2026
#   SPDX-License-Identifier: GPL-3.0-or-later

PS5_HOST ?= ps5
PS5_PORT ?= 9021

ifdef PS5_PAYLOAD_SDK
include $(PS5_PAYLOAD_SDK)/toolchain/prospero.mk
else
$(error PS5_PAYLOAD_SDK is undefined (export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk))
endif

BUILD := build
ELF   := ps5_iso_manager.elf

SRCS := main.c api.c http.c flash.c image.c fat32.c scan.c log.c util.c sha256.c \
        platform_ps5.c download.c download_http.c download_netinit.c download_range.c update.c

CFLAGS := -O2 -g -Wall -Wextra -Isrc -I$(BUILD) -Itools/xmb-installer -Ithird_party/liblzma-ps5/include
SRCS += download_torrent.c
CFLAGS += -DETCHER_TORRENT
OBJS := $(addprefix $(BUILD)/,$(SRCS:.c=.o)) $(BUILD)/web_assets.o \
        $(BUILD)/tile_install.o $(BUILD)/tile_assets.o

include download_http.mk
LDLIBS += -lSceSystemService -lSceUserService -lSceAppInstUtil -lSceIpmi
LDLIBS += third_party/liblzma-ps5/lib/liblzma.a
ifeq ($(DOWNLOAD_HTTP_BACKEND),curl)
CFLAGS += $(DOWNLOAD_HTTP_PS5_CURL_CFLAGS)
LDLIBS += $(DOWNLOAD_HTTP_PS5_CURL_LDLIBS) -lSceNet
DOWNLOAD_HTTP_OBJS := $(DOWNLOAD_HTTP_PS5_CURL_ROOT)/ca_blob.o
else
LDLIBS += $(DOWNLOAD_HTTP_NATIVE_LDLIBS)
endif


.PHONY: all clean test deploy

all: $(ELF) $(BUILD)/web_assets.h $(BUILD)/build_id.h

$(OBJS): $(BUILD)/web_assets.h $(BUILD)/build_id.h

$(BUILD):
	mkdir -p $(BUILD)

.PHONY: FORCE
FORCE:

$(BUILD)/build_id.h: tools/gen-build-id.sh FORCE | $(BUILD)
	sh tools/gen-build-id.sh $@

$(BUILD)/web_assets.c $(BUILD)/web_assets.h &: tools/embed.py $(wildcard web/*.html) $(wildcard web/*.css) $(wildcard web/*.js) | $(BUILD)
	python3 tools/embed.py web $(BUILD)

$(BUILD)/web_assets.o: $(BUILD)/web_assets.c $(BUILD)/web_assets.h
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

# Home-screen tile: shared registration logic + embedded assets
# (param.json / icon0.png / websrv.html).  tile_assets.S incbin paths
# are repository-root relative, like the standalone installer's.
$(BUILD)/tile_install.o: tools/xmb-installer/tile_install.c tools/xmb-installer/tile_install.h | $(BUILD)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

$(BUILD)/tile_assets.o: tools/xmb-installer/tile_assets.S tools/xmb-installer/param.json tools/xmb-installer/websrv.html tools/xmb-installer/websrv-legacy-v0.2.2.html sce_sys/icon0.png | $(BUILD)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD)/%.o: src/%.c | $(BUILD)
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

-include $(OBJS:.o=.d)

$(DOWNLOAD_HTTP_PS5_CURL_ROOT)/ca_blob.o: $(DOWNLOAD_HTTP_PS5_CURL_ROOT)/ca_blob.c
	$(CC) -O2 -c -o $@ $<

$(ELF): $(OBJS) $(DOWNLOAD_HTTP_OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDLIBS)

clean:
	rm -rf $(BUILD) $(ELF)

test: $(ELF)
	$(PS5_DEPLOY) -h $(PS5_HOST) -p $(PS5_PORT) $(ELF)
