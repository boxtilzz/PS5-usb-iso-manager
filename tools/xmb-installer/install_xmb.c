/* PS5 USB ISO Manager - optional PS5 home-screen (XMB) tile installer
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * One-time installer payload, following the pattern of
 * ps5-payload-dev/ftpsrv's install-ps5.c and websrv's install_launcher():
 * write <TITLE_ID>/sce_sys/param.json + icon0.png (plus a launch page and
 * a fallback copy of the manager ELF) under /user/app, then register the
 * title directory with libSceAppInstUtil so the PS5 home screen shows a
 * "PS5 USB ISO Manager" tile.  The tile's deeplink opens the bundled
 * websrv.html through a running websrv, which starts the manager as a
 * daemon; the manager then opens its own browser UI as usual.
 *
 * Honest limits: this is a websrv deeplink tile registered under a fake
 * homebrew title ID (ISOM00001), not a signed retail application, and it
 * needs the jailbreak stack (ELF loader + websrv on port 8080) running
 * every time it is used. This separately launched installer will not
 * replace an existing title directory or unregister an app.
 *
 * Build (from the repository root, after `make` has produced
 * ps5_iso_manager.elf; tools/package.sh does this automatically):
 *
 *   "$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall -Wextra \
 *     -o install-xmb.elf tools/xmb-installer/install_xmb.c \
 *     -lSceAppInstUtil
 *
 * The .incbin paths below are relative to the repository root (the
 * compile working directory) for that reason.  TITLE_ID here, in
 * param.json, and in websrv.html must always agree.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <ps5/kernel.h>

#define TITLE_ID "ISOM00001"
#define APP_DIR  "/user/app/" TITLE_ID

int sceAppInstUtilInitialize(void);

#define INCASSET(name, file) \
  __asm__(".section .rodata\n" \
          ".global " #name "\n" \
          ".global " #name "_end\n" \
          ".global " #name "_size\n" \
          ".align 16\n" \
          #name ":\n" \
          ".incbin \"" file "\"\n" \
          #name "_end:\n" \
          #name "_size:\n" \
          ".quad " #name "_end - " #name "\n" \
          ".previous\n"); \
  extern const uint8_t name[]; \
  extern const size_t  name##_size;

INCASSET(param, "tools/xmb-installer/param.json");
INCASSET(icon0, "sce_sys/icon0.png");
INCASSET(websrv_html, "tools/xmb-installer/websrv.html");
INCASSET(payload, "ps5_iso_manager.elf");

/* Same notification shape as src/platform_ps5.c (no SDK header). */
typedef struct {
  char useless1[45];
  char message[3075];
} notify_request_t;

extern int sceKernelSendNotificationRequest(int, notify_request_t *,
                                            size_t, int);

static void
notify_user(const char *msg) {
  notify_request_t req;

  memset(&req, 0, sizeof(req));
  snprintf(req.message, sizeof(req.message), "%s", msg);
  sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
}

static int
install_file(const char *path, const uint8_t *data, size_t size) {
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0644);
  if(fd < 0) {
    return -1;
  }
  FILE *f = fdopen(fd, "wb");
  if(!f) {
    close(fd);
    return -1;
  }
  if(size && fwrite(data, 1, size, f) != size) {
    fclose(f);
    return -1;
  }
  return fclose(f);
}

typedef int (*install_title_fn)(const char *, const char *, void *);

static install_title_fn
find_install_title(void) {
  const char *nid = "Wudg3Xe3heE";
  uint32_t    handle;

  if(!kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &handle)) {
    return (install_title_fn)kernel_dynlib_resolve(-1, handle, nid);
  }
  return NULL;
}

int
main(int argc, char *argv[]) {
  int err;
  struct stat st;

  (void)argc;
  (void)argv;

  printf("PS5 USB ISO Manager home-screen tile installer (title %s)\n",
         TITLE_ID);

  err = sceAppInstUtilInitialize();
  if(err) {
    printf("sceAppInstUtilInitialize failed: 0x%08X\n", (unsigned)err);
    notify_user("PS5 USB ISO Manager: home-screen icon install failed\n"
                "AppInstUtil could not be initialised.");
    return 1;
  }

  install_title_fn install_title = find_install_title();
  if(!install_title) {
    notify_user("PS5 USB ISO Manager: this firmware did not expose the single-title installer. Use the websrv launcher icon instead.");
    return 1;
  }
  if(lstat("/user/appmeta/" TITLE_ID, &st) == 0 || errno != ENOENT) {
    notify_user("PS5 USB ISO Manager: title already exists or could not be checked. No files changed.");
    return 1;
  }
  if(mkdir(APP_DIR, 0755) != 0) {
    printf("cannot create %s (errno %d)\n", APP_DIR, errno);
    notify_user("PS5 USB ISO Manager: home-screen icon install failed\n"
                "The title directory could not be created or already exists.");
    return 1;
  }

  if(mkdir(APP_DIR "/sce_sys", 0755) != 0 ||
     install_file(APP_DIR "/sce_sys/param.json", param, param_size) ||
     install_file(APP_DIR "/sce_sys/icon0.png", icon0, icon0_size) ||
     install_file(APP_DIR "/websrv.html", websrv_html, websrv_html_size) ||
     install_file(APP_DIR "/payload.elf", payload, payload_size)) {
    printf("cannot write tile files under %s (errno %d)\n", APP_DIR,
           errno);
    notify_user("PS5 USB ISO Manager: home-screen icon install failed\n"
                "Could not write the tile files. The manager ELF can still be used directly.");
    return 1;
  }

  err = install_title(TITLE_ID, "/user/app/", NULL);
  if(err) {
    printf("AppInstUtil registration failed: 0x%08X\n", (unsigned)err);
    notify_user("PS5 USB ISO Manager: home-screen icon install failed\n"
                "The title could not be registered.");
    return 1;
  }

  printf("installed home-screen tile %s\n", TITLE_ID);
  notify_user("PS5 USB ISO Manager: home-screen icon installed\n"
              "Return to the PS5 home screen to use it. The jailbreak "
              "stack (websrv) must be running to launch it.");
  return 0;
}
