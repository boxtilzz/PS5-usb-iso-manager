/* PS5 USB ISO Manager - optional PS5 home-screen (XMB) tile installer
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Standalone one-time installer, built by tools/package.sh AFTER the
 * manager ELF, embedding that manager (below) - never itself - as the
 * tile's payload.elf fallback.  Registration itself lives in
 * tile_install.c (shared with the manager's default first-launch
 * attempt, see there for the mechanism and its limits): this file
 * only supplies the embedded payload and reports the shared code's
 * exact outcome.  Unlike the ftpsrv installer it is modelled on, it
 * never uninstalls an existing title and never overwrites a file
 * whose content differs from the tile assets, so re-running it after
 * a partial failure resumes instead of failing forever.
 *
 * The manager also attempts this registration by itself on its first
 * successful launch (when the canonical eboot is installed); this
 * standalone ELF remains for installations where it is sent on its
 * own.  Either way the tile is a websrv deeplink shortcut under the
 * fake homebrew title ISOM00001, needs the jailbreak stack (ELF
 * loader + websrv on port 8080) at every use, and is not a signed
 * retail application.
 *
 * Build (from the repository root, after `make` has produced
 * ps5_iso_manager.elf; tools/package.sh does this automatically):
 *
 *   "$PS5_PAYLOAD_SDK/bin/prospero-clang" -O2 -Wall -Wextra \
 *     -o install-xmb.elf tools/xmb-installer/install_xmb.c \
 *     tools/xmb-installer/tile_install.c \
 *     tools/xmb-installer/tile_assets.S \
 *     -lSceAppInstUtil -lSceIpmi
 *
 * The .incbin path below is repository-root relative (the compile
 * working directory).  TITLE_ID here, in tile_install.h, param.json
 * and websrv.html must always agree.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "tile_install.h"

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

/* The just-built manager ELF (tools/package.sh runs `make -B all`
 * first and cmp-verifies this payload inside the shipped zip). */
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

int
main(int argc, char *argv[]) {
  xmb_tile_blob_t payload_blob = {payload, payload_size};
  char            err[640]     = "";
  char            note[900];
  int             rc;

  (void)argc;
  (void)argv;

  printf("PS5 USB ISO Manager home-screen tile installer (title %s)\n",
         XMB_TILE_TITLE_ID);

  rc = xmb_tile_install(&payload_blob, err, sizeof(err));
  if(rc == XMB_TILE_ALREADY) {
    printf("%s\n", err);
    notify_user("PS5 USB ISO Manager: home-screen icon is already "
                "installed\n"
                "Nothing was changed. Return to the PS5 home screen to "
                "use it (the jailbreak stack must be running).");
    return 0;
  }
  if(rc == XMB_TILE_PENDING) {
    /* Submitted successfully but appmeta not yet visible: neither
     * installed nor failed.  Exit 2 distinguishes it for scripts;
     * a later manager launch (or re-running this installer)
     * verifies via the appmeta check. */
    printf("%s\n", err);
    notify_user("PS5 USB ISO Manager: home-screen icon submitted\n"
                "Registration was accepted but is not verified yet. "
                "Check the PS5 home screen, or relaunch the manager "
                "later to verify it.");
    return 2;
  }
  if(rc != XMB_TILE_INSTALLED) {
    printf("home-screen tile not installed: %s\n", err);
    snprintf(note, sizeof(note),
             "PS5 USB ISO Manager: home-screen icon install failed\n"
             "%s\n"
             "The manager ELF can still be used directly; fix the "
             "reason above and send install-xmb.elf again - identical "
             "tile files from this attempt will be reused, never "
             "overwritten.",
             err);
    notify_user(note);
    return 1;
  }

  printf("%s\n", err);
  notify_user("PS5 USB ISO Manager: home-screen icon installed\n"
              "Return to the PS5 home screen to use it. The jailbreak "
              "stack (ELF loader + websrv on port 8080) must be "
              "running to launch it.");
  return 0;
}
