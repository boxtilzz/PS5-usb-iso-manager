/* PS5 USB ISO Manager - platform network initialisation
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * Shared by every download transport (sequential curl, parallel
 * ranges) and by Diagnostics.  Kept in its own translation unit so
 * standalone transport test drivers link exactly this dependency
 * without dragging in a whole transport implementation.
 *
 * On the PS5 the C library resolves host names through libSceNet's
 * resolver (sceNetPoolCreate/sceNetResolverCreate in the SDK's
 * netdb.c), and the SDK's http2_get sample calls sceNetInit() before
 * creating that pool.  Plain BSD sockets provide neither, so without
 * this initialisation a curl download can fail before connecting.
 * The pool is intentionally never destroyed: it lives for the
 * process lifetime, like the native transport's own context.
 */
#include "download_transport.h"

#include <pthread.h>
#include <stdio.h>

#if defined(__SCE__)
int sceNetInit(void);
int sceNetPoolCreate(const char *, int, int);
#endif

static pthread_once_t dl_net_once = PTHREAD_ONCE_INIT;
static char           dl_net_state[96] = "not initialised";
static int            dl_net_rc          = -1;

static void
dl_net_init_once(void) {
#if defined(__SCE__)
  int rc   = sceNetInit();
  int pool = -1;

  /* A failed library init is never masked by a later pool success:
   * "ready" is reported only when both steps succeeded, and the
   * state string names the step that actually failed. */
  if(rc < 0) {
    snprintf(dl_net_state, sizeof(dl_net_state),
             "sceNetInit failed (%d); network pool not created", rc);
    dl_net_rc = -1;
    return;
  }
  pool = sceNetPoolCreate("usbiso-net", 64 * 1024, 0);
  if(pool < 0) {
    snprintf(dl_net_state, sizeof(dl_net_state),
             "network memory pool unavailable (%d)", pool);
    dl_net_rc = -1;
    return;
  }
  snprintf(dl_net_state, sizeof(dl_net_state), "network library ready");
  dl_net_rc = 0;
#else
  snprintf(dl_net_state, sizeof(dl_net_state), "host sockets");
  dl_net_rc = 0;
#endif
}

int
download_platform_net_init(void) {
  pthread_once(&dl_net_once, dl_net_init_once);
  return dl_net_rc;
}

const char *
download_net_init_state(void) {
  return dl_net_state;
}
