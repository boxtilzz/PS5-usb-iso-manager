# BFpilot bootstrap analysis — tile, folders, updates, containers

How BFpilot (ItsBlurf/BFpilot, single-ELF browser file manager)
bootstraps itself on PS5, distilled for a compatibility layer our
own apps can share. Source references are to the BFpilot tree at
analysis time (`src/lite_main.c`, `src/boot_marker.c`,
`src/tile_bootstrap.c`, `src/appinst_direct.c`, `src/diag.c`,
`src/paths.h`, `src/websrv_lite.c`, `src/staging.c`,
`src/payload_launch.c`, `assets-app/param.json`).

## 1. Startup sequence (`main`, lite_main.c)

```
umask(0)
bfpilot_boot_marker(name, mode)          // folders + boot.log + BOOT toast
bfpilot_diag_init() + signal handlers    // crash.log, checkpoints, log.txt (2 MiB rotation)
log version/pid/argv/SDK path/data paths
detect_lan_ip()                          // getifaddrs, first non-loopback IPv4 (for the toast URL)
port = --port or 5905                    // websrv_set_runtime_port
signal(SIGPIPE/SIGCHLD, SIG_IGN)
handoff_existing_server(port)            // reload protocol, see §4
loop {
  websrv_listen(port, on_web_ready)      // INADDR_ANY bind
  if exit requested: break
  sleep(EADDRINUSE/EACCES ? 5s : 2s)     // retry forever with backoff
}
cleanup workers -> payload_exit(0)
```

`on_web_ready` (fired once the listener accepts) does the user-facing
work: toast "BFpilot started — Open http://<LAN-IP>:5905/", then
`bfpilot_tile_bootstrap_try()`. Nothing Sony-heavy runs before the
file manager is already serving.

## 2. Folder creation

One canonical root, always created the same way (`paths.h`):

- `/data` then `/data/BFpilot` (`BFPILOT_DATA_ROOT`/`BFPILOT_DATA_DIR`),
  `mkdir(path, 0755)`, `EEXIST` accepted (`boot_marker.c:mkdir_ignore`,
  `diag.c:mkdir_if_needed`). `umask(0)` makes modes exact.
- Everything else lives under that root: `log.txt`, `crash.log`,
  `boot.log`, search index `search.idx` (+ `.tmp` sibling used for
  atomic replace), PKG status JSON (+ `.tmp`), archive dirs.
  Atomic state files follow a `name` + `name.tmp` + `rename` pattern.
- Boot marker: appends one line
  `"<time> payload=<name> mode=<mode> pid=<pid> tag=<v> build=<v> entered main"`
  to `/data/BFpilot/boot.log` (0600) and fires a "BFpilot BOOT —
  <name> loaded" toast. This is the proof-of-entry artefact used to
  diagnose "did the new ELF even start" after an update.
- Crash handling (`diag.c`): async-signal-safe fatal handler writes
  fixed strings ("BFpilot fatal SIGSEGV\n"…) to the pre-opened
  `crash.log` fd and `_exit(128+sig)`; re-entry guard via
  `sig_atomic_t`. Log rotates at 2 MiB → `log.txt.old` via rename.

## 3. Tile addition ("container creation" #1: the app container)

BFpilot registers a Media tile pointing at its own loopback URL, so
the XMB entry is effectively a bookmark to the running server.

- **Bootstrap**: `bfpilot_tile_bootstrap_try()` is once-only
  (atomic CAS), spawns a detached thread with a 512 KiB stack, and
  never blocks startup. Outcomes land in diag status
  (`up_to_date` / `installed` / `appinst_unavailable` / `failed`)
  and a toast.
- **App container staging** (`appinst_direct.c:install_tile_locked`):
  creates `/user/app/<TITLEID>/sce_sys/` (`mkdir_checked`: mkdir
  0755, `EEXIST` re-checked with `lstat` to be a real directory),
  then writes three embedded assets **atomically** —
  `param.json`, `icon0.png`, `pic1.png` — each via
  `O_CREAT|O_EXCL|O_NOFOLLOW` tmp file (`<name>.bfpilot-tmp`),
  `fsync`, `rename`, tmp unlinked on error; modes 0755/0644.
  `param.json` carries `"applicationCategoryType": 65536` (Media),
  the titleId, the display name, and
  `"deeplinkUri": "http://127.0.0.1:5905/"`.
- **Idempotence**: before any Sony call, all three assets plus a
  `.bfpilot-registered` marker file are byte-compared
  (`file_matches`: lstat + `O_NOFOLLOW` open + fstat identity +
  content compare). If everything matches, registration is skipped
  entirely (`skipped_unchanged` → "up_to_date").
- **Registration**: `sceAppInstUtilInitialize()` runs on a helper
  thread (it can block) with a 15 s atomic-flag timeout poll.
  `sceAppInstUtilAppInstallTitleDir(titleId, "/user/app/", NULL)` is
  resolved dynamically from `libSceAppInstUtil.sprx` by NID
  `Wudg3Xe3heE` (kernel dynlib handle/resolve). If that primary call
  fails (or is unresolved), BFpilot falls back to
  `sceAppInstUtilAppInstallAll(NULL)` — registering *every* staged
  title dir under `/user/app`. Only after a success return code is
  the `.bfpilot-registered` marker written.
- **Auth-ID window** (infrastructure, currently unused by the tile
  path): helpers to save/swap/restore the process ucred auth-ID
  (shellcore `0x3800000000000010` pre-FW11, system-install
  `0x4801000000000013` on FW11+) under one mutex, verifying the
  restored value. The tile install itself runs with loader identity.
  `remount_system_ex()` is a deliberate no-op ("causes kernel
  panics on modern FW").
- All Sony installer calls are serialized under one mutex;
  busy state is reported via `/api/status` (`tileBusy`).

## 4. Updates / reload handling

BFpilot has **no network self-update**. Updates are manual ELF
replacement (releases ship `SHA256SUMS`); the in-console machinery
is a *reload handoff* between old and new instances:

1. New instance probes `GET http://127.0.0.1:<port>/api/status`.
   No answer → it just binds. An answer whose `"name"` is neither
   `BFpilot` nor `BS5FileManager` → foreign service: log, toast
   "reload blocked", exit without touching it.
2. If the old instance reports a pid equal to its own → same
   process, proceed. Otherwise it checks busy state across four
   job families (`tileBusy`, `pkgBusy`, `fileJobBusy`, archive
   `state:running/finalizing/starting`, PKG status). Any busy →
   blocked exit ("Old file operation is still running").
3. Clean shutdown: `GET /api/control/shutdown?token=bs5fm-local-reload`
   (fixed token constant, checked in `websrv_lite.c`), expects
   `200` + `"ok":true`, then polls until the old listener stops
   answering (30 × 100 ms). On success the new instance binds the
   same port; on failure it exits rather than signalling the old
   process ("not sending signals").
4. The listen loop retries forever (5 s for EADDRINUSE/EACCES,
   else 2 s) and the tile is refreshed on each ready — so pushing
   a new ELF then opening the tile is the whole update UX.
   Docs note: "Reload the browser page after updating."

Our ISO Manager's model is stricter (per-run random key, loopback
control listener, adjacent-port coexistence, verified one-click
update) — keep that; borrow the *busy-check + clean-shutdown +
wait-down* handoff shape, not the fixed token.

## 5. Containers #2/#3: staging and PKG

- **Staging containers** (`staging.c`, `docs/PRIVATE_STAGING.md`):
  all copies/uploads/extractions write into a private staging area
  on the destination filesystem — `/data/BFpilot/staging` for
  internal storage, `.<app>-staging` at a removable drive's root —
  created dirfd-by-dirfd (`openat` + `O_NOFOLLOW` + `fstat` device
  match), symlink staging dirs rejected, staging inside a watched
  homebrew tree refused, staging never inside the source being
  copied. Completed files rename into place; existing destinations
  stay intact until their replacement is ready.
- **PKG containers** (`pkg_file.c`): parses PS5 PKG package files
  (the installable container format) for its PKG submission queue —
  separate from tile staging; not needed by our apps' bootstrap.

## 6. BFpilot vs our ISO Manager tile installer

| Aspect | BFpilot | PS5 USB ISO Manager |
|---|---|---|
| Entry point | resolved by NID `Wudg3Xe3heE` | same NID |
| Fallback | `AppInstallAll` (all title dirs) | **none, deliberately** — single-title only |
| Skip if unchanged | byte-compare assets + marker | byte-compare + proven-registered check |
| Pre-existing foreign title dir | overwritten/staged over | refused without `param.json` |
| Root handling | assumes loader root | `switch_to_real_root` via kernel root vnode |
| Runs when | detached thread after web-ready | background thread after api_init |
| Failure surface | diag status + toast | typed errors with exact call/path/code |
| Uninstall | resolved but unused | never |

## 7. Compatibility layer (implemented in the scaffold)

`template/src/compat.{h,c}` + `plat_register_tile()` in the
platform layer distil the transferable parts:

- `compat_init(slug, data_dir)` — remember app identity once.
- `compat_ensure_data_dirs()` — create data dir + `staging/`
  (0700) component-by-component; every component must be a real
  directory (symlinks rejected), BFpilot-style.
- `compat_boot_marker(title, version)` — append the boot line to
  `<data>/boot.log` (0600) at the first moment of `main`.
- `compat_write_atomic(path, data, len)` — O_EXCL|O_NOFOLLOW tmp +
  fsync + rename (the BFpilot `write_atomic`).
- `compat_staging_dir_for(dest)` — staging container next to the
  destination filesystem: `<data>/staging` inside the app tree,
  `.<slug>-staging` beside external destinations.
- `plat_register_tile(title_id, name, deeplink)` — PS5: staged
  `/user/app/<id>/sce_sys` container (dynamic `param.json`),
  skip-if-byte-identical incl. `.registered` marker, single-title
  registration via resolved NID, **no AppInstallAll fallback**
  (ISO Manager policy), real-root switch. Host: returns 0.
  `main` spawns it on a detached thread after the server is ready
  (BFpilot ordering), opt-out via `COMPAT_NO_TILE=1`.

Adoption notes: the ISO Manager already has stricter equivalents
of most of this. The Torrent Manager is the gap — it should adopt
`compat_ensure_data_dirs` + boot marker + tile registration next,
reusing this layer verbatim.

## 8. ps5term: the native-app deployment model

[`phantomptr/ps5term`](https://github.com/phantomptr/ps5term) is
the other way to ship a PS5 app, and the contrast is instructive.

**What it is.** A full terminal on the console screen: native
shell for PS5 files, a real Linux shell (RISC-V Linux 6.12 guest
via TinyEMU, Buildroot rootfs with BusyBox/curl/nano/tmux/htop,
libslirp networking), SSH/SFTP server (wolfSSH) on port 2222 with
two logins (`linux@` → guest shell, `ps5term@` → built-in native
shell derived from the SDK's `shsrv` sample). Rendering is native
1080p text (libvterm semantics, bundled JetBrains Mono atlas,
172×29 cells) — no browser involved. Built on
`ps5-native-app-boilerplate` (BlackBearReloaded): a Canvas-style
runtime (`ps5::demo::run(draw_loop)`), host GoogleTest suites,
feature flags (`APP_DEFINITIONS`), a rebuilt `libc.prx` runtime
shim, pacbrew static archives, and ffpkg/PFS packaging.

**Deployment.** It is a *native app package*, not an injected
payload: `sce_sys/param.json` declares a real title
(`FAKE99260`, full pubtools contentId `UP9000-FAKE99260_00-…`,
`applicationCategoryType: 0`), shipped as a `FAKE99260/` folder
copied to `/data/homebrew/` or installed via ProsperoStore, then
launched by the homebrew launcher like any title. It needs no
ELF loader at runtime ("The app owns its SSH/SFTP server and
needs no separately sent payload"). Data lives in `/data/ps5term`
and deliberately survives updates *and* uninstall — including a
growable Linux disk image (16 MiB → 4 GiB) — with an explicit
"Delete Linux disk…" cleanup flow before uninstalling.

**Transferable lessons for our layer:**

1. **Two deployment models, one data policy.** Payload+tile
   (BFpilot, our apps) vs native package (ps5term). Both keep
   state in a single `/data/<App>` root that outlives the binary;
   both must document how a user reclaims that space. Our compat
   layer's folder policy already matches; add the documented
   cleanup path to generated apps.
2. **"Port any Linux app" has an emulator route.** Instead of
   porting each Linux binary, ps5term emulates a RISC-V Linux
   guest (TinyEMU + libslirp + Buildroot). Universal but
   interpreted/slow and outbound-only networking. Our scaffold's
   native-port route is faster to iterate for HTTP-shaped apps;
   the emulator route is the fallback for arbitrary Linux tools.
   PORTING.md now documents both.
3. **Hints follow the last-used input.** Keyboard, mouse and
   controller all work alone; on-screen hints name the keys of
   whichever device was used last (plus a full on-screen keyboard
   for controller-only use). Adopted into the shared design
   language: detect gamepad/keyboard activity and swap the footer
   legend accordingly.
4. **Show credentials on screen.** Its SSH password is displayed
   in Settings (changeable, auto-generated). Our loopback
   `/api/local-key` bootstrap needs no typed key in the console
   browser, but any LAN mode must likewise show the key on the TV
   screen, not only in stdout a payload user cannot see.
5. **No console font dependency** (native route): a pre-rendered
   font atlas regenerated by a Pillow script. Browser-UIs get
   fonts from WebKit instead — one more reason the scaffold stays
   browser-first for iteration speed.
