# UI + server architecture and design language

How the payload's web UI and its server calls fit together, and the
rules to follow when adding the next app/feature. Line references are
to the current tree; routes were inventoried from `src/api.c`.

## 1. Design language

One dark theme, orange accent, built for a controller-operated PS5
browser and phone/desktop browsers. No webfonts, no frameworks.
The canonical shared language (tokens, controller model,
two-press destructive pattern, BFpilot adoptions) lives in
[`PS5_DESIGN_LANGUAGE.md`](PS5_DESIGN_LANGUAGE.md); this section is
the ISO Manager's instance of it.

### Tokens (`web/style.css` `:root`)

| Token | Value | Use |
|---|---|---|
| `--bg` / `--card` / `--card2` | `#14161a` / `#1d2026` / `#23272e` | page, card, raised row |
| `--line` | `#2d323a` | borders |
| `--text` / `--dim` | `#e8eaed` / `#9aa1ab` | primary / secondary text |
| `--accent` / `--accent2` | `#ff6b35` / `#ff8a5c` | brand, primary buttons, selection, focus |
| `--ok` / `--bad` / `--warn` | `#3ddc84` / `#ff5c5c` / `#ffc555` | verified / error / partial-or-warning |

Type: system stack, 15px base, 17px section heads, 28px hero.
Radii: 8px controls, 12px cards, 14px modal. Spacing scale in use:
5/8/10/12/14/18px paddings, 14–18px section gaps.

### Components

- **`.btn` / `.btn.primary` / `.btn.danger` / `.btn.small`** — one
  primary (Flash) per group; danger is reserved for irreversible
  erasure; small is for secondary toolbar actions. Sibling actions
  share a size. Disabled = `opacity .45` + `not-allowed`.
- **`.action-group`** — the three front paths: *Flash an image*,
  *Repair a USB*, *Verify without writing*. Primary actions are
  always visible buttons, never hidden in collapsed sections.
  Advanced options are a normal section below them.
- **`.item` + `.badge`** — selectable image/drive rows
  (`role=radio` in a `radiogroup`, keyboard Enter/Space/arrows,
  `.sel` accent ring, `.dis` blocked). Polls must not rebuild rows
  when nothing changed, and must restore focus to the same logical
  row when they do.
- **`.opt` checkbox rows** — 17px boxes, label + one-line hint.
  Options that the server forces (preset/sanitize) say so in the
  hint, and the confirmation dialog always renders the
  *server-effective* values from the preview response.
- **`.hint` / `.hint.error`** — dim status text; errors are red and
  `role=alert`. Status lines are attributed to a specific
  image/drive/preset identity and clear when the selection changes.
- **Modal** — destructive confirmation: typed code, live expiry
  countdown (`expires_in` from the server), Cancel focused first,
  Tab trapped, Escape/backdrop cancels, focus restored on close.
  Expiry never auto-submits consent.
- **Progress/result** — phase + percent + fill bar + speed/ETA;
  result distinguishes done / partial recovery (amber, with exact
  verified bytes) / failed / cancelled, and never claims bootability.

### Interaction rules

1. Visible primary actions; hidden `<details>` only for raw
   technical dumps (Diagnostics, result analysis).
2. Destructive = preview token (one-use, ~30s expiry, device-bound)
   + typed confirmation + server-side re-validation at submit.
3. Every status result is attributed (path + file identity:
   size/inode/mtime-ns; drive instance: rdev/fsdev/ino) — stale
   results clear on selection change, never linger green.
4. Disabled (can't act now) vs hidden (doesn't exist in this mode)
   are used deliberately; view-only mode disables/hides controls
   server-side too (POSTs are control-listener only).
5. Copy names the real operation in order (e.g. leftover fill
   happens *after* the image write and says so).

## 2. UI modules (`web/app.js`, also exposed as the `UI` registry)

The payload serves one JS file; modules are sectioned namespaces
inside it (declared at the bottom as `UI`), sharing one `S` state
object fed by `poll()` → `GET /api/status` every 600ms–2s.

| Module | Entry points | DOM ids | Server calls |
|---|---|---|---|
| Transport/state | `api()`, `poll()`, `renderConn()` | `#conn` | `GET /api/status`, `GET /api/local-key` (401 fallback) |
| Catalog (images/drives) | `renderImages`, `renderDrives`, `selectedImage/Drive` | `#images`, `#drives`, `#img-search` | via status (`images`, `drives`, `scan`) |
| Actions | `updateActions`, `openQuickFlash`, `openModal`, `openEraseModal`, `inspectReset` | action groups, `#btn-*` | `POST …/preview` → `POST …` (flash/reset/restore/inspect) |
| Jobs | `renderJob`, `showResult`, `submitDriveJob` | `#progress`, `#result`, `#alert` | status `job` (id-tracked, renders terminal results once) |
| Verify tools | `renderImageCheck`, `renderDriveCheck`, `sameImageIdentity` | `#btn-img-check`, `#btn-compare`, status lines | `POST /api/image/check`, `POST /api/drive/compare` |
| Updates | `renderUpdate`, `installUpdate`, `stopForUpdate` | Payload updates card | `POST /api/update/latest`, `/api/update/restart`, `/api/update/stop` |
| Tile (UI side) | — (server thread in `main.c`) | Diagnostics log lines | none directly; outcome in `/api/log` + diag |
| Diagnostics | `loadDiag` | `#btn-diag`, `#diag-summary`, `#diag-out` | `GET /api/diag` (+ control-only `POST /api/rescan` wait-for-generation) |
| Downloads (backend only) | `downloadChecksum` (parser, retained), history helpers | — (UI removed; future manager) | `POST /api/download*`, `/api/preset/check`, `/api/download/recent/clear` |
| Shell | `saveKey`, `quitPayload`, modal helpers | `#btn-quit`, modals | `POST /api/quit`, key entry |

## 3. Server modules (`src/`)

| File | Responsibility |
|---|---|
| `main.c` | argv, duplicate-instance probe, process title, folder pre-creation, listeners, tile thread spawn |
| `api.c` | HTTP routing/auth, status/diag JSON, previews/approvals, check+compare workers, update handlers |
| `http.c` | loopback control + optional view listener, request parsing |
| `scan.c` | image/drive discovery, typed drive diagnosis, mount classification |
| `flash.c` | staged flash/reset/restore workers, fill/verify, GPT/FAT builders' caller |
| `image.c` / `fat32.c` | partition/FS analysis + ID patching; FAT32 layout/build/verify |
| `download.c` | download worker, presets, ranges policy, recent+receipts config, preset recheck |
| `download_http.c` / `download_range.c` / `download_netinit.c` / `download_torrent.c` | transports (curl/native), parallel ranges, PS5 net init, torrent engine |
| `update.c` | latest-release update: metadata pinning, staging, preserve/commit/rollback, elfldr restart |
| `platform_ps5.c` / `platform_host.c` | mounts (getfsstat NOWAIT), media ioctls, unmount, process title, tile registration glue |
| `tools/xmb-installer/tile_install.c` | single-title XMB registration shared by manager (only consumer now) |
| `mount_snapshot.h` | complete mount-table snapshot algorithm (host-fixture tested) |

## 4. API call map (from `api.c` routing)

Auth: everything except `/`, assets, `/app-id`, and
`/api/local-key` needs the `X-UsbIsoKey` header. All POSTs are
additionally control-listener-only (loopback + host check);
the view listener is GET-only in practice.

| Route | Handler | Core module | Purpose |
|---|---|---|---|
| `GET /api/status` | `h_status` | api + all status producers | full state snapshot for polling |
| `GET /api/diag` | `h_diag` | api/scan/platform | fresh-scan diagnostics (generation-aware) |
| `GET /api/log` | `h_log` | log ring | recent log lines |
| `POST /api/rescan` | inline | scan | force drive+image rescan (async) |
| `POST /api/flash/preview` | `h_drive_preview` | flash capture + checksum resolver | bound approval token + effective options |
| `POST /api/reset/preview`, `/api/restore/preview` | `h_drive_preview` | flash capture | erase/format approvals |
| `POST /api/reset/inspect` | `h_drive_preview(inspect)` | flash | read-only drive inspection job |
| `POST /api/flash`, `/api/reset`, `/api/restore` | `h_drive_submit` | flash worker | submit approved job → `job_id` |
| `POST /api/cancel` | `h_cancel` | flash | cancel running job |
| `POST /api/image/check` | `h_image_check` | api thread | SHA-256 of one listed image vs resolved reference |
| `POST /api/drive/compare` | `h_drive_compare` | api thread | byte-compare drive prefix vs image (no PUP) |
| `POST /api/update/latest` | `h_update_latest` | update.c | download+verify+install latest release |
| `POST /api/update` | `h_update` | update.c | manual-URL update (API/tests) |
| `POST /api/update/restart` | `h_update_stop(1)` | update + elfldr | stop and reload via loader |
| `POST /api/update/stop` | `h_update_stop(0)` | update | stop for manual relaunch |
| `POST /api/quit` | `h_quit` | api | shut down (refused while busy) |
| `POST /api/download` | `h_download` | download.c | custom URL/torrent download (backend only) |
| `POST /api/download/preset` | `h_download_preset` | download.c | pinned preset download |
| `POST /api/preset/check` | `h_preset_check` | download.c | publisher-manifest vs pin recheck |
| `POST /api/download/cancel` | inline | download.c | cancel download |
| `POST /api/download/recent/clear` | `h_clear_recent` | download.c | clear link history (receipts retained) |

Preview responses carry the **effective** options
(`verify`, `dry_run`, `fill`, `reserve`, `overwrite_all`,
`sanitize`, `pc_recovery`, `uuid_mode`, `guid`, `sha256`,
`sha_source`, `expires_in`) — the UI renders those, never the
raw checkbox states.

## 5. Console folder layout

| Path | Contents |
|---|---|
| `/data/PS5ISOManagerDownloads/` (fallback: `…-shared/`) | downloaded/placed images, `.ps5iso-config` (recent links), `.ps5iso-receipts` (checksum provenance), download staging subdirs |
| `/data/homebrew/PS5ISOManager/eboot.elf` | canonical installed build (tile target, elfldr restart target) |
| `/user/app/ISOM00001/` | home-screen tile (param.json, icon, websrv deeplink, payload.elf fallback) |
| USB mounts `/mnt/usb<N>/` | user images; ordinary removable mounts only — system/extended-storage mounts are never offered as targets |

All manager-created dirs `0777`, published files `0644`, so any
payload launch context (sender / tile / launcher) can read/write.

## 6. Recipe for a new feature module

1. **Server:** add the route in `api_handle` (POSTs are
   control-only by construction), a handler in `api.c` delegating
   to a worker in the owning TU (`flash.c`, `download.c`,
   `update.c`, …), and a status field if the UI polls it.
2. **State:** expose results through `/api/status` with identity
   fields (path + size + inode/mtime for files; device identity
   for drives) so the UI can attribute them.
3. **UI:** add the function to the owning section of `app.js`,
   register it in the `UI` registry, wire its button in
   `updateActions()` enablement, and render it from `poll()`.
4. **Tests:** VM fixture case in the matching `test/*-ui.js`,
   a host-suite case (real binary + sandbox files), and — for
   anything a click can reach — a `test/browser-ui.js` step.
   Never let VM auto-created elements substitute for DOM ids.
5. **Gate:** `bash test/check-host.sh normal` (and `asan` before
   release). Hardware behavior stays a separate checklist.

## 7. Test map

| Suite | Covers |
|---|---|
| `test/run.sh` (core) | end-to-end API+flash flows on regular files |
| `test/run-usb-reset.py` | reset/restore/salvage, GPT/FAT structure, fsck.fat |
| `test/run-target-safety.sh` | identity binding, replacement, protected mounts |
| `test/run-confirmation-api.py` | preview/token/expiry/drift refusals |
| `test/run-native-download.py`, `run-download-preset.sh`, `run-range-download.py`, torrent suite | download/checksum/receipt paths |
| `test/run-update.sh` | updater state machine incl. fault injection |
| `test/*-ui.js` | JS state-transition logic (fast, mocked DOM) |
| `test/browser-ui.js` | real Chromium vs real host binary (DOM ids, clicks, focus, countdown) |
| `test/check-host.sh` | the unified gate: normal + ASan/UBSan, same list |
