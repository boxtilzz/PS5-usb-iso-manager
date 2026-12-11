# PS5 design language (shared by all payload apps)

One dark, controller-first theme for every PS5 payload web UI
(PS5 USB ISO Manager, PS5 Torrent Manager, and anything generated
from `ps5-app-scaffold`). Built for the console browser on a TV,
the DualSense, and phone/desktop browsers. No webfonts, no
frameworks, no build step beyond embedding `web/` as C arrays.

## Tokens (`web/style.css` `:root` — identical in every app)

| Token | Value | Use |
|---|---|---|
| `--bg` / `--card` / `--card2` | `#14161a` / `#1d2026` / `#23272e` | page, card, raised row |
| `--line` | `#2d323a` | borders |
| `--text` / `--dim` | `#e8eaed` / `#9aa1ab` | primary / secondary text |
| `--accent` / `--accent2` | `#ff6b35` / `#ff8a5c` | brand, primary buttons, selection, focus |
| `--ok` / `--bad` / `--warn` | `#3ddc84` / `#ff5c5c` / `#ffc555` | verified / error / partial-or-warning |

Type: system stack, 15–16px base, 17px section heads, 28px hero.
Radii: 8px controls, 12px cards, 14px modal. Spacing scale:
5/8/10/12/14/18px paddings, 14–18px section gaps.

## Components

- **`.btn` / `.btn.primary` / `.btn.danger` / `.btn.small`** — one
  primary per action group; danger only for irreversible acts;
  small for secondary toolbar actions. Siblings share a size.
  Disabled = `opacity .45` + `not-allowed`.
- **`.action-group`** — the front paths of the app as full,
  always-visible buttons. Never hide the main action in a collapsed
  section or a cryptic icon menu; advanced options live in a normal
  section below.
- **`.item` + `.badge`** — selectable rows (`role=radio` in a
  `radiogroup`): arrow keys move, Enter/Space selects, `.sel` is the
  accent selection ring, `.dis` is a blocked row. Polling must not
  rebuild rows when nothing changed, and must restore focus to the
  same logical row when it does.
- **`.opt` checkbox rows** — label + one-line hint. Server-forced
  options say so in the hint; confirmations render the
  *server-effective* values from the preview response, never the
  requested ones.
- **`.hint` / `.hint.error`** — dim status; errors red, `role=alert`.
  Status is attributed to a specific file/drive identity and clears
  when the selection changes.
- **Modal** — destructive confirmation: typed code or two-press arm,
  live expiry countdown from the server, Cancel focused first, Tab
  trapped, Escape cancels, focus restored on close.

## Controller model

The PS5 browser exposes the DualSense as a standard gamepad.
Every app polls `navigator.getGamepads()` and maps buttons
everywhere — no mouse-only flows, no typing where a button works.

| Input | Convention |
|---|---|
| D-pad ↑ ↓ | move row focus (already-focused row is never rebuilt) |
| D-pad ← → | adjust values / horizontal rows |
| ✕ (Cross, button 0) | activate / select / open |
| ○ (Circle, button 1) | back / cancel / close modal |
| △ (Triangle, button 2) | pause/resume where applicable |
| ☐ (Square, button 3) | remove/delete arm (two-press) or selection toggle |
| L1 / R1 (buttons 4/5) | tabs / pages, or open highlighted item (BFpilot uses R1=open; keep one meaning per app, documented in its footer legend) |
| Options (button 9) | add/create dialog |

Rules:

1. **Focus is always visible.** 3px accent outline on
   `:focus-visible` and on the selected row; focus moves by logical
   row identity (`_rowkey`), not by DOM index, so polls never steal it.
2. **Destructive = two deliberate presses.** First press arms
   (button turns solid danger red: "Press … again to …", 5s window);
   second press executes. Server-side, destructive routes still
   re-validate identity (file dev/ino/size/mtime, drive geometry,
   typed confirmation) — the UI arm is never the only guard.
3. **The footer legend names the buttons.** Every screen shows its
   own controller hints with glyphs (✕ ○ △ ☐ L1 R1); keyboard mirror
   (arrows, Enter, Space, Esc) always works too.
4. **No cryptic hidden options.** Every available action is a full
   text button in front of the user. Icon-only buttons must have a
   text label or `aria-label` plus a legend entry.
5. **Minimise controller typing.** Paste-free flows first: folder
   import/rescan, presets with compiled-in checksums, one-click
   update, phone/LAN entry points where the app offers them.
6. **Hints follow the last-used input** (from ps5term): detect
   gamepad vs keyboard/mouse activity and swap the footer legend
   to name that device's keys. A controller-only user must never
   be told to press F-keys.
7. **Show credentials on the TV screen.** Anything the user must
   type on another device (LAN key, SSH password) is displayed
   in the UI/console notification — never only in stdout, which
   a payload user cannot see.

## Server conventions that shape the UI

- Static UI is served unauthenticated; every `/api/*` call needs the
  per-run key (`X-UsbIsoKey` / `X-AppKey` header). The key reaches
  the console browser via loopback-only `/api/local-key`; other
  browsers use the key prompt. Keys are never in URLs.
- Control (mutating) routes are loopback-listener-only when a
  view-only LAN listener exists.
- Errors are concrete and attributed: name the file/drive, the
  errno or rule, and the next safe action. Never a bare "failed".
- Long operations are server jobs with progress in `/api/status`;
  the UI polls, preserves focus, and never blocks on them.

## File-management patterns adopted from BFpilot

(Independent implementation; BFpilot itself is a LAN file manager.)

- **Private staging**: writes go to a staging file/dir on the
  destination filesystem, verified, then renamed into place —
  never partially-written files at final paths. Orphaned staging
  dirs from a crash are swept at startup, but only exact-template
  dirs containing only known staging payload files.
- **Background folder size**: one background scan at a time with
  lease/cancel (BFpilot `GET /api/fs/du?async=1`); starting a
  transfer cancels sizing.
- **Transfer hygiene**: fixed buffers, no short-read-as-success,
  identity (dev/ino/size) re-checked before replace/unlink.
- Deliberately *not* copied: BFpilot's unauthenticated LAN bind.
  Our apps keep loopback + per-run key (`--bind 0.0.0.0` opts into
  LAN, key still required, key disclosure stays loopback-only).

## New-app checklist

1. Copy the `:root` tokens verbatim; reuse `.btn`, `.item`,
   `.hint`, modal classes.
2. Ship the footer legend with this app's exact button map.
3. Poll-driven rendering preserves row focus by identity.
4. Every destructive button is two-press armed in UI *and*
   re-validated server-side.
5. Start from `ps5-app-scaffold` for the server/platform boilerplate.
