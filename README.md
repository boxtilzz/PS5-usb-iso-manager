# PS5 USB ISO Manager

A USB-drive flashing tool for jailbroken PlayStation 5 consoles,
built as a payload with the [ps5-payload-sdk](https://github.com/ps5-payload-dev/sdk).

It turns a PS5 into a recovery-media writer: open its web UI from any browser
(on the console itself or a PC/phone on the same trusted network — see
[Safety model](#safety-model)), pick an image and a USB drive, and flash it —
with ID rewriting, optional random-fill of leftover space, and byte-for-byte
read-back verification when *Verify after write* is on.

![workflow](https://img.shields.io/badge/modes-ISO%2FIMG%20%7C%20PS5%20PUP-orange)

## What it does

**Image mode (raw flash)**

- scans USB sticks and `/data` for `.iso`, `.img`, `.dmg`, `.raw` files
- raw-writes the image sector-by-sector to a whole USB disk (`/dev/daN`)
- **rewrites drive IDs** (optional): GPT disk GUID + partition GUIDs,
  MBR disk signature, FAT/FAT32/exFAT volume serials (+ valid exFAT boot
  checksums), NTFS serial on primary *and* backup boot sector
- **random-fills everything outside the image** (optional, default on):
  overwrites files, partition tables and GPT backups hiding in the leftover
  space with a generated filler stream — nothing outside the written image
  is left as-is (with fill off, leftover space is left untouched and the
  result says so)
- **relocates the GPT backup** to the real end of the drive so the disk
  parses cleanly, and can mark the leftover as a **hidden reserved
  partition** (GPT MSR / MBR type 0x27) so no OS mounts it
- with *Verify after write* on (default), reads the drive back and compares
  it byte-for-byte against the (patched) image, and re-generates the filler
  stream to compare the filled area byte-for-byte as well; with verify off
  there is no read-back check

**Recovery mode (PS5 system-software USB)**

- picks up `.pup` files (e.g. `PS5UPDATE.PUP`)
- builds a minimal FAT32 recovery stick: MBR + FAT32 + `/PS5/UPDATE/`
  with long-file-name support, and with *Verify after write* on (default)
  verifies the PUP byte-for-byte through the filesystem
- the partition is sized for the PUP only; with *Random-fill* on (default)
  the FS slack **and** the remainder of the drive are overwritten with the
  filler stream, so there is no usable spare space and no stale data
  anywhere on the stick (with fill off, unused clusters may retain old data)

**Reset USB (erase without an image)**

- overwrites every addressable sector with zeros, removing the old boot code,
  partition records, GPT backup, filesystem metadata and unused-space contents
- writes a new protective MBR with the legacy MBR disk signature cleared,
  then an empty GPT with a new disk GUID, fresh primary and backup headers,
  and empty partition tables; then reads the entire drive back to verify it
- leaves no partitions or filesystem; flash a trusted installer next, or
  create a partition and format it if you want an ordinary storage stick

### One honest limitation

No software can change the *physical* capacity a USB stick reports to the
host. With *Random-fill* on (the default), USB ISO Manager overwrites the
leftover space with filler data and exposes it as nothing — no filesystem,
no drive letter, no recoverable files. Anyone can repartition the stick;
nothing can be *used* or *recovered* from it without doing so. (With fill
off, leftover space is deliberately left untouched.)

## Requirements

- a jailbroken PS5 (any firmware supported by your exploit chain) running
  an ELF loader — e.g. [ps5-payload-elfldr](https://github.com/ps5-payload-dev/elfldr)
  (port 9021) or [ps5-payload-websrv](https://github.com/ps5-payload-dev/websrv)
- a PC/phone on the same network (or the PS5's built-in browser) for the UI
- USB drive(s) formatted exFAT/FAT32 so the console mounts them (images and
  PUPs can also be placed in `/data` via FTP)

## Build

On a Debian-flavoured host (works on ARM and x86_64 — it is a
cross-compiler):

```console
$ sudo apt-get install clang-18 lld-18 wget python3
$ wget https://github.com/ps5-payload-dev/sdk/releases/latest/download/ps5-payload-sdk.zip
$ sudo unzip -d /opt ps5-payload-sdk.zip
$ export PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
$ make                      # -> ps5_iso_manager.elf
```

The default PS5 download transport uses the SDK's native networking and
TLS libraries. If native HTTPS cannot access its CA store in your launcher's
process mode, there is an
alternative cross-build with an embedded CA bundle:
`tools/bootstrap-download-ps5.sh`, then `make -B DOWNLOAD_HTTP_BACKEND=curl`.
If you pass a custom output directory to the script, pass the same path as
`DOWNLOAD_HTTP_PS5_CURL_ROOT` to `make`.
The build script requires `cmake`, a compiler and `curl` or `wget` on the
build host; it does not require any additional app on the console.

## Deploy & run

**Option A — ELF loader (elfldr on port 9021)**

In a compatible sender, use the direct `ps5_iso_manager.elf` asset from the
[GitHub release](https://github.com/boxtilzz/PS5-usb-iso-manager/releases/latest).
You do not need the ZIP or a PC to use a phone sender.

```console
$ export PS5_HOST=<ps5-ip>; export PS5_PORT=9021
$ make test                 # sends ps5_iso_manager.elf to the console
```

Once the server binds, the payload asks the PS5's native browser to open
`http://127.0.0.1:<port>/` using the same system-browser call as the
[SDK browser sample](https://github.com/ps5-payload-dev/sdk/tree/master/samples/browser).
The console-local browser unlocks automatically. If the system browser
doesn't open, use the URL and per-run **access key** in the PS5
notification to connect from a phone on the same trusted network
(unless you started the payload with `--bind localhost`). The key is
never put in a URL or the diagnostic log.

**Option B — ps5-payload-websrv homebrew launcher**

Extract the contents of `PS5ISOManager.zip` into `/data/homebrew`. It contains
the documented launcher layout:

```console
$ ftp> put ps5_iso_manager.elf  /data/homebrew/PS5ISOManager/eboot.elf
$ ftp> put homebrew.js     /data/homebrew/PS5ISOManager/homebrew.js
$ ftp> put icon0.png       /data/homebrew/PS5ISOManager/sce_sys/icon0.png
```

Select **PS5 USB ISO Manager** in websrv. Its `homebrew.js` launches `eboot.elf`
as a daemon; the ELF opens the PS5 browser after binding.

**Option C — another payload manager:** use `ps5_iso_manager.elf` as a raw ELF
with any manager that supports your installed loader and SDK payloads.

Port defaults to **50000**; change with `--port N` (argv is honoured by
loaders that pass arguments).

CLI options:

```console
ps5_iso_manager [--port N] [--key HEX] [--bind all|localhost] [--no-browser]
```

- `--key` sets a fixed access key instead of the random per-run one.
  Use a long, random value — anyone who learns the key can drive the API
  (including flashing) for as long as that payload run lasts.
- `--bind localhost` listens on loopback only, i.e. reachable only from
  the device running the payload (e.g. the console's own browser, or an
  SSH tunnel that terminates on that same host); the default is `all`
  (all interfaces) so a phone/PC on the LAN can reach the UI.
- `--no-browser` leaves the server running without opening the native browser.

> **Plain HTTP — trusted LAN or loopback only.** The server has no TLS:
> the UI, the image/drive listings and the `X-UsbIsoKey` header all cross
> the network unencrypted, so anyone able to observe LAN traffic can read
> the key (and anyone with the key can flash/cancel). Only run with the
> default `--bind all` on a trusted, isolated LAN, never port-forward it
> or expose it to the internet, and prefer `--bind localhost` (plus a
> tunnel ending on the payload host) whenever the browser is on the same
> device as the payload.

## Using the UI

### Update the payload

Open **Payload updates**. Get the new release tag and the
`ps5_iso_manager.elf` SHA-256 from the official release notes. The updater
fetches that tagged asset from this project's GitHub repository and checks
it before replacing `/data/homebrew/PS5ISOManager/eboot.elf`. It does not
replace the running process or interrupt another job.

Once installed, use **Restart via elfldr** if the official loader is
listening on the console's loopback port 9021. The current listener is
closed before handing the local file to elfldr. If you use another
loader, choose **Stop for manual relaunch**, then load that file with a
compatible manager or send the new release's direct ELF again. A websrv
installation keeps its icon and launcher script; the updater replaces
only `eboot.elf`.

### Download an image on the console

For **Bluefin**, choose **Bluefin Workstation** for the official x86‑64 ISO
or **Bluefin Server USB installer** for the official x86‑64 `installer…raw`
asset. The server's ordinary OS DDI, netboot `.efi` and compressed extensions
are different artifacts. The preset shows which server release it selects;
for a newer release, pick its USB installer from the
[Bluefin Server guide](https://docs.projectbluefin.io/server) and use
**Custom Linux image URL**. Each flash writes one installer per USB stick.

Open **Publisher checksums** and paste either the matching SHA-256 or the
whole checksum file. USB ISO Manager selects the line for the displayed filename
and checks the image before adding it to the console library. Use
**Checksum signature** and the publisher's guide to authenticate the
manifest independently when needed; USB ISO Manager compares the hash you supply.

In **Choose image**, open **Download an image on the PS5**. Paste a direct
HTTP(S) link from a distribution's mirror, enter an image name such as
`debian.iso`, and optionally enter the publisher's SHA-256. The payload
downloads the file into `/data/PS5ISOManagerDownloads`; the browser only controls
the job. A completed file appears in **Choose image**, ready to select for a
separate flash job. You can cancel an active download. Failed downloads and
checksum mismatches are not added to the image list.

Use a URL that serves the image itself, rather than a download page, and
prefer HTTPS with the checksum from the publisher. Downloads need space on
the console's internal storage. If the build includes the native torrent
engine, the same form also accepts magnet links and HTTP(S) `.torrent` links.
Use the torrent checkbox for a metadata link that doesn't end in `.torrent`.

### Flash an image

For **PC recovery**, use a Linux live/rescue image the publisher marks as
USB-bootable when written raw (for example, an ISOHybrid image compatible with
the PC's architecture and boot mode). Verify the image against the
publisher's independently obtained signed checksums. Select **Clean Linux
recovery USB**: USB ISO Manager overwrites every addressable sector of the USB
first, writes the image with its layout and IDs intact, and reads back
both the image and the unused-space filler. This preset requires an
expected SHA-256; it reuses the reference already matched for the most
recent download when that same file is selected. Then boot the USB using the
PC's firmware boot menu. An optical-only ISO or an installer that requires
a file-based USB creator will still need its supported preparation method.

The preset cleans the **USB**, not the PC's internal drive. To reinstall
Linux after a suspected boot-level compromise, boot the known-good USB
without starting the installed system. From the live environment, back up
essential personal files, identify the internal drive by model and serial,
and use the drive's supported sanitize function or a whole-device overwrite
before repartitioning and reinstalling from trusted media. Formatting
individual partitions does not overwrite the MBR, partition gaps, or
unallocated sectors. A host overwrite also cannot reach SSD blocks hidden
by the controller or remove firmware persistence. `fsck` repairs
filesystems; IOMMU activity alone does not locate or establish persistence.

If the PS5 itself may be compromised, do not use it to establish trust in
the recovery media. Prepare a fresh USB on a different trusted computer
using the distribution's official image and signed checksum, or obtain
trusted installation media independently. Disconnect additional drives
before erasing the internal drive. If you have evidence of PC firmware
tampering, use the manufacturer's signed UEFI recovery procedure for the
exact motherboard model before reinstalling, or seek the manufacturer's
service if there is no supported recovery procedure. Restore documents
and media after patching the clean installation; do not restore the old
boot partitions, system image, startup scripts, or packages.

1. **Choose image** — every matching file found on mounted USB drives and
   `/data` is listed. `PS5 PUP` badges switch the UI into recovery mode.
2. **Select drive** — only whole USB disks (`/dev/daN`) are offered.
   System/extended-storage disks are listed but blocked.
3. **Options**
   - *Verify after write* (on) — reads the drive back and compares the
     written image (and, for a PUP, the file through the FAT filesystem)
     byte-for-byte, and re-checks the filler stream; off means no
     read-back verification at all (the result then does not claim the
     write was verified)
   - *Random-fill unused space* (on) — the anti-malware scrub; every byte
     outside the written structures is overwritten with the filler stream
     (and that fill is compared byte-for-byte only when *Verify* is also on)
   - *Mark leftover as hidden partition* (off)
   - *Wipe entire drive first* (off) — extra paranoia, doubles runtime
   - *Randomize drive IDs* (on) — each stick gets unique IDs; a custom
     GUID can be entered instead
   - *Dry run* (off) — analyses and reports without touching the drive
   - *Expected SHA-256* (optional) — paste the checksum from the image's
     download page. If a value is supplied it must be exactly 64 hex
     characters (anything else is rejected with HTTP 400 before a job
     even starts) and it must match the source's computed hash, otherwise
     the payload refuses to write. With no reference supplied the image
     is written as-is: its computed hash is still shown in the result,
     but that only identifies what was written — it does **not** verify
     authenticity against anything trusted.
4. **Flash!** — the confirmation dialog makes you type `ERASE daN`.

Progress shows phase (erasing / writing / sealing / verifying), speed and
ETA. Every detail (what IDs were changed, how the remainder was sealed) is
logged in the result card and in **Diagnostics**.

### Reset a USB stick

Select the USB in **Select drive**, choose **Reset USB**, then type `RESET daN`
as shown. You do not need to select or download an image. Wait for verification
to finish before removing the drive. If you cancel after writing has begun,
rerun the reset before reusing the stick. The fresh GPT has no partition or
filesystem UUIDs; any created later will get their own IDs. A subsequent
recovery-image flash replaces the empty GPT with the image's layout. This
resets the drive contents visible to the PS5; it cannot change the USB
hardware serial or reach areas hidden by the USB controller.

## Safety model

- drive, download, and update API calls require the per-run access key, accepted **only**
  in the `X-UsbIsoKey` header; static UI assets are public. URL
  credentials (`?key=…`) and request-body credentials (`"key": …`) are
  retired and rejected with 401, so the key does not end up in URLs,
  browser history or request logs
- the per-run key is 256 bits from the OS CSPRNG (Linux `getrandom()`,
  PS5/FreeBSD `arc4random_buf()`, `/dev/urandom` fallback), shown only in
  the on-screen startup notification for LAN clients (or set fixed
  with `--key`). The native browser can obtain it only on a loopback
  connection with the literal loopback Host and a same-origin request, and
  never written to the log/Diagnostics; if no CSPRNG entropy is
  available the payload fails closed and does not serve the API
- transport is plain HTTP with no TLS, and the default bind is all
  interfaces: the key header can be sniffed by anyone who can observe
  the LAN, and anyone holding the key can flash/cancel. Treat the LAN
  as the trust boundary — trusted, isolated LAN only, never
  port-forwarded/exposed; use `--bind localhost` (loopback only, e.g.
  the console's own browser or a tunnel ending on the payload host)
  when the browser does not need LAN reachability
- the target must be a whole removable disk (`/dev/daN`); partitions and
  internal storage are refused
- disks mounted anywhere other than `/mnt/usbN` (system, extended
  storage) are refused as targets; if the mount table cannot be read, the
  job refuses to run (fails closed)
- the image may not live on the drive being flashed
- the target's device identity, size and sector size are snapshotted when
  the job is queued and re-checked before writing, so swapping the stick or
  a stale device node aborts the job
- only 512-byte logical sectors are accepted; the image's final partial
  sector is zero-padded so no stale bytes survive
- the target filesystem is force-unmounted before writing, and the job
  aborts if it is still mounted (or mount state cannot be determined)
- writing requires typing the exact `ERASE <disk>` confirmation
- the source is SHA-256 hashed before the target is written; a supplied
  reference hash that is not exactly 64 hex characters is rejected at
  the API with HTTP 400 before a job starts, and a well-formed reference
  must match the computed hash exactly or the job refuses to write
  (`sha_checked` is only true after such a match — with no reference,
  the computed hash is reported for the record and authenticity is
  explicitly *not* verified)
- the source is hashed again while it is read/written (image mode), and
  the PUP source is re-hashed after the recovery filesystem is built and
  compared against the first hash, so a file changed mid-job is detected
- read-back verification only happens with *Verify after write* on: the
  patched image is compared byte-for-byte (PUP: through the FAT chain),
  and random fill is re-generated and compared byte-for-byte over the
  filled ranges; with verify off there is no read-back check and the
  result does not claim one
- oversize images and empty sources are rejected before any write
- random fill (when enabled) starts at the image end, covers every
  remaining sector, and is re-generated and compared byte-for-byte
  during verification (verify on); with fill disabled the result says
  so explicitly and leftover space is left untouched
- every write is flushed and `fsync` failures are reported as errors
- cancellation is allowed, but a cancelled job leaves the drive
  inconsistent — flash it again

## How it works internally

- `src/platform_ps5.c` / `platform_host.c` — mount tables, disk paths,
  media size ioctls (`DIOCGMEDIASIZE`), force unmount — one platform layer
  for the PS5 and one for host builds
- `src/image.c` — parses MBR/GPT (+ CRC32 validation), rewrites GUIDs/
  serials (with exFAT boot-region checksum regeneration), grows the GPT to
  the device end and adds the hidden reserve entry; produces a patch list
  applied on the fly while writing
- `src/fat32.c` — deterministic FAT32 formatter + PUP writer + verifier
- `src/flash.c` — job engine: unmount → random fill → patched write →
  seal → verify, with progress/speed/ETA and cancellation
- `src/http.c`, `src/api.c`, `web/` — the built-in HTTP server and
  single-page web UI (embedded into the ELF at build time)

## Tests

A full end-to-end suite runs the *same code* on Linux (host build) against
file-backed "drives":

```console
$ sudo apt-get install libcurl4-openssl-dev
$ make -f Makefile.host
$ test/run.sh
$ python3 test/run-native-download.py
```

It flashes GPT/MBR/exFAT/NTFS/FAT images and a PUP onto image files and
verifies the results with independent Python parsers: CRC-valid relocated
GPT, rewritten GUIDs/serials, valid exFAT checksums, byte-identical PUP
extraction through the FAT chain, a valid long-filename directory entry and
zero-filled PUP cluster tail, exact random-fill verification, SHA-256
mismatch refusal with an untouched drive, malformed optional SHA-256
rejected upfront (HTTP 400, no job started, drive untouched), `fill=off`
leaving unused space alone, and the safety refusals — including that the
access key is accepted only via the `X-UsbIsoKey` header (URL and
request-body credentials get 401) and that a wrong `ERASE …` confirmation
is refused with an untouched drive while the correct one is accepted.
The suite also runs under AddressSanitizer (`test/run-asan.sh`).

The host suites do not exercise the console's native HTTPS service, USB
device enumeration, or the PC firmware booting the result. If drives are
missing on the PS5, open **Diagnostics → Refresh** and check `disks` and
`mounts`.

## Known limitations

- one download and one flash may run independently; a second request of the
  same kind while its job is running is refused with 409
- plain HTTP, no TLS: trusted LAN or `--bind localhost` only (see
  *Safety model*) — the access key is not confidentiality-protected in
  transit on a LAN
- the payload must keep running while a job flashes (do not let the
  console sleep; rest mode can panic with payloads running)
- PS5 auto-mount may remount the stick after the flash — expected; the
  console will offer to reformat freshly flashed sticks, that is normal
  for raw-written media
- ext4 UUIDs are only rewritten when the filesystem does not use
  `metadata_csum`; ISO9660 volumes have no UUID to change

## License

GPL-3.0-or-later, matching the ps5-payload-sdk. Use images you have the
right to use — this tool is for recovery media and your own backups, not
for piracy.
