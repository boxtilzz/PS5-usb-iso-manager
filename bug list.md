# PS5 USB ISO Manager: bug list

Reviewed: `968629d59b22ed267d610f6314ab84ed813544ab` (0.2.0). This backlog covers the public checkout, not the earlier PS5Etcher ZIP. No release ELF was matched to this source. No PS5 hardware, real block device, or privileged platform code was used or exercised. Treat the code and README as hypotheses until the tests confirm behavior.

**Fix order:** wrong-drive confirmation and dry-run behavior first; then input integrity and LAN exposure; then automatic Bluefin verification, recovery diagnostics, and update state. Do not add a generic force override.

## P0 — Wrong target can be accepted between UI preview and confirmation

- Evidence: [reset stores a path, not a device identity](web/app.js#L335-L365); [flash re-resolves selection by path](web/app.js#L179-L191); [writer opens and pins only after receiving confirmation](src/flash.c#L2382-L2406).
- Impact: if a different stick reuses a device name while the dialog is open, the server can pin and erase the replacement. Pinning after acceptance does not close this earlier gap. The existing same-size replacement tests cover a later window.
- Fix: bind a short-lived, one-use local confirmation to a fresh target identity, capacity, sector geometry, and selected operation/options; bind the source identity too when flashing. Invalidate when inventory changes. Use platform-supported device identity, not name or size alone. If identity cannot be established, do not authorize writes.
- Done when: a file-backed same-name/same-size replacement between preview and approval is rejected, with both targets unchanged. Test expiry and task/target mismatch too.

## P0 — Dry run can silently become a write

- Evidence: [flash ignores boolean parse errors and uses destructive defaults](src/api.c#L554-L593); [Reset USB never sends the dry-run field](web/app.js#L360-L366), although [its API supports it](src/api.c#L678-L695). The Custom Flash checkbox is not a reset preview.
- Fix: use a strict request schema with real booleans and enums, reject invalid/ambiguous input before opening devices, and separate **Inspect only** from **Erase USB** in reset. Never allow mode changes to turn an inspection into a write.
- Done when: malformed options reject before a job starts; a valid inspect request opens only read-only, does not unmount, and leaves the fixture byte-identical. Reset preview is explicit and unambiguous.

## P1 — Verified source can change before writes finish

- Evidence: [pre-hash of pinned source](src/flash.c#L1883-L1959), [raw streaming mismatch handled after writes](src/flash.c#L783-L830), and [PUP mismatch after writing](src/flash.c#L1138-L1177). A held file descriptor pins identity, not byte immutability.
- Fix: stage a private immutable copy (or use a platform-supported immutable snapshot), verify the exact bytes to be used, and finish preflight before unmounting or opening the target for writes. If no trusted expected digest is supplied, never call the source publisher-verified.
- Done when: source modification during staging, digest mismatch, and insufficient staging space leave target bytes and mounts unchanged. Cover both raw and PUP paths using regular-file fixtures.

## P1 — Read-back can pass on non-bootable media; default ID rewriting can break installers

- Evidence: [unrecognized image accepted by parser](src/image.c#L1181-L1241), [recovery preset validates type mainly by mode/extension](src/api.c#L623-L665), [default checked ID rewrite](web/index.html#L109-L130). A compressed image is not made raw by renaming it. Read-back verifies copied bytes, not bootability.
- Fix: preserve installer layout and IDs by default. In recovery mode reject known compressed/archive inputs and unrecognized formats unless an explicit decompression/format path validates the resulting raw input. Distinguish publisher verification, write read-back, and boot validation in results.
- Done when: misnamed XZ/garbage is refused without altering a file-backed target; a valid fixture referencing a partition UUID preserves it; a write pass never implies a boot pass.

## P1 — Plain HTTP exposes a write-capable shared credential on the LAN

- Evidence: [startup defaults to all interfaces](src/main.c#L76-L101), [plain IPv4 bind](src/http.c#L47-L60), [one key controls reset/flash/update](src/api.c#L881-L914). Typed disk-name confirmation is not independent local consent.
- Fix: default to loopback. Keep remote access explicitly opt-in and authenticated over an encrypted channel. Separate view/control roles and require local, target-bound consent for destructive actions. Do not disable any existing target gates.
- Done when: default listener is loopback-only, remote view credentials cannot authorize writes/updates, and confirmation cannot be reused for another target or operation.

## P1 — Bluefin preset does not fetch or authenticate an expected digest

- Evidence: [preset fills links but clears SHA-256 input](web/app.js#L449-L462); [download requires manual paste for Bluefin](web/app.js#L488-L508). Parser matches `Save as` instead of the original upstream artifact name. A renamed destination may reject the correct signed manifest row, although the source file did not change.
- Verified: both live official manifests returned HTTP 200 and parsed for the canonical names. The full 967,344,640-byte **Bluefin Server installer v26.12.3412** matched the publisher manifest: `7d2f94a16a4004b9545d92b9f231a332e4275b6f0afff0432ef68fa4df60b354`. This is not the desktop ISO, netboot image, or a universal Bluefin hash. Full workstation ISO and PS5 transport were not tested.
- Fix: make the backend resolve a trusted, release-specific artifact, its manifest, and its signature together. Verify publisher trust material appropriate to each edition; reject mixed releases/architectures and unknown or conflicting rows. Match on the canonical upstream artifact name independently of local destination. Compare bytes before making the image selectable. For rolling workstation aliases, bind the manifest and image to the same signed release. If there is no supported signature verifier, keep a clearly labeled manual verification path rather than auto-trusting an unsigned value.
- Done when: wrong release, invalid signature, missing/duplicate conflicting rows, destination rename, digest mismatch, and interrupted fetch are covered. Invalid downloads must not appear in the image list. Existing parser fixture: `node test/download-checksum.js`.

## P1 — Recover USB needs typed failure reasons, not a generic Force switch

- Evidence: [protection conflates unreadable mount inventory with protected mounts](src/scan.c#L219-L257); [drive list ties access to a read-only geometry probe](src/scan.c#L304-L331); [reset aborts if either old GPT header cannot be read](src/flash.c#L1590-L1622). Corrupt filesystem/partition content does not by itself require an override. A read-only probe does not certify writability.
- Fix: add a read-only diagnosis and explicit **Recover USB** action only for positively identified, writable removable media, with known geometry and a verified unmounted state. Separate transient busy/rescan, unsupported geometry, metadata corruption, true read-only media, and I/O failure. Keep internal/extended storage, unknown identity or mount state, failed unmount, and hardware write protection blocked. Do not override platform permissions or device controls. If old GUIDs are unreadable, do not promise that their replacement was compared against them. An incomplete operation must never report clean/reset success.
- Done when: corrupt but writable fixture recovers; protected, busy, unknown, or read-only fixtures remain untouched. A mid-write or read-back error yields an explicit failed/partial state. A failed geometry check is not “protected”; show the actual reason and next action.

## P2 — Update error can leave an already-replaced ELF

- Evidence: [rename precedes directory flush; failed flush is reported without restoring the old file](src/update.c#L644-L684).
- Fix: retain a recoverable previous artifact and distinguish not changed, replaced but durability unknown, and installed/verified. Ensure restart readiness points to the exact verified installed state. Do not treat a caller-supplied hash or plausible ELF shape alone as publisher authentication.
- Done when: fixture fault injection at rename, directory flush, and post-install cleanup produces the correct on-disk artifact, UI state, and restart state.

## Evidence and release gates

- Host results: 9 reset UI, 82 USB reset, 74 target safety, and 7 Bluefin checksum checks passed. The protected mock target stayed byte-identical. Reset suites used a Linux host build with the network transport stubbed; they do not validate PS5 networking or hardware.
- Use regular files/fixture devices only while fixing and testing this backlog. Do not run a release payload or touch a real disk to validate these changes.
- Earlier ZIP findings superseded by this version: authenticated API exists, a valid API dry run is read-only, and ordinary fill-off no longer random-fills when whole-drive overwrite is also off. Separate requested layout changes can still modify the tail. Preserve the independent tests for those fixes.
