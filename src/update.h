/* PS5 Etcher - self-update (download, verify and install a new payload)
 * Copyright (C) 2026
 * SPDX-License-Identifier: GPL-3.0-or-later
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

/* Hard limits and the fixed install location.  There is deliberately no
 * API anywhere in this module that accepts a URL or a destination path:
 * the only release that can ever be fetched is the fixed GitHub
 * repository's release asset below, and the only file it can replace
 * is the fixed homebrew eboot path. */
#define UPDATE_MAX_BYTES    (16ull * 1024 * 1024)
#define UPDATE_INSTALL_DIR  "/data/homebrew/PS5ISOManager"
#define UPDATE_INSTALL_PATH "/data/homebrew/PS5ISOManager/eboot.elf"
#define UPDATE_RELEASE_REPO "boxtilzz/PS5-usb-iso-manager"
#define UPDATE_ASSET_NAME   "ps5_iso_manager.elf"
/* Previous artifact retained inside the install directory while a new
 * one is committed (and kept when a rollback cannot be completed).
 * Deliberately a dotfile next to eboot.elf: a payload manager listing
 * the directory sees only eboot.elf as launchable. */
#define UPDATE_BACKUP_NAME  ".eboot.elf.previous"

typedef struct {
  /* Last install outcome.  "idle"/"installing"/"checking" while no
   * attempt has finished / one is running.  Once an attempt finishes:
   *   "done"       -- installed and verified: eboot.elf is exactly the
   *                   digest-checked artifact durably committed by
   *                   this process (see verified_* below).  error[]
   *                   may still hold a post-install cleanup warning.
   *   "up-to-date" -- one-click latest check only: the fixed repo's
   *                   latest stable release is the running version
   *                   (or older), nothing was downloaded or written,
   *                   and error[] holds an "Already up to date: ..."
   *                   message.  Never use this as "done" (see
   *                   update_start_latest below).
   *   "error"      -- not changed: this attempt left the previously
   *                   installed payload in place (it never renamed, or
   *                   a failed commit/verification was rolled back and
   *                   the rollback was flushed).  If an earlier verified
   *                   install is still exactly on disk, verified_*
   *                   still names that earlier artifact.
   *   "unverified" -- replaced but durability unknown: eboot.elf was
   *                   replaced, the directory flush and/or installed
   *                   verification could not be proven, and rollback
   *                   also could not be proven.  Do NOT restart into
   *                   eboot.elf; verified_* is empty and
   *                   backup_retained tells whether the previous
   *                   artifact is still at UPDATE_BACKUP_NAME. */
  const char *state;
  int         busy;
  char        version[24]; /* canonical X.Y.Z (no leading "v") of the
                              pending/last attempt, "" before any attempt */
  char        error[256];
  uint64_t    bytes; /* bytes downloaded so far (file size once checking) */
  uint64_t    total; /* announced Content-Length, 0 when unknown */
  char        verified_version[24]; /* version of the exact artifact the
                                       restart binding points to, "" if none */
  char        verified_sha256[65];  /* its SHA-256 digest, "" if none */
  char        github_sha256[65];    /* SHA-256 digest the fixed repo's
                                       GitHub API metadata published for
                                       the bound artifact, "" when no
                                       binding.  A match with
                                       verified_sha256 is a digest
                                       cross-check against GitHub
                                       repository metadata over HTTPS,
                                       NOT a cryptographic author
                                       signature. */
  int         github_digest_match;  /* 1 iff github_sha256 is set and
                                       equals verified_sha256 */
  int         restart_ready;        /* snapshot of update_restart_ready() */
  int         backup_retained;      /* previous artifact kept for recovery */
} update_status_t;

/* Queue a payload update in the background.
 *
 * version is a semantic X.Y.Z version, optionally prefixed with "v";
 * the fetched tag is always the canonical "vX.Y.Z".  It must be strictly
 * newer than the running ETCHER_VERSION.  sha must be the exact 64-hex
 * SHA-256 published in that release's notes; it is normalized to lower
 * case and the downloaded payload must hash to it before anything is
 * installed.
 *
 * The worker first fetches the fixed repository's release metadata
 * from https://api.github.com/repos/<fixed repo>/releases/tags/vX.Y.Z
 * over HTTPS via the transport's explicit JSON-purpose fetch
 * (download_http_json: https-only, application/json required, body
 * bounded; never a caller-supplied URL) and requires: a non-draft,
 * non-prerelease release whose tag_name matches the requested tag,
 * exactly one asset named UPDATE_ASSET_NAME, that asset's
 * browser_download_url exactly the fixed download URL, a present
 * "sha256:" digest equal to the caller-supplied sha, and an asset
 * size equal to the downloaded payload size.  Any missing, malformed
 * or mismatching metadata -- or a metadata fetch failure -- aborts
 * the update before commit (fail closed, previous payload intact).
 *
 * What that proves, and does not: the installed bytes match both
 * the caller-supplied digest and the digest GitHub's API publishes
 * for that fixed repository/tag/asset.  The payload download itself
 * comes from the same GitHub origin over HTTPS, so this binds tag,
 * asset name, size and digest consistently across the two fetches;
 * it is NOT independent publisher authentication and NOT a
 * cryptographic author signature -- no signature or attestation is
 * verified by this module.  Neither a caller-supplied hash nor a
 * plausible ELF shape alone authenticates the publisher, and no
 * status/UI text may claim otherwise.
 *
 * Returns 0 when accepted, -2 when an update is already running and -1
 * for invalid input (including a same/older version, a malformed
 * version, or a missing/malformed SHA-256).  On failure, when err is
 * non-NULL and errlen is non-zero, err holds a human-readable reason;
 * a rejected start does not disturb the previous status. */
int update_start(const char *version, const char *sha, char *err,
                 size_t errlen);

/* Queue a one-click update to the fixed repository's latest release
 * in the background.  No version, SHA-256, URL or destination is
 * supplied by the caller: the worker fetches only the fixed official
 * metadata endpoint
 *   https://api.github.com/repos/<UPDATE_RELEASE_REPO>/releases/latest
 * over HTTPS via download_http_json() (HTTPS-only, application/json
 * required, body bounded), then strictly validates that document with
 * the same parser as update_start(): tag_name must be exactly a
 * canonical "vX.Y.Z" semantic tag, draft and prerelease must both be
 * present and false, there must be exactly one asset named
 * UPDATE_ASSET_NAME, its browser_download_url must be exactly the
 * rebuilt fixed URL
 * https://github.com/<fixed repo>/releases/download/vX.Y.Z/<asset>
 * (the document's URL is checked, never trusted as the download
 * source), its size must be present and within 1..UPDATE_MAX_BYTES,
 * and its "sha256:<64-hex>" digest must be present and well-formed.
 * There is no caller digest in this mode: the metadata digest is the
 * expected digest.  The payload is then downloaded from the rebuilt
 * fixed URL, its staged bytes must pass the same PS5 ELF check, hash
 * to exactly that GitHub metadata digest and match the metadata size
 * exactly, and only then enter the same durability commit / rollback
 * / restart-binding protocol as update_start().  As there, matching
 * GitHub metadata over HTTPS from the same origin is a consistency
 * cross-check, NOT a cryptographic author signature.
 *
 * Accepted (0) is asynchronous and only means the check started --
 * poll update_status(): while busy the state is "checking" (latest
 * metadata being fetched/validated, version[] still "" and
 * bytes/total 0) and then "installing" (version[] is the discovered
 * canonical version, total is the metadata asset size).  Terminal
 * states: "done" (installed and restart-bound exactly as
 * update_start(); verified_* and github_* name the metadata digest),
 * "error" (failed before commit, previous payload untouched, or a
 * post-rename failure was rolled back), "unverified" (replaced but
 * durability unknown, do not restart), and "up-to-date": when the
 * discovered latest version is the same as or older than the running
 * ETCHER_VERSION, no payload is downloaded and nothing is written
 * (no install-directory, temporary-file, backup or eboot.elf change);
 * busy is 0, version[] is the discovered latest canonical version,
 * error[] is "Already up to date: ..." and any previous verified_*
 * binding is left exactly as it was (none is fabricated and "done"
 * is not reported).
 *
 * Returns 0 when accepted, -2 when an update/check is already running
 * and -1 for invalid input (a running version that does not parse, or
 * an unavailable update URL).  On failure, when err is non-NULL and
 * errlen is non-zero, err holds a human-readable reason; a rejected
 * start does not disturb the previous status.  Metadata, download
 * and verification failures after acceptance surface asynchronously
 * via update_status().error with state "error". */
int update_start_latest(char *err, size_t errlen);

/* Queue, in the background, installing the exact running release --
 * and only if no payload is installed yet.  This is for a raw
 * in-memory launch persisting a verified on-disk ELF (e.g. for a home
 * tile) without ever dumping process memory: the bytes installed are
 * downloaded and verified exactly like update_start_latest(), never
 * taken from the running process.
 *
 * No caller version/digest/URL/path: the worker fetches only the
 * fixed metadata for the exact running tag,
 * https://api.github.com/repos/<UPDATE_RELEASE_REPO>/releases/tags/v<ETCHER_VERSION>
 * (canonicalised from ETCHER_VERSION), validates it with the same
 * strict parser (stable-only, exactly one fixed asset, rebuilt fixed
 * asset URL, in-range size, well-formed sha256: digest), downloads
 * from the rebuilt fixed URL, and requires the staged bytes to match
 * the metadata size and digest exactly and pass the PS5 ELF check.
 * The one difference from the other entry points is the commit: this
 * mode NEVER replaces an installed artifact.  eboot.elf is checked
 * before downloading and again at commit time, and the staged file is
 * committed with link() (atomic no-replace: it fails with EEXIST if
 * any file/symlink/directory appeared at eboot.elf in the meantime),
 * then the same directory-flush + installed-file re-verification
 * (inode/size/ELF/SHA-256) and restart binding as a normal install.
 * A later failure rolls back by unlinking the just-linked name (the
 * state before was "absent"), never by renaming anything over an
 * existing payload, and a hardlink failure at the commit fails
 * closed with nothing installed.  If a payload appeared, it is left
 * byte-for-byte untouched.
 *
 * Status is the usual snapshot: accepted means state "checking"
 * (exact-tag metadata, status.version is already the canonical
 * running version, total becomes the metadata asset size), then
 * "installing"; terminal "done" (installed-if-missing succeeded and
 * is restart-bound to the metadata digest), "error" (refused because
 * eboot.elf was/is present, or any metadata/download/verification/
 * link failure before a durable install -- with nothing pre-existing
 * touched), or "unverified" (the link landed but durability or the
 * unlink rollback could not be proven; do not restart into it).
 *
 * Returns 0 when accepted (poll update_status()), -2 when an
 * update/check/install is already running, and -1 without disturbing
 * the previous status when refused up front: the running version
 * does not parse, the update URL is unavailable, the install path
 * cannot be determined/stated, or eboot.elf already exists at call
 * time.  When err is non-NULL and errlen is non-zero it receives a
 * human-readable reason (including "...already present..." for the
 * refusal the tile layer can key on); err may be NULL.  The final
 * no-replace guarantee does not depend on the up-front check: it is
 * the worker's re-check plus atomic link() at commit time. */
int update_install_running_if_missing(char *err, size_t errlen);

/* Copy a snapshot of the update state.  A NULL pointer is ignored. */
void update_status(update_status_t *status);

/* Cancel any running update and wait for its worker to finish and clean
 * up its temporary file.  Safe to call when idle and more than once. */
void update_shutdown(void);

/* 1 only while the file at the install path is still exactly the
 * artifact this process verified and durably committed (bound to the
 * version/SHA-256 exposed as verified_version/verified_sha256 in
 * update_status_t), 0 otherwise.  The binding is dropped the moment a
 * new payload replaces eboot.elf, and is only (re)made after the
 * directory flush succeeds and the installed file is re-opened and
 * re-verified (same inode as the staged file, size, ELF shape and
 * SHA-256); a rolled-back attempt rebinds the previous artifact only
 * if its bytes re-hash to the previously bound digest.  Each call
 * also re-stats the install path and drops the binding if the file
 * there is no longer the bound inode/size.  The caller may then
 * offer/perform a restart itself; this module never launches or
 * restarts anything. */
int update_restart_ready(void);
