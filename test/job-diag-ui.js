// SPDX-License-Identifier: GPL-3.0-or-later
// Run with: node test/job-diag-ui.js
//
// Regressions fixed alongside the 0.2.3 follow-up audit:
//  - a drive job that fails before the first busy poll must still
//    show its terminal error exactly once (server job ids), while a
//    result that predates the page load must not be replayed;
//  - Diagnostics Refresh must force a fresh scan and wait for the
//    new scan generation instead of presenting the previous scan's
//    cached mount failure as current; the read-only view listener
//    must never trigger a rescan and must label stale output.
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const elements = new Map();
function makeElement() {
  const classes = new Set(["hidden"]);
  return {
    value: "", textContent: "", innerHTML: "", className: "",
    checked: false, disabled: false, style: {}, children: [],
    classList: {
      add: (c) => classes.add(c),
      remove: (c) => classes.delete(c),
      contains: (c) => classes.has(c),
    },
    appendChild(child) { this.children.push(child); },
    focus() {},
  };
}
function element(id) {
  if (!elements.has(id)) elements.set(id, makeElement());
  return elements.get(id);
}
// Count showResult renders via the result title text.
let shown = 0;
const titleEl = element("r-title");
let titleText = "";
Object.defineProperty(titleEl, "textContent", {
  get() { return titleText; },
  set(v) { titleText = v; if (v) shown++; },
});

const page = {
  localStorage: { getItem: () => null },
  window: { addEventListener: () => {} },
  document: { getElementById: element, createElement: () => makeElement() },
  setTimeout, clearTimeout,
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../web/app.js"), "utf8"), page);
page.S.status = { view_only: false };

function jobFrame(id, state, extra) {
  return { job: Object.assign({
    id, state, busy: state !== "done" && state !== "error" && state !== "cancelled",
    mode: "restore", percent: 0, message: "", error: "",
  }, extra || {}) };
}

// 1. A result from before this page loaded is not replayed.
page.renderJob(jobFrame(5, "error", { error: "old failure" }));
assert.equal(shown, 0);
assert.equal(page.S.renderedJobId, 5);

// 2. Our job fails before any busy frame: terminal error shows once.
page.S.pendingJobId = 6; // as set from the 202 {"job_id":6} response
const fastFail = jobFrame(6, "error", {
  error: "cannot open target /dev/da1 for writing (Write-protected media, errno 30) - target untouched",
  target_may_be_modified: false,
});
page.renderJob(fastFail);
assert.equal(shown, 1);
assert.equal(titleEl.textContent, "Failed");
assert.match(element("r-msg").textContent, /errno 30.*target untouched/);
page.renderJob(fastFail);
assert.equal(shown, 1, "same terminal result must not render twice");

// 3. Busy frame then success renders Done.
page.renderJob(jobFrame(7, "writing", { percent: 42 }));
page.renderJob(jobFrame(7, "done", { message: "USB erased and FAT32 volume verified." }));
assert.equal(shown, 2);
assert.equal(titleEl.textContent, "Done");

// Download history: recent custom URLs are remembered in this
// browser profile (controller typing is painful) and offered back.
const dlStore = {};
page.localStorage = {
  getItem: (k) => dlStore[k] || null,
  setItem: (k, v) => { dlStore[k] = v; },
};
page.rememberDownload("https://example.test/a.iso", "a.iso");
page.rememberDownload("https://example.test/b.iso", "b.iso");
assert.equal(JSON.parse(dlStore["usbiso-download-history"]).length, 2);
element("download-url").value = "";
element("download-name").value = "";
page.restoreDownloads();
assert.equal(element("download-url").value, "https://example.test/b.iso");
assert.equal(element("download-name").value, "b.iso");
assert.ok(element("download-history").children.length >= 2);

async function checkDiag() {
  // Freshness: gen1 says mounts unknown (stale, busy); after rescan
  // the next generation says the drive is ready.  The summary must
  // show the NEW result, never the old failure as current.
  let diagCalls = 0;
  let rescans = 0;
  page.S.status = { view_only: false };
  page.api = async (route) => {
    if (route === "/api/rescan") { rescans++; return { status: 202, json: { ok: true } }; }
    assert.equal(route, "/api/diag");
    diagCalls++;
    if (diagCalls === 1) {
      return { status: 200, json: {
        build_id: "test1234", mounts_known: false, mount_count: 1105,
        scan: { gen: 1, busy: true, stale: true, ready: true, stalled: false,
                mount_reason: "mount inventory could not be read completely" },
        disks: [], log: [],
      } };
    }
    return { status: 200, json: {
      build_id: "test1234", mounts_known: true, mount_count: 1105,
      scan: { gen: 2, busy: false, stale: false, ready: true, stalled: false,
              mount_reason: "" },
      disks: [{ path: "/dev/da1", diagnosis_label: "Ready to recover",
                size_known: true, size: 62 * 1024 * 1024 * 1024 }],
      log: [],
    } };
  };
  await page.loadDiag();
  assert.equal(rescans, 1, "control listener must request a rescan");
  assert.match(element("diag-summary").textContent, /Ready to recover/);
  assert.match(element("diag-summary").textContent, /build test1234/);
  assert.doesNotMatch(element("diag-summary").textContent, /could not be verified/);
  assert.doesNotMatch(element("diag-summary").textContent, /not current/);
  assert.match(element("diag-out").textContent, /"gen": 2/);

  // View-only: no rescan request, stale output explicitly labelled.
  rescans = 0;
  page.S.status = { view_only: true };
  page.api = async (route) => {
    assert.equal(route, "/api/diag", "view-only must not POST a rescan");
    return { status: 200, json: {
      mounts_known: false, mount_count: -1,
      scan: { gen: 2, busy: true, stale: true, ready: true, stalled: false,
              mount_reason: "mount inventory could not be read completely" },
      disks: [], log: [],
    } };
  };
  await page.loadDiag();
  assert.equal(rescans, 0);
  assert.match(element("diag-summary").textContent, /not current/);
  assert.match(element("diag-summary").textContent, /could not be verified/);
  console.log("job/diag UI: passed");
}

async function checkQuickFlash() {
  // Audit regression: Quick flash must carry Dry run + pasted SHA,
  // never silently turn an inspection into a write approval.
  const img = { path: "/x/a.iso", name: "a.iso", size: 1024, kind: "iso" };
  const drv = { path: "/dev/da0", name: "da0", size: 2048, accessible: true };
  page.S.status = { images: [img], drives: [drv], view_only: false };
  page.S.image = img.path;
  page.S.drive = drv.path;
  element("opt-dry").checked = true;
  element("opt-sha").value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  element("opt-sanitize").checked = false;
  let captured = null;
  page.api = async (route, body) => {
    captured = { route, body };
    return { status: 200, json: {
      token: "t", confirm: "ERASE da0", expires_in: 30,
      source_size: 1024, size: 2048, sector: 512,
      dry_run: body.dry, verify: true, device: "/dev/da0", sha256: "a".repeat(64), sha_source: "manual",
    } };
  };
  page.openQuickFlash();
  await new Promise(setImmediate);
  await new Promise(setImmediate);
  assert.equal(captured.route, "/api/flash/preview");
  assert.equal(captured.body.dry, true, "quick flash dropped Dry run");
  assert.equal(captured.body.sha256, "a".repeat(64), "quick flash dropped SHA");
  assert.equal(element("m-go").textContent, "Inspect only");
  assert.match(element("m-expiry").textContent, /expires in \d+s/);
  page.closeModal();

  // Audit regression: a green check for image A must not be shown
  // as the result for image B.
  const imgB = { path: "/x/b.iso", name: "b.iso", size: 2048, kind: "iso" };
  page.S.status.images = [img, imgB];
  page.S.image = imgB.path;
  page.renderImageCheck({ image_check: {
    path: img.path, total: 1024, busy: false, state: 2,
    computed: "abc", expected: "abc", sha_source: "manual",
  } });
  assert.equal(element("img-check-status").textContent, "");
  page.renderImageCheck({ image_check: {
    path: imgB.path, total: 2048, busy: false, state: 2,
    computed: "def", expected: "def", sha_source: "manual",
  } });
  assert.match(element("img-check-status").textContent, /SHA-256 matches/);

  // Same-second, same-size edit: nanosecond mtime differs, so the
  // old green result must disappear.
  imgB.ino = 42;
  imgB.mtime_sec = 100;
  imgB.mtime_nsec = 999;
  page.renderImageCheck({ image_check: {
    path: imgB.path, total: 2048, ino: 42, mtime_sec: 100, mtime_nsec: 111,
    busy: false, state: 2, computed: "def", expected: "def",
  } });
  assert.equal(element("img-check-status").textContent, "");
  page.renderImageCheck({ image_check: {
    path: imgB.path, total: 2048, ino: 42, mtime_sec: 100, mtime_nsec: 999,
    busy: false, state: 2, computed: "def", expected: "def",
  } });
  assert.match(element("img-check-status").textContent, /SHA-256 matches/);

  // REG-11: Drive Compare must bind its green result to the same
  // nanosecond identity tuple. A same-second, same-size edit changes
  // mtime_nsec only; the old compare result (src_mtime_nsec=111) must
  // NOT be shown for the edited image (mtime_nsec=999). WHY: the
  // compare object dropped src_mtime_nsec before sameImageIdentity.
  // HOW: pass mtime_nsec: c.src_mtime_nsec in renderDriveCheck.
  page.S.drive = drv.path;
  page.renderDriveCheck({ drive_check: {
    source: imgB.path, device: drv.path, total: 2048, src_ino: 42,
    src_mtime_sec: 100, src_mtime_nsec: 111,
    busy: false, state: 2, compared: 2048,
  } });
  assert.equal(element("drive-check-status").textContent, "",
    "REG-11: stale drive-compare result shown for same-second edited " +
    "image (src_mtime_nsec differs) -- WHY: renderDriveCheck dropped " +
    "src_mtime_nsec; HOW: include mtime_nsec in the identity tuple");
  page.renderDriveCheck({ drive_check: {
    source: imgB.path, device: drv.path, total: 2048, src_ino: 42,
    src_mtime_sec: 100, src_mtime_nsec: 999,
    busy: false, state: 2, compared: 2048,
  } });
  assert.match(element("drive-check-status").textContent,
               /Image bytes match the drive prefix exactly/,
               "drive-compare result for the exact image must show");

  // Clean Linux recovery selected: Quick Flash must carry it, not
  // silently downgrade to a normal flash.
  element("opt-dry").checked = false;
  element("pc-recovery-preset").checked = true;
  page.openQuickFlash();
  await new Promise(setImmediate);
  await new Promise(setImmediate);
  assert.equal(captured.body.pc_recovery, true,
               "quick flash dropped Clean Linux recovery mode");
  assert.equal(captured.body.dry, false);
  assert.match(element("m-text").textContent, /Clean Linux recovery preset/);
  page.closeModal();
  element("pc-recovery-preset").checked = false;

  // Recent-entry SHA must not carry over to an entry without one.
  let before = element("download-recent-list").children.length;

  page.renderDownloadHistory([{ url: "https://x/c.iso", name: "c.iso", sha256: "abc123" }]);
  element("download-recent-list").children[before].onclick();
  assert.equal(element("download-sha").value, "abc123");
  before = element("download-recent-list").children.length;
  page.renderDownloadHistory([{ url: "https://x/d.iso", name: "d.iso" }]);
  element("download-recent-list").children[before].onclick();
  assert.equal(element("download-sha").value, "");
  console.log("quickflash/attribution UI: passed");
}

async function checkDeleteIdentity() {
  // REG-11: two-press Delete must bind the arm to nanosecond mtime.
  // Arming on the original file, then a same-second same-size edit
  // (mtime_nsec 111 -> 999), must disarm WITHOUT calling the delete
  // API. WHY: imgIdentity() omitted mtime_nsec and the delete payload
  // never sent it. HOW: include mtime_nsec in imgIdentity() and in
  // the /api/image/delete body; the server must require it too.
  const imgD = { path: "/x/d.iso", name: "d.iso", size: 4096, kind: "iso",
                 ino: 7, mtime_sec: 100, mtime_nsec: 111 };
  page.S.status = { images: [imgD], drives: [], view_only: false };
  page.S.image = null;
  page.S.delArm = null;
  const calls = [];
  page.api = async (route, body) => {
    calls.push({ route, body });
    return { status: 200, json: { ok: true } };
  };
  page.poll = () => {}; // delete success polls; stub keeps harness finite
  page.deleteImage(imgD, null); // first press: arm
  assert.equal(calls.length, 0, "arming Delete must not call the API");
  const edited = Object.assign({}, imgD, { mtime_nsec: 999 });
  page.S.status.images = [edited];
  page.deleteImage(edited, null); // second press on the edited file
  assert.equal(calls.length, 0,
    "REG-11: same-second same-size edit confirmed delete -- WHY: " +
    "delete arm identity omitted mtime_nsec; HOW: bind imgIdentity() " +
    "and the delete payload to mtime_nsec");
  assert.match(element("alert").textContent, /changed since you armed/);

  // Fresh approval on the edited identity sends the full tuple.
  page.deleteImage(edited, null); // arm on edited
  page.deleteImage(edited, null); // confirm unchanged
  assert.equal(calls.length, 1);
  assert.equal(calls[0].route, "/api/image/delete");
  assert.equal(calls[0].body.mtime_nsec, 999,
    "delete payload must carry mtime_nsec -- WHY: server cannot bind " +
    "approval to the nanosecond identity without it; HOW: send " +
    "mtime_nsec: img.mtime_nsec");
  assert.equal(calls[0].body.mtime_sec, 100);
  assert.equal(calls[0].body.ino, 7);
  assert.equal(calls[0].body.size, 4096);
  console.log("delete-identity UI: passed");
}

checkQuickFlash().catch((err) => {
  console.error(err);
  process.exitCode = 1;
}).then(() => checkDeleteIdentity()).catch((err) => {
  console.error(err);
  process.exitCode = 1;
}).then(() => checkDiag()).catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
