// SPDX-License-Identifier: GPL-3.0-or-later
// Run with: node test/reset-ui.js
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const elements = new Map();
function element(id) {
  if (!elements.has(id)) {
    elements.set(id, { value: "", textContent: "", classList: { add() {}, remove() {} },
                       focus() {} });
  }
  return elements.get(id);
}
const page = {
  localStorage: { getItem: () => null },
  window: { addEventListener: () => {} },
  document: { getElementById: element },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../web/app.js"), "utf8"), page);

const drive = { path: "/dev/da3", size: 32 * 1024 * 1024, accessible: true };
page.S.status = { drives: [drive] };
page.S.drive = drive.path;
page.updateActions();
assert.equal(element("btn-flash").disabled, true);
assert.equal(element("btn-reset").disabled, false);

drive.mounts_known = true;
drive.mounts = [];
drive.recoverable = true;
page.updateActions();
assert.equal(element("btn-restore").disabled, false);
assert.match(element("flash-summary").textContent, /detected but not mounted/);
drive.mounts = ["/mnt/usb0"];
page.updateActions();
assert.doesNotMatch(element("flash-summary").textContent, /detected but not mounted/);
drive.mounts = [];
drive.recoverable = false;
page.updateActions();
assert.equal(element("btn-restore").disabled, true);
assert.doesNotMatch(element("flash-summary").textContent, /Restore FAT32 erases/);
drive.recoverable = true;

// Flash options stay disabled until an image is selected, and the
// clean-recovery preset follows the same rule (also in view-only).
assert.equal(element("custom-flash-options").disabled, true);
page.S.status.images = [{ path: "/x/test.iso", name: "test.iso",
                          size: 1024 * 1024, kind: "iso" }];
page.S.image = "/x/test.iso";
page.updateActions();
assert.equal(element("custom-flash-options").disabled, false);
assert.equal(element("pc-recovery-preset").disabled, false);
page.S.status.view_only = true;
page.updateActions();
assert.equal(element("pc-recovery-preset").disabled, true);
assert.equal(element("custom-flash-options").disabled, true);
page.S.status.view_only = false;
page.updateActions();

async function checkReset() {
  const calls = [];
  page.submitDriveJob = (route, body) => calls.push([route, body.device, body.token, body.confirm]);
  page.inspectReset();
  assert.deepEqual(calls.pop(), ["/api/reset/inspect", "/dev/da3", undefined, undefined]);

  page.api = async (route, body) => {
    assert.equal(route, "/api/reset/preview");
    assert.equal(body.device, drive.path);
    return { status: 200, json: { device: drive.path, size: drive.size,
                                sector: 512, confirm: "RESET da3", token: "approval" } };
  };
  page.openResetModal();
  await new Promise(setImmediate);
  assert.equal(element("m-code").textContent, "RESET da3");
  assert.equal(element("m-go").textContent, "Erase USB");
  assert.match(element("m-text").textContent, /new disk GUID and an empty GPT/);
  element("m-input").value = "ERASE da3";
  page.startFlash();
  assert.equal(calls.length, 0);

  page.S.drive = "/dev/da7";
  element("m-input").value = "RESET da3";
  page.startFlash();
  assert.deepEqual(calls, [["/api/reset", undefined, "approval", "RESET da3"]]);
  page.startFlash();
  assert.equal(calls.length, 1);

  page.S.drive = drive.path;
  drive.protected = true;
  page.updateActions();
  assert.equal(element("btn-reset").disabled, true);
  assert.equal(element("btn-restore").disabled, true);
  assert.equal(element("btn-inspect").disabled, true);
  page.openResetModal();
  assert.equal(page.S.driveApproval, null);
  console.log("USB reset UI: passed");
}

checkReset().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
