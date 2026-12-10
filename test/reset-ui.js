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

const calls = [];
page.submitDriveJob = (route, body) => calls.push([route, body.device, body.confirm]);
page.openResetModal();
assert.equal(element("m-code").textContent, "RESET da3");
assert.equal(element("m-go").textContent, "Reset USB");
assert.match(element("m-text").textContent, /new disk GUID, protective MBR, and empty primary and backup GPT/);
element("m-input").value = "ERASE da3";
page.startFlash();
assert.equal(calls.length, 0);
element("m-input").value = "RESET da3";
page.startFlash();
assert.deepEqual(calls, [["/api/reset", "/dev/da3", "RESET da3"]]);

drive.protected = true;
page.updateActions();
assert.equal(element("btn-reset").disabled, true);
page.openResetModal();
assert.equal(page.S.resetDevice, null);
console.log("USB reset UI: 9 passed");
