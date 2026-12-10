// SPDX-License-Identifier: GPL-3.0-or-later
// Run with: node test/download-checksum.js
"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const page = {
  localStorage: { getItem: () => null },
  window: { addEventListener: () => {} },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../web/app.js"), "utf8"), page);

const hash = "a".repeat(64);
const other = "b".repeat(64);
const desktop = "bluefin-stable-x86_64.iso";
const server = "bluefin-server-installer_26.12.3412.raw";

assert.equal(page.downloadChecksum("", desktop), "");
assert.equal(page.downloadChecksum(hash.toUpperCase(), desktop), hash);
assert.equal(page.downloadChecksum(`${hash}  ${desktop}\n`, desktop), hash);
assert.equal(page.downloadChecksum(`${other} *bluefin-server_26.12.3412.raw\r\n${hash} *${server}\r\n`, server), hash);
assert.equal(page.downloadChecksum(`SHA256 (${server}) = ${hash}`, server), hash);
assert.throws(() => page.downloadChecksum(`${hash}  ${desktop}`, server), /No SHA-256/);
assert.throws(() => page.downloadChecksum(`${hash}  ${desktop}\n${other}  ${desktop}`, desktop), /conflicting/);
console.log("Bluefin checksum selection: 7 passed");
