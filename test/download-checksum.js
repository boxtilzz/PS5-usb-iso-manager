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

// Canonical upstream artifact name vs the local "Save as" name.
assert.equal(page.downloadArtifactName("bluefin", desktop, "my-backup.iso"), desktop);
assert.equal(page.downloadArtifactName("bluefin-server", server, "renamed-usb.raw"), server);
assert.equal(page.downloadArtifactName("custom", "", "local.iso"), "local.iso");
assert.equal(page.downloadArtifactName("bluefin", "", "fallback.iso"), "fallback.iso");

// A renamed destination still matches the signed manifest row when the
// parser is given the canonical name (rows for other artifacts are ignored).
const manifest =
  "ca9f8e034304692789cf74e4c5cbf9322d0e6222d8515465414e624c37dcd050 *bluefin-server-netboot_26.12.3412.esp.raw\r\n" +
  "57c765831f1b2ac42800d55d3100578a800c7aafc88131fc0fbd04cf93ec53be *bluefin-server_26.12.3412.raw\r\n" +
  `${hash} *${server}\r\n`;
assert.equal(page.downloadChecksum(manifest, page.downloadArtifactName("bluefin-server", server, "my-usb-stick.raw")), hash);

// Wrong release: valid rows exist, but none for the pinned artifact.
assert.throws(
  () => page.downloadChecksum(`${hash} *bluefin-server-installer_27.01.100.raw\n`, server),
  /No SHA-256/);

// Pasted text that is not a checksum file at all (HTML error page, signature blob).
assert.throws(
  () => page.downloadChecksum("<html><body>404</body></html>", desktop),
  /No SHA-256/);

// Duplicate identical rows are not a conflict; GNU and BSD rows may not disagree.
assert.equal(page.downloadChecksum(`${hash} *${desktop}\n${hash} *${desktop}\n`, desktop), hash);
assert.throws(
  () => page.downloadChecksum(`${hash} *${desktop}\nSHA256 (${desktop}) = ${other}\n`, desktop),
  /conflicting/);

// sha256sum -b style rows carrying a ./ prefix.
assert.equal(page.downloadChecksum(`${hash} *./${desktop}\n`, desktop), hash);

// Download-link filename extraction used for the wrong-release warning.
assert.equal(page.downloadLinkFile("https://mirror.example/path/bluefin-stable-x86_64.iso?download=1"), "bluefin-stable-x86_64.iso");
assert.equal(page.downloadLinkFile("https://example.com/"), "");

console.log("Bluefin checksum selection: 19 passed");
