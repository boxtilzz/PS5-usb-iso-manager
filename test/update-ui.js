// SPDX-License-Identifier: GPL-3.0-or-later
"use strict";
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const elements = new Map();
const page = {
  localStorage: { getItem: () => null },
  window: { addEventListener: () => {} },
  document: {
    getElementById(id) {
      if (!elements.has(id)) elements.set(id, {});
      return elements.get(id);
    }
  },
};
vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../web/app.js"), "utf8"), page);

async function test() {
  let calls = 0;
  let restarts = 0;
  page.poll = () => {};
  page.api = async (route, body) => {
    calls++;
    assert.equal(route, "/api/update/latest");
    assert.equal(Object.keys(body).length, 0);
    return { status: 202, json: { ok: true, request_id: calls } };
  };
  page.stopForUpdate = (restart) => {
    assert.equal(restart, true);
    restarts++;
  };
  const event = { preventDefault() {} };
  const render = (update) => page.renderUpdate({ version: "0.2.3", update });
  await page.installUpdate(event);
  render({ busy: true, state: "checking" });
  render({ state: "up-to-date", request_id: 1 });
  assert.equal(restarts, 0);
  assert.match(elements.get("update-status").textContent, /latest release/);
  await page.installUpdate(event);
  const done = { state: "done", restart_ready: true, can_restart: true,
                 verified_version: "0.2.4", github_digest_match: true, request_id: 2 };
  render(Object.assign({}, done, { request_id: 1 }));
  assert.equal(restarts, 0);
  render(done);
  render(done);
  assert.equal(calls, 2);
  assert.equal(restarts, 1);
  console.log("Update UI: no manual release input; restart only once after a verified install");
}
test().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
