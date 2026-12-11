#!/usr/bin/env node
// SPDX-License-Identifier: GPL-3.0-or-later
// Real-browser integration test: headless Chromium (CDP) against the
// real host binary serving the real embedded UI.  Unlike the VM
// fixtures, missing DOM ids fail here explicitly, and clicks/focus
// go through the actual page.  Regular-file sandbox only.
//
// Run: make -f Makefile.host && node test/browser-ui.js
// Env: ETCHER_HOST_BIN (default build-host/etcher-host),
//      CHROMIUM_BIN (default chromium from PATH)
"use strict";

const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");

const ROOT = path.join(__dirname, "..");
const BIN = process.env.ETCHER_HOST_BIN || path.join(ROOT, "build-host/etcher-host");
const CHROME = process.env.CHROMIUM_BIN || "chromium";
const KEY = "browser-test-key-0123456789abcdef";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();

    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(ev.data);

      if (msg.id && this.pending.has(msg.id)) {
        const { resolve, reject } = this.pending.get(msg.id);

        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(JSON.stringify(msg.error)));
        else resolve(msg.result);
      }
    });
  }

  send(method, params = {}, sessionId) {
    const id = this.nextId++;

    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params, sessionId }));
    });
  }

  async evaluate(expression, sessionId) {
    const res = await this.send("Runtime.evaluate", {
      expression, awaitPromise: true, returnByValue: true,
    }, sessionId);

    if (res.exceptionDetails) {
      const d = res.exceptionDetails;
      throw new Error("page exception: " +
        ((d.exception && d.exception.description) || d.text || "unknown"));
    }
    return res.result.value;
  }
}

async function main() {
  assert.ok(fs.existsSync(BIN), `host binary missing: ${BIN} (build it first)`);
  const work = fs.mkdtempSync(path.join(os.tmpdir(), "ps5iso-browser-"));

  assert.ok(fs.statSync(work).isDirectory(), "temp root not created");
  const devDir = path.join(work, "dev");
  const imgDir = path.join(work, "images");
  const dlDir = path.join(work, "downloads");

  fs.mkdirSync(devDir);
  fs.mkdirSync(imgDir);
  fs.mkdirSync(dlDir);
  fs.writeFileSync(path.join(devDir, "da0"), Buffer.alloc(8 * 1024 * 1024, 0x41));
  fs.writeFileSync(path.join(imgDir, "test.iso"), Buffer.alloc(1024 * 1024, 0x42));
  const mounts = path.join(work, "fake-mounts");

  fs.writeFileSync(mounts, "");

  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const env = {
    ...process.env,
    ETCHER_DEV_DIR: devDir,
    ETCHER_ROOTS: imgDir,
    ETCHER_FAKE_MOUNTS: mounts,
    ETCHER_DOWNLOAD_DIR: dlDir,
  };
  const serverLog = path.join(work, "server.log");
  const serverFd = fs.openSync(serverLog, "w");
  const server = spawn(BIN, ["--bind", "localhost", "--port", String(port), "--key", KEY],
                       { env, cwd: work, stdio: ["ignore", serverFd, serverFd] });
  let chrome = null;
  let ws = null;
  let failed = null;

  const cleanup = async () => {
    try { if (ws) ws.close(); } catch (e) {}
    if (chrome && chrome.exitCode === null) {
      chrome.kill("SIGTERM");
      await sleep(300);
      if (chrome.exitCode === null) chrome.kill("SIGKILL");
    }
    if (server.exitCode === null) {
      server.kill("SIGTERM");
      const exited = await Promise.race([
        new Promise((r) => server.on("exit", () => r(true))),
        sleep(5000).then(() => false),
      ]);

      assert.ok(exited, "host server did not exit on SIGTERM");
    }
    fs.closeSync(serverFd);
  };

  try {
    // Wait for the host API.
    let up = false;

    for (let i = 0; i < 50 && !up; i++) {
      try {
        const r = await fetch(`${base}/api/status`, { headers: { "X-UsbIsoKey": KEY } });

        up = r.status === 200;
      } catch (e) { /* not up yet */ }
      if (!up) await sleep(200);
    }
    assert.ok(up, `host server did not come up; log:\n${fs.readFileSync(serverLog, "utf8")}`);

    // Launch Chromium with CDP on an ephemeral port.
    const dbgPort = await freePort();
    chrome = spawn(CHROME, [
      "--headless=new", "--no-sandbox", "--disable-gpu",
      `--remote-debugging-port=${dbgPort}`,
      `--user-data-dir=${path.join(work, "chrome")}`,
      "about:blank",
    ], { stdio: ["ignore", "ignore", "pipe"] });
    let wsUrl = null;
    const stderrBuf = [];

    chrome.stderr.on("data", (d) => {
      stderrBuf.push(String(d));
      const m = String(d).match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) wsUrl = m[1];
    });
    for (let i = 0; i < 50 && !wsUrl; i++) await sleep(200);
    assert.ok(wsUrl, `chromium CDP endpoint never appeared:\n${stderrBuf.join("")}`);

    ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener("open", resolve, { once: true });
      ws.addEventListener("error", reject, { once: true });
    });
    const cdp = new Cdp(ws);
    const { targetId } = await cdp.send("Target.createTarget", { url: `${base}/` });
    const { sessionId } = await cdp.send("Target.attachToTarget",
                                         { targetId, flatten: true });

    await cdp.send("Page.enable", {}, sessionId);
    await cdp.send("Runtime.enable", {}, sessionId);
    const ev = (expr) => cdp.evaluate(expr, sessionId);
    const waitFor = async (expr, label, timeoutMs = 15000) => {
      const deadline = Date.now() + timeoutMs;

      while (Date.now() < deadline) {
        if (await ev(expr)) return;
        await sleep(200);
      }
      throw new Error(`timeout waiting for ${label}`);
    };

    await waitFor("document.querySelectorAll('#images .item').length > 0",
                  "image list to populate");

    // Mutation guard: every id app.js dereferences must exist in the
    // real DOM (the VM fixtures synthesize missing elements).
    const missing = await ev(`[
      'opt-sha','opt-dry','opt-sanitize','pc-recovery-preset',
      'opt-guid','opt-reserve-mb','opt-removefat','opt-grub',
      'btn-grub-scan','grub-status','grub-entries','drive-diff-detail',
      'btn-quickflash','btn-flash','btn-restore','btn-reset',
      'btn-inspect','btn-img-check','btn-compare',
      'img-check-status','drive-check-status',
      'm-expiry','m-cancel','m-go','m-input','modal'
    ].filter((id) => !document.getElementById(id))`);

    assert.deepEqual(missing, [], `missing DOM ids: ${missing.join(", ")}`);

    // Download UI was removed by design: images come from the app folder.
    const downloadFormGone = await ev("document.getElementById('download-form') === null");

    assert.ok(downloadFormGone, "download form should be absent (folder-based images)");

    // Capture outgoing POST bodies to prove what the UI sent.
    await ev(`window.__posts = [];
              const _fetch = window.fetch.bind(window);
              window.fetch = (u, o) => { window.__posts.push([String(u), o && o.body]); return _fetch(u, o); };`);

    // Select image + drive via real clicks.
    await ev("document.querySelector('#images .item').click()");
    await ev("document.querySelector('#drives .item').click()");
    await waitFor("!document.getElementById('btn-quickflash').disabled",
                  "quick flash to enable");

    // Dry run + pasted SHA must survive Quick Flash as an inspection.
    await ev(`document.getElementById('opt-dry').checked = true;
              document.getElementById('opt-sha').value = 'a'.repeat(64);
              document.getElementById('btn-quickflash').click()`);
    await waitFor("!document.getElementById('modal').classList.contains('hidden')",
                  "quick flash confirmation");
    let state = await ev(`({
      go: document.getElementById('m-go').textContent,
      text: document.getElementById('m-text').textContent,
      expiry: document.getElementById('m-expiry').textContent,
    })`);

    assert.equal(state.go, "Inspect only");
    assert.match(state.text, /aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/);
    assert.match(state.expiry, /expires in \d+s/);
    await ev("document.getElementById('m-cancel').click()");

    // Clean Linux recovery selected: Quick Flash must carry the preset.
    const presetChecked = await ev(`(() => { document.getElementById('opt-dry').checked = false;
              const p = document.getElementById('pc-recovery-preset');
              p.checked = true; p.dispatchEvent(new Event('change', { bubbles: true }));
              const st = { checkedAfterChange: p.checked,
                           btnDisabled: document.getElementById('btn-quickflash').disabled,
                           img: selectedImage() && selectedImage().path,
                           drv: selectedDrive() && selectedDrive().path };
              document.getElementById('btn-quickflash').click();
              st.checkedAfterClick = p.checked;
              return st; })()`);

    assert.equal(presetChecked.checkedAfterChange, true, JSON.stringify(presetChecked));
    assert.equal(presetChecked.btnDisabled, false, JSON.stringify(presetChecked));
    await waitFor("!document.getElementById('modal').classList.contains('hidden')",
                  "preset quick flash confirmation");
    state = await ev(`({
      go: document.getElementById('m-go').textContent,
      text: document.getElementById('m-text').textContent,
    })`);

    assert.equal(state.go, "Flash USB");
    assert.match(state.text, /Clean Linux recovery preset/,
                 "posts: " + JSON.stringify(await ev("window.__posts")) +
                 " presetChecked=" + JSON.stringify(presetChecked));
    assert.match(state.text, /clean-recovery preset/);
    await ev("document.getElementById('m-cancel').click()");
    await ev(`{ const p = document.getElementById('pc-recovery-preset');
              p.checked = false; p.dispatchEvent(new Event('change', { bubbles: true })); }`);

    // Focus must survive a poll cycle on the image list.
    const key1 = await ev(`const r = document.querySelector('#images .item');
                           r.focus();
                           document.activeElement === r ? r._rowkey : null`);
    assert.ok(key1, "image row did not take focus");
    await sleep(1800);
    const key2 = await ev("document.activeElement && document.activeElement._rowkey");

    assert.equal(key2, key1, "focus lost across polling updates");

    console.log("browser UI (real Chromium + host API): passed");
  } catch (e) {
    failed = e;
  }
  await cleanup();
  if (failed) {
    console.error("browser UI FAILED:", failed.message);
    console.error(`sandbox kept for debugging: ${work}`);
    process.exit(1);
  }
  fs.rmSync(work, { recursive: true, force: true });
}

main().catch((e) => {
  console.error("browser UI FAILED:", e);
  process.exit(1);
});
