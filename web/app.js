/* PS5 Etcher - web UI */
"use strict";

var S = {
  status: null,
  image: null,
  drive: null,
  resetDevice: null,
  busy: false,
  lastState: "idle",
  timer: null,
  jobShown: false
};

var KEY = "";
try { KEY = localStorage.getItem("usbiso-key") || ""; } catch (e) {}

function $(id) { return document.getElementById(id); }

function esc(s) {
  return String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtBytes(n) {
  n = Number(n) || 0;
  var u = ["B", "KB", "MB", "GB", "TB"], i = 0;
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return (i ? n.toFixed(i >= 3 ? 1 : 2) : n) + " " + u[i];
}

function fmtDur(s) {
  s = Math.max(0, Math.floor(Number(s) || 0));
  var h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
  if (h) return h + "h " + m + "m";
  if (m) return m + "m " + (s % 60) + "s";
  return s + "s";
}

function api(path, body, retried) {
  /* The key travels only in this header -- never in the URL or body. */
  var headers = { "X-UsbIsoKey": KEY };
  var opt = { headers: headers };
  if (body) {
    opt.method = "POST";
    headers["Content-Type"] = "application/json";
    opt.body = JSON.stringify(body);
  }
  return fetch(path, opt)
    .then(function (r) {
      if (r.status === 401) {
        var host = window.location.hostname;
        if (!retried && (host === "127.0.0.1" || host === "localhost")) {
          return fetch("/api/local-key", { headers: { "X-UsbIso-Local": "1" } })
            .then(function (local) {
              if (!local.ok) throw new Error("Local browser key unavailable");
              return local.json();
            }).then(function (auth) {
              if (!auth.key) throw new Error("Local browser key unavailable");
              KEY = auth.key;
              $("keymodal").classList.add("hidden");
              return api(path, body, true);
            }).catch(function (err) {
              showKeyPrompt();
              throw err;
            });
        }
        showKeyPrompt();
        throw new Error("unauthorized");
      }
      return r.json().then(function (j) { return { status: r.status, json: j }; });
    });
}

function showKeyPrompt() {
  $("keymodal").classList.remove("hidden");
  $("k-input").focus();
}

function saveKey() {
  KEY = ($("k-input").value || "").trim();
  try { localStorage.setItem("usbiso-key", KEY); } catch (e) {}
  $("keymodal").classList.add("hidden");
  poll();
}

/* ---------------------------------------------------------------- */

function renderConn(up) {
  var el = $("conn");
  el.className = "conn" + (up ? " up" : "");
  $("conn-text").textContent = up ? "Connected" : "Reconnecting…";
}

function renderImages() {
  var st = S.status;
  var q = ($("img-search").value || "").toLowerCase();
  var list = $("images");
  list.innerHTML = "";

  var imgs = (st && st.images) ? st.images : [];
  var shown = 0;

  imgs.forEach(function (img) {
    if (q && img.name.toLowerCase().indexOf(q) < 0 &&
        img.path.toLowerCase().indexOf(q) < 0) return;
    shown++;

    var kind = img.kind === "pup" ? "PS5 PUP"
             : img.kind === "img" ? "IMG" : "ISO";
    var div = document.createElement("div");
    div.className = "item" +
      (S.image === img.path ? " sel" : "");
    div.innerHTML =
      '<div class="t"><span>' + esc(img.name) + '</span>' +
      '<span class="badge' + (img.kind === "pup" ? " pup" : "") + '">' +
      kind + "</span></div>" +
      '<div class="s">' + esc(img.path) + " · " + fmtBytes(img.size) + "</div>";
    div.onclick = function () {
      S.image = img.path;
      renderImages();
      updateActions();
    };
    list.appendChild(div);
  });

  $("images-empty").style.display = shown ? "none" : "";
}

function renderDrives() {
  var st = S.status;
  var list = $("drives");
  list.innerHTML = "";

  var drives = (st && st.drives) ? st.drives : [];
  var shown = 0;

  drives.forEach(function (d) {
    var label = "/dev/" + d.name;
    var mounts = (d.mounts || []).join(", ");
    var sub = [];
    if (d.size_known) sub.push(fmtBytes(d.size));
    else sub.push("size unknown");
    if (mounts) sub.push("mounted at " + esc(mounts));
    if (!d.accessible) sub.push("not accessible (" + esc(d.error) + ")");

    var div = document.createElement("div");
    var cls = "item";
    if (S.drive === d.path) cls += " sel";
    if (d["protected"] || !d.accessible) cls += " dis";
    div.className = cls;

    var badge = d["protected"]
      ? '<span class="badge bad">protected</span>'
      : (d.accessible ? '<span class="badge">USB disk</span>'
                      : '<span class="badge warn">blocked</span>');

    div.innerHTML =
      '<div class="t"><span>' + esc(label) + "</span>" + badge + "</div>" +
      '<div class="s">' + sub.join(" · ") +
      (d["protected"] && d.reason ? "<br>" + esc(d.reason) : "") +
      "</div>";

    if (!(d["protected"] || !d.accessible)) {
      div.onclick = function () {
        S.drive = d.path;
        renderDrives();
        updateActions();
      };
    }
    shown++;
    list.appendChild(div);
  });

  $("drives-empty").style.display = shown ? "none" : "";
}

function selectedImage() {
  if (!S.status || !S.image) return null;
  return (S.status.images || []).filter(function (i) {
    return i.path === S.image;
  })[0] || null;
}

function selectedDrive() {
  if (!S.status || !S.drive) return null;
  return (S.status.drives || []).filter(function (d) {
    return d.path === S.drive;
  })[0] || null;
}

function updateActions() {
  var img = selectedImage();
  var drv = selectedDrive();
  var btn = $("btn-flash");
  var sum = $("flash-summary");
  var unavailable = !drv || drv.protected || !drv.accessible;
  $("btn-reset").disabled = S.busy || unavailable;
  var preset = $("pc-recovery-preset");
  preset.disabled = !img || img.kind === "pup";
  if (preset.disabled) preset.checked = false;
  $("custom-flash-options").disabled = preset.checked;

  if (!img || !drv) {
    btn.disabled = true;
    sum.textContent = drv ? "Select an image to flash, or reset the selected USB." : "Select a drive";
    return;
  }

  var mode = preset.checked ? "clean Linux recovery USB" :
    (img.kind === "pup" ? "PS5 recovery stick" : "image flash");
  sum.innerHTML =
    "<b>" + esc(img.name) + "</b> (" + fmtBytes(img.size) + ") → <b>" +
    esc(drv.path) + "</b> · " + mode;

  btn.disabled = S.busy || unavailable;
}

/* ---------------------------------------------------------------- */

function renderJob(st) {
  var job = st.job || {};
  var busy = !!job.busy;
  var prog = $("progress");
  var result = $("result");

  if (busy) {
    S.jobShown = true;
    prog.classList.remove("hidden");
    result.classList.add("hidden");
    $("p-phase").textContent = job.phase || "Working";
    $("p-pct").textContent = (job.percent || 0).toFixed(1) + "%";
    $("p-fill").style.width = Math.min(100, job.percent || 0) + "%";
    $("p-msg").textContent = job.message || "";
    $("p-speed").textContent = job.speed
      ? fmtBytes(job.speed) + "/s" : "";
    $("p-eta").textContent = job.eta ? "ETA " + fmtDur(job.eta) : "";
    $("alert").classList.add("hidden");
    return;
  }

  if (S.jobShown) {
    S.jobShown = false;
    prog.classList.add("hidden");
    showResult(job, st);
  }
}

function showResult(job, st) {
  var result = $("result");
  var title = $("r-title");
  var msg = $("r-msg");
  var notes = $("r-notes");

  notes.innerHTML = "";
  $("r-analysis").textContent = "";

  var ok = job.state === "done";
  title.textContent = job.state === "cancelled"
    ? "Cancelled"
    : (ok ? "Done" : "Failed");
  title.style.color = ok ? "var(--ok)"
    : (job.state === "cancelled" ? "var(--warn)" : "var(--bad)");
  msg.textContent = job.error || job.message || "";

  if (job.sha256) {
    var li = document.createElement("li");
    var tail = "";
    if (job.sha_checked) {
      tail = " (matched the reference you provided)";
    } else if (job.sha256_ref) {
      tail = " — did NOT match the reference you provided";
    } else {
      tail = " — no reference hash was provided";
    }
    li.textContent = "source SHA-256: " + job.sha256 + tail;
    li.className = (job.sha_checked || !job.sha256_ref) ? "" : "badline";
    notes.appendChild(li);
  }

  (job.notes || []).forEach(function (n) {
    var li = document.createElement("li");
    li.textContent = n;
    notes.appendChild(li);
  });

  if (job.analysis) {
    try {
      $("r-analysis").textContent =
        JSON.stringify(job.analysis, null, 2);
      $("r-details").style.display = "";
    } catch (e) {
      $("r-details").style.display = "none";
    }
  } else {
    $("r-details").style.display = "none";
  }

  if (ok && !job.dry_run) {
    $("alert").classList.remove("hidden");
    $("alert").textContent = job.mode === "reset"
      ? "The USB has a fresh, empty GPT and a new disk GUID. You can now flash an image, or create a partition and format it for storage."
      : "You can now remove the drive. The console may ask to reformat it next time — that is normal after a raw write.";
  } else {
    $("alert").classList.add("hidden");
  }

  result.classList.remove("hidden");
}

/* ---------------------------------------------------------------- */

function openModal() {
  var img = selectedImage();
  var drv = selectedDrive();
  if (!img || !drv) return;
  S.resetDevice = null;

  var disk = drv.path.replace(/^.*\//, "");
  var preset = $("pc-recovery-preset").checked;
  var dry = !preset && $("opt-dry").checked;
  var details = preset
    ? "The whole USB will be overwritten, then the boot image will be written with its layout and IDs preserved. The image and remaining filler will be read back."
    : ($("opt-overwrite").checked ? "The whole USB will be overwritten before flashing. " :
       ($("opt-fill").checked ? "Unused space will be overwritten with filler data. " : ""));
  $("m-text").innerHTML =
    "<b>" + esc(img.name) + "</b> (" + fmtBytes(img.size) +
    ") → <b>" + esc(drv.path) + "</b>.<br>" +
    (dry ? "This dry run will analyze the image without writing to the USB."
         : details + " Everything currently on the drive will be destroyed.");
  showConfirm("ERASE " + disk, "Flash!");
}

function openResetModal() {
  var drv = selectedDrive();
  if (S.busy || !drv || !drv.accessible || drv.protected) return;
  S.resetDevice = drv.path;
  $("m-text").textContent = "Reset " + drv.path + " (" + fmtBytes(drv.size) +
    ")? All addressable sectors will be overwritten and checked. USB ISO Manager will " +
    "write a new disk GUID, protective MBR, and empty primary and backup GPT. " +
    "All files and partitions will be lost.";
  showConfirm("RESET " + drv.path.replace(/^.*\//, ""), "Reset USB");
}

function showConfirm(code, label) {
  $("m-code").textContent = code;
  $("m-input").value = "";
  $("m-go").textContent = label;
  $("m-go").disabled = true;
  $("modal").classList.remove("hidden");
  $("m-input").focus();
}

function closeModal() {
  S.resetDevice = null;
  $("modal").classList.add("hidden");
}

function startFlash() {
  if ($("m-input").value !== $("m-code").textContent) return;
  if (S.resetDevice) {
    var device = S.resetDevice;
    closeModal();
    submitDriveJob("/api/reset", { device: device, confirm: $("m-input").value });
    return;
  }
  var img = selectedImage();
  var drv = selectedDrive();
  if (!img || !drv) return;
  closeModal();

  var mode = img.kind === "pup" ? "pup" : "image";
  var preset = $("pc-recovery-preset").checked;
  var uuid = "keep";
  if ($("opt-uuid").checked) {
    uuid = "custom";
    var g = ($("opt-guid").value || "").trim();
    uuid = g ? "custom" : "random";
  }

  var body = {
    mode: mode,
    pc_recovery: preset,
    source: img.path,
    device: drv.path,
    confirm: $("m-input").value,
    verify: $("opt-verify").checked,
    dry: !preset && $("opt-dry").checked,
    fill: $("opt-fill").checked,
    reserve: $("opt-reserve").checked,
    overwrite: $("opt-overwrite").checked,
    uuid: uuid,
    guid: uuid === "custom" ? ($("opt-guid").value || "").trim() : "",
    sha256: ($("opt-sha").value || "").trim().toLowerCase().replace(/[\s-]/g, "")
  };

  submitDriveJob("/api/flash", body);
}

function submitDriveJob(route, body) {
  api(route, body).then(function (r) {
    if (r.status === 202) {
      S.busy = true;
      S.jobShown = true;
      updateActions();
      poll();
    } else {
      var a = $("alert");
      a.classList.remove("hidden");
      a.textContent = r.json && r.json.error
        ? r.json.error : "Failed to start";
    }
  }).catch(function () {
    var a = $("alert");
    a.classList.remove("hidden");
    a.textContent = "Could not start the drive operation.";
  });
}

/* ---------------------------------------------------------------- */

function renderDownload(job) {
  if (!job) return;
  $("download-start").disabled = job.busy;
  $("download-cancel").hidden = !job.busy;
  $("download-torrent-option").hidden = !job.torrents;
  $("download-url").placeholder = job.torrents
    ? "HTTPS image link, .torrent URL or magnet link"
    : "https://mirror.example/linux.iso";

  var text = "";
  if (job.state === "downloading") {
    text = "Downloading on the PS5: " + fmtBytes(job.bytes) +
      (job.total ? " / " + fmtBytes(job.total) : "");
  } else if (job.state === "checking") {
    text = "Computing SHA-256…";
  } else if (job.state === "done") {
    text = "Saved " + job.path + ". The image will appear in the list. " +
      (job.sha_checked ? "Matched the supplied SHA-256: " : "Computed SHA-256: ") + job.sha256;
  } else if (job.state === "cancelled") {
    text = "Download cancelled.";
  } else if (job.state === "error") {
    text = job.error;
  }
  $("download-status").textContent = text;
}

function applyDownloadSource() {
  var select = $("download-source");
  var source = select.options[select.selectedIndex];
  $("download-publisher").hidden = source.value === "custom";
  $("download-url").value = source.getAttribute("data-url") || "";
  $("download-name").value = source.getAttribute("data-name") || "";
  $("download-sha").value = "";
  $("download-torrent").checked = false;
  $("download-error").textContent = "";
  if (source.value !== "custom") {
    $("download-checksums").href = source.getAttribute("data-checksum");
    $("download-signature").href = source.getAttribute("data-signature");
    $("download-guide").href = source.getAttribute("data-guide");
  }
}

function downloadChecksum(input, name) {
  var text = input.trim();
  if (!text || /^[0-9a-f]{64}$/i.test(text)) return text.toLowerCase();

  var hash = "";
  var lines = text.split(/\r?\n/);
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].trim();
    var gnu = /^([0-9a-f]{64})[ \t]+[* ]?(.+)$/i.exec(line);
    var bsd = /^SHA256 \((.+)\) = ([0-9a-f]{64})$/i.exec(line);
    if (!gnu && !bsd) continue;
    var file = (gnu ? gnu[2] : bsd[1]).replace(/^\.\//, "");
    if (file !== name) continue;
    var candidate = (gnu ? gnu[1] : bsd[2]).toLowerCase();
    if (hash && hash !== candidate) {
      throw new Error("The checksum file gives conflicting hashes for " + name);
    }
    hash = candidate;
  }
  if (!hash) throw new Error("No SHA-256 matching " + name + " in the checksum file");
  return hash;
}

function startDownload(e) {
  e.preventDefault();
  var button = $("download-start");
  var name = $("download-name").value.trim();
  var checksum;
  $("download-error").textContent = "";
  try {
    checksum = downloadChecksum($("download-sha").value, name);
    if ($("download-source").value !== "custom" && !checksum) {
      throw new Error("Paste the publisher’s checksum before downloading Bluefin");
    }
  } catch (err) {
    $("download-error").textContent = err.message;
    return;
  }
  button.disabled = true;
  api("/api/download", {
    url: $("download-url").value.trim(),
    name: name,
    sha256: checksum,
    torrent: $("download-torrent").checked
  }).then(function (r) {
    if (r.status === 202) {
      poll();
    } else {
      button.disabled = false;
      $("download-error").textContent = r.json.error || "Could not start download";
    }
  }).catch(function () {
    button.disabled = false;
    $("download-error").textContent = "Could not start download";
  });
}

function renderUpdate(st) {
  var job = st.update;
  if (!job) return;
  var busy = job.busy || S.busy || (st.download && st.download.busy);
  $("update-current").textContent = "Running version: " + st.version;
  $("update-install").disabled = busy;
  $("update-restart").hidden = !job.can_restart;
  $("update-restart").disabled = busy;
  $("update-stop").hidden = job.state !== "done";
  $("update-stop").disabled = busy;

  var text = "";
  if (job.busy) {
    text = "Downloading and verifying " + job.version + "…";
  } else if (job.state === "error") {
    text = job.error;
  } else if (job.state === "done") {
    text = "Installed " + job.version + ". Select Restart via elfldr, or stop this instance and launch the new payload from your manager.";
  }
  $("update-status").textContent = text;
}

function installUpdate(event) {
  event.preventDefault();
  $("update-error").textContent = "";
  $("update-install").disabled = true;
  api("/api/update", {
    version: $("update-version").value.trim(),
    sha256: $("update-sha").value.trim()
  }).then(function (r) {
    if (r.status !== 202) {
      $("update-error").textContent = r.json.error || "Could not install update.";
    }
    poll();
  }).catch(function () {
    $("update-install").disabled = false;
    $("update-error").textContent = "Could not contact the payload.";
  });
}

function stopForUpdate(restart) {
  if (!restart && !window.confirm("Stop USB ISO Manager? Open the installed update using your payload manager to start it again.")) return;
  $("update-error").textContent = "";
  var button = $(restart ? "update-restart" : "update-stop");
  button.disabled = true;
  api(restart ? "/api/update/restart" : "/api/update/stop", {}).then(function (r) {
    if (r.status !== 202) {
      $("update-error").textContent = r.json.error || "Could not stop the payload.";
      button.disabled = false;
      return;
    }
    $("update-error").textContent = restart
      ? "Restart requested. The new payload should reopen this page."
      : "Stopped. Launch /data/homebrew/PS5ISOManager/eboot.elf from your manager.";
    if (restart) poll();
  }).catch(function () {
    $("update-error").textContent = "Could not contact the payload.";
    button.disabled = false;
  });
}

function poll() {
  api("/api/status").then(function (r) {
    S.status = r.json;
    S.busy = !!(r.json.job && r.json.job.busy);
    renderConn(true);
    renderImages();
    renderDrives();
    updateActions();
    renderJob(r.json);
    renderDownload(r.json.download);
    renderUpdate(r.json);

    clearTimeout(S.timer);
    var active = S.busy || (r.json.download && r.json.download.busy) ||
      (r.json.update && r.json.update.busy);
    S.timer = setTimeout(poll, active ? 600 : 1500);
  }).catch(function () {
    renderConn(false);
    clearTimeout(S.timer);
    S.timer = setTimeout(poll, 2000);
  });
}

function loadDiag() {
  api("/api/diag").then(function (r) {
    $("diag-out").textContent = JSON.stringify(r.json, null, 2);
  }).catch(function () {
    $("diag-out").textContent = "unreachable";
  });
}

/* ---------------------------------------------------------------- */

window.addEventListener("DOMContentLoaded", function () {
  $("update-form").addEventListener("submit", installUpdate);
  $("update-restart").addEventListener("click", function () { stopForUpdate(true); });
  $("update-stop").addEventListener("click", function () { stopForUpdate(false); });
  $("download-source").addEventListener("change", applyDownloadSource);
  $("pc-recovery-preset").addEventListener("change", updateActions);
  $("download-form").addEventListener("submit", startDownload);
  $("download-cancel").addEventListener("click", function () {
    api("/api/download/cancel", {}).then(poll).catch(function () {
      $("download-error").textContent = "Could not cancel download";
    });
  });
  $("img-search").addEventListener("input", renderImages);
  $("btn-rescan").addEventListener("click", function (e) {
    e.preventDefault();
    poll();
  });

  $("opt-uuid").addEventListener("change", function () {
    $("uuid-custom").classList.toggle("hidden", !this.checked);
  });

  $("btn-flash").addEventListener("click", openModal);
  $("btn-reset").addEventListener("click", openResetModal);
  $("m-cancel").addEventListener("click", closeModal);
  $("m-go").addEventListener("click", startFlash);
  $("m-input").addEventListener("input", function () {
    var code = $("m-code").textContent;
    $("m-go").disabled = this.value !== code;
  });
  $("m-input").addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !$("m-go").disabled) startFlash();
  });

  $("btn-cancel").addEventListener("click", function () {
    api("/api/cancel", {});
  });
  $("btn-diag").addEventListener("click", loadDiag);

  $("k-go").addEventListener("click", saveKey);
  $("k-input").addEventListener("input", function () {
    $("k-go").disabled = !this.value.trim();
  });
  $("k-input").addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !$("k-go").disabled) saveKey();
  });

  poll();
});
