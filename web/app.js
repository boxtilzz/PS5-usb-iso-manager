/* PS5 Etcher - web UI */
"use strict";

var S = {
  status: null,
  image: null,
  drive: null,
  driveApproval: null,
  previewPending: false,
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

    var blocked = d["protected"] || !d.accessible;
    var labelText = d.diagnosis_label || (blocked ? "Blocked" : "USB disk");
    var badge = '<span class="badge' + (d["protected"] ? " bad" : (blocked ? " warn" : "")) +
      '">' + esc(labelText) + "</span>";
    var diagnosis = d.diagnosis_detail || d.reason;

    div.innerHTML =
      '<div class="t"><span>' + esc(label) + "</span>" + badge + "</div>" +
      '<div class="s">' + sub.join(" · ") +
      (diagnosis ? "<br>" + esc(diagnosis) : "") +
      (d.next_action ? "<br>" + esc(d.next_action) : "") +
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
  var readOnly = !!(S.status && S.status.view_only);
  var unavailable = readOnly || !drv || drv.protected || !drv.accessible;
  $("btn-reset").disabled = S.busy || S.previewPending || unavailable ||
    drv.recoverable === false;
  $("btn-restore").disabled = $("btn-reset").disabled;
  $("btn-inspect").disabled = S.busy || S.previewPending || unavailable;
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

  btn.disabled = S.busy || S.previewPending || unavailable;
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
  if (!ok && job.target_may_be_modified) {
    msg.textContent += " The USB may be partially written. Recovery did not complete.";
  }

  if (job.sha256) {
    var li = document.createElement("li");
    var tail = "";
    if (job.sha_checked) {
      tail = " (matched the supplied reference; publisher provenance was not independently checked)";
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

  if (ok && !job.dry_run && (job.mode === "image" || job.mode === "pup")) {
    var validation = document.createElement("li");
    validation.textContent = (job.verify ? "Write read-back passed." : "Write read-back was skipped.") +
      " Bootability was not tested.";
    notes.appendChild(validation);
  }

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
      : (job.mode === "restore"
        ? "Safely remove and reconnect the USB to check whether the PS5 recognizes the new FAT32 volume."
        : "You can now remove the drive. The console may ask to reformat it next time — that is normal after a raw write.");
  } else {
    $("alert").classList.add("hidden");
  }

  result.classList.remove("hidden");
}

/* ---------------------------------------------------------------- */

function openModal() {
  var img = selectedImage();
  var drv = selectedDrive();
  if (!img || !drv || S.busy || S.previewPending || drv.protected || !drv.accessible) return;
  var preset = $("pc-recovery-preset").checked;
  var guid = ($("opt-guid").value || "").trim();
  var uuid = $("opt-uuid").checked ? (guid ? "custom" : "random") : "keep";
  var body = {
    mode: img.kind === "pup" ? "pup" : "image",
    pc_recovery: preset,
    source: img.path,
    device: drv.path,
    verify: $("opt-verify").checked,
    dry: $("opt-dry").checked,
    fill: $("opt-fill").checked,
    reserve: $("opt-reserve").checked,
    overwrite: $("opt-overwrite").checked,
    uuid: uuid,
    guid: uuid === "custom" ? guid : "",
    sha256: ($("opt-sha").value || "").trim().toLowerCase().replace(/[\s-]/g, "")
  };
  var details = preset
    ? "The whole USB will be wiped. The image layout and IDs will be preserved and the result read back. "
    : (body.overwrite ? "The whole USB will be overwritten before flashing. " : "");
  previewDriveJob("/api/flash", body, function (preview) {
    $("m-title").textContent = body.dry ? "Inspect an image and USB" : "Confirm USB flash";
    $("m-text").textContent = img.name + " (" + fmtBytes(preview.source_size) + ") → " + preview.device + " (" +
      fmtBytes(preview.size) + ", " + preview.sector + "-byte sectors). " +
      (body.dry ? "Inspection only. The USB will not be written or unmounted."
                : details + " Everything currently on the drive will be lost.");
    showConfirm(preview.confirm, body.dry ? "Inspect only" : "Flash USB");
  });
}

function openResetModal() {
  openEraseModal(false);
}

function openEraseModal(restore) {
  var drv = selectedDrive();
  if (S.busy || S.previewPending || !drv || !drv.accessible || drv.protected ||
      drv.recoverable === false) return;
  previewDriveJob(restore ? "/api/restore" : "/api/reset", { device: drv.path }, function (preview) {
    $("m-title").textContent = restore ? "Confirm FAT32 restore" : "Confirm USB erase";
    $("m-text").textContent = "Erase " + preview.device + " (" + fmtBytes(preview.size) +
      ", " + preview.sector + "-byte sectors)? All addressable sectors will be overwritten and checked. " +
      (restore ? "One empty FAT32 volume will be created. " : "A new disk GUID and an empty GPT will be written. ") +
      "All files and partitions will be lost.";
    showConfirm(preview.confirm, restore ? "Restore FAT32" : "Erase USB");
  });
}

function inspectReset() {
  var drv = selectedDrive();
  if (S.busy || S.previewPending || !drv || !drv.accessible || drv.protected) return;
  submitDriveJob("/api/reset/inspect", { device: drv.path });
}

function previewDriveJob(route, body, render) {
  S.previewPending = true;
  S.driveApproval = null;
  updateActions();
  api(route + "/preview", body).then(function (r) {
    if (r.status !== 200 || !r.json.token) {
      throw new Error(r.json.error || "Could not inspect the selected drive.");
    }
    S.driveApproval = { route: route, token: r.json.token };
    render(r.json);
  }).catch(function (err) {
    var alert = $("alert");
    alert.classList.remove("hidden");
    alert.textContent = err.message;
  }).then(function () {
    S.previewPending = false;
    updateActions();
  });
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
  S.driveApproval = null;
  $("modal").classList.add("hidden");
}

function startFlash() {
  var approval = S.driveApproval;
  var confirm = $("m-input").value;
  if (!approval || confirm !== $("m-code").textContent) return;
  closeModal();
  submitDriveJob(approval.route, { token: approval.token, confirm: confirm });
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
  var custom = source.value === "custom";
  $("download-publisher").hidden = custom;
  $("download-verify-hint").hidden = custom;
  $("download-manual-option").hidden = custom;
  $("download-url").value = source.getAttribute("data-url") || "";
  $("download-name").value = source.getAttribute("data-name") || "";
  /* Deliberately cleared, never prefilled: this build cannot check the
   * publisher's signature, so a value fetched from an unsigned manifest must
   * not be trusted automatically. Switching sources also drops any pasted
   * digest and the manual-verification tick so neither carries over. */
  $("download-sha").value = "";
  $("download-manual").checked = false;
  $("download-torrent").checked = false;
  $("download-error").textContent = "";
  if (!custom) {
    $("download-checksums").href = source.getAttribute("data-checksum");
    $("download-signature").href = source.getAttribute("data-signature");
    $("download-guide").href = source.getAttribute("data-guide");
  }
  checkDownloadLink();
}

function downloadChecksum(input, name) {
  var text = input.trim();
  if (!text || /^[0-9a-f]{64}$/i.test(text)) return text.toLowerCase();

  var hash = "", rows = 0;
  var lines = text.split(/\r?\n/);
  for (var i = 0; i < lines.length; i++) {
    var line = lines[i].trim();
    var gnu = /^([0-9a-f]{64})[ \t]+[* ]?(.+)$/i.exec(line);
    var bsd = /^SHA256 \((.+)\) = ([0-9a-f]{64})$/i.exec(line);
    if (!gnu && !bsd) continue;
    rows++;
    var file = (gnu ? gnu[2] : bsd[1]).replace(/^\.\//, "");
    if (file !== name) continue;
    var candidate = (gnu ? gnu[1] : bsd[2]).toLowerCase();
    if (hash && hash !== candidate) {
      throw new Error("The checksum file gives conflicting hashes for " + name);
    }
    hash = candidate;
  }
  if (!rows) {
    throw new Error("No SHA-256 rows found in the pasted text. Paste the " +
      "publisher’s checksum file (or its single 64-character SHA-256), not " +
      "a signature, a link or an error page.");
  }
  if (!hash) {
    throw new Error("No SHA-256 row for " + name + " in the checksum file: " +
      "wrong release, architecture or artifact. Rows for other files are " +
      "ignored; the local \"Save as\" name does not select rows.");
  }
  return hash;
}

/* Checksum rows are matched against the publisher's upstream artifact name
 * (the option's data-name), never against the local "Save as" name: renaming
 * the destination must not reject the correct signed manifest row. Custom
 * sources have no upstream manifest, so they keep matching the saved name. */
function downloadArtifactName(sourceValue, upstreamName, saveAs) {
  return sourceValue === "custom" ? saveAs : (upstreamName || saveAs);
}

function downloadLinkFile(url) {
  var path = String(url || "").split(/[?#]/)[0];
  return path.substring(path.lastIndexOf("/") + 1);
}

/* Advisory only: a mirror URL whose filename differs from the upstream
 * artifact is still allowed (the SHA-256 decides), but a wrong release is
 * called out before the download starts. */
function checkDownloadLink() {
  var el = $("download-warn");
  var select = $("download-source");
  var source = select && select.options[select.selectedIndex];
  if (!el || !source || source.value === "custom") {
    if (el) el.textContent = "";
    return;
  }
  var artifact = source.getAttribute("data-name") || "";
  var url = $("download-url").value.trim();
  var file = downloadLinkFile(url);
  el.textContent = (url && artifact && file &&
                    file.toLowerCase() !== artifact.toLowerCase())
    ? "The download link’s filename (“" + file + "”) does not match the " +
      "upstream artifact (" + artifact + "). Wrong release? The saved file " +
      "must still match the pasted SHA-256 exactly or it is refused."
    : "";
}

function startDownload(e) {
  e.preventDefault();
  var button = $("download-start");
  var select = $("download-source");
  var sourceValue = select.value;
  var name = $("download-name").value.trim();
  var upstream = select.options[select.selectedIndex].getAttribute("data-name");
  var artifact = downloadArtifactName(sourceValue, upstream, name);
  var checksum;
  $("download-error").textContent = "";
  try {
    /* Parsed against the upstream artifact name, so a renamed destination
     * still matches the signed manifest row for the release. */
    checksum = downloadChecksum($("download-sha").value, artifact);
    if (sourceValue !== "custom") {
      if (!checksum) {
        throw new Error("Manual publisher verification required: paste the verified checksum for " + artifact);
      }
      if (!$("download-manual").checked) {
        throw new Error("Tick the box to confirm you verified this checksum against the publisher’s signature — this payload cannot check it for you");
      }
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
  var busy = st.view_only || job.busy || S.busy || (st.download && st.download.busy);
  $("update-current").textContent = "Running version: " + st.version;
  $("update-install").disabled = busy;
  $("update-restart").hidden = !job.can_restart;
  $("update-restart").disabled = busy;
  $("update-stop").hidden = !job.restart_ready;
  $("update-stop").disabled = busy;

  var text = "";
  if (job.busy) {
    text = "Downloading and verifying " + job.version + "…";
  } else if (job.state === "unverified") {
    text = "Install durability could not be confirmed. Restart is disabled. " + job.error;
    if (job.backup_retained) text += " The previous ELF is retained for recovery.";
  } else if (job.state === "error") {
    text = "This update did not change the installed payload. " + job.error;
    if (job.restart_ready) text += " The earlier verified install can still be launched.";
  } else if (job.state === "done") {
    text = job.restart_ready
      ? "Installed " + job.verified_version + " and verified it against the reference digest."
      : "Restart is disabled because the installed file no longer matches the verified install.";
    if (job.restart_ready && job.github_digest_match) {
      text += " The digest also matches the official GitHub release metadata.";
    }
    if (job.error) text += " " + job.error;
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
    if (r.json.view_only) {
      $("conn-text").textContent = "Connected · view only";
      $("download-form").hidden = true;
      $("update-form").hidden = true;
      $("btn-cancel").hidden = true;
    }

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
  $("download-url").addEventListener("input", checkDownloadLink);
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
  $("btn-restore").addEventListener("click", function () { openEraseModal(true); });
  $("btn-inspect").addEventListener("click", inspectReset);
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
