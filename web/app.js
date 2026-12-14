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
  jobShown: false,
  grub: null,
  grubDirty: false,
  delArm: null,
  pendingJobId: 0,
  renderedJobId: 0,
  jobBaselineSet: false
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

var imagesEmptyHTML = null;
var imgListSig = null;

/* Two-press delete for app-folder images: the first press arms the
 * button ("Press Delete again to erase file") for 5 seconds; the
 * second press erases the file.  USB-mount images show no button. */
function imgIdentity(img) {
  return (img.ino || 0) + ":" + (img.size || 0) + ":" + (img.mtime_sec || 0) +
    ":" + (img.mtime_nsec || 0);
}

function deleteImage(img, button) {
  var now = Date.now();

  if (S.delArm && S.delArm.path === img.path && now < S.delArm.until) {
    if (S.delArm.ident !== imgIdentity(img)) {
      /* The file at this path changed since the operator armed
       * the delete: never confirm against a file they did not
       * see. Disarm and make them review the refreshed list. */
      S.delArm = null;
      showAlert("This image changed since you armed Delete, so " +
                "nothing was deleted. Review the list and try again.");
      renderImages();
      return;
    }
    S.delArm = null;
    if (button) button.disabled = true;
    api("/api/image/delete", {
      path: img.path, ino: img.ino || 0, size: img.size || 0,
      mtime_sec: img.mtime_sec || 0, mtime_nsec: img.mtime_nsec || 0
    }).then(function (r) {
      if (r.json && r.json.error) {
        showAlert(r.json.error);
        poll();
        return;
      }
      if (S.image === img.path) S.image = null;
      poll();
    }, function () {
      showAlert("Could not delete the image file.");
      poll();
    });
    return;
  }
  S.delArm = { path: img.path, ident: imgIdentity(img),
               until: now + 5000 };
  if (button) {
    button.textContent = "Press Delete again to erase file";
    button.classList.add("armed");
  }
  setTimeout(function () {
    if (S.delArm && S.delArm.path === img.path) {
      S.delArm = null;
      renderImages();
    }
  }, 5000);
}

function renderImages() {
  var st = S.status;
  var q = ($("img-search").value || "").toLowerCase();
  var list = $("images");
  var imgs = (st && st.images) ? st.images : [];
  var shown = 0;
  var rows = [];
  var sig = q + "|" + (S.image || "") + "|" + imgs.map(function (i) {
    return i.path + ":" + i.size + ":" + (i.mtime_sec || 0) + ":" +
      (i.mtime_nsec || 0) + ":" + (i.ino || 0);
  }).join("|");
  var ae = document.activeElement;
  var focusKey = ae && ae._rowkey ? ae._rowkey : null;

  imgs.forEach(function (img) {
    if (q && img.name.toLowerCase().indexOf(q) < 0 &&
        img.path.toLowerCase().indexOf(q) < 0) return;
    shown++;
  });

  if (sig === imgListSig && list.children && list.children.length) {
    return; /* unchanged: keep nodes and controller focus as-is */
  }
  imgListSig = sig;
  list.innerHTML = "";

  imgs.forEach(function (img) {
    if (q && img.name.toLowerCase().indexOf(q) < 0 &&
        img.path.toLowerCase().indexOf(q) < 0) return;

    var kind = img.kind === "pup" ? "PS5 PUP"
             : img.kind === "img" ? "IMG" : "ISO";
    var div = document.createElement("div");

    div.className = "item" + (S.image === img.path ? " sel" : "");
    div.tabIndex = 0;
    div._rowkey = img.path;
    if (div.setAttribute) {
      div.setAttribute("role", "radio");
      div.setAttribute("aria-checked", S.image === img.path ? "true" : "false");
    }
    div.innerHTML =
      '<div class="t"><span>' + esc(img.name) + '</span>' +
      '<span class="badge' + (img.kind === "pup" ? " pup" : "") + '">' +
      kind + "</span></div>" +
      '<div class="s">' + esc(img.path) + " · " + fmtBytes(img.size) + "</div>";
    if (img.app) {
      var delBtn = document.createElement("button");

      delBtn.className = "btn danger small img-delete";
      if (S.delArm && S.delArm.path === img.path &&
          S.delArm.ident === imgIdentity(img)) {
        delBtn.textContent = "Press Delete again to erase file";
        delBtn.classList.add("armed");
      } else {
        delBtn.textContent = "Delete file";
      }
      delBtn.onclick = function (e) {
        e.stopPropagation();
        deleteImage(img, delBtn);
      };
      div.appendChild(delBtn);
    }
    var selectImage = function () {
      if (S.image !== img.path) {
        S.grub = null;
        S.grubDirty = false;
        renderGrubEditor();
      }
      S.image = img.path;
      renderImages();
      updateActions();
      if (S.status) renderImageCheck(S.status);
    };

    div.onclick = selectImage;
    div.onkeydown = function (e) {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        selectImage();
      } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        var idx = rows.indexOf(div);
        var nx = idx + (e.key === "ArrowDown" ? 1 : -1);

        while (nx >= 0 && nx < rows.length && rows[nx].tabIndex < 0) {
          nx += (e.key === "ArrowDown" ? 1 : -1);
        }
        if (nx >= 0 && nx < rows.length && rows[nx].focus) {
          e.preventDefault();
          rows[nx].focus();
        }
      }
    };
    rows.push(div);
    list.appendChild(div);
  });

  var empty = $("images-empty");

  if (imagesEmptyHTML === null) imagesEmptyHTML = empty.innerHTML || "";
  empty.style.display = shown ? "none" : "";
  empty.innerHTML = shown ? imagesEmptyHTML
    : (imgs.length
        ? 'No images match your filter. Clear the filter to see all images.'
        : imagesEmptyHTML);

  if (focusKey) {
    var target = null;

    for (var i = 0; i < rows.length; i++) {
      if (rows[i]._rowkey === focusKey) { target = rows[i]; break; }
    }
    if (!target && rows.length) target = rows[0];
    if (target && target.focus) target.focus();
  }
}

var drvListSig = null;

function renderDrives() {
  var st = S.status;
  var list = $("drives");
  var drives = (st && st.drives) ? st.drives : [];
  var scan = st && st.scan;
  var sig = (S.drive || "") + "|" + (scan && scan.ready ? "r" : "-") +
    (scan && scan.stalled ? "s" : "-") + "|" + drives.map(function (d) {
      return d.path + ":" + d.size + ":" + d.sector + ":" +
        (d.protected ? 1 : 0) + (d.accessible ? 1 : 0) + ":" +
        (d.diagnosis_label || "") + ":" + (d.mounts || []).join(",") + ":" +
        (d.leftover_regions || 0) + (d.leftover_unknown ? 1 : 0) + ":" +
        (d.leftover_desc || "");
    }).join("|");
  var ae = document.activeElement;
  var focusKey = ae && ae._rowkey ? ae._rowkey : null;
  var rows = [];
  var shown = 0;

  $("drive-scan").textContent = scan && scan.stalled
    ? "USB scan is taking too long. Reconnect the stick and wait for it to reappear."
    : (scan && !scan.ready ? "Checking USB drives…" : "");

  if (sig === drvListSig && list.children && list.children.length) {
    return;
  }
  drvListSig = sig;
  list.innerHTML = "";

  drives.forEach(function (d) {
    var label = "/dev/" + d.name;
    var mounts = (d.mounts || []).join(", ");
    var sub = [];

    if (d.size_known) sub.push(fmtBytes(d.size));
    else sub.push("size unknown");
    if (mounts) sub.push("mounted at " + esc(mounts));
    else if (d.mounts_known === true && d.accessible && !d.protected) {
      sub.push("USB detected; no filesystem is mounted");
    }
    if (!d.accessible) sub.push("not accessible (" + esc(d.error) + ")");

    var div = document.createElement("div");
    var cls = "item";

    if (S.drive === d.path) cls += " sel";
    if (d["protected"] || !d.accessible) cls += " dis";
    div.className = cls;
    div._rowkey = d.path;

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
      (d.leftover_regions > 0
        ? "<br>⚠ Leftover data outside partitions: " +
          esc(d.leftover_desc || "") +
          " — use Clean Recovery / Sanitize to clear it"
        : "") +
      (d.leftover_unknown
        ? "<br>⚠ Leftover-data check incomplete (a region could not " +
          "be read) — treat as unknown, not verified clean"
        : "") +
      "</div>";

    div.tabIndex = blocked ? -1 : 0;
    if (div.setAttribute) {
      div.setAttribute("role", "radio");
      div.setAttribute("aria-checked", S.drive === d.path ? "true" : "false");
      if (blocked) div.setAttribute("aria-disabled", "true");
    }
    if (!blocked) {
      var selectDrive = function () {
        S.drive = d.path;
        renderDrives();
        updateActions();
        if (S.status) renderDriveCheck(S.status);
      };

      div.onclick = selectDrive;
      div.onkeydown = function (e) {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          selectDrive();
        } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
          var idx = rows.indexOf(div);
          var nx = idx + (e.key === "ArrowDown" ? 1 : -1);

          while (nx >= 0 && nx < rows.length && rows[nx].tabIndex < 0) {
            nx += (e.key === "ArrowDown" ? 1 : -1);
          }
          if (nx >= 0 && nx < rows.length && rows[nx].focus) {
            e.preventDefault();
            rows[nx].focus();
          }
        }
      };
    }
    shown++;
    rows.push(div);
    list.appendChild(div);
  });

  $("drives-empty").style.display =
    shown || (scan && !scan.ready) ? "none" : "";

  if (focusKey) {
    var target = null;
    var firstEnabled = null;

    for (var i = 0; i < rows.length; i++) {
      if (!firstEnabled && rows[i].tabIndex >= 0) firstEnabled = rows[i];
      if (rows[i]._rowkey === focusKey) target = rows[i];
    }
    target = target || firstEnabled;
    if (target && target.focus) target.focus();
  }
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
  var scan = S.status && S.status.scan;
  var unavailable = readOnly || !drv || drv.protected || !drv.accessible ||
    !!(scan && (scan.stalled || !scan.ready));
  $("btn-reset").disabled = S.busy || S.previewPending || unavailable ||
    drv.recoverable === false;
  $("btn-restore").disabled = $("btn-reset").disabled;
  $("btn-inspect").disabled = S.busy || S.previewPending || unavailable;
  var preset = $("pc-recovery-preset");
  preset.disabled = readOnly || !img || img.kind === "pup";
  if (preset.disabled) preset.checked = false;
  $("opt-sanitize").disabled = readOnly || preset.checked;
  $("custom-flash-options").disabled = preset.checked || !img || readOnly;
  $("btn-img-check").disabled = !img || readOnly || S.busy || S.previewPending;
  if ($("btn-grub-scan")) {
    $("btn-grub-scan").disabled = !img || readOnly || S.busy;
  }

  if (!img || !drv) {
    btn.disabled = true;
    $("btn-quickflash").disabled = true;
    $("btn-compare").disabled = true;
    sum.textContent =
      "Selection: " + (img ? "✓ image " + img.name : "✗ no image selected") +
      " · " + (drv ? "✓ drive " + drv.path : "✗ no drive selected") +
      ". Tap an image and a USB drive above to select them." +
      (drv && !unavailable && drv.recoverable !== false &&
       drv.mounts_known === true && !(drv.mounts || []).length
        ? " USB detected but not mounted. For PS5 storage, Erase and format FAT32 erases this drive. If you need its files, stop and back them up on another computer."
        : "");
    return;
  }

  var mode = preset.checked ? "clean Linux recovery USB" :
    (img.kind === "pup" ? "PS5 recovery stick" : "image flash");
  sum.innerHTML =
    "<b>" + esc(img.name) + "</b> (" + fmtBytes(img.size) + ") → <b>" +
    esc(drv.path) + "</b> · " + mode +
    (drv.protected ? " · drive is protected and cannot be written" :
     (!drv.accessible ? " · drive is not accessible" :
      (scan && scan.stalled ? " · USB scan stalled — reconnect the drive" :
       (scan && !scan.ready ? " · USB scan not ready yet" : ""))));

  btn.disabled = S.busy || S.previewPending || unavailable;
  $("btn-quickflash").disabled = btn.disabled;
  $("btn-compare").disabled = btn.disabled;
}

/* ---------------------------------------------------------------- */

function renderJob(st) {
  var job = st.job || {};
  var busy = !!job.busy;
  var prog = $("progress");
  var result = $("result");
  var id = Number(job.id) || 0;

  if (busy) {
    S.jobShown = true;
    if (id) S.pendingJobId = id;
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

  if (!id) {
    /* Id-less status (older payload): keep the busy-frame behaviour. */
    if (S.jobShown) {
      S.jobShown = false;
      prog.classList.add("hidden");
      showResult(job, st);
    }
    return;
  }

  if (!S.jobBaselineSet) {
    S.jobBaselineSet = true;
    if (S.pendingJobId !== id) {
      /* A result that predates this page session: remember it so it
       * is never replayed, but do not present it as new. */
      S.renderedJobId = id;
      prog.classList.add("hidden");
      return;
    }
  }

  if (id !== S.renderedJobId && S.pendingJobId && id >= S.pendingJobId) {
    /* Our job's terminal result - including one that failed before
     * any busy frame was ever polled.  Render it exactly once. */
    S.renderedJobId = id;
    S.pendingJobId = 0;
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
    : (ok ? (job.salvaged ? "Partial recovery" : "Done") : "Failed");
  title.style.color = ok
    ? (job.salvaged ? "var(--warn)" : "var(--ok)")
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
    $("alert").textContent = job.salvaged
      ? "Partial recovery only: " + fmtBytes(job.salvaged_bytes) + " of " +
        fmtBytes(job.device_size) +
        " were erased and verified. The remainder was not erased or " +
        "verified — this stick may fail again and should not be trusted " +
        "for recovery media."
      : (job.mode === "reset"
      ? "The USB has an empty GPT and no filesystem, so it will not mount. If you want ordinary PS5 USB storage, use Erase and format FAT32 instead."
      : (job.mode === "restore"
        ? "FAT32 passed read-back. Safely remove and reconnect the USB, then tap Check USB again. A successful write does not confirm the PS5 mounted it."
        : "You can now remove the drive. The console may ask to reformat it next time — that is normal after a raw write."));
  } else {
    $("alert").classList.add("hidden");
  }

  result.classList.remove("hidden");
}

/* ---------------------------------------------------------------- */

function checksumText(p) {
  if (p && p.sha256) {
    return "Checksum " + p.sha256 + " (source: " + (p.sha_source || "manual") + ")";
  }
  return "Checksum: none supplied (no manual digest, sidecar, download " +
    "record or pin; computed hash shown after, not publisher-verified)";
}

/* Effective options exactly as the server preview bound them —
 * the confirmation dialog must describe these, not the checkbox
 * states (which the server may override, e.g. sanitize/preset). */
function effectiveOptionsText(p) {
  p = p || {};
  return "Effective options (server): verify " + (p.verify ? "on" : "off") +
    ", dry run " + (p.dry_run ? "on" : "off") +
    ", leftover " + (p.overwrite_all ? "random wipe" :
      (p.fill ? "random fill" : "untouched")) +
    ", hidden reserve " + (p.reserve ? "on" : "off") +
    ", IDs " + (p.uuid_mode === "custom" && p.guid ? ("custom " + p.guid) :
      (p.uuid_mode || "keep")) +
    (p.sanitize ? ", sanitize forced" : "") +
    (p.pc_recovery ? ", clean-recovery preset" : "") +
    (p.reserve_mb ? ", reserve " + p.reserve_mb + "MB" : "") +
    (p.remove_fat ? ", FAT partition removed" : "") +
    (p.grub_params ? ", boot params += " + p.grub_params : "") +
    (p.grub_default >= 0 ? ", boot default #" + p.grub_default : "") +
    (p.grub_timeout >= 0 ? ", boot timeout " + p.grub_timeout + "s" : "") +
    (p.grub_entry_params ? ", per-entry boot edits" : "") + ". " +
    checksumText(p) + ".";
}

/* One-tap flash with safe defaults: verify on, IDs unchanged, no
 * fill/reserve/wipe — but explicit Dry run / Sanitize / SHA-256
 * settings are carried, never silently dropped.  The typed
 * confirmation still applies; use "Flash with options" for
 * anything else. */
function openQuickFlash() {
  var img = selectedImage();
  var drv = selectedDrive();
  var body;

  if (!img || !drv || S.busy || S.previewPending || drv.protected || !drv.accessible) return;
  body = {
    mode: img.kind === "pup" ? "pup" : "image",
    pc_recovery: $("pc-recovery-preset").checked,
    sanitize: $("opt-sanitize").checked,
    source: img.path,
    device: drv.path,
    verify: true,
    dry: $("opt-dry").checked,
    fill: false,
    reserve: false,
    overwrite: false,
    uuid: "keep",
    guid: "",
    sha256: ($("opt-sha").value || "").trim().toLowerCase().replace(/[\s-]/g, "")
  };
  previewDriveJob("/api/flash", body, function (preview) {
    $("m-title").textContent = preview.dry_run
      ? "Inspect an image and USB" : "Confirm quick flash";
    $("m-text").textContent = img.name + " (" + fmtBytes(preview.source_size) + ") → " + preview.device +
      " (" + fmtBytes(preview.size) + ", " + preview.sector + "-byte sectors). " +
      (preview.dry_run
        ? "Inspection only. The USB will not be written or unmounted. " +
          effectiveOptionsText(preview)
        : ($("pc-recovery-preset").checked
            ? "Clean Linux recovery preset. "
            : "Quick flash. ") + effectiveOptionsText(preview) +
          " Everything currently on the drive will be lost.");
    showConfirm(preview.confirm, preview.dry_run ? "Inspect only" : "Flash USB",
                preview.expires_in);
  });
}

function openModal() {
  var img = selectedImage();
  var drv = selectedDrive();
  if (!img || !drv || S.busy || S.previewPending || drv.protected || !drv.accessible) return;
  var preset = $("pc-recovery-preset").checked;
  var guid = ($("opt-guid").value || "").trim();
  var guidModeEl = document.querySelector('input[name="guid-mode"]:checked');
  var uuid = guidModeEl ? guidModeEl.value : "keep";
  var body = {
    mode: img.kind === "pup" ? "pup" : "image",
    pc_recovery: preset,
    sanitize: $("opt-sanitize").checked,
    source: img.path,
    device: drv.path,
    verify: $("opt-verify").checked,
    dry: $("opt-dry").checked,
    fill: $("opt-fill").checked,
    reserve: $("opt-reserve").checked,
    reserve_mb: parseInt($("opt-reserve-mb").value || "0", 10) || 0,
    remove_fat: $("opt-removefat").checked,
    grub_params: ($("opt-grub").value || "").trim(),
    grub_default: grubEdits().deflt,
    grub_timeout: grubEdits().timeout,
    grub_entry_params: grubEdits().entryParams,
    overwrite: $("opt-overwrite").checked,
    uuid: uuid,
    guid: uuid === "custom" ? guid : "",
    sha256: ($("opt-sha").value || "").trim().toLowerCase().replace(/[\s-]/g, "")
  };
  previewDriveJob("/api/flash", body, function (preview) {
    var details = (preset
      ? "Clean Linux recovery preset: the whole USB will be wiped, layout and IDs preserved, result read back. "
      : "") + effectiveOptionsText(preview) +
      ((preview.overwrite_all || preview.fill) && !preview.dry_run
        ? " Leftover space will be random-filled after the image is written and verified. "
        : "");

    $("m-title").textContent = preview.dry_run ? "Inspect an image and USB" : "Confirm USB flash";
    $("m-text").textContent = img.name + " (" + fmtBytes(preview.source_size) + ") → " + preview.device + " (" +
      fmtBytes(preview.size) + ", " + preview.sector + "-byte sectors). " +
      (preview.dry_run ? "Inspection only. The USB will not be written or unmounted."
                       : details + " Everything currently on the drive will be lost.");
    showConfirm(preview.confirm, preview.dry_run ? "Inspect only" : "Flash USB",
                preview.expires_in);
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
    $("m-title").textContent = restore ? "Confirm erase and format FAT32" : "Confirm USB erase";
    $("m-text").textContent = "Erase " + preview.device + " (" + fmtBytes(preview.size) +
      ", " + preview.sector + "-byte sectors)? All addressable sectors will be overwritten and checked. " +
      (restore
        ? "One empty FAT32 volume will be created. If a bad sector is found beyond the FAT32 metadata, only the healthy prefix is formatted and reported as a partial recovery. "
        : "A new disk GUID and an empty GPT will be written; no mountable volume will remain until you format or flash it. ") +
      "All files and partitions will be lost.";
    showConfirm(preview.confirm, restore ? "Erase and format FAT32" : "Erase USB",
                preview.expires_in);
  });
}

function inspectReset() {
  var drv = selectedDrive();
  if (S.busy || S.previewPending || !drv || !drv.accessible || drv.protected) return;
  submitDriveJob("/api/reset/inspect", { device: drv.path });
}

function showAlert(message) {
  var alert = $("alert");

  alert.textContent = message;
  alert.classList.remove("hidden");
  if (alert.scrollIntoView) alert.scrollIntoView();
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
    showAlert(err.message);
  }).then(function () {
    S.previewPending = false;
    updateActions();
  });
}

var confirmTimer = null;
var confirmDeadline = 0;
var lastFocusEl = null;

function clearConfirmTimer() {
  if (confirmTimer !== null && typeof clearInterval === "function") {
    clearInterval(confirmTimer);
  }
  confirmTimer = null;
}

function tickConfirmExpiry() {
  var el = $("m-expiry");
  var left = Math.max(0, Math.ceil((confirmDeadline - Date.now()) / 1000));

  if (left <= 0) {
    closeModal();
    showAlert("Confirmation expired before it was submitted. Nothing " +
              "was written. Preview again when ready.");
    return;
  }
  el.textContent = "Confirmation expires in " + left + "s. Let it expire " +
    "and preview again — nothing is written until you confirm.";
}

function showConfirm(code, label, expiresIn) {
  var ae = document.activeElement;

  lastFocusEl = ae && ae !== document.body ? ae : null;
  $("m-code").textContent = code;
  $("m-input").value = "";
  $("m-go").textContent = label;
  $("m-go").disabled = true;
  $("m-expiry").textContent = "";
  $("modal").classList.remove("hidden");
  clearConfirmTimer();
  if (expiresIn && expiresIn > 0) {
    confirmDeadline = Date.now() + expiresIn * 1000;
    tickConfirmExpiry();
    if (typeof setInterval === "function") {
      confirmTimer = setInterval(tickConfirmExpiry, 250);
    }
  }
  /* Cancel first: a stray Enter/controller press must not confirm. */
  $("m-cancel").focus();
}

function closeModal() {
  clearConfirmTimer();
  S.driveApproval = null;
  $("modal").classList.add("hidden");
  if (lastFocusEl && lastFocusEl.focus && lastFocusEl !== $("m-cancel")) {
    try { lastFocusEl.focus(); } catch (e) {}
  }
  lastFocusEl = null;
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
      S.pendingJobId = (r.json && Number(r.json.job_id)) || 0;
      updateActions();
      poll();
    } else {
      showAlert(r.json && r.json.error ? r.json.error : "Failed to start");
    }
  }).catch(function () {
    showAlert("Could not start the drive operation.");
  });
}

/* ---------------------------------------------------------------- */

function renderDownload(job) {
  /* The download-manager UI was removed (app reads images from its
   * folder); the backend endpoints remain for the future manager.
   * Guard every reference so a missing form can never break poll. */
  if (!job || !$("download-start")) return;
  $("download-start").disabled = job.busy;
  $("download-cancel").hidden = !job.busy;
  $("download-torrent-option").hidden = !job.torrents;
  var recent = job.recent || [];
  var sig = recent.map(function (e) {
    return e.url + "|" + (e.name || "") + "|" + (e.sha256 || "");
  }).join("\n");

  if (sig !== lastRecentSig) {
    lastRecentSig = sig;
    renderDownloadHistory(recent);
  }
  if (!downloadPrefilled && recent.length && recent[0].url) {
    downloadPrefilled = true;
    if (!$("download-url").value) $("download-url").value = recent[0].url;
    if (!$("download-name").value) $("download-name").value = recent[0].name || "";
  }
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
      (job.preset ? "Matched the listed SHA-256: " :
       (job.sha_checked ? "Matched the supplied SHA-256: " : "Computed SHA-256: ")) + job.sha256;
  } else if (job.state === "cancelled") {
    text = "Download cancelled.";
  } else if (job.state === "error") {
    text = job.error;
  }
  $("download-status").textContent = text;
}

function applyDownloadSource() {
  if (!$("download-source")) return;
  var custom = $("download-source").value === "custom";
  $("download-custom").hidden = !custom;
  $("download-custom").disabled = !custom;
  $("download-publisher").hidden = custom;
  $("download-error").textContent = "";
  renderPresetInfo();
}

function renderPresetInfo() {
  if (!$("download-source") || !$("download-pin")) return;
  var presets = S.status && S.status.presets || [];
  var id = $("download-source").value;
  var found = presets.filter(function (p) { return p.id === id; })[0];
  $("download-pin").textContent = found ? found.artifact + " · " +
    fmtBytes(found.size) + "\nSHA-256: " + found.sha256 : "Waiting for the download list…";
  $("download-checksums").hidden = !found;
  $("download-signature").hidden = !found;
  if (found) {
    $("download-checksums").href = found.checksum_url;
    $("download-signature").href = found.signature_url;
  }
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

var DL_HISTORY_KEY = "usbiso-download-history";
var lastRecentSig = null;
var downloadPrefilled = false;
var mergedRecent = [];
var autoSha = "";

function downloadHistory() {
  try {
    var v = JSON.parse(localStorage.getItem(DL_HISTORY_KEY) || "[]");
    return Array.isArray(v) ? v : [];
  } catch (e) {
    return [];
  }
}

function renderDownloadHistory(serverList) {
  var list = $("download-history");
  var box = $("download-recent-list");
  var merged = [];
  var seen = {};

  (serverList || []).concat(downloadHistory()).forEach(function (e) {
    if (!e || !e.url || seen[e.url]) return;
    seen[e.url] = true;
    merged.push(e);
  });
  if (list) {
    list.innerHTML = "";
    merged.forEach(function (e) {
      var o = document.createElement("option");

      o.value = e.url;
      o.label = e.name || "";
      list.appendChild(o);
    });
  }
  if (box) {
    box.innerHTML = "";
    merged.forEach(function (e) {
      var b = document.createElement("button");

      b.type = "button";
      b.className = "btn small";
      b.textContent = (e.name || e.url) +
        (e.sha256 ? " · sha256:" + String(e.sha256).slice(0, 8) + "…" : "");
      b.onclick = function () {
        $("download-source").value = "custom";
        $("download-url").value = e.url || "";
        $("download-name").value = e.name || "";
        $("download-sha").value = e.sha256 || "";
        autoSha = e.sha256 || "";
        applyDownloadSource();
      };
      box.appendChild(b);
    });
  }
  mergedRecent = merged;
  return merged;
}

function rememberDownload(url, name) {
  var h;

  /* Signed/private URLs (query signatures or userinfo) are never
   * persisted in this browser profile by default. */
  if (!url || /[?@]/.test(url)) return;
  h = downloadHistory().filter(function (e) { return e && e.url !== url; });
  h.unshift({ url: url, name: name || "", sha256: "" });
  try {
    localStorage.setItem(DL_HISTORY_KEY, JSON.stringify(h.slice(0, 5)));
  } catch (e) {}
  renderDownloadHistory();
}

function restoreDownloads() {
  var h, urlEl, nameEl;

  renderDownloadHistory();
  h = downloadHistory();
  if (!h.length || !h[0].url) return;
  urlEl = $("download-url");
  if (urlEl && !urlEl.value) urlEl.value = h[0].url;
  nameEl = $("download-name");
  if (nameEl && !nameEl.value) nameEl.value = h[0].name || "";
}

function startDownload(e) {
  e.preventDefault();
  var button = $("download-start");
  var preset = $("download-source").value;
  var route = "/api/download/preset";
  var body = { preset: preset };
  $("download-error").textContent = "";
  if (preset === "custom") {
    var name = $("download-name").value.trim();
    try {
      body = {
        url: $("download-url").value.trim(),
        name: name,
        sha256: downloadChecksum($("download-sha").value, name),
        torrent: $("download-torrent").checked
      };
    } catch (err) {
      $("download-error").textContent = err.message;
      return;
    }
    route = "/api/download";
  }
  button.disabled = true;
  return api(route, body).then(function (r) {
    if (r.status === 202) {
      rememberDownload(body.url, body.name);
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
  if ($("stale-banner")) $("stale-banner").hidden = !st.stale;
  if ($("sys-restart")) $("sys-restart").disabled = busy;
  if ($("sys-uninstall")) $("sys-uninstall").disabled = busy;
  $("update-install").disabled = busy;
  $("update-restart").hidden = !job.can_restart;
  $("update-restart").disabled = busy;
  $("update-stop").hidden = !job.restart_ready;
  $("update-stop").disabled = busy;

  var text = "";
  if (job.busy) {
    text = job.version ? "Downloading and verifying " + job.version + "…" : "Checking for the latest release…";
  } else if (job.state === "up-to-date") {
    text = job.error || "You already have the latest release.";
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
  if (S.restartAfterUpdate && S.restartAfterUpdate === job.request_id &&
      !job.busy && job.state !== "idle") {
    S.restartAfterUpdate = false;
    if (job.state === "done" && job.can_restart && !st.view_only) {
      stopForUpdate(true);
    }
  }
}

function installUpdate(event) {
  event.preventDefault();
  $("update-error").textContent = "";
  $("update-install").disabled = true;
  return api("/api/update/latest", {}).then(function (r) {
    if (r.status !== 202) {
      $("update-error").textContent = r.json.error || "Could not install update.";
    } else {
      S.restartAfterUpdate = r.json.request_id;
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

/* Restart the installed payload (generic path: also works after
 * Payload Manager replaced the ELF under this running process). */
function sysRestart() {
  $("sys-error").textContent = "";
  $("sys-status").textContent = "Restarting payload…";
  api("/api/system/restart", {}).then(function (r) {
    if (r.json && r.json.error) {
      $("sys-error").textContent = r.json.error;
      $("sys-status").textContent = "";
      return;
    }
    $("sys-status").textContent = "Restart requested. The payload should reopen this page in a few seconds.";
  }).catch(function () {
    $("sys-status").textContent = "Restart requested. The payload should reopen this page in a few seconds.";
  });
}

/* Two-press uninstall: first press arms ("Press Uninstall again…")
 * for 5 seconds, second press POSTs with typed UNINSTALL confirm. */
var sysUninstallArmUntil = 0;
function sysUninstall() {
  var btn = $("sys-uninstall");
  var now = Date.now();
  if (sysUninstallArmUntil && now < sysUninstallArmUntil) {
    sysUninstallArmUntil = 0;
    btn.disabled = true;
    $("sys-status").textContent = "Uninstalling…";
    api("/api/system/uninstall", {
      confirm: "UNINSTALL",
      deleteData: !!($("sys-uninstall-data") && $("sys-uninstall-data").checked)
    }).then(function (r) {
      if (r.json && r.json.error) {
        $("sys-error").textContent = r.json.error;
        btn.disabled = false;
        btn.textContent = "Uninstall payload";
        btn.classList.remove("armed");
        return;
      }
      $("sys-status").textContent = "Uninstalled. This page will stop responding; reinstall anytime from Payload Manager.";
    }).catch(function () {
      $("sys-status").textContent = "Uninstalled. Reinstall anytime from Payload Manager.";
    });
    return;
  }
  sysUninstallArmUntil = now + 5000;
  btn.textContent = "Press Uninstall again to remove payload";
  btn.classList.add("armed");
  setTimeout(function () {
    if (Date.now() >= sysUninstallArmUntil) {
      sysUninstallArmUntil = 0;
      btn.textContent = "Uninstall payload";
      btn.classList.remove("armed");
    }
  }, 5000);
}

function renderPresetCheck(st) {
  var c = st.preset_check;
  var el, use, selected;

  if (!c || !$("preset-check-status")) return;
  el = $("preset-check-status");
  use = $("btn-preset-use");
  selected = $("download-source").value;
  if (c.preset && selected && c.preset !== selected) {
    el.className = "hint";
    use.hidden = true;
    el.textContent = c.busy
      ? "Fetching publisher checksum for " + c.preset + "…"
      : "";
    return;
  }
  if (c.busy) {
    el.className = "hint";
    el.textContent = "Fetching publisher checksum…";
    use.hidden = true;
  } else if (c.state === 2) {
    el.className = "hint";
    el.textContent = "Publisher checksum matches the pin in this build.";
    use.hidden = true;
  } else if (c.state === 3) {
    el.className = "hint error";
    el.textContent = "A different checksum was fetched from the publisher " +
      "manifest (not signature-verified): upstream SHA-256 " +
      c.upstream_sha256 + " differs from the pin " + c.pin_sha256 +
      ". The preset download will refuse until this payload is " +
      "updated — or use the fetched checksum explicitly (unauthenticated):";
    use.hidden = false;
  } else if (c.state === 4) {
    el.className = "hint error";
    el.textContent = c.error || "Checksum recheck failed.";
    use.hidden = true;
  }
}

function sameImageIdentity(c, img) {
  if (!c || !img || c.path !== img.path) return false;
  if (img.size !== undefined && c.total && Number(c.total) !== Number(img.size)) return false;
  if (c.ino && img.ino && Number(c.ino) !== Number(img.ino)) return false;
  if (c.mtime_sec && img.mtime_sec && Number(c.mtime_sec) !== Number(img.mtime_sec)) return false;
  if (c.mtime_nsec !== undefined && img.mtime_nsec !== undefined &&
      Number(c.mtime_nsec) !== Number(img.mtime_nsec)) return false;
  return true;
}

function renderImageCheck(st) {
  var c = st.image_check;
  var el;

  if (!c) return;
  el = $("img-check-status");
  if (!sameImageIdentity(c, selectedImage())) {
    el.className = "hint";
    el.textContent = c.busy ? "Checking SHA-256 of another image…" : "";
    return;
  }
  if (c.busy) {
    el.className = "hint";
    el.textContent = "Checking SHA-256… " + fmtBytes(c.done) +
      (c.total ? " / " + fmtBytes(c.total) : "");
  } else if (c.state === 2) {
    el.className = "hint";
    el.textContent = (c.expected
      ? "SHA-256 matches (" + (c.sha_source || "manual") + "): "
      : "Computed SHA-256 (no reference): ") + c.computed;
  } else if (c.state === 3) {
    el.className = "hint error";
    el.textContent = "SHA-256 mismatch (" + (c.sha_source || "manual") +
      "). Computed: " + c.computed + " Expected: " + c.expected;
  } else if (c.state === 4) {
    el.className = "hint error";
    el.textContent = c.error || "Image check failed.";
  }
}

function grubEdits() {
  var out = { deflt: -1, timeout: -1, entryParams: "" };

  if (!S.grub || !S.grubDirty) return out;
  var r = document.querySelector('input[name="grub-default"]:checked');

  if (r) out.deflt = parseInt(r.value, 10);
  var t = parseInt($("grub-timeout").value, 10);

  if (!isNaN(t)) out.timeout = t;
  var parts = [];

  document.querySelectorAll(".grub-entry-add").forEach(function (inp) {
    var v = (inp.value || "").trim();

    if (v) parts.push(inp.getAttribute("data-idx") + ":" + v);
  });
  out.entryParams = parts.join("|");
  return out;
}

function renderGrubEditor() {
  var box = $("grub-entries");
  var st = $("grub-status");
  var g = S.grub;

  if (!box || !st) return;
  box.innerHTML = "";
  if (!g) {
    st.textContent = "";
    return;
  }
  if (!g.found) {
    st.textContent = "No GRUB or systemd-boot config found on the ESP of this image.";
    return;
  }
  st.textContent = "Found " +
    (g.kind === "systemd-boot" ? "systemd-boot (Dakota-style)" : "GRUB") +
    " config at " + g.path + " — " + g.entries.length + " entr" +
    (g.entries.length === 1 ? "y" : "ies") + ".";
  if (typeof g.timeout === "number" && g.timeout >= 0) {
    $("grub-timeout").value = g.timeout;
  }
  g.entries.forEach(function (e, i) {
    var row = document.createElement("div");
    var lab = document.createElement("label");

    row.className = "opt";
    lab.innerHTML = '<input type="radio" name="grub-default" value="' + i + '"' +
      (i === g.default ? " checked" : "") + "> <span><b>" +
      esc(e.title || e.id || ("Entry " + (i + 1))) + '</b> <em class="hint">current: ' +
      esc(e.params || "(no params)") + "</em></span>";
    row.appendChild(lab);
    var inp = document.createElement("input");

    inp.type = "text";
    inp.className = "grub-entry-add";
    inp.setAttribute("data-idx", String(i));
    inp.placeholder = "add params for this entry, e.g. nomodeset";
    inp.spellcheck = false;
    inp.addEventListener("input", function () { S.grubDirty = true; });
    row.appendChild(inp);
    box.appendChild(row);
  });
  box.querySelectorAll('input[name="grub-default"]').forEach(function (r) {
    r.addEventListener("change", function () { S.grubDirty = true; });
  });
}

function renderDiffDetail(c) {
  var el = $("drive-diff-detail");
  var rows, more, i, d;

  if (!el) return;
  if (!c || c.state !== 3 || !c.diffs || !c.diffs.length) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  rows = [];
  for (i = 0; i < c.diffs.length && i < 64; i++) {
    d = c.diffs[i];
    rows.push("sector LBA " + d.lba + " (offset " + d.offset + "): " +
      d.diff_bytes + "/" + d.nbytes + " bytes differ, first at +" +
      d.first + "\n  image: " + d.img.slice(0, d.preview_len * 2) +
      "\n  drive: " + d.drv.slice(0, d.preview_len * 2));
  }
  more = "";
  if (c.diff_sectors > c.diffs.length) {
    more = "\n… and " + (c.diff_sectors - c.diffs.length) +
      " more differing sector(s) (first " + c.diffs.length +
      " recorded)";
  }
  el.textContent = "Differing sectors (image vs drive, hex preview " +
    "from first differing byte):\n" + rows.join("\n") + more;
  el.hidden = false;
}

function renderDriveCheck(st) {
  var c = st.drive_check;
  var el, img, drv, mine;

  if (!c) return;
  el = $("drive-check-status");
  img = selectedImage();
  drv = selectedDrive();
  mine = img && drv && c.source === img.path && c.device === drv.path &&
    sameImageIdentity({
      path: c.source, total: c.total, ino: c.src_ino,
      mtime_sec: c.src_mtime_sec, mtime_nsec: c.src_mtime_nsec,
    }, img) &&
    (!drv.size || !c.dev_size || Number(c.dev_size) === Number(drv.size)) &&
    (!drv.sector || !c.sector || Number(c.sector) === Number(drv.sector)) &&
    (!drv.dev || !c.drv_dev || Number(c.drv_dev) === Number(drv.dev)) &&
    (!drv.ino || !c.drv_ino || Number(c.drv_ino) === Number(drv.ino));
  if (!mine) {
    el.className = "hint";
    el.textContent = c.busy ? "Comparing another drive/image…" : "";
    renderDiffDetail(null);
    return;
  }
  if (c.busy) {
    el.className = "hint";
    el.textContent = "Comparing image bytes on drive… " + fmtBytes(c.compared) +
      (c.total ? " / " + fmtBytes(c.total) : "");
    renderDiffDetail(null);
  } else if (c.state === 2) {
    el.className = "hint";
    el.textContent = "Image bytes match the drive prefix exactly (" +
      fmtBytes(c.compared) +
      " compared; drive tail beyond the image was not checked).";
    renderDiffDetail(null);
  } else if (c.state === 3) {
    el.className = "hint error";
    el.textContent = "Drive differs from image: " + c.diff_sectors +
      " sector(s) differ, first at byte " + c.first_diff +
      ". If IDs were changed when flashing, those sectors differ legitimately.";
    renderDiffDetail(c);
  } else if (c.state === 4) {
    el.className = "hint error";
    el.textContent = c.error || "Comparison failed.";
    renderDiffDetail(null);
  }
}

function poll() {
  if (S.stopped) return;
  api("/api/status").then(function (r) {
    if (S.stopped) return;
    S.status = r.json;
    S.busy = !!(r.json.job && r.json.job.busy);
    renderConn(true);
    $("build-version").textContent = r.json.version
      ? "v" + r.json.version + (r.json.build_id ? " · " + r.json.build_id : "")
      : "";
    renderImages();
    renderDrives();
    updateActions();
    renderJob(r.json);
    renderDownload(r.json.download);
    renderPresetInfo();
    renderUpdate(r.json);
    renderImageCheck(r.json);
    renderDriveCheck(r.json);
    renderPresetCheck(r.json);
    $("btn-quit").hidden = !!r.json.view_only;
    $("btn-quit").disabled = S.busy ||
      !!(r.json.download && r.json.download.busy) ||
      !!(r.json.update && r.json.update.busy);
    $("btn-rescan").disabled = !!r.json.view_only;
    if (r.json.view_only) {
      $("conn-text").textContent = "Connected · view only";
      var downloadForm = $("download-form");

      if (downloadForm) downloadForm.hidden = true;
      $("update-form").hidden = true;
      $("btn-cancel").hidden = true;
    }

    clearTimeout(S.timer);
    var active = S.busy || (r.json.download && r.json.download.busy) ||
      (r.json.update && r.json.update.busy);
    S.timer = setTimeout(poll, active ? 600 : 1500);
  }).catch(function () {
    if (S.stopped) return;
    renderConn(false);
    clearTimeout(S.timer);
    S.timer = setTimeout(poll, 2000);
  });
}

function quitPayload() {
  var button = $("btn-quit");
  var alert = $("alert");
  button.disabled = true;
  api("/api/quit", {}).then(function (r) {
    alert.classList.remove("hidden");
    if (r.status !== 202) {
      alert.textContent = r.json.error || "Could not quit.";
      button.disabled = false;
      return;
    }
    S.stopped = true;
    clearTimeout(S.timer);
    renderConn(false);
    $("conn-text").textContent = "Stopped";
    alert.textContent = "USB ISO Manager has stopped. Reopen it from your homebrew launcher or sender.";
  }).catch(function () {
    button.disabled = false;
    alert.classList.remove("hidden");
    alert.textContent = "Could not contact the payload.";
  });
}

function loadDiag() {
  var button = $("btn-diag");
  var summary = $("diag-summary");
  var viewOnly = !!(S.status && S.status.view_only);
  button.disabled = true;
  summary.textContent = viewOnly
    ? "Reading the latest USB scan…"
    : "Requesting a fresh USB scan…";

  function renderDiag(r) {
    var scan = r.json.scan || {};
    var drives = r.json.disks || [];
    var stale = !!scan.stale || !!scan.busy;
    var prefix = stale
      ? "Last USB scan result (a newer scan has not finished - not current): "
      : "";
    if (scan.stalled) {
      summary.textContent =
        "USB scan is stalled. Showing the last available result, not a fresh one.";
    } else if (stale && !scan.ready) {
      summary.textContent = prefix + "USB scan is still running and no result exists yet.";
    } else if (!r.json.mounts_known) {
      summary.textContent = prefix +
        "The console’s mount table could not be verified. Writes are blocked." +
        (scan.mount_reason ? " " + scan.mount_reason : "");
    } else if (drives.length === 1) {
      summary.textContent = prefix + drives[0].path + ": " +
        drives[0].diagnosis_label + " · " +
        (drives[0].size_known ? fmtBytes(drives[0].size) : "size unknown") +
        " · " + r.json.mount_count + " mounts checked";
    } else {
      summary.textContent = prefix + (drives.length
        ? drives.length + " USB drives detected."
        : "No USB drive detected.");
    }
    if (r.json.build_id) {
      summary.textContent += " · build " + r.json.build_id;
    }
    $("diag-out").textContent = JSON.stringify(r.json, null, 2);
  }

  function waitFresh(startedAt, startGen) {
    return api("/api/diag").then(function (r) {
      var scan = r.json.scan || {};
      if (typeof scan.gen !== "number") return r; /* older payload */
      if (scan.gen > startGen && !scan.busy) return r;
      if (Date.now() - startedAt > 10000) return r; /* rendered as stale */
      return new Promise(function (resolve) {
        setTimeout(resolve, 500);
      }).then(function () { return waitFresh(startedAt, startGen); });
    });
  }

  var request;
  if (viewOnly) {
    /* The remote view listener is read-only: never trigger a rescan
     * from here; label whatever we get by its own stale flag. */
    request = api("/api/diag");
  } else {
    request = api("/api/diag").then(function (r) {
      var scan = r.json.scan || {};
      var startGen = (typeof scan.gen === "number") ? scan.gen : -1;
      return api("/api/rescan", {}).then(function () {
        return waitFresh(Date.now(), startGen);
      }, function () {
        return r;
      });
    });
  }
  return request.then(renderDiag).catch(function () {
    summary.textContent = "No response from the payload. Reconnect the drive and retry.";
  }).then(function () {
    button.disabled = false;
  });
}

/* ---------------------------------------------------------------- */

/* ------------------------------------------------------------------ */
/* Module registry: the UI modules (see docs/ui-server-architecture.md */
/* for the design language, server call map, and folder layout).      */
/* Keeping flat globals above as the internal API; this table is the  */
/* public map other code/tests should program against.                */
/* ------------------------------------------------------------------ */

var UI = {
  state: S,
  transport: {
    api: api, poll: poll, renderConn: renderConn, showAlert: showAlert,
  },
  catalog: {
    renderImages: renderImages, renderDrives: renderDrives,
    selectedImage: selectedImage, selectedDrive: selectedDrive,
  },
  actions: {
    updateActions: updateActions, openQuickFlash: openQuickFlash,
    openModal: openModal, openEraseModal: openEraseModal,
    openResetModal: openResetModal, inspectReset: inspectReset,
    previewDriveJob: previewDriveJob, showConfirm: showConfirm,
    closeModal: closeModal, startFlash: startFlash,
    submitDriveJob: submitDriveJob,
    checksumText: checksumText, effectiveOptionsText: effectiveOptionsText,
  },
  jobs: { renderJob: renderJob, showResult: showResult },
  verify: {
    renderImageCheck: renderImageCheck, renderDriveCheck: renderDriveCheck,
    sameImageIdentity: sameImageIdentity,
  },
  updates: {
    renderUpdate: renderUpdate, installUpdate: installUpdate,
    stopForUpdate: stopForUpdate,
  },
  tile: {
    /* No direct calls: registration runs server-side at startup
     * (platform_install_xmb_tile); outcomes land in the log/diag. */
  },
  downloads: {
    /* Backend retained for the future download manager; the UI
     * section was removed (images come from the app folder). */
    downloadChecksum: downloadChecksum, downloadHistory: downloadHistory,
    rememberDownload: rememberDownload, restoreDownloads: restoreDownloads,
    renderDownloadHistory: renderDownloadHistory,
    renderDownload: renderDownload, renderPresetInfo: renderPresetInfo,
    renderPresetCheck: renderPresetCheck, startDownload: startDownload,
  },
  diagnostics: { loadDiag: loadDiag },
  shell: { saveKey: saveKey, quitPayload: quitPayload },
};

window.addEventListener("DOMContentLoaded", function () {
  $("update-form").addEventListener("submit", installUpdate);
  $("update-restart").addEventListener("click", function () { stopForUpdate(true); });
  if ($("sys-restart")) $("sys-restart").addEventListener("click", sysRestart);
  if ($("sys-restart-stale")) $("sys-restart-stale").addEventListener("click", sysRestart);
  if ($("sys-uninstall")) $("sys-uninstall").addEventListener("click", sysUninstall);
  $("update-stop").addEventListener("click", function () { stopForUpdate(false); });
  if ($("download-source")) $("download-source").addEventListener("change", applyDownloadSource);
  if ($("download-url")) $("download-url").addEventListener("change", function () {
    var rec = null;

    for (var i = 0; i < mergedRecent.length; i++) {
      if (mergedRecent[i].url === this.value) { rec = mergedRecent[i]; break; }
    }
    if (rec) {
      $("download-name").value = rec.name || "";
      $("download-sha").value = rec.sha256 || "";
      autoSha = rec.sha256 || "";
    } else if (autoSha &&
               ($("download-sha").value || "").toLowerCase() === autoSha) {
      /* URL no longer matches the entry the digest was filled from:
       * never carry a previous link's digest into a new download. */
      $("download-sha").value = "";
      autoSha = "";
    }
  });
  $("pc-recovery-preset").addEventListener("change", updateActions);
  if ($("download-form")) $("download-form").addEventListener("submit", startDownload);
  if ($("download-cancel")) $("download-cancel").addEventListener("click", function () {
    api("/api/download/cancel", {}).then(poll).catch(function () {
      $("download-error").textContent = "Could not cancel download";
    });
  });
  $("img-search").addEventListener("input", renderImages);
  $("btn-rescan").addEventListener("click", function (e) {
    var button = this;

    e.preventDefault();
    button.disabled = true;
    api("/api/rescan", {}).then(function () { poll(); },
                                function () { poll(); })
      .then(function () { button.disabled = false; });
  });

  document.querySelectorAll('input[name="guid-mode"]').forEach(function (r) {
    r.addEventListener("change", function () {
      $("uuid-custom").classList.toggle("hidden", r.value !== "custom");
    });
  });

  if ($("btn-grub-scan")) {
    $("btn-grub-scan").addEventListener("click", function () {
      var img = selectedImage();

      if (!img) return;
      $("grub-status").textContent = "Loading boot config…";
      api("/api/grub/scan", { source: img.path }).then(function (r) {
        if (r.status !== 200) {
          $("grub-status").textContent =
            (r.json && r.json.error) || "scan failed";
          return;
        }
        S.grub = r.json;
        S.grubDirty = false;
        renderGrubEditor();
      }).catch(function () {
        $("grub-status").textContent = "scan request failed";
      });
    });
    $("grub-timeout").addEventListener("input", function () {
      S.grubDirty = true;
    });
  }

  $("btn-flash").addEventListener("click", openModal);
  $("btn-quickflash").addEventListener("click", openQuickFlash);
  if ($("btn-clear-recent")) $("btn-clear-recent").addEventListener("click", function () {
    api("/api/download/recent/clear", {}).then(function (r) {
      if (r.status !== 202 && r.status !== 200) {
        showAlert(r.json.error || "Could not clear recent links.");
      }
      try { localStorage.removeItem(DL_HISTORY_KEY); } catch (e) {}
      lastRecentSig = null;
      downloadPrefilled = false;
      renderDownloadHistory([]);
      poll();
    }).catch(function () { showAlert("Could not clear recent links."); });
  });
  $("modal").addEventListener("keydown", function (e) {
    var f, idx;

    if (e.key !== "Tab") return;
    f = [$("m-cancel"), $("m-input"), $("m-go")].filter(function (x) {
      return x && !x.disabled;
    });
    idx = f.indexOf(document.activeElement);
    if (idx < 0 || !f.length) return;
    e.preventDefault();
    f[(idx + (e.shiftKey ? -1 : 1) + f.length) % f.length].focus();
  });
  if ($("btn-preset-check")) $("btn-preset-check").addEventListener("click", function () {
    api("/api/preset/check", { preset: $("download-source").value })
      .then(function (r) {
        if (r.status !== 202) {
          showAlert(r.json.error || "Could not start the checksum recheck.");
        }
        poll();
      })
      .catch(function () { showAlert("Could not start the checksum recheck."); });
  });
  if ($("btn-preset-use")) $("btn-preset-use").addEventListener("click", function () {
    var c = S.status && S.status.preset_check;
    var presets = (S.status && S.status.presets) || [];
    var p = presets.filter(function (x) { return c && x.id === c.preset; })[0];

    if (!c || !c.upstream_sha256 || !p) return;
    $("download-source").value = "custom";
    $("download-url").value = p.url || "";
    $("download-name").value = p.artifact || "";
    $("download-sha").value = c.upstream_sha256;
    autoSha = c.upstream_sha256;
    applyDownloadSource();
    $("preset-check-status").textContent =
      "Filled into the custom download form with the upstream " +
      "checksum — review and press Download when ready.";
  });
  $("btn-reset").addEventListener("click", openResetModal);
  $("btn-restore").addEventListener("click", function () { openEraseModal(true); });
  $("btn-inspect").addEventListener("click", inspectReset);
  $("btn-img-check").addEventListener("click", function () {
    var img = selectedImage();
    var sha;

    if (!img) return;
    sha = ($("opt-sha").value || "").trim().toLowerCase().replace(/[\s-]/g, "");
    api("/api/image/check", { source: img.path, sha256: sha })
      .then(function (r) {
        if (r.status !== 202) {
          showAlert(r.json.error || "Could not start the image check.");
        }
        poll();
      })
      .catch(function () { showAlert("Could not start the image check."); });
  });
  $("btn-compare").addEventListener("click", function () {
    var img = selectedImage();
    var drv = selectedDrive();

    if (!img || !drv) return;
    api("/api/drive/compare", { source: img.path, device: drv.path })
      .then(function (r) {
        if (r.status !== 202) {
          showAlert(r.json.error || "Could not start the comparison.");
        }
        poll();
      })
      .catch(function () { showAlert("Could not start the comparison."); });
  });
  $("m-cancel").addEventListener("click", closeModal);
  $("modal").addEventListener("click", function (e) {
    if (e.target === this) closeModal();
  });
  $("m-go").addEventListener("click", startFlash);
  $("m-input").addEventListener("input", function () {
    var code = $("m-code").textContent;
    $("m-go").disabled = this.value !== code;
  });
  $("m-input").addEventListener("keydown", function (e) {
    if (e.key === "Escape") closeModal();
    if (e.key === "Enter" && !$("m-go").disabled) startFlash();
  });

  $("btn-cancel").addEventListener("click", function () {
    api("/api/cancel", {});
  });
  $("btn-diag").addEventListener("click", loadDiag);
  $("btn-quit").addEventListener("click", quitPayload);

  $("k-go").addEventListener("click", saveKey);
  $("k-input").addEventListener("input", function () {
    $("k-go").disabled = !this.value.trim();
  });
  $("k-input").addEventListener("keydown", function (e) {
    if (e.key === "Enter" && !$("k-go").disabled) saveKey();
  });

  applyDownloadSource();
  restoreDownloads();
  poll();
});
