(() => {
  const params = new URLSearchParams(window.location.search);
  const TOKEN = params.get("token") || "";

  const state = {
    boot: null,
    providers: [],
    activeProvider: "openrouter",
    selectedProviderEditor: "openrouter",
    modelsCache: {},
    caches: [],
    chatHistory: [],
    lastDupes: null,
  };

  const VIEW_META = {
    overview: ["Overview", "Live drive telemetry, safe reclaimable cache, and verified operations."],
    scanner: ["Storage Scanner", "Parallel breakdown of categories, folders, largest files, and empty directories."],
    duplicates: ["Duplicates", "Zero-trust 3-stage verification: exact size, BLAKE3 partial hash, and full SHA-256."],
    cleaner: ["Safe Cleaner", "Curated rebuildable caches with dry-run preview and protected path guards."],
    backups: ["Backups & Archives", "SHA-256 verified pack backups, archive inspection, and magic-byte recovery."],
    vault: ["Secrets & Vault", "GitHub pre-push secret scanning, AES-256-GCM encryption, and selective kits."],
    agent: ["AI Agent", "Agentic cleanup powered by real Rust tools across any configured provider."],
    providers: ["Providers & Keys", "Encrypted API keys, custom endpoints, and live model discovery."],
    doctor: ["Shell Doctor & MCP", "Windows startup/Explorer diagnostics, MCP stdio JSON, and CLI reference."],
  };

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function toast(msg, isError = false) {
    const el = $("#toast-bar");
    el.textContent = msg;
    el.classList.toggle("error", isError);
    el.hidden = false;
    clearTimeout(toast._t);
    toast._t = setTimeout(() => { el.hidden = true; }, 4200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      ...opts,
      headers: {
        "Content-Type": "application/json",
        "x-agarclean-token": TOKEN,
        ...(opts.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function confirmDialog(title, body) {
    return new Promise((resolve) => {
      const m = $("#confirm-modal");
      $("#confirm-title").textContent = title;
      $("#confirm-body").textContent = body;
      m.hidden = false;
      const done = (val) => {
        m.hidden = true;
        $("#confirm-ok").onclick = null;
        $("#confirm-cancel").onclick = null;
        window.removeEventListener("keydown", onKey);
        resolve(val);
      };
      const onKey = (e) => { if (e.key === "Escape") done(false); };
      $("#confirm-ok").onclick = () => done(true);
      $("#confirm-cancel").onclick = () => done(false);
      window.addEventListener("keydown", onKey);
    });
  }

  // Theme toggle (both modes verified)
  const savedTheme = localStorage.getItem("agarclean-theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("#theme-toggle").addEventListener("click", () => {
    const cur = document.documentElement.getAttribute("data-theme");
    const next = cur === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    localStorage.setItem("agarclean-theme", next);
  });

  // Navigation
  function switchView(name) {
    if (!VIEW_META[name]) return;
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === name));
    $$(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${name}`));
    $("#page-title").textContent = VIEW_META[name][0];
    $("#page-subtitle").textContent = VIEW_META[name][1];
    if (name === "cleaner" && state.caches.length === 0) loadCaches();
    if (name === "doctor") loadDoctor();
    if (name === "providers") loadProviders();
  }
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));

  // Bootstrap
  async function bootstrap() {
    try {
      const data = await api("/api/bootstrap");
      state.boot = data;
      state.providers = data.providers || [];
      state.activeProvider = data.active_provider || "openrouter";
      $("#version-label").textContent = `v${data.version}`;
      $("#config-home-label").textContent = data.home;
      $("#config-home-label").title = data.home;
      $("#keys-file-note").textContent = `${data.home}\\keys.enc.json`;
      renderOverview(data);
      updateActiveModelPill();
      renderMcpConfig(data.exe_path);
      populateAgentProviderSelect();
    } catch (e) {
      $("#drives-grid").innerHTML = `<div class="error-box">Could not load system state: ${esc(e.message)}</div>`;
    }
  }

  function updateActiveModelPill() {
    const p = state.providers.find((x) => x.id === state.activeProvider);
    $("#active-model-pill").textContent = p ? `${p.name} / ${p.selected_model || "no model"}` : "No provider";
  }

  function renderMcpConfig(exePath) {
    const cfg = {
      mcpServers: {
        agarclean: {
          command: exePath || "agarclean",
          args: ["mcp"],
        },
      },
    };
    $("#mcp-config-box").textContent = JSON.stringify(cfg, null, 2);
  }

  $("#copy-mcp-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("#mcp-config-box").textContent);
    toast("Copied MCP configuration JSON.");
  });

  function renderOverview(data) {
    const drives = data.drives || [];
    const totalFree = drives.reduce((s, d) => s + d.available_bytes, 0);
    const totalCap = drives.reduce((s, d) => s + d.total_bytes, 0);
    const fmt = (b) => b >= 1e12 ? `${(b / 1024 ** 4).toFixed(2)} TB` : `${(b / 1024 ** 3).toFixed(2)} GB`;

    $("#overview-summary").innerHTML = `
      <div class="metric-card"><div class="metric-label">Detected Drives</div><div class="metric-value">${drives.length}</div></div>
      <div class="metric-card"><div class="metric-label">Total Free Space</div><div class="metric-value accent">${fmt(totalFree)}</div></div>
      <div class="metric-card"><div class="metric-label">Total Capacity</div><div class="metric-value">${fmt(totalCap)}</div></div>
      <div class="metric-card"><div class="metric-label">Reclaimable Safe Cache</div><div class="metric-value">${esc(data.reclaimable_cache_human)}</div></div>
    `;

    if (drives.length === 0) {
      $("#drives-grid").innerHTML = `<div class="empty-state">No fixed or removable drives were reported by the OS.</div>`;
    } else {
      $("#drives-grid").innerHTML = drives.map((d) => {
        const cls = d.used_percent >= 88 ? "danger" : d.used_percent >= 72 ? "warn" : "";
        return `
          <div class="drive-card">
            <div class="drive-top">
              <div><span class="drive-mount">${esc(d.mount_point)}</span> <span class="muted small">${esc(d.name || "Local Disk")}</span></div>
              <span class="drive-fs">${esc(d.file_system)}</span>
            </div>
            <div class="bar-track"><div class="bar-fill ${cls}" style="width:${Math.min(100, d.used_percent)}%"></div></div>
            <div class="drive-meta"><span>${esc(d.available_human)} free</span><span>${esc(d.used_human)} / ${esc(d.total_human)} (${d.used_percent}%)</span></div>
            <div class="btn-group">
              <button class="btn btn-secondary btn-sm" type="button" data-quick-scan="${esc(d.mount_point)}">Scan Drive</button>
              <button class="btn btn-ghost btn-sm" type="button" data-quick-dupes="${esc(d.mount_point)}">Check Dupes</button>
            </div>
          </div>
        `;
      }).join("");

      $$("[data-quick-scan]").forEach((b) => b.addEventListener("click", () => {
        $("#scan-path").value = b.dataset.quickScan;
        switchView("scanner");
        $("#scan-form").requestSubmit();
      }));
      $$("[data-quick-dupes]").forEach((b) => b.addEventListener("click", () => {
        $("#dupes-paths").value = b.dataset.quickDupes;
        switchView("duplicates");
      }));
    }

    const audits = data.audit_recent || [];
    if (audits.length === 0) {
      $("#overview-audit").innerHTML = `<div class="empty-state">No audit events recorded yet. Every backup, cleanup, or recycle action will be logged here with timestamp and SHA-256.</div>`;
    } else {
      $("#overview-audit").innerHTML = `
        <table>
          <thead><tr><th>Time</th><th>Action</th><th>Status</th><th>Target</th><th class="num">Bytes</th></tr></thead>
          <tbody>
            ${audits.map((e) => `
              <tr>
                <td class="mono">${esc(String(e.timestamp).slice(0, 19).replace("T", " "))}</td>
                <td><span class="tag tag-muted">${esc(e.action)}</span></td>
                <td><span class="tag ${e.status === "ok" ? "tag-ok" : "tag-danger"}">${esc(e.status)}</span></td>
                <td class="mono">${esc(e.target)}</td>
                <td class="num">${e.bytes_affected}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      `;
    }
  }

  $("#refresh-all-btn").addEventListener("click", () => { bootstrap(); toast("Refreshed live drives and audit trail."); });

  // SCANNER
  $("#scan-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const path = $("#scan-path").value.trim();
    const depthRaw = $("#scan-depth").value.trim();
    const max_depth = depthRaw ? parseInt(depthRaw, 10) : null;
    $("#scan-results").innerHTML = `<div class="empty-state">Scanning ${esc(path)} in parallel...</div>`;
    $("#scan-submit").disabled = true;
    try {
      const rep = await api("/api/scan", { method: "POST", body: JSON.stringify({ path, max_depth, top: 25 }) });
      const maxCat = Math.max(1, ...rep.categories.map((c) => c.bytes));
      $("#scan-results").innerHTML = `
        <div class="summary-strip">
          <div class="metric-card"><div class="metric-label">Total Size</div><div class="metric-value accent">${esc(rep.total_human)}</div></div>
          <div class="metric-card"><div class="metric-label">Files Scanned</div><div class="metric-value">${rep.total_files.toLocaleString()}</div></div>
          <div class="metric-card"><div class="metric-label">Empty Dirs</div><div class="metric-value">${rep.empty_dirs.length}</div></div>
          <div class="metric-card"><div class="metric-label">Scan Time</div><div class="metric-value">${rep.elapsed_ms} ms</div></div>
        </div>
        <div class="panel mt">
          <h2>Storage by Category</h2>
          <div class="cat-bars">
            ${rep.categories.map((c) => `
              <div class="cat-row">
                <strong>${esc(c.category)}</strong>
                <div class="bar-track"><div class="bar-fill" style="width:${Math.max(2, (c.bytes / maxCat) * 100)}%"></div></div>
                <span class="num mono">${esc(c.human)}</span>
              </div>
            `).join("")}
          </div>
        </div>
        <div class="split-two mt">
          <div class="panel">
            <h2>Top Folders</h2>
            <div class="table-wrap"><table><thead><tr><th>Folder</th><th class="num">Size</th></tr></thead><tbody>
              ${rep.top_folders.slice(0, 15).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td class="num">${esc(f.human)}</td></tr>`).join("")}
            </tbody></table></div>
          </div>
          <div class="panel">
            <h2>Largest Files</h2>
            <div class="table-wrap"><table><thead><tr><th>File</th><th>Type</th><th class="num">Size</th></tr></thead><tbody>
              ${rep.largest_files.slice(0, 15).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td><span class="tag tag-muted">${esc(f.category)}</span></td><td class="num">${esc(f.human)}</td></tr>`).join("")}
            </tbody></table></div>
          </div>
        </div>
        ${rep.empty_dirs.length ? `
        <div class="panel mt">
          <div class="toolbar-row"><strong>${rep.empty_dirs.length} Empty Directories Found</strong><button class="btn btn-danger btn-sm" id="recycle-empty-btn" type="button">Move Empty Dirs to Recycle Bin</button></div>
          <div class="code-box">${esc(rep.empty_dirs.slice(0, 40).join("\n"))}</div>
        </div>` : ""}
      `;
      const emptyBtn = $("#recycle-empty-btn");
      if (emptyBtn) {
        emptyBtn.addEventListener("click", async () => {
          const ok = await confirmDialog("Recycle Empty Folders", `Move ${rep.empty_dirs.length} empty directory(ies) to the Recycle Bin? Protected paths are skipped.`);
          if (!ok) return;
          const res = await api("/api/delete", { method: "POST", body: JSON.stringify({ targets: rep.empty_dirs, permanent: false, dry_run: false }) });
          toast(`Recycled ${res.deleted.length} empty directories (skipped ${res.skipped_protected.length}).`);
        });
      }
    } catch (err) {
      $("#scan-results").innerHTML = `<div class="error-box">Scan failed: ${esc(err.message)}</div>`;
    } finally {
      $("#scan-submit").disabled = false;
    }
  });

  // DUPLICATES
  $("#dupes-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const paths = $("#dupes-paths").value.split(",").map((s) => s.trim()).filter(Boolean);
    const min_mb = parseInt($("#dupes-min-mb").value || "1", 10);
    $("#dupes-results").innerHTML = `<div class="empty-state">Running 3-stage verification (size, BLAKE3, SHA-256)...</div>`;
    $("#dupes-submit").disabled = true;
    try {
      const rep = await api("/api/dupes", { method: "POST", body: JSON.stringify({ paths, min_mb, max_groups: 80 }) });
      state.lastDupes = rep;
      if (rep.groups.length === 0) {
        $("#dupes-results").innerHTML = `<div class="empty-state">Zero verified duplicates found across ${rep.scanned_files} files (${rep.elapsed_ms} ms).</div>`;
        return;
      }
      $("#dupes-results").innerHTML = `
        <div class="panel toolbar-row">
          <div>
            <strong>${rep.verified_groups} verified duplicate groups (${esc(rep.total_wasted_human)} reclaimable)</strong>
            <div class="muted small">${rep.scanned_files} files checked in ${rep.elapsed_ms} ms. Uncheck any file you want to keep.</div>
          </div>
          <div class="btn-group">
            <button class="btn btn-danger btn-sm" id="dupes-recycle-btn" type="button">Recycle Selected Duplicates</button>
          </div>
        </div>
        ${rep.groups.map((g, gi) => `
          <div class="dupe-group">
            <div class="dupe-head">
              <div><span class="tag tag-ok">SHA-256 ${esc(g.sha256.slice(0, 12))}</span> <strong>${esc(g.wasted_human)} wasted</strong> <span class="muted small">(${esc(g.size_human)} each)</span></div>
            </div>
            <div class="dupe-row"><span class="tag tag-ok">KEEP</span> <span>${esc(g.keep_path)}</span></div>
            ${g.duplicate_paths.map((dp) => `
              <label class="dupe-row"><input type="checkbox" class="dupe-chk" data-group="${gi}" value="${esc(dp)}" checked><span class="tag tag-warn">DUPE</span> <span>${esc(dp)}</span></label>
            `).join("")}
          </div>
        `).join("")}
      `;
      $("#dupes-recycle-btn").addEventListener("click", async () => {
        const targets = $$(".dupe-chk:checked").map((c) => c.value);
        if (!targets.length) return toast("No duplicates selected.", true);
        const ok = await confirmDialog("Move Duplicates to Recycle Bin", `Move ${targets.length} SHA-256 verified duplicate file(s) to Recycle Bin? Original keepers remain untouched.`);
        if (!ok) return;
        const res = await api("/api/delete", { method: "POST", body: JSON.stringify({ targets, permanent: false, dry_run: false }) });
        toast(`Recycled ${res.deleted.length} files, reclaimed ${res.reclaimed_human}.`);
        bootstrap();
      });
    } catch (err) {
      $("#dupes-results").innerHTML = `<div class="error-box">Duplicate scan failed: ${esc(err.message)}</div>`;
    } finally {
      $("#dupes-submit").disabled = false;
    }
  });

  // SAFE CLEANER
  async function loadCaches() {
    $("#cleaner-list").innerHTML = `<div class="empty-state">Measuring safe caches...</div>`;
    try {
      const list = await api("/api/caches");
      state.caches = list;
      const total = list.reduce((s, c) => s + c.bytes, 0);
      $("#cleaner-total-label").textContent = `${(total / 1024 ** 3).toFixed(2)} GB across ${list.filter((c) => c.exists && c.bytes > 0).length} active cache locations`;
      $("#cleaner-list").innerHTML = `
        <div class="table-wrap"><table>
          <thead><tr><th></th><th>Cache</th><th>Risk</th><th>Path</th><th class="num">Size</th></tr></thead>
          <tbody>
            ${list.filter((c) => c.exists).map((c) => `
              <tr>
                <td><input type="checkbox" class="cache-chk" value="${esc(c.id)}" ${c.risk === "low" && c.bytes > 0 ? "checked" : ""}></td>
                <td><strong>${esc(c.label)}</strong><div class="muted small">${esc(c.note)}</div></td>
                <td><span class="tag ${c.risk === "low" ? "tag-ok" : "tag-warn"}">${esc(c.risk)}</span></td>
                <td class="mono">${esc(c.path)}</td>
                <td class="num">${esc(c.human)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table></div>
      `;
    } catch (e) {
      $("#cleaner-list").innerHTML = `<div class="error-box">${esc(e.message)}</div>`;
    }
  }
  $("#cleaner-refresh").addEventListener("click", loadCaches);
  $("#cleaner-select-low").addEventListener("click", () => {
    $$(".cache-chk").forEach((ch) => {
      const item = state.caches.find((c) => c.id === ch.value);
      ch.checked = Boolean(item && item.risk === "low" && item.bytes > 0);
    });
  });
  $("#cleaner-dryrun").addEventListener("click", async () => {
    const ids = $$(".cache-chk:checked").map((c) => c.value);
    if (!ids.length) return toast("Select at least one cache target.", true);
    const res = await api("/api/caches/clean", { method: "POST", body: JSON.stringify({ target_ids: ids, dry_run: true }) });
    $("#cleaner-output").innerHTML = `<div class="panel mt"><strong>Dry-Run Preview: ${esc(res.reclaimed_human)} would be reclaimed</strong><div class="code-box">${esc(res.cleaned_targets.join("\n"))}</div></div>`;
  });
  $("#cleaner-apply").addEventListener("click", async () => {
    const ids = $$(".cache-chk:checked").map((c) => c.value);
    if (!ids.length) return toast("Select at least one cache target.", true);
    const ok = await confirmDialog("Clean Selected Safe Caches", `Delete contents of ${ids.length} selected cache directory(ies)? Locked or in-use files will be skipped safely.`);
    if (!ok) return;
    const res = await api("/api/caches/clean", { method: "POST", body: JSON.stringify({ target_ids: ids, dry_run: false }) });
    $("#cleaner-output").innerHTML = `<div class="panel mt"><strong>Cleaned: ${esc(res.reclaimed_human)} reclaimed</strong><div class="code-box">${esc(res.cleaned_targets.join("\n"))}${res.errors.length ? "\n\nSkipped/Locked:\n" + esc(res.errors.join("\n")) : ""}</div></div>`;
    toast(`Reclaimed ${res.reclaimed_human}.`);
    loadCaches();
    bootstrap();
  });

  // BACKUPS & ARCHIVES
  $("#backup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#backup-output").innerHTML = `<div class="empty-state">Processing backup task...</div>`;
    try {
      const rep = await api("/api/backup", {
        method: "POST",
        body: JSON.stringify({
          source: $("#bk-source").value.trim(),
          dest: $("#bk-dest").value.trim(),
          organize: $("#bk-organize").checked,
          dry_run: $("#bk-dry").checked,
          recycle_source: $("#bk-recycle").checked,
        }),
      });
      $("#backup-output").innerHTML = `<div class="note-banner"><strong>${rep.dry_run ? "Dry Run" : "Completed"}:</strong> ${rep.total_files} files (${esc(rep.total_human)}) | Verified: ${rep.verified_files} | Errors: ${rep.error_files}${rep.manifest_csv ? `<br><span class="mono">Manifest: ${esc(rep.manifest_csv)}</span>` : ""}</div>`;
      if (!rep.dry_run) bootstrap();
    } catch (err) {
      $("#backup-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $("#archive-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#archive-output").innerHTML = `<div class="empty-state">Inspecting archive...</div>`;
    try {
      const rep = await api("/api/archive/inspect", { method: "POST", body: JSON.stringify({ path: $("#arch-path").value.trim() }) });
      $("#archive-output").innerHTML = `<div class="note-banner"><strong>${rep.total_entries} entries (${esc(rep.total_uncompressed_human)})</strong> · Media: ${rep.media_entries} · Docs: ${rep.doc_entries}<br>${esc(rep.recommendation)}</div><div class="code-box">${esc(rep.entries.slice(0, 30).map((x) => x.name).join("\n"))}</div>`;
    } catch (err) {
      $("#archive-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $("#extless-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const list = await api("/api/archive/extensionless", { method: "POST", body: JSON.stringify({ path: $("#ext-path").value.trim() }) });
      $("#extless-output").innerHTML = list.length
        ? `<div class="code-box">${esc(list.map((i) => `[.${i.detected_ext}] ${i.size_human}  ${i.path}`).join("\n"))}</div>`
        : `<div class="empty-state">No extensionless media/PDF files detected.</div>`;
    } catch (err) {
      $("#extless-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  // SECRETS, VAULT, GITHUB KIT
  $("#secrets-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#secrets-output").innerHTML = `<div class="empty-state">Scanning for hardcoded keys and tokens...</div>`;
    try {
      const rep = await api("/api/secrets/scan", { method: "POST", body: JSON.stringify({ path: $("#sec-path").value.trim() }) });
      if (rep.findings.length === 0) {
        $("#secrets-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">CLEAR</span> Scanned ${rep.files_scanned} files, 0 secrets detected.</div>`;
      } else {
        $("#secrets-output").innerHTML = `
          <div class="error-box">${rep.findings_count} potential secret(s) detected across ${rep.files_scanned} files. Blocked for GitHub push.</div>
          <div class="table-wrap mt"><table><thead><tr><th>Severity</th><th>Rule</th><th>File:Line</th><th>Preview</th></tr></thead><tbody>
            ${rep.findings.map((f) => `<tr><td><span class="tag tag-danger">${esc(f.severity)}</span></td><td class="mono">${esc(f.rule)}</td><td class="mono">${esc(f.path)}:${f.line}</td><td class="mono">${esc(f.redacted_preview)}</td></tr>`).join("")}
          </tbody></table></div>
        `;
      }
    } catch (err) {
      $("#secrets-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $("#vault-pack-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/vault/pack", { method: "POST", body: JSON.stringify({ input: $("#vp-in").value.trim(), output: $("#vp-out").value.trim(), passphrase: $("#vp-pass").value }) });
      $("#vault-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">PACKED</span> Encrypted vault saved to <span class="mono">${esc(res.output)}</span></div>`;
    } catch (err) {
      $("#vault-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $("#vp-unpack-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/vault/unpack", { method: "POST", body: JSON.stringify({ input: $("#vp-in").value.trim(), output: $("#vp-out").value.trim(), passphrase: $("#vp-pass").value }) });
      $("#vault-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">RESTORED</span> Decrypted file written to <span class="mono">${esc(res.restored)}</span></div>`;
    } catch (err) {
      $("#vault-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  $("#ghkit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rep = await api("/api/github-kit", {
        method: "POST",
        body: JSON.stringify({ source: $("#gh-src").value.trim(), out: $("#gh-out").value.trim(), owner: $("#gh-owner").value.trim(), repo: $("#gh-repo").value.trim(), private: $("#gh-private").checked }),
      });
      $("#ghkit-output").innerHTML = `<div class="note-banner">Kit generated in <span class="mono">${esc(rep.output_dir)}</span>. Secret gate: ${rep.secret_gate_blocked ? `<span class="tag tag-danger">${rep.secret_findings} hits</span>` : `<span class="tag tag-ok">CLEAR</span>`}</div>`;
    } catch (err) {
      $("#ghkit-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    }
  });

  // PROVIDERS & KEYS
  async function loadProviders() {
    try {
      const data = await api("/api/providers");
      state.activeProvider = data.active_provider;
      state.providers = data.providers || [];
      state.modelsCache = (data.models_cache && data.models_cache.by_provider) || {};
      updateActiveModelPill();
      populateAgentProviderSelect();
      renderProviderList();
      renderProviderEditor(state.selectedProviderEditor);
    } catch (e) {
      toast(e.message, true);
    }
  }

  function renderProviderList() {
    $("#provider-list").innerHTML = state.providers.map((p) => `
      <button type="button" class="prov-btn ${p.id === state.selectedProviderEditor ? "active" : ""}" data-pid="${esc(p.id)}">
        <span>${esc(p.name)}</span>
        <span class="tag ${p.has_key || !p.requires_key ? "tag-ok" : "tag-muted"}">${p.id === state.activeProvider ? "Active" : p.has_key ? "Key set" : !p.requires_key ? "Local" : "No key"}</span>
      </button>
    `).join("");
    $$(".prov-btn").forEach((b) => b.addEventListener("click", () => {
      state.selectedProviderEditor = b.dataset.pid;
      renderProviderList();
      renderProviderEditor(b.dataset.pid);
    }));
  }

  function renderProviderEditor(pid) {
    const p = state.providers.find((x) => x.id === pid);
    if (!p) return;
    const cached = state.modelsCache[pid] || [];
    $("#provider-editor").innerHTML = `
      <div class="toolbar-row">
        <div>
          <h2>${esc(p.name)}</h2>
          <div class="muted small">Kind: <code>${esc(p.kind)}</code> · ${p.has_key ? "Encrypted key stored locally" : p.requires_key ? "No key saved yet" : "No API key required"}</div>
        </div>
        <div class="btn-group">
          <button class="btn btn-secondary btn-sm" id="pe-refresh-models" type="button">Refresh Models</button>
          <button class="btn btn-primary btn-sm" id="pe-set-active" type="button">${p.id === state.activeProvider ? "Active Provider" : "Set Active"}</button>
        </div>
      </div>

      <div class="stack-form">
        <div class="field">
          <label for="pe-key">API Key (encrypted with AES-256-GCM; leave empty to keep existing)</label>
          <div class="btn-group">
            <input id="pe-key" type="password" style="flex:1" placeholder="${p.has_key ? "Key saved. Paste a new key to replace." : "Paste API key..."}">
            <button class="btn btn-primary btn-sm" id="pe-save-key" type="button">Save Key</button>
            ${p.has_key ? `<button class="btn btn-danger btn-sm" id="pe-clear-key" type="button">Clear</button>` : ""}
          </div>
        </div>
        <div class="row-2">
          <div class="field"><label for="pe-base">Base URL</label><input id="pe-base" value="${esc(p.base_url)}"></div>
          <div class="field"><label for="pe-models-url">Models Endpoint URL</label><input id="pe-models-url" value="${esc(p.models_url)}"></div>
        </div>
        <div class="field">
          <label for="pe-selected-model">Selected Model ID</label>
          <div class="btn-group">
            <input id="pe-selected-model" style="flex:1" value="${esc(p.selected_model)}" placeholder="Choose from refreshed list or type ID">
            <button class="btn btn-secondary btn-sm" id="pe-save-cfg" type="button">Save Config</button>
          </div>
        </div>
      </div>

      <hr class="divider">
      <div class="field">
        <label for="pe-filter">Available Models (${cached.length} cached)</label>
        <input id="pe-filter" placeholder="Search model ID or name (e.g. claude, gemini, llama, free)...">
      </div>
      <div class="model-list" id="pe-model-list"></div>
    `;

    const drawModels = (q = "") => {
      const lq = q.toLowerCase();
      const filtered = (state.modelsCache[pid] || []).filter((m) => m.id.toLowerCase().includes(lq) || m.name.toLowerCase().includes(lq));
      $("#pe-model-list").innerHTML = filtered.length
        ? filtered.slice(0, 180).map((m) => `
          <button type="button" class="model-row ${m.id === p.selected_model ? "selected" : ""}" data-mid="${esc(m.id)}">
            <span><strong class="mono">${esc(m.id)}</strong><br><span class="muted small">${esc(m.name)}</span></span>
            <span class="muted small mono">${m.context_length ? `${Math.round(m.context_length / 1024)}k ctx` : ""}</span>
          </button>
        `).join("")
        : `<div class="empty-state">No cached models match. Click "Refresh Models" to fetch live models from ${esc(p.name)}.</div>`;
      $$(".model-row").forEach((r) => r.addEventListener("click", async () => {
        p.selected_model = r.dataset.mid;
        $("#pe-selected-model").value = p.selected_model;
        await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: state.activeProvider, providers: state.providers }) });
        updateActiveModelPill();
        populateAgentProviderSelect();
        toast(`Selected model: ${p.selected_model}`);
        drawModels($("#pe-filter").value);
      }));
    };
    drawModels();

    $("#pe-filter").addEventListener("input", (ev) => drawModels(ev.target.value));

    $("#pe-save-key").addEventListener("click", async () => {
      const key = $("#pe-key").value.trim();
      if (!key) return toast("Paste an API key first.", true);
      try {
        const res = await api("/api/providers/key", { method: "POST", body: JSON.stringify({ provider_id: pid, api_key: key }) });
        state.providers = res.providers;
        toast(`Encrypted API key saved for ${p.name}.`);
        renderProviderList();
        renderProviderEditor(pid);
      } catch (e) { toast(e.message, true); }
    });

    const clr = $("#pe-clear-key");
    if (clr) clr.addEventListener("click", async () => {
      const res = await api("/api/providers/key", { method: "POST", body: JSON.stringify({ provider_id: pid, api_key: "" }) });
      state.providers = res.providers;
      toast(`Cleared stored key for ${p.name}.`);
      renderProviderList();
      renderProviderEditor(pid);
    });

    $("#pe-save-cfg").addEventListener("click", async () => {
      p.base_url = $("#pe-base").value.trim();
      p.models_url = $("#pe-models-url").value.trim();
      p.selected_model = $("#pe-selected-model").value.trim();
      await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: state.activeProvider, providers: state.providers }) });
      updateActiveModelPill();
      populateAgentProviderSelect();
      toast(`Saved ${p.name} configuration.`);
    });

    $("#pe-set-active").addEventListener("click", async () => {
      state.activeProvider = pid;
      await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: pid, providers: state.providers }) });
      updateActiveModelPill();
      populateAgentProviderSelect();
      renderProviderList();
      renderProviderEditor(pid);
      toast(`${p.name} is now active.`);
    });

    $("#pe-refresh-models").addEventListener("click", async () => {
      const btn = $("#pe-refresh-models");
      btn.disabled = true;
      btn.textContent = "Refreshing...";
      try {
        const res = await api("/api/providers/refresh-models", { method: "POST", body: JSON.stringify({ provider_id: pid }) });
        state.modelsCache[pid] = res.models;
        toast(`Fetched ${res.count} live models from ${p.name}.`);
        renderProviderEditor(pid);
        populateAgentProviderSelect();
      } catch (e) {
        toast(e.message, true);
      } finally {
        btn.disabled = false;
        btn.textContent = "Refresh Models";
      }
    });
  }

  // AI AGENT
  function populateAgentProviderSelect() {
    const sel = $("#agent-provider");
    sel.innerHTML = state.providers.map((p) => `<option value="${esc(p.id)}" ${p.id === state.activeProvider ? "selected" : ""}>${esc(p.name)}</option>`).join("");
    syncAgentModelInput();
  }
  function syncAgentModelInput() {
    const pid = $("#agent-provider").value || state.activeProvider;
    const p = state.providers.find((x) => x.id === pid);
    if (p) $("#agent-model").value = p.selected_model || "";
    const models = state.modelsCache[pid] || [];
    $("#agent-model-list").innerHTML = models.slice(0, 200).map((m) => `<option value="${esc(m.id)}">`).join("");
  }
  $("#agent-provider").addEventListener("change", syncAgentModelInput);
  $("#agent-refresh-models").addEventListener("click", async () => {
    const pid = $("#agent-provider").value;
    try {
      const res = await api("/api/providers/refresh-models", { method: "POST", body: JSON.stringify({ provider_id: pid }) });
      state.modelsCache[pid] = res.models;
      syncAgentModelInput();
      toast(`Loaded ${res.count} models for ${pid}.`);
    } catch (e) { toast(e.message, true); }
  });

  $$(".chip").forEach((c) => c.addEventListener("click", () => {
    $("#chat-prompt").value = c.dataset.prompt;
    $("#chat-prompt").focus();
  }));

  function appendChatMsg(role, text, traces = []) {
    const box = $("#chat-messages");
    const empty = box.querySelector(".empty-state");
    if (empty) empty.remove();
    const div = document.createElement("div");
    div.className = `msg ${role}`;
    div.textContent = text;
    if (traces && traces.length) {
      traces.forEach((t) => {
        const tc = document.createElement("div");
        tc.className = "trace-card";
        tc.textContent = `tool ${t.tool} [${t.status}] -> ${t.summary}`;
        div.appendChild(tc);
      });
    }
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  }

  $("#chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const prompt = $("#chat-prompt").value.trim();
    if (!prompt) return;
    $("#chat-prompt").value = "";
    appendChatMsg("user", prompt);
    const sendBtn = $("#chat-send");
    sendBtn.disabled = true;
    sendBtn.textContent = "Thinking...";
    try {
      const res = await api("/api/agent/chat", {
        method: "POST",
        body: JSON.stringify({
          provider_id: $("#agent-provider").value,
          model: $("#agent-model").value.trim(),
          safety_mode: $("#agent-mode").value,
          prompt,
          history: state.chatHistory.slice(-10),
        }),
      });
      state.chatHistory.push({ role: "user", content: prompt }, { role: "assistant", content: res.reply });
      appendChatMsg("assistant", res.reply, res.tool_traces || []);
    } catch (err) {
      appendChatMsg("assistant", `Error: ${err.message}`);
    } finally {
      sendBtn.disabled = false;
      sendBtn.textContent = "Send";
    }
  });

  // SHELL DOCTOR
  async function loadDoctor() {
    $("#doctor-output").innerHTML = `<div class="empty-state">Running diagnostics...</div>`;
    try {
      const rep = await api("/api/shell-doctor");
      $("#doctor-output").innerHTML = `
        <div class="summary-strip">
          <div class="metric-card"><div class="metric-label">Startup Items</div><div class="metric-value">${rep.startups.length}</div></div>
          <div class="metric-card"><div class="metric-label">Disconnected Drives</div><div class="metric-value">${rep.disconnected_drives.length}</div></div>
          <div class="metric-card"><div class="metric-label">Zero-Byte IconCache</div><div class="metric-value ${rep.icon_cache_zero_bytes > 0 ? "" : "accent"}">${rep.icon_cache_zero_bytes}</div></div>
          <div class="metric-card"><div class="metric-label">Detected Issues</div><div class="metric-value">${rep.issues.length}</div></div>
        </div>
        ${rep.issues.length ? `
          <div class="panel mt">
            <h2>Shell &amp; Explorer Findings</h2>
            <div class="table-wrap"><table><thead><tr><th>Severity</th><th>Area</th><th>Summary</th><th>Fix Hint</th></tr></thead><tbody>
              ${rep.issues.map((i) => `<tr><td><span class="tag ${i.severity === "high" ? "tag-danger" : "tag-warn"}">${esc(i.severity)}</span></td><td>${esc(i.area)}</td><td>${esc(i.summary)}<div class="muted small mono">${esc(i.detail)}</div></td><td class="small">${esc(i.fix_hint)}</td></tr>`).join("")}
            </tbody></table></div>
          </div>` : `<div class="note-banner mt"><span class="tag tag-ok">HEALTHY</span> No Explorer icon cache or shell hijack issues detected.</div>`}
        ${rep.disconnected_drives.length ? `
          <div class="panel mt">
            <h2>Disconnected Mapped Drives</h2>
            <div class="table-wrap"><table><thead><tr><th>Mapping</th><th class="num">Action</th></tr></thead><tbody>
              ${rep.disconnected_drives.map((line) => {
                const m = line.match(/([A-Z]:)/);
                const drv = m ? m[1] : "";
                return `<tr><td class="mono">${esc(line)}</td><td class="num">${drv ? `<button class="btn btn-danger btn-sm disconnect-drv-btn" data-drive="${esc(drv)}" type="button">Disconnect ${esc(drv)}</button>` : ""}</td></tr>`;
              }).join("")}
            </tbody></table></div>
          </div>` : ""}
        <div class="panel mt">
          <h2>Startup Entries (${rep.startups.length})</h2>
          <div class="table-wrap"><table><thead><tr><th>Name</th><th>Source</th><th>Command</th></tr></thead><tbody>
            ${rep.startups.map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td><span class="tag tag-muted">${esc(s.source)}</span></td><td class="mono">${esc(s.command)}</td></tr>`).join("")}
          </tbody></table></div>
        </div>
        <div class="panel mt">
          <h2>Elevated Admin Repair Script Preview</h2>
          <pre class="code-box">${esc(rep.admin_script_preview)}</pre>
        </div>
      `;
      $$(".disconnect-drv-btn").forEach((b) => b.addEventListener("click", async () => {
        try {
          const res = await api("/api/shell-doctor/disconnect", { method: "POST", body: JSON.stringify({ drive: b.dataset.drive }) });
          toast(res.message);
          loadDoctor();
        } catch (err) { toast(err.message, true); }
      }));
    } catch (e) {
      $("#doctor-output").innerHTML = `<div class="error-box">${esc(e.message)}</div>`;
    }
  }
  $("#doctor-run").addEventListener("click", loadDoctor);

  bootstrap();
})();
