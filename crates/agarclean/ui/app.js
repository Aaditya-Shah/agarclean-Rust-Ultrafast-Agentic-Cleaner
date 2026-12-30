(() => {
  const params = new URLSearchParams(window.location.search);
  const TOKEN = params.get("token") || "";

  const RING_PALETTE = [
    "#10b981", "#34d399", "#0ea5e9", "#f59e0b", "#6ee7b7",
    "#38bdf8", "#fbbf24", "#14b8a6", "#a78bfa", "#fb7185",
    "#2dd4bf", "#60a5fa", "#facc15", "#4ade80"
  ];

  const state = {
    boot: null,
    elevated: false,
    drives: [],
    providers: [],
    activeProvider: "openrouter",
    selectedProviderEditor: "openrouter",
    modelsCache: {},
    caches: [],
    chatHistory: [],
    dmRoot: null,
    dmStack: [],
    dmStyle: "sunburst",
  };

  const VIEW_META = {
    overview: ["Overview", "Live drive telemetry, safe reclaimable cache, and verified operations."],
    diskmap: ["Disk Map", "Interactive Ubuntu Baobab-style sunburst ring and treemap to spot space hogs instantly."],
    scanner: ["Storage Scanner", "Parallel breakdown of categories, folders, largest files, and empty directories."],
    duplicates: ["Duplicates", "Zero-trust 3-stage verification: exact size, BLAKE3 partial hash, and full SHA-256."],
    cleaner: ["Safe Cleaner", "Curated rebuildable caches with dry-run preview and protected path guards."],
    backups: ["Backups & Compress", "ZIP/7z compression, extraction, SHA-256 verified backups, and archive inspection."],
    vault: ["Secrets & Vault", "GitHub pre-push secret scanning, AES-256-GCM encryption, and selective kits."],
    agent: ["AI Agent", "Markdown chat studio powered by real Rust tools across any configured provider."],
    providers: ["Providers & Keys", "Encrypted API keys, custom endpoints, and live model discovery."],
    doctor: ["Commands & MCP", "System commands console, Windows Shell Doctor, MCP stdio JSON, and CLI reference."],
  };

  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  function fmtBytes(b) {
    if (!b || b <= 0) return "0 B";
    const u = ["B", "KB", "MB", "GB", "TB"];
    let v = b, i = 0;
    while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(2)} ${u[i]}`;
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
      headers: { "Content-Type": "application/json", "x-agarclean-token": TOKEN, ...(opts.headers || {}) },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function confirmDialog(title, body, risk = "", preview = "") {
    return new Promise((resolve) => {
      const m = $("#confirm-modal");
      $("#confirm-title").textContent = title;
      $("#confirm-body").textContent = body;
      const rtag = $("#confirm-risk-tag");
      if (risk) {
        rtag.hidden = false;
        rtag.textContent = `${risk.toUpperCase()} RISK`;
        rtag.className = `tag ${risk === "high" ? "tag-danger" : risk === "medium" ? "tag-warn" : "tag-ok"}`;
      } else {
        rtag.hidden = true;
      }
      const prev = $("#confirm-preview");
      if (preview) { prev.hidden = false; prev.textContent = preview; } else { prev.hidden = true; }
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

  // XSS-safe Markdown renderer (supports headings, bold, italic, inline code, code blocks, GFM tables, lists, hr, blockquotes)
  function renderMarkdown(raw) {
    const codeBlocks = [];
    let text = String(raw ?? "").replace(/\r\n/g, "\n");
    text = text.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, _lang, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push(`<pre><code>${esc(code.trimEnd())}</code></pre>`);
      return `\u0000CODEBLOCK_${idx}\u0000`;
    });

    const inlineFmt = (s) => {
      let out = esc(s);
      out = out.replace(/`([^`\n]+)`/g, "<code>$1</code>");
      out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      out = out.replace(/\*([^*\n]+)\*/g, "<em>$1</em>");
      return out;
    };

    const lines = text.split("\n");
    let html = "";
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trim = line.trim();

      if (!trim) { i++; continue; }

      if (trim.startsWith("\u0000CODEBLOCK_") && trim.endsWith("\u0000")) {
        const idx = parseInt(trim.slice(11, -1), 10);
        html += codeBlocks[idx] || "";
        i++; continue;
      }

      if (/^---+$|^\*\*\*+$/.test(trim)) {
        html += "<hr>";
        i++; continue;
      }

      const hMatch = trim.match(/^(#{1,4})\s+(.*)$/);
      if (hMatch) {
        const lvl = hMatch[1].length;
        html += `<h${lvl}>${inlineFmt(hMatch[2])}</h${lvl}>`;
        i++; continue;
      }

      if (trim.startsWith(">")) {
        html += `<blockquote>${inlineFmt(trim.replace(/^>\s?/, ""))}</blockquote>`;
        i++; continue;
      }

      // GFM Table
      if (trim.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:|-]+\|[\s:|-]+\|?\s*$/.test(lines[i + 1])) {
        const parseRow = (r) => r.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
        const headers = parseRow(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim().includes("|")) {
          rows.push(parseRow(lines[i]));
          i++;
        }
        html += `<div class="md-table-wrap"><table><thead><tr>${headers.map((h) => `<th>${inlineFmt(h)}</th>`).join("")}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${inlineFmt(c)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>`;
        continue;
      }

      // Unordered list
      if (/^[-*]\s+/.test(trim)) {
        html += "<ul>";
        while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
          html += `<li>${inlineFmt(lines[i].trim().replace(/^[-*]\s+/, ""))}</li>`;
          i++;
        }
        html += "</ul>";
        continue;
      }

      // Ordered list
      if (/^\d+\.\s+/.test(trim)) {
        html += "<ol>";
        while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
          html += `<li>${inlineFmt(lines[i].trim().replace(/^\d+\.\s+/, ""))}</li>`;
          i++;
        }
        html += "</ol>";
        continue;
      }

      html += `<p>${inlineFmt(trim)}</p>`;
      i++;
    }
    return html;
  }

  // Theme toggle
  const savedTheme = localStorage.getItem("agarclean-theme") || "dark";
  document.documentElement.setAttribute("data-theme", savedTheme);
  $("#theme-toggle").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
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
    if (name === "doctor") { loadCommandPresets(); loadDoctor(); }
    if (name === "providers") loadProviders();
  }
  $$(".nav-item").forEach((b) => b.addEventListener("click", () => switchView(b.dataset.view)));

  // Bootstrap
  async function bootstrap() {
    try {
      const data = await api("/api/bootstrap");
      state.boot = data;
      state.elevated = Boolean(data.elevated);
      state.drives = data.drives || [];
      state.providers = data.providers || [];
      state.activeProvider = data.active_provider || "openrouter";

      $("#version-label").textContent = `v${data.version}`;
      $("#config-home-label").textContent = data.home;
      $("#config-home-label").title = data.home;
      $("#keys-file-note").textContent = `${data.home}\\keys.enc.json`;

      const ap = $("#admin-status-pill");
      ap.textContent = state.elevated ? "Admin Elevated" : "Standard Mode";
      ap.className = `status-pill ${state.elevated ? "elevated" : "standard"}`;
      $("#request-admin-btn").hidden = state.elevated;
      const dot = $("#sidebar-priv-dot");
      if (dot) dot.classList.toggle("admin", state.elevated);
      const spt = $("#sidebar-priv-text");
      if (spt) spt.textContent = state.elevated ? "Admin elevated" : "Standard session";

      renderOverview(data);
      renderDriveChips();
      loadSmartFolders();
      updateActiveModelPill();
      renderMcpConfig(data.exe_path);
      populateAgentProviderSelect();
      const qTheme = params.get("theme");
      if (qTheme === "light" || qTheme === "dark") document.documentElement.setAttribute("data-theme", qTheme);
      const qView = params.get("view");
      if (qView && VIEW_META[qView]) switchView(qView);
      const qMap = params.get("map");
      if (qView === "diskmap" && qMap) {
        const qStyle = params.get("style");
        if (qStyle === "treemap" || qStyle === "sunburst") { state.dmStyle = qStyle; $("#dm-style").value = qStyle; }
        $("#dm-path").value = qMap;
        loadDiskMap(qMap);
      }
      if (params.get("demo") === "chat" && state.chatHistory.length === 0) {
        appendChatMsg("user", "Audit my drives and show what I can safely clean");
        appendChatMsg(
          "assistant",
          "## Storage Audit Summary\n\nAll **4 NTFS drives** scanned cleanly via `agarclean-core`. Here is the exact reclaimable breakdown:\n\n| Target | Size | Risk | Action |\n|---|---|---|---|\n| `E:\\PROJECTS\\build` | **745.04 MB** | Low | Rebuildable Rust artifacts |\n| Browser disk cache | **312.40 MB** | Low | Safe cache purge (logins untouched) |\n| User Temp folder | **188.15 MB** | Low | Skips locked files automatically |\n\n> **Safety note:** Protected OS folders and `MASTER_BACKUPS` are guarded by default.\n\n```powershell\nagarclean clean --apply\n```",
          [
            { tool: "list_drives", args: {}, status: "ok", summary: "4 NTFS drives returned (C:, D:, E:, F:)" },
            { tool: "list_safe_caches", args: {}, status: "ok", summary: "Checked rebuildable caches with exact byte totals" }
          ],
          "openrouter / claude-sonnet-4"
        );
      }
    } catch (e) {
      $("#drives-grid").innerHTML = `<div class="error-box">Could not load system state: ${esc(e.message)}</div>`;
    }
  }

  async function requestElevation() {
    const ok = await confirmDialog(
      "Request Administrator Access",
      "This launches a Windows UAC prompt to open an elevated AgarClean window for DISM, SFC, system cleanup, and pagefile/HKLM tasks.",
      "medium"
    );
    if (!ok) return;
    try {
      const res = await api("/api/admin/elevate", { method: "POST" });
      toast(res.message);
    } catch (e) {
      toast(e.message, true);
    }
  }
  $("#request-admin-btn").addEventListener("click", requestElevation);
  $("#cmd-elevate-btn").addEventListener("click", requestElevation);

  function updateActiveModelPill() {
    const p = state.providers.find((x) => x.id === state.activeProvider);
    $("#active-model-pill").textContent = p ? `${p.name} / ${p.selected_model || "no model"}` : "No provider";
  }

  function renderMcpConfig(exePath) {
    $("#mcp-config-box").textContent = JSON.stringify({
      mcpServers: { agarclean: { command: exePath || "agarclean", args: ["mcp"] } },
    }, null, 2);
  }
  $("#copy-mcp-btn").addEventListener("click", async () => {
    await navigator.clipboard.writeText($("#mcp-config-box").textContent);
    toast("Copied MCP configuration JSON.");
  });

  function renderDriveChips() {
    $("#dm-drive-chips").innerHTML = state.drives.map((d) =>
      `<button type="button" class="chip" data-dm-drive="${esc(d.mount_point)}">${esc(d.mount_point)} (${esc(d.used_human)} used)</button>`
    ).join("");
    $$("[data-dm-drive]").forEach((b) => b.addEventListener("click", () => {
      $("#dm-path").value = b.dataset.dmDrive;
      loadDiskMap(b.dataset.dmDrive);
    }));
  }

  function gaugeSvg(pct, color) {
    const r = 28, c = 2 * Math.PI * r;
    const clamped = Math.max(0, Math.min(100, pct));
    const offset = c * (1 - clamped / 100);
    return `<svg class="drive-gauge" viewBox="0 0 70 70" aria-hidden="true">
      <circle cx="35" cy="35" r="${r}" fill="none" stroke="var(--bg)" stroke-width="7"/>
      <circle cx="35" cy="35" r="${r}" fill="none" stroke="${color}" stroke-width="7" stroke-linecap="round"
        stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}" transform="rotate(-90 35 35)"/>
      <text x="35" y="39" text-anchor="middle" fill="var(--text)" font-size="13" font-weight="800">${Math.round(clamped)}%</text>
    </svg>`;
  }

  function renderOverview(data) {
    const drives = data.drives || [];
    const totalFree = drives.reduce((s, d) => s + d.available_bytes, 0);
    const totalCap = drives.reduce((s, d) => s + d.total_bytes, 0);
    const totalUsed = Math.max(0, totalCap - totalFree);
    const poolSegs = drives.map((d, i) => {
      const w = totalCap > 0 ? Math.max(1.5, (d.used_bytes / totalCap) * 100) : 0;
      const col = RING_PALETTE[i % RING_PALETTE.length];
      return `<div class="pool-seg" style="width:${w.toFixed(2)}%;background:${col}" title="${esc(d.mount_point)}: ${esc(d.used_human)} used"></div>`;
    }).join("");
    const legend = drives.map((d, i) =>
      `<span class="legend-item"><span class="legend-dot" style="background:${RING_PALETTE[i % RING_PALETTE.length]}"></span>${esc(d.mount_point)} ${esc(d.used_human)}</span>`
    ).join("");

    $("#overview-summary").outerHTML = `
      <div id="overview-summary" class="pool-hero">
        <div class="pool-top">
          <div>
            <div class="pool-kicker">Unified Storage Pool</div>
            <div class="pool-big">${fmtBytes(totalFree)}<span>free of ${fmtBytes(totalCap)}</span></div>
          </div>
          <div class="pool-stats">
            <div class="pool-stat"><span class="pool-stat-label">Used Space</span><span class="pool-stat-val">${fmtBytes(totalUsed)}</span></div>
            <div class="pool-stat"><span class="pool-stat-label">Drives</span><span class="pool-stat-val">${drives.length}</span></div>
            <div class="pool-stat"><span class="pool-stat-label">Safe Cache</span><span class="pool-stat-val accent">${esc(data.reclaimable_cache_human)}</span></div>
          </div>
        </div>
        <div class="pool-bar" role="img" aria-label="Used space distribution across drives">${poolSegs}</div>
        <div class="toolbar-row tight">
          <div class="pool-legend">${legend}</div>
          <div class="btn-group">
            <button class="btn btn-primary btn-sm" type="button" id="hero-autopilot">Run Auto Pilot</button>
            <button class="btn btn-secondary btn-sm" type="button" id="hero-open-map">Disk Map</button>
            <button class="btn btn-secondary btn-sm" type="button" id="hero-open-cleaner">Safe Cleaner</button>
            <button class="btn btn-ghost btn-sm" type="button" id="hero-open-agent">AI Agent</button>
          </div>
        </div>
      </div>
    `;
    const hap = $("#hero-autopilot"); if (hap) hap.onclick = runAutoPilot;
    const hm = $("#hero-open-map"); if (hm) hm.onclick = () => { const f = drives[0]; if (f) { $("#dm-path").value = f.mount_point; switchView("diskmap"); loadDiskMap(f.mount_point); } else switchView("diskmap"); };
    const hc = $("#hero-open-cleaner"); if (hc) hc.onclick = () => switchView("cleaner");
    const ha = $("#hero-open-agent"); if (ha) ha.onclick = () => switchView("agent");

    $("#drives-grid").innerHTML = drives.length ? drives.map((d) => {
      const col = d.used_percent >= 88 ? "var(--danger)" : d.used_percent >= 72 ? "var(--warn)" : "var(--accent)";
      return `
        <div class="drive-card">
          <div class="drive-card-body">
            ${gaugeSvg(d.used_percent, col)}
            <div class="drive-info">
              <div class="drive-mount-row">
                <span class="drive-mount">${esc(d.mount_point)}</span>
                <span class="drive-fs">${esc(d.file_system)}</span>
              </div>
              <div class="drive-name">${esc(d.name || "Local Disk")}</div>
              <div class="drive-free">${esc(d.available_human)} free</div>
              <div class="drive-cap">${esc(d.used_human)} used of ${esc(d.total_human)}</div>
            </div>
          </div>
          <div class="btn-group">
            <button class="btn btn-primary btn-sm" type="button" data-quick-map="${esc(d.mount_point)}">Disk Map</button>
            <button class="btn btn-secondary btn-sm" type="button" data-quick-scan="${esc(d.mount_point)}">Scan</button>
            <button class="btn btn-ghost btn-sm" type="button" data-quick-dupes="${esc(d.mount_point)}">Dupes</button>
          </div>
        </div>
      `;
    }).join("") : `<div class="empty-state">No fixed or removable drives were reported by the OS.</div>`;

    $$("[data-quick-map]").forEach((b) => b.addEventListener("click", () => {
      $("#dm-path").value = b.dataset.quickMap;
      switchView("diskmap");
      loadDiskMap(b.dataset.quickMap);
    }));
    $$("[data-quick-scan]").forEach((b) => b.addEventListener("click", () => {
      $("#scan-path").value = b.dataset.quickScan;
      switchView("scanner");
      $("#scan-form").requestSubmit();
    }));
    $$("[data-quick-dupes]").forEach((b) => b.addEventListener("click", () => {
      $("#dupes-paths").value = b.dataset.quickDupes;
      switchView("duplicates");
    }));

    const audits = data.audit_recent || [];
    $("#overview-audit").innerHTML = audits.length ? `
      <table>
        <thead><tr><th>Time</th><th>Action</th><th>Status</th><th>Target</th><th class="num">Size</th></tr></thead>
        <tbody>
          ${audits.map((e) => `
            <tr>
              <td class="mono nowrap">${esc(String(e.timestamp).slice(0, 19).replace("T", " "))}</td>
              <td><span class="tag tag-muted">${esc(e.action)}</span></td>
              <td><span class="tag ${e.status === "ok" ? "tag-ok" : "tag-danger"}">${esc(e.status)}</span></td>
              <td class="mono">${esc(e.target)}</td>
              <td class="num">${fmtBytes(e.bytes_affected)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    ` : `<div class="empty-state">No audit events recorded yet. Every backup, compression, command, and cleanup will appear here.</div>`;
  }
  $("#refresh-all-btn").addEventListener("click", () => { bootstrap(); toast("Refreshed live system state."); });

  // ===== UBUNTU BAOBAB-STYLE DISK MAP (Sunburst Ring + Treemap) =====
  async function loadDiskMap(path) {
    const depth = parseInt($("#dm-depth").value || "3", 10);
    $("#dm-visual").innerHTML = `<div class="empty-state">Mapping ${esc(path)} (${depth} levels deep)...</div>`;
    $("#dm-submit").disabled = true;
    try {
      const tree = await api("/api/disk-map", { method: "POST", body: JSON.stringify({ path, max_depth: depth, max_children: 14 }) });
      state.dmRoot = tree;
      state.dmStack = [tree];
      renderDiskMapCurrent();
    } catch (e) {
      $("#dm-visual").innerHTML = `<div class="error-box">Disk Map failed: ${esc(e.message)}</div>`;
    } finally {
      $("#dm-submit").disabled = false;
    }
  }

  $("#diskmap-form").addEventListener("submit", (e) => {
    e.preventDefault();
    loadDiskMap($("#dm-path").value.trim());
  });
  $("#dm-style").addEventListener("change", () => {
    state.dmStyle = $("#dm-style").value;
    if (state.dmStack.length) renderDiskMapCurrent();
  });
  $("#dm-up-btn").addEventListener("click", () => {
    if (state.dmStack.length > 1) { state.dmStack.pop(); renderDiskMapCurrent(); }
  });

  function polar(cx, cy, r, angle) {
    return [cx + r * Math.cos(angle), cy + r * Math.sin(angle)];
  }
  function arcPath(cx, cy, r1, r2, a0, a1) {
    const sweep = Math.min(a1 - a0, Math.PI * 1.9999);
    const ea = a0 + sweep;
    const large = sweep > Math.PI ? 1 : 0;
    const [x1, y1] = polar(cx, cy, r2, a0);
    const [x2, y2] = polar(cx, cy, r2, ea);
    const [x3, y3] = polar(cx, cy, r1, ea);
    const [x4, y4] = polar(cx, cy, r1, a0);
    return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r2} ${r2} 0 ${large} 1 ${x2.toFixed(2)} ${y2.toFixed(2)} L ${x3.toFixed(2)} ${y3.toFixed(2)} A ${r1} ${r1} 0 ${large} 0 ${x4.toFixed(2)} ${y4.toFixed(2)} Z`;
  }

  function renderDiskMapCurrent() {
    const node = state.dmStack[state.dmStack.length - 1];
    if (!node) return;

    const bc = $("#dm-breadcrumbs");
    bc.hidden = false;
    bc.innerHTML = state.dmStack.map((n, idx) =>
      `<button type="button" class="crumb-btn" data-crumb="${idx}">${esc(n.name)}</button>`
    ).join(` <span class="muted">&gt;</span> `);
    $$("[data-crumb]").forEach((b) => b.addEventListener("click", () => {
      state.dmStack = state.dmStack.slice(0, parseInt(b.dataset.crumb, 10) + 1);
      renderDiskMapCurrent();
    }));

    $("#dm-up-btn").hidden = state.dmStack.length <= 1;
    $("#dm-side-title").textContent = `${node.name} (${node.human})`;

    if (state.dmStyle === "treemap") renderTreemap(node);
    else renderSunburst(node);

    const children = node.children || [];
    $("#dm-list").innerHTML = children.length ? children.map((c, idx) => {
      const col = RING_PALETTE[idx % RING_PALETTE.length];
      return `
        <div class="dm-row" data-dm-idx="${idx}">
          <div class="dm-row-top">
            <div class="dm-row-name" title="${esc(c.path)}"><span class="dm-swatch" style="background:${col}"></span>${esc(c.name)}</div>
            <span class="mono small">${esc(c.human)} (${c.percent_of_parent}%)</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(1.5, c.percent_of_parent)}%;background:${col}"></div></div>
          <div class="dm-actions">
            ${c.is_dir && c.children && c.children.length ? `<button class="mini-btn" type="button" data-zoom="${idx}">Zoom In</button>` : ""}
            ${c.name !== "(other items)" ? `
              <button class="mini-btn" type="button" data-open="${esc(c.path)}">Open</button>
              <button class="mini-btn" type="button" data-zip="${esc(c.path)}">Compress</button>
              <button class="mini-btn danger" type="button" data-del="${esc(c.path)}" data-sz="${esc(c.human)}">Recycle</button>
            ` : `<span class="muted small">${c.files} tiny files grouped</span>`}
          </div>
        </div>
      `;
    }).join("") : `<div class="empty-state small">Empty directory or no deeper children fetched.</div>`;

    $$("[data-zoom]").forEach((b) => b.addEventListener("click", () => {
      state.dmStack.push(children[parseInt(b.dataset.zoom, 10)]);
      renderDiskMapCurrent();
    }));
    $$("[data-open]").forEach((b) => b.addEventListener("click", async () => {
      try { await api("/api/open-folder", { method: "POST", body: JSON.stringify({ path: b.dataset.open }) }); }
      catch (e) { toast(e.message, true); }
    }));
    $$("[data-zip]").forEach((b) => b.addEventListener("click", () => {
      $("#cmp-in").value = b.dataset.zip;
      $("#cmp-out").value = `${b.dataset.zip.replace(/[\\\/]+$/, "")}.zip`;
      switchView("backups");
    }));
    $$("[data-del]").forEach((b) => b.addEventListener("click", async () => {
      const ok = await confirmDialog("Move to Recycle Bin", `Move this item (${b.dataset.sz}) to Recycle Bin? Protected paths are skipped safely.`, "high", b.dataset.del);
      if (!ok) return;
      try {
        const res = await api("/api/delete", { method: "POST", body: JSON.stringify({ targets: [b.dataset.del], permanent: false, dry_run: false }) });
        toast(res.deleted.length ? `Recycled (${res.reclaimed_human}).` : `Skipped (${res.skipped_protected.length} protected, ${res.errors.length} errors).`, res.deleted.length === 0);
        loadDiskMap(node.path);
      } catch (e) { toast(e.message, true); }
    }));
  }

  function renderSunburst(root) {
    const cx = 240, cy = 240, baseR = 64, ringW = 46;
    const slices = [];
    const walk = (n, depth, a0, a1, colorIdx) => {
      const children = n.children || [];
      if (!children.length || depth > 3) return;
      const total = children.reduce((s, c) => s + c.bytes, 0) || 1;
      let cur = a0;
      children.forEach((c, idx) => {
        const span = ((c.bytes / total) * (a1 - a0));
        if (span < 0.015) { cur += span; return; }
        const ci = depth === 0 ? idx : (colorIdx + idx + depth) % RING_PALETTE.length;
        const col = RING_PALETTE[ci % RING_PALETTE.length];
        const opacity = Math.max(0.55, 0.96 - depth * 0.12);
        slices.push({ node: c, d: depth, a0: cur, a1: cur + span, col, opacity });
        walk(c, depth + 1, cur, cur + span, ci);
        cur += span;
      });
    };
    walk(root, 0, -Math.PI / 2, Math.PI * 1.5, 0);

    const paths = slices.map((s, i) => {
      const r1 = baseR + s.d * ringW;
      const r2 = r1 + ringW - 3;
      return `<path class="sunburst-wedge" data-sidx="${i}" d="${arcPath(cx, cy, r1, r2, s.a0, s.a1)}" fill="${s.col}" fill-opacity="${s.opacity.toFixed(2)}"/>`;
    }).join("");

    $("#dm-visual").innerHTML = `
      <svg class="sunburst" viewBox="0 0 480 480" role="img" aria-label="Interactive sunburst disk usage map">
        <circle cx="${cx}" cy="${cy}" r="${baseR - 4}" fill="var(--bg)" stroke="var(--border)" stroke-width="1.5"/>
        ${paths}
        <text id="sb-center-size" x="${cx}" y="${cy - 4}" text-anchor="middle" fill="var(--text)" font-size="18" font-weight="700">${esc(root.human)}</text>
        <text id="sb-center-name" x="${cx}" y="${cy + 16}" text-anchor="middle" fill="var(--text-muted)" font-size="11">${esc(root.name.slice(0, 18))}</text>
      </svg>
    `;

    $$(".sunburst-wedge").forEach((el) => {
      const s = slices[parseInt(el.dataset.sidx, 10)];
      el.addEventListener("mouseenter", () => {
        $("#sb-center-size").textContent = s.node.human;
        $("#sb-center-name").textContent = s.node.name.slice(0, 18);
        $("#dm-hover-bar").textContent = `${s.node.path}  |  ${s.node.human}  (${s.node.percent_of_parent}% of parent, ${s.node.files} files)`;
      });
      el.addEventListener("click", () => {
        if (s.node.is_dir && s.node.children && s.node.children.length) {
          state.dmStack.push(s.node);
          renderDiskMapCurrent();
        }
      });
    });
  }

  function renderTreemap(root) {
    const children = (root.children || []).filter((c) => c.bytes > 0);
    if (!children.length) {
      $("#dm-visual").innerHTML = `<div class="empty-state">No children to display in treemap.</div>`;
      return;
    }
    const W = 100, H = 100;
    const total = children.reduce((s, c) => s + c.bytes, 0) || 1;
    const tiles = [];
    let x = 0, y = 0, w = W, h = H;
    children.forEach((c, idx) => {
      const frac = c.bytes / (children.slice(idx).reduce((s, z) => s + z.bytes, 0) || 1);
      const col = RING_PALETTE[idx % RING_PALETTE.length];
      let tw, th;
      if (w >= h) { tw = w * frac; th = h; tiles.push({ c, x, y, tw, th, col }); x += tw; w -= tw; }
      else { tw = w; th = h * frac; tiles.push({ c, x, y, tw, th, col }); y += th; h -= th; }
    });
    $("#dm-visual").innerHTML = `<div class="treemap-wrap">${tiles.map((t, i) => `
      <div class="tm-tile" data-tidx="${i}" style="left:${t.x}%;top:${t.y}%;width:${t.tw}%;height:${t.th}%;background:${t.col}">
        ${t.tw > 9 && t.th > 9 ? `<strong>${esc(t.c.name)}</strong><span>${esc(t.c.human)}</span>` : ""}
      </div>
    `).join("")}</div>`;
    $$(".tm-tile").forEach((el) => {
      const t = tiles[parseInt(el.dataset.tidx, 10)];
      el.addEventListener("mouseenter", () => {
        $("#dm-hover-bar").textContent = `${t.c.path}  |  ${t.c.human}  (${t.c.percent_of_parent}% of parent, ${t.c.files} files)`;
      });
      el.addEventListener("click", () => {
        if (t.c.is_dir && t.c.children && t.c.children.length) {
          state.dmStack.push(t.c);
          renderDiskMapCurrent();
        }
      });
    });
  }

  // ===== SCANNER =====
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
          <div class="panel"><h2>Top Folders</h2><div class="table-wrap"><table><thead><tr><th>Folder</th><th class="num">Size</th></tr></thead><tbody>${rep.top_folders.slice(0, 15).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td class="num">${esc(f.human)}</td></tr>`).join("")}</tbody></table></div></div>
          <div class="panel"><h2>Largest Files</h2><div class="table-wrap"><table><thead><tr><th>File</th><th>Type</th><th class="num">Size</th></tr></thead><tbody>${rep.largest_files.slice(0, 15).map((f) => `<tr><td class="mono">${esc(f.path)}</td><td><span class="tag tag-muted">${esc(f.category)}</span></td><td class="num">${esc(f.human)}</td></tr>`).join("")}</tbody></table></div></div>
        </div>
        ${rep.empty_dirs.length ? `<div class="panel mt"><div class="toolbar-row"><strong>${rep.empty_dirs.length} Empty Directories Found</strong><button class="btn btn-danger btn-sm" id="recycle-empty-btn" type="button">Move Empty Dirs to Recycle Bin</button></div><div class="code-box">${esc(rep.empty_dirs.slice(0, 40).join("\n"))}</div></div>` : ""}
      `;
      const emptyBtn = $("#recycle-empty-btn");
      if (emptyBtn) emptyBtn.addEventListener("click", async () => {
        const ok = await confirmDialog("Recycle Empty Folders", `Move ${rep.empty_dirs.length} empty directory(ies) to Recycle Bin? Protected paths are skipped.`, "medium");
        if (!ok) return;
        const res = await api("/api/delete", { method: "POST", body: JSON.stringify({ targets: rep.empty_dirs, permanent: false, dry_run: false }) });
        toast(`Recycled ${res.deleted.length} empty directories (skipped ${res.skipped_protected.length}).`);
      });
    } catch (err) {
      $("#scan-results").innerHTML = `<div class="error-box">Scan failed: ${esc(err.message)}</div>`;
    } finally {
      $("#scan-submit").disabled = false;
    }
  });

  // ===== DUPLICATES =====
  $("#dupes-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const paths = $("#dupes-paths").value.split(",").map((s) => s.trim()).filter(Boolean);
    const min_mb = parseInt($("#dupes-min-mb").value || "1", 10);
    $("#dupes-results").innerHTML = `<div class="empty-state">Running 3-stage verification (size, BLAKE3, SHA-256)...</div>`;
    $("#dupes-submit").disabled = true;
    try {
      const rep = await api("/api/dupes", { method: "POST", body: JSON.stringify({ paths, min_mb, max_groups: 80 }) });
      if (rep.groups.length === 0) {
        $("#dupes-results").innerHTML = `<div class="empty-state">Zero verified duplicates found across ${rep.scanned_files} files (${rep.elapsed_ms} ms).</div>`;
        return;
      }
      $("#dupes-results").innerHTML = `
        <div class="panel toolbar-row">
          <div><strong>${rep.verified_groups} verified duplicate groups (${esc(rep.total_wasted_human)} reclaimable)</strong><div class="muted small">${rep.scanned_files} files checked in ${rep.elapsed_ms} ms.</div></div>
          <button class="btn btn-danger btn-sm" id="dupes-recycle-btn" type="button">Recycle Selected Duplicates</button>
        </div>
        ${rep.groups.map((g) => `
          <div class="dupe-group">
            <div class="dupe-head"><div><span class="tag tag-ok">SHA-256 ${esc(g.sha256.slice(0, 12))}</span> <strong>${esc(g.wasted_human)} wasted</strong> <span class="muted small">(${esc(g.size_human)} each)</span></div></div>
            <div class="dupe-row"><span class="tag tag-ok">KEEP</span> <span>${esc(g.keep_path)}</span></div>
            ${g.duplicate_paths.map((dp) => `<label class="dupe-row"><input type="checkbox" class="dupe-chk" value="${esc(dp)}" checked><span class="tag tag-warn">DUPE</span> <span>${esc(dp)}</span></label>`).join("")}
          </div>
        `).join("")}
      `;
      $("#dupes-recycle-btn").addEventListener("click", async () => {
        const targets = $$(".dupe-chk:checked").map((c) => c.value);
        if (!targets.length) return toast("No duplicates selected.", true);
        const ok = await confirmDialog("Move Duplicates to Recycle Bin", `Move ${targets.length} SHA-256 verified duplicate file(s) to Recycle Bin? Original keepers remain untouched.`, "high");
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

  // ===== SAFE CLEANER =====
  async function loadCaches() {
    $("#cleaner-list").innerHTML = `<div class="empty-state">Measuring safe caches...</div>`;
    try {
      const list = await api("/api/caches");
      state.caches = list;
      const total = list.reduce((s, c) => s + c.bytes, 0);
      $("#cleaner-total-label").textContent = `${fmtBytes(total)} across ${list.filter((c) => c.exists && c.bytes > 0).length} active cache locations`;
      $("#cleaner-list").innerHTML = `
        <div class="table-wrap"><table><thead><tr><th></th><th>Cache</th><th>Risk</th><th>Path</th><th class="num">Size</th></tr></thead><tbody>
          ${list.filter((c) => c.exists).map((c) => `<tr><td><input type="checkbox" class="cache-chk" value="${esc(c.id)}" ${c.risk === "low" && c.bytes > 0 ? "checked" : ""}></td><td><strong>${esc(c.label)}</strong><div class="muted small">${esc(c.note)}</div></td><td><span class="tag ${c.risk === "low" ? "tag-ok" : "tag-warn"}">${esc(c.risk)}</span></td><td class="mono">${esc(c.path)}</td><td class="num">${esc(c.human)}</td></tr>`).join("")}
        </tbody></table></div>
      `;
    } catch (e) { $("#cleaner-list").innerHTML = `<div class="error-box">${esc(e.message)}</div>`; }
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
    const ok = await confirmDialog("Clean Selected Safe Caches", `Delete contents of ${ids.length} selected cache directory(ies)? In-use files are skipped safely.`, "medium");
    if (!ok) return;
    const res = await api("/api/caches/clean", { method: "POST", body: JSON.stringify({ target_ids: ids, dry_run: false }) });
    $("#cleaner-output").innerHTML = `<div class="panel mt"><strong>Cleaned: ${esc(res.reclaimed_human)} reclaimed</strong><div class="code-box">${esc(res.cleaned_targets.join("\n"))}${res.errors.length ? "\n\nSkipped/Locked:\n" + esc(res.errors.join("\n")) : ""}</div></div>`;
    toast(`Reclaimed ${res.reclaimed_human}.`);
    loadCaches(); bootstrap();
  });

  // ===== COMPRESSION & BACKUPS =====
  $("#cmp-level").addEventListener("input", () => { $("#cmp-level-val").textContent = $("#cmp-level").value; });
  $("#compress-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#cmp-submit").disabled = true;
    $("#cmp-output").innerHTML = `<div class="empty-state small">Compressing...</div>`;
    try {
      const res = await api("/api/compress", {
        method: "POST",
        body: JSON.stringify({
          input: $("#cmp-in").value.trim(),
          output: $("#cmp-out").value.trim(),
          format: $("#cmp-fmt").value,
          level: parseInt($("#cmp-level").value, 10),
          passphrase: $("#cmp-pass").value || null,
        }),
      });
      $("#cmp-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">${res.saved_percent}% SAVED</span> ${esc(res.original_human)} -> ${esc(res.compressed_human)} (${res.files_packed} files, ${res.elapsed_ms} ms)<br><span class="mono">SHA-256: ${esc(res.sha256.slice(0, 24))}...</span></div>`;
      toast(`Compressed cleanly (${res.saved_percent}% saved).`);
      bootstrap();
    } catch (err) {
      $("#cmp-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      $("#cmp-submit").disabled = false;
    }
  });

  $("#extract-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#ext-submit").disabled = true;
    try {
      const res = await api("/api/extract", {
        method: "POST",
        body: JSON.stringify({
          archive: $("#ext-arch").value.trim(),
          dest: $("#ext-dest").value.trim(),
          passphrase: $("#ext-pass").value || null,
        }),
      });
      $("#extract-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">EXTRACTED</span> ${res.files_extracted} files to <span class="mono">${esc(res.destination)}</span> (${res.elapsed_ms} ms)</div>`;
      toast(`Extracted ${res.files_extracted} files.`);
    } catch (err) {
      $("#extract-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`;
    } finally {
      $("#ext-submit").disabled = false;
    }
  });

  $("#backup-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const dry = $("#bk-dry").checked;
    const rec = $("#bk-recycle").checked;
    if (!dry && rec) {
      const ok = await confirmDialog("Verify & Recycle Sources", "After copying and verifying SHA-256, original source files will be moved to Recycle Bin.", "high");
      if (!ok) return;
    }
    $("#backup-output").innerHTML = `<div class="empty-state small">Processing backup task...</div>`;
    try {
      const rep = await api("/api/backup", {
        method: "POST",
        body: JSON.stringify({
          source: $("#bk-source").value.trim(),
          dest: $("#bk-dest").value.trim(),
          organize: $("#bk-organize").checked,
          dry_run: dry,
          recycle_source: rec,
        }),
      });
      $("#backup-output").innerHTML = `<div class="note-banner"><strong>${rep.dry_run ? "Dry Run" : "Completed"}:</strong> ${rep.total_files} files (${esc(rep.total_human)}) | Verified: ${rep.verified_files} | Errors: ${rep.error_files}${rep.manifest_csv ? `<br><span class="mono">Manifest: ${esc(rep.manifest_csv)}</span>` : ""}</div>`;
      if (!rep.dry_run) bootstrap();
    } catch (err) { $("#backup-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });

  $("#archive-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rep = await api("/api/archive/inspect", { method: "POST", body: JSON.stringify({ path: $("#arch-path").value.trim() }) });
      $("#archive-output").innerHTML = `<div class="note-banner"><strong>${rep.total_entries} entries (${esc(rep.total_uncompressed_human)})</strong> · Media: ${rep.media_entries} · Docs: ${rep.doc_entries}<br>${esc(rep.recommendation)}</div><div class="code-box small">${esc(rep.entries.slice(0, 30).map((x) => x.name).join("\n"))}</div>`;
    } catch (err) { $("#archive-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });

  $("#extless-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const list = await api("/api/archive/extensionless", { method: "POST", body: JSON.stringify({ path: $("#ext-path").value.trim() }) });
      $("#extless-output").innerHTML = list.length
        ? `<div class="code-box small">${esc(list.map((i) => `[.${i.detected_ext}] ${i.size_human}  ${i.path}`).join("\n"))}</div>`
        : `<div class="empty-state small">No extensionless media/PDF files detected.</div>`;
    } catch (err) { $("#extless-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });

  // ===== SECRETS, VAULT, GITHUB KIT =====
  $("#secrets-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#secrets-output").innerHTML = `<div class="empty-state small">Scanning for hardcoded keys and tokens...</div>`;
    try {
      const rep = await api("/api/secrets/scan", { method: "POST", body: JSON.stringify({ path: $("#sec-path").value.trim() }) });
      $("#secrets-output").innerHTML = rep.findings.length === 0
        ? `<div class="note-banner"><span class="tag tag-ok">CLEAR</span> Scanned ${rep.files_scanned} files, 0 secrets detected.</div>`
        : `<div class="error-box">${rep.findings_count} potential secret(s) detected across ${rep.files_scanned} files. Blocked for GitHub push.</div><div class="table-wrap mt"><table><thead><tr><th>Severity</th><th>Rule</th><th>File:Line</th><th>Preview</th></tr></thead><tbody>${rep.findings.map((f) => `<tr><td><span class="tag tag-danger">${esc(f.severity)}</span></td><td class="mono">${esc(f.rule)}</td><td class="mono">${esc(f.path)}:${f.line}</td><td class="mono">${esc(f.redacted_preview)}</td></tr>`).join("")}</tbody></table></div>`;
    } catch (err) { $("#secrets-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });

  $("#vault-pack-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/vault/pack", { method: "POST", body: JSON.stringify({ input: $("#vp-in").value.trim(), output: $("#vp-out").value.trim(), passphrase: $("#vp-pass").value }) });
      $("#vault-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">PACKED</span> Encrypted vault saved to <span class="mono">${esc(res.output)}</span></div>`;
    } catch (err) { $("#vault-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });
  $("#vp-unpack-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/vault/unpack", { method: "POST", body: JSON.stringify({ input: $("#vp-in").value.trim(), output: $("#vp-out").value.trim(), passphrase: $("#vp-pass").value }) });
      $("#vault-output").innerHTML = `<div class="note-banner"><span class="tag tag-ok">RESTORED</span> Decrypted file written to <span class="mono">${esc(res.restored)}</span></div>`;
    } catch (err) { $("#vault-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });
  $("#ghkit-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const rep = await api("/api/github-kit", { method: "POST", body: JSON.stringify({ source: $("#gh-src").value.trim(), out: $("#gh-out").value.trim(), owner: $("#gh-owner").value.trim(), repo: $("#gh-repo").value.trim(), private: $("#gh-private").checked }) });
      $("#ghkit-output").innerHTML = `<div class="note-banner">Kit generated in <span class="mono">${esc(rep.output_dir)}</span>. Secret gate: ${rep.secret_gate_blocked ? `<span class="tag tag-danger">${rep.secret_findings} hits</span>` : `<span class="tag tag-ok">CLEAR</span>`}</div>`;
    } catch (err) { $("#ghkit-output").innerHTML = `<div class="error-box">${esc(err.message)}</div>`; }
  });

  // ===== PROVIDERS & KEYS =====
  async function loadProviders() {
    try {
      const data = await api("/api/providers");
      state.activeProvider = data.active_provider;
      state.providers = data.providers || [];
      state.modelsCache = (data.models_cache && data.models_cache.by_provider) || {};
      updateActiveModelPill(); populateAgentProviderSelect(); renderProviderList(); renderProviderEditor(state.selectedProviderEditor);
    } catch (e) { toast(e.message, true); }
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
      renderProviderList(); renderProviderEditor(b.dataset.pid);
    }));
  }
  function renderProviderEditor(pid) {
    const p = state.providers.find((x) => x.id === pid);
    if (!p) return;
    const cached = state.modelsCache[pid] || [];
    $("#provider-editor").innerHTML = `
      <div class="toolbar-row">
        <div><h2>${esc(p.name)}</h2><div class="muted small">Kind: <code>${esc(p.kind)}</code> · ${p.has_key ? "Encrypted key stored locally" : p.requires_key ? "No key saved yet" : "No API key required"}</div></div>
        <div class="btn-group">
          <button class="btn btn-secondary btn-sm" id="pe-refresh-models" type="button">Refresh Models</button>
          <button class="btn btn-primary btn-sm" id="pe-set-active" type="button">${p.id === state.activeProvider ? "Active Provider" : "Set Active"}</button>
        </div>
      </div>
      <div class="stack-form">
        <div class="field"><label for="pe-key">API Key (AES-256-GCM encrypted)</label>
          <div class="btn-group"><input id="pe-key" type="password" style="flex:1" placeholder="${p.has_key ? "Key saved. Paste a new key to replace." : "Paste API key..."}"><button class="btn btn-primary btn-sm" id="pe-save-key" type="button">Save Key</button>${p.has_key ? `<button class="btn btn-danger btn-sm" id="pe-clear-key" type="button">Clear</button>` : ""}</div>
        </div>
        <div class="row-2">
          <div class="field"><label for="pe-base">Base URL</label><input id="pe-base" value="${esc(p.base_url)}"></div>
          <div class="field"><label for="pe-models-url">Models Endpoint URL</label><input id="pe-models-url" value="${esc(p.models_url)}"></div>
        </div>
        <div class="field"><label for="pe-selected-model">Selected Model ID</label>
          <div class="btn-group"><input id="pe-selected-model" style="flex:1" value="${esc(p.selected_model)}" placeholder="Choose from list or type ID"><button class="btn btn-secondary btn-sm" id="pe-save-cfg" type="button">Save Config</button></div>
        </div>
      </div>
      <hr class="divider">
      <div class="field"><label for="pe-filter">Available Models (${cached.length} cached)</label><input id="pe-filter" placeholder="Search model ID or name (e.g. claude, gemini, llama)..."></div>
      <div class="model-list" id="pe-model-list"></div>
    `;
    const drawModels = (q = "") => {
      const lq = q.toLowerCase();
      const filtered = (state.modelsCache[pid] || []).filter((m) => m.id.toLowerCase().includes(lq) || m.name.toLowerCase().includes(lq));
      $("#pe-model-list").innerHTML = filtered.length ? filtered.slice(0, 180).map((m) => `
        <button type="button" class="model-row ${m.id === p.selected_model ? "selected" : ""}" data-mid="${esc(m.id)}">
          <span><strong class="mono">${esc(m.id)}</strong><br><span class="muted small">${esc(m.name)}</span></span>
          <span class="muted small mono">${m.context_length ? `${Math.round(m.context_length / 1024)}k ctx` : ""}</span>
        </button>
      `).join("") : `<div class="empty-state small">No cached models match. Click "Refresh Models" to fetch live models from ${esc(p.name)}.</div>`;
      $$(".model-row").forEach((r) => r.addEventListener("click", async () => {
        p.selected_model = r.dataset.mid;
        $("#pe-selected-model").value = p.selected_model;
        await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: state.activeProvider, providers: state.providers }) });
        updateActiveModelPill(); populateAgentProviderSelect(); toast(`Selected model: ${p.selected_model}`); drawModels($("#pe-filter").value);
      }));
    };
    drawModels();
    $("#pe-filter").addEventListener("input", (ev) => drawModels(ev.target.value));
    $("#pe-save-key").addEventListener("click", async () => {
      const key = $("#pe-key").value.trim();
      if (!key) return toast("Paste an API key first.", true);
      try { const res = await api("/api/providers/key", { method: "POST", body: JSON.stringify({ provider_id: pid, api_key: key }) }); state.providers = res.providers; toast(`Encrypted API key saved for ${p.name}.`); renderProviderList(); renderProviderEditor(pid); }
      catch (e) { toast(e.message, true); }
    });
    const clr = $("#pe-clear-key");
    if (clr) clr.addEventListener("click", async () => {
      const res = await api("/api/providers/key", { method: "POST", body: JSON.stringify({ provider_id: pid, api_key: "" }) });
      state.providers = res.providers; toast(`Cleared stored key for ${p.name}.`); renderProviderList(); renderProviderEditor(pid);
    });
    $("#pe-save-cfg").addEventListener("click", async () => {
      p.base_url = $("#pe-base").value.trim(); p.models_url = $("#pe-models-url").value.trim(); p.selected_model = $("#pe-selected-model").value.trim();
      await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: state.activeProvider, providers: state.providers }) });
      updateActiveModelPill(); populateAgentProviderSelect(); toast(`Saved ${p.name} configuration.`);
    });
    $("#pe-set-active").addEventListener("click", async () => {
      state.activeProvider = pid;
      await api("/api/providers/save", { method: "POST", body: JSON.stringify({ active_provider: pid, providers: state.providers }) });
      updateActiveModelPill(); populateAgentProviderSelect(); renderProviderList(); renderProviderEditor(pid); toast(`${p.name} is now active.`);
    });
    $("#pe-refresh-models").addEventListener("click", async () => {
      const btn = $("#pe-refresh-models"); btn.disabled = true; btn.textContent = "Refreshing...";
      try { const res = await api("/api/providers/refresh-models", { method: "POST", body: JSON.stringify({ provider_id: pid }) }); state.modelsCache[pid] = res.models; toast(`Fetched ${res.count} live models from ${p.name}.`); renderProviderEditor(pid); populateAgentProviderSelect(); }
      catch (e) { toast(e.message, true); }
      finally { btn.disabled = false; btn.textContent = "Refresh Models"; }
    });
  }

  // ===== AI AGENT (Markdown Rich Chat) =====
  function populateAgentProviderSelect() {
    $("#agent-provider").innerHTML = state.providers.map((p) => `<option value="${esc(p.id)}" ${p.id === state.activeProvider ? "selected" : ""}>${esc(p.name)}</option>`).join("");
    syncAgentModelInput();
  }
  function syncAgentModelInput() {
    const pid = $("#agent-provider").value || state.activeProvider;
    const p = state.providers.find((x) => x.id === pid);
    if (p) $("#agent-model").value = p.selected_model || "";
    $("#agent-model-list").innerHTML = (state.modelsCache[pid] || []).slice(0, 200).map((m) => `<option value="${esc(m.id)}">`).join("");
  }
  $("#agent-provider").addEventListener("change", syncAgentModelInput);
  $("#agent-mode").addEventListener("change", () => {
    $("#yolo-warning").hidden = $("#agent-mode").value !== "yolo";
  });
  $("#agent-refresh-models").addEventListener("click", async () => {
    const pid = $("#agent-provider").value;
    try { const res = await api("/api/providers/refresh-models", { method: "POST", body: JSON.stringify({ provider_id: pid }) }); state.modelsCache[pid] = res.models; syncAgentModelInput(); toast(`Loaded ${res.count} models for ${pid}.`); }
    catch (e) { toast(e.message, true); }
  });
  $("#chat-clear-btn").addEventListener("click", () => {
    state.chatHistory = [];
    $("#chat-messages").innerHTML = `<div class="empty-state">Chat cleared. Ask AgarClean anything about your drives, duplicates, archives, or system health.</div>`;
  });
  $$(".chip[data-prompt]").forEach((c) => c.addEventListener("click", () => {
    $("#chat-prompt").value = c.dataset.prompt; $("#chat-prompt").focus();
  }));

  function appendChatMsg(role, text, traces = [], modelLabel = "") {
    const box = $("#chat-messages");
    const empty = box.querySelector(".empty-state, .chat-welcome");
    if (empty) empty.remove();
    const div = document.createElement("div");
    div.className = `msg ${role}`;

    const meta = document.createElement("div");
    meta.className = "msg-meta";
    meta.innerHTML = `<span class="msg-author"><span class="msg-avatar">${role === "user" ? "U" : "AC"}</span><span>${role === "user" ? "You" : `AgarClean${modelLabel ? ` · ${esc(modelLabel)}` : ""}`}</span></span>`;
    if (role === "assistant") {
      const cp = document.createElement("button");
      cp.type = "button"; cp.className = "msg-copy"; cp.textContent = "Copy";
      cp.onclick = async () => { await navigator.clipboard.writeText(text); toast("Copied reply."); };
      meta.appendChild(cp);
    }
    div.appendChild(meta);

    const body = document.createElement("div");
    if (role === "assistant") {
      body.className = "md-body";
      body.innerHTML = renderMarkdown(text);
    } else {
      body.textContent = text;
    }
    div.appendChild(body);

    if (traces && traces.length) {
      const det = document.createElement("details");
      det.className = "tool-traces";
      det.innerHTML = `<summary>${traces.length} Rust tool call${traces.length > 1 ? "s" : ""} executed</summary>`;
      traces.forEach((t) => {
        const tc = document.createElement("div");
        tc.className = "trace-card";
        tc.textContent = `${t.tool} [${t.status}]\nargs: ${JSON.stringify(t.args)}\nresult: ${t.summary}`;
        det.appendChild(tc);
      });
      div.appendChild(det);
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
    sendBtn.disabled = true; sendBtn.textContent = "Thinking...";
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
      appendChatMsg("assistant", res.reply, res.tool_traces || [], `${res.provider_id} / ${res.model}`);
    } catch (err) {
      appendChatMsg("assistant", `**Error:** ${err.message}`);
    } finally {
      sendBtn.disabled = false; sendBtn.textContent = "Send";
    }
  });

  // ===== SYSTEM COMMANDS & SHELL DOCTOR =====
  async function loadCommandPresets() {
    try {
      const list = await api("/api/commands/presets");
      $("#cmd-presets").innerHTML = list.map((p) => `
        <div class="cmd-card">
          <div class="cmd-card-head">
            <strong>${esc(p.label)}</strong>
            <span class="tag ${p.risk === "high" ? "tag-danger" : p.risk === "medium" ? "tag-warn" : "tag-ok"}">${esc(p.risk)}${p.requires_admin ? " · Admin" : ""}</span>
          </div>
          <div class="muted small">${esc(p.description)}</div>
          <div class="cmd-preview" title="${esc(p.command)}">${esc(p.command)}</div>
          <button class="btn btn-secondary btn-sm preset-run-btn" type="button" data-cmd="${esc(p.command)}" data-label="${esc(p.label)}" data-risk="${esc(p.risk)}" data-admin="${p.requires_admin}">Run</button>
        </div>
      `).join("");
      $$(".preset-run-btn").forEach((b) => b.addEventListener("click", () => {
        executeCommandWithConfirm(b.dataset.cmd, b.dataset.label, b.dataset.risk);
      }));
    } catch (e) { toast(e.message, true); }
  }

  async function executeCommandWithConfirm(cmd, label, riskHint = "medium") {
    const needsConfirm = riskHint !== "low";
    if (needsConfirm) {
      const ok = await confirmDialog(`Run: ${label}`, "Review the command below before executing it on your system.", riskHint, cmd);
      if (!ok) return;
    }
    $("#cmd-output").innerHTML = `<div class="empty-state small">Running command...</div>`;
    try {
      const res = await api("/api/commands/run", { method: "POST", body: JSON.stringify({ command: cmd, confirmed: true }) });
      $("#cmd-output").innerHTML = `
        <div class="panel">
          <div class="toolbar-row tight">
            <strong>${esc(label)} <span class="tag ${res.exit_code === 0 ? "tag-ok" : "tag-danger"}">exit ${res.exit_code}</span></strong>
            <span class="muted small mono">${res.elapsed_ms} ms · ${res.elevated ? "Admin" : "Standard"}</span>
          </div>
          <pre class="code-box">${esc(res.stdout || "(no stdout)")}${res.stderr ? "\n\nSTDERR:\n" + esc(res.stderr) : ""}</pre>
        </div>
      `;
      bootstrap();
    } catch (e) {
      $("#cmd-output").innerHTML = `<div class="error-box">${esc(e.message)}</div>`;
    }
  }

  $("#custom-cmd-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const cmd = $("#custom-cmd-input").value.trim();
    if (!cmd) return;
    executeCommandWithConfirm(cmd, "Custom Command", "high");
  });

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
          <div class="panel mt"><h2>Shell &amp; Explorer Findings</h2><div class="table-wrap"><table><thead><tr><th>Severity</th><th>Area</th><th>Summary</th><th>Fix Hint</th></tr></thead><tbody>
            ${rep.issues.map((i) => `<tr><td><span class="tag ${i.severity === "high" ? "tag-danger" : "tag-warn"}">${esc(i.severity)}</span></td><td>${esc(i.area)}</td><td>${esc(i.summary)}<div class="muted small mono">${esc(i.detail)}</div></td><td class="small">${esc(i.fix_hint)}</td></tr>`).join("")}
          </tbody></table></div></div>` : `<div class="note-banner mt"><span class="tag tag-ok">HEALTHY</span> No Explorer icon cache or shell hijack issues detected.</div>`}
        ${rep.disconnected_drives.length ? `
          <div class="panel mt"><h2>Disconnected Mapped Drives</h2><div class="table-wrap"><table><thead><tr><th>Mapping</th><th class="num">Action</th></tr></thead><tbody>
            ${rep.disconnected_drives.map((line) => {
              const m = line.match(/([A-Z]:)/);
              const drv = m ? m[1] : "";
              return `<tr><td class="mono">${esc(line)}</td><td class="num">${drv ? `<button class="btn btn-danger btn-sm disconnect-drv-btn" data-drive="${esc(drv)}" type="button">Disconnect ${esc(drv)}</button>` : ""}</td></tr>`;
            }).join("")}
          </tbody></table></div></div>` : ""}
        <div class="panel mt"><h2>Startup Entries (${rep.startups.length})</h2><div class="table-wrap"><table><thead><tr><th>Name</th><th>Source</th><th>Command</th></tr></thead><tbody>
          ${rep.startups.map((s) => `<tr><td><strong>${esc(s.name)}</strong></td><td><span class="tag tag-muted">${esc(s.source)}</span></td><td class="mono">${esc(s.command)}</td></tr>`).join("")}
        </tbody></table></div></div>
      `;
      $$(".disconnect-drv-btn").forEach((b) => b.addEventListener("click", async () => {
        const ok = await confirmDialog("Disconnect Mapped Drive", `Remove persistent mapped drive ${b.dataset.drive}?`, "medium");
        if (!ok) return;
        try { const res = await api("/api/shell-doctor/disconnect", { method: "POST", body: JSON.stringify({ drive: b.dataset.drive }) }); toast(res.message); loadDoctor(); }
        catch (err) { toast(err.message, true); }
      }));
    } catch (e) { $("#doctor-output").innerHTML = `<div class="error-box">${esc(e.message)}</div>`; }
  }
  $("#doctor-run").addEventListener("click", loadDoctor);

  // ===== AUTO-DISCOVERY, BROWSE PICKER, AUTOPILOT, AUTO-ZIP & DRAG-AND-DROP =====
  async function loadSmartFolders() {
    const box = $("#smart-folder-chips");
    if (!box) return;
    try {
      const list = await api("/api/discover");
      box.innerHTML = list.filter((t) => t.kind !== "drive").slice(0, 12).map((t) =>
        `<button type="button" class="chip smart-chip" data-path="${esc(t.path)}" title="${esc(t.path)}">${esc(t.label)} · ${esc(t.quick_human)}</button>`
      ).join("") || `<span class="muted small">No user folders detected automatically.</span>`;
      $$(".smart-chip").forEach((b) => b.addEventListener("click", () => openDropActions(b.dataset.path)));
    } catch (_) { box.innerHTML = ""; }
  }

  $$(".pick-btn").forEach((btn) => btn.addEventListener("click", async () => {
    const orig = btn.textContent;
    btn.disabled = true; btn.textContent = "...";
    try {
      const res = await api("/api/pick-path", { method: "POST", body: JSON.stringify({ mode: btn.dataset.mode || "folder" }) });
      if (res.path) {
        const inp = document.getElementById(btn.dataset.target);
        if (inp) {
          inp.value = res.path;
          if (btn.dataset.target === "cmp-in" && !$("#cmp-out").value.trim()) {
            $("#cmp-out").value = `${res.path.replace(/[\\\/]+$/, "")}.zip`;
          }
          toast(`Selected: ${res.path}`);
        }
      }
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = orig; }
  }));

  async function runAutoPilot() {
    const panel = $("#autopilot-panel");
    panel.hidden = false;
    panel.innerHTML = `<div class="empty-state small">Researching drives, user folders, safe caches, auto-zip candidates, and Windows shell health...</div>`;
    try {
      const data = await api("/api/autopilot", { method: "POST" });
      const activeCaches = (data.safe_caches || []).filter((c) => c.exists && c.bytes > 0);
      const cands = data.compress_candidates || [];
      const issues = data.shell_issues || [];
      panel.innerHTML = `
        <div class="toolbar-row">
          <div>
            <h2>Auto Pilot Plan Ready</h2>
            <div class="muted small">Safe caches: <strong>${esc(data.total_cache_human)}</strong> · Auto-zip candidates: <strong>${cands.length}</strong> · Shell issues: <strong>${issues.length}</strong></div>
          </div>
          <div class="btn-group">
            <button class="btn btn-primary btn-sm" id="ap-clean-all" type="button" ${activeCaches.length ? "" : "disabled"}>Clean Safe Caches (${esc(data.total_cache_human)})</button>
            <button class="btn btn-ghost btn-sm" id="ap-close" type="button">Dismiss</button>
          </div>
        </div>
        ${cands.length ? `
          <div class="small muted">One-click Auto-Zip candidates (optimal .7z/.zip chosen automatically):</div>
          <div class="auto-grid">
            ${cands.slice(0, 6).map((c) => `
              <div class="auto-card">
                <div class="toolbar-row tight"><strong>${esc(c.name)}</strong><span class="tag tag-ok">${esc(c.recommended_format)} L${c.recommended_level}</span></div>
                <div class="small muted">${esc(c.human)} · ${c.files} files</div>
                <div class="small muted">${esc(c.reason)}</div>
                <button class="btn btn-secondary btn-sm ap-zip-btn" type="button" data-path="${esc(c.path)}">Auto Zip Now</button>
              </div>
            `).join("")}
          </div>
        ` : `<div class="note-banner mt-sm">No large compressible folders found yet.</div>`}
      `;
      $("#ap-close").onclick = () => { panel.hidden = true; };
      $("#ap-clean-all").onclick = async () => {
        const ids = activeCaches.filter((c) => c.risk === "low").map((c) => c.id);
        if (!ids.length) return toast("No low-risk caches available.", true);
        const ok = await confirmDialog("Auto Clean Safe Caches", `Clean ${ids.length} low-risk cache folders? Logins, bookmarks, documents, and backups are untouched.`, "medium");
        if (!ok) return;
        const res = await api("/api/caches/clean", { method: "POST", body: JSON.stringify({ target_ids: ids, dry_run: false }) });
        toast(`Reclaimed ${res.reclaimed_human} safely!`);
        bootstrap(); runAutoPilot();
      };
      $$(".ap-zip-btn").forEach((b) => b.addEventListener("click", async () => {
        b.disabled = true; b.textContent = "Zipping...";
        try {
          const r = await api("/api/compress/auto", { method: "POST", body: JSON.stringify({ input: b.dataset.path, recycle_original: false }) });
          toast(`Auto-zipped (${r.result.saved_percent}% saved): ${r.result.output}`);
          b.textContent = `Done (${r.result.saved_percent}%)`;
          bootstrap();
        } catch (err) { toast(err.message, true); b.disabled = false; b.textContent = "Auto Zip Now"; }
      }));
    } catch (e) {
      panel.innerHTML = `<div class="error-box">Auto Pilot failed: ${esc(e.message)}</div>`;
    }
  }

  const azBtn = $("#autozip-scan-btn");
  if (azBtn) azBtn.addEventListener("click", async () => {
    const box = $("#autozip-candidates");
    box.innerHTML = `<div class="empty-state small">Searching your user and project folders for compressible targets...</div>`;
    azBtn.disabled = true;
    try {
      const list = await api("/api/compress/candidates", { method: "POST", body: JSON.stringify({ min_mb: 10 }) });
      if (!list.length) {
        box.innerHTML = `<div class="empty-state small">No compressible folders over 10 MB found right now.</div>`;
        return;
      }
      box.innerHTML = `<div class="auto-grid">${list.map((c) => `
        <div class="auto-card">
          <div class="toolbar-row tight"><strong>${esc(c.name)}</strong><span class="tag tag-ok">${esc(c.recommended_format)} L${c.recommended_level}</span></div>
          <div class="small mono muted">${esc(c.path)}</div>
          <div class="small muted">${esc(c.human)} · ${c.files} files · ${esc(c.reason)}</div>
          <div class="btn-group">
            <button class="btn btn-primary btn-sm az-run" type="button" data-path="${esc(c.path)}" data-rec="false">Auto Zip</button>
            <button class="btn btn-secondary btn-sm az-run" type="button" data-path="${esc(c.path)}" data-rec="true">Zip + Recycle</button>
          </div>
        </div>
      `).join("")}</div>`;
      $$(".az-run").forEach((b) => b.addEventListener("click", async () => {
        const rec = b.dataset.rec === "true";
        if (rec) {
          const ok = await confirmDialog("Auto Zip & Recycle Original", "After creating and SHA-256 verifying the archive, the original folder will be moved to Recycle Bin.", "high", b.dataset.path);
          if (!ok) return;
        }
        b.disabled = true; b.textContent = "Zipping...";
        try {
          const r = await api("/api/compress/auto", { method: "POST", body: JSON.stringify({ input: b.dataset.path, recycle_original: rec }) });
          toast(`Auto-zipped ${r.result.compressed_human} (${r.result.saved_percent}% saved)${r.recycled_original ? ", original recycled" : ""}.`);
          b.textContent = "Done";
          bootstrap();
        } catch (err) { toast(err.message, true); b.disabled = false; b.textContent = "Auto Zip"; }
      }));
    } catch (e) { box.innerHTML = `<div class="error-box">${esc(e.message)}</div>`; }
    finally { azBtn.disabled = false; }
  });

  function openDropActions(resolvedPath) {
    const m = $("#drop-modal");
    const isArchive = /\.(zip|7z|rar|tar)$/i.test(resolvedPath);
    $("#drop-modal-title").textContent = "What would you like to do?";
    $("#drop-modal-body").innerHTML = `
      <div class="code-box small">${esc(resolvedPath)}</div>
      <div class="auto-grid mt">
        <button class="btn btn-primary btn-sm" id="da-autozip" type="button">Auto Zip (optimal .7z/.zip)</button>
        <button class="btn btn-secondary btn-sm" id="da-diskmap" type="button">Open Disk Map</button>
        <button class="btn btn-secondary btn-sm" id="da-dupes" type="button">Find Duplicates</button>
        <button class="btn btn-secondary btn-sm" id="da-secrets" type="button">Scan for Secrets</button>
        ${isArchive ? `<button class="btn btn-secondary btn-sm" id="da-inspect" type="button">Inspect Archive</button>` : ""}
        <button class="btn btn-ghost btn-sm" id="da-agent" type="button">Ask AI Agent</button>
      </div>
    `;
    m.hidden = false;
    const close = () => { m.hidden = true; };
    $("#drop-modal-close").onclick = close;
    $("#da-autozip").onclick = async () => {
      close(); toast("Auto-compressing...");
      try {
        const r = await api("/api/compress/auto", { method: "POST", body: JSON.stringify({ input: resolvedPath, recycle_original: false }) });
        toast(`Saved ${r.result.saved_percent}% -> ${r.result.output}`);
        bootstrap();
      } catch (e) { toast(e.message, true); }
    };
    $("#da-diskmap").onclick = () => { close(); $("#dm-path").value = resolvedPath; switchView("diskmap"); loadDiskMap(resolvedPath); };
    $("#da-dupes").onclick = () => { close(); $("#dupes-paths").value = resolvedPath; switchView("duplicates"); $("#dupes-form").requestSubmit(); };
    $("#da-secrets").onclick = () => { close(); $("#sec-path").value = resolvedPath; switchView("vault"); $("#secrets-form").requestSubmit(); };
    const insp = $("#da-inspect");
    if (insp) insp.onclick = () => { close(); $("#arch-path").value = resolvedPath; switchView("backups"); $("#archive-form").requestSubmit(); };
    $("#da-agent").onclick = () => { close(); switchView("agent"); $("#chat-prompt").value = `Analyze ${resolvedPath} and tell me what I should clean, auto-zip, or back up.`; $("#chat-form").requestSubmit(); };
  }

  let dragDepth = 0;
  const overlay = $("#drop-overlay");
  window.addEventListener("dragenter", (e) => { e.preventDefault(); dragDepth++; overlay.hidden = false; });
  window.addEventListener("dragover", (e) => { e.preventDefault(); });
  window.addEventListener("dragleave", () => { dragDepth = Math.max(0, dragDepth - 1); if (dragDepth === 0) overlay.hidden = true; });
  window.addEventListener("drop", async (e) => {
    e.preventDefault(); dragDepth = 0; overlay.hidden = true;
    const files = e.dataTransfer && e.dataTransfer.files;
    if (!files || !files.length) return;
    const f = files[0];
    toast(`Finding "${f.name}" on your drives...`);
    try {
      const res = await api("/api/resolve-name", { method: "POST", body: JSON.stringify({ name: f.name, size: f.size > 0 ? f.size : null }) });
      if (res.matches && res.matches.length === 1) {
        openDropActions(res.matches[0]);
      } else if (res.matches && res.matches.length > 1) {
        const m = $("#drop-modal");
        $("#drop-modal-title").textContent = `Found ${res.matches.length} matches for "${f.name}"`;
        $("#drop-modal-body").innerHTML = `<div class="stack-form">${res.matches.map((mp) => `<button class="btn btn-secondary btn-sm mono match-pick" type="button" data-p="${esc(mp)}">${esc(mp)}</button>`).join("")}</div>`;
        m.hidden = false;
        $("#drop-modal-close").onclick = () => { m.hidden = true; };
        $$(".match-pick").forEach((b) => b.addEventListener("click", () => openDropActions(b.dataset.p)));
      } else {
        toast(`Could not auto-locate "${f.name}" quickly. Click Browse to select it.`, true);
      }
    } catch (err) { toast(err.message, true); }
  });

  bootstrap();
})();
