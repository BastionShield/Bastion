/* ---- Unified Blocklists & Shield Sync Engine UI (`blocklists.js`) ---- */

let blMounted = false;
let blSources = [];
let blGroups = [];
let blPendingCount = 0;
let blPendingFeedIds = new Set();
let blEditingId = null;
let blGroupEditingId = null;
let blGroupDraftIds = [];
let blPollTimer = null;
let blAutoUpdatePollTimer = null;
let blAutoUpdateAvailable = false;
let blDemoSimulation = false;
let blShieldUpdating = false;
let blSyncStartPending = false;
let blStatusLoading = true;

function lockBlocklistMutations() {
  const locked = blShieldUpdating || blSyncStartPending || blStatusLoading;
  for (const id of ["syncShieldBtn", "forceRefreshShieldBtn"]) {
    const control = byId(id);
    if (control) control.disabled = locked;
  }
  for (const id of ["badd", "bn", "bu", "blAutoUpdateToggle", "blAutoUpdateInterval", "termClear", "blPendingSyncNowBtn"]) {
    const control = byId(id);
    if (control) control.disabled = locked || (id === "blAutoUpdateToggle" && (blDemoSimulation || !blAutoUpdateAvailable || blAutoUpdateSavePending))
      || (id === "blAutoUpdateInterval" && (blDemoSimulation || !blAutoUpdateAvailable || blAutoUpdateSavePending || byId("blAutoUpdateToggle")?.getAttribute("aria-checked") !== "true"));
  }
  byId("tLists")?.querySelectorAll("button:not([data-bl-copy-url]), input[data-bl-group-choice], input[id^='blEditNameIn_']").forEach(control => {
    control.disabled = locked || (control.hasAttribute("data-bl-toggle") && blFeedTogglePendingIds.has(Number(control.dataset.blToggle)));
  });
}
let blAutoUpdateSavePending = false;
const blFeedTogglePendingIds = new Set();

function positionBlocklistGroupEditor() {
  if (blGroupEditingId === null) return;
  const table = byId("tLists");
  const fid = Number(blGroupEditingId);
  const editor = table?.querySelector(`[data-bl-target-editor="${fid}"]`);
  const anchor = table?.querySelector(`[data-bl-edit-groups="${fid}"]`);
  if (!editor || !anchor) return;

  const rect = anchor.getBoundingClientRect();
  const margin = 8;
  const width = Math.min(280, Math.max(180, innerWidth - margin * 2));
  editor.style.width = `${width}px`;
  let left = Math.min(Math.max(margin, rect.left), innerWidth - width - margin);
  let top = rect.bottom + 6;
  const height = editor.getBoundingClientRect().height;
  if (top + height > innerHeight - margin) top = rect.top - height - 6;
  top = Math.min(Math.max(margin, top), innerHeight - height - margin);
  editor.style.left = `${left}px`;
  editor.style.top = `${top}px`;
}

window.addEventListener("scroll", positionBlocklistGroupEditor, true);
window.addEventListener("resize", positionBlocklistGroupEditor);

function getListsRootEl() {
  return byId("v-lists") || byId("view-lists") || document.querySelector('#v-rules [data-view-subpanel="blocklists"]');
}

function formatSourceUrlHostPath(rawUrl) {
  try {
    const u = new URL(rawUrl);
    const p = (u.pathname || "/").replace(/\/+$/, "");
    return `${u.host}${p}`;
  } catch (_) {
    return String(rawUrl || "");
  }
}

function mountBlocklistsDom() {
  const root = getListsRootEl();
  if (!root) return;
  if (blMounted && byId("tLists")) return;
  blMounted = true;

  root.innerHTML = `
    <header class="top">
      <h1>Blocklists</h1>
      <div class="sw">
        <button type="button" class="btn" id="forceRefreshShieldBtn" title="Bypass local 24h feed cache and re-download all enabled feeds from upstream">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-9-9c2.52 0 4.93 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/></svg>
          <span>Force Refresh All Feeds</span>
        </button>
        <button type="button" class="btn pri" id="syncShieldBtn">
          <span class="spin"></span>
          <svg id="shieldSyncIcon" width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/><path d="M9 12l2 2 4-4"/></svg>
          <span id="syncShieldLbl">Sync Shield</span>
        </button>
      </div>
    </header>
    <p class="tab-description-header">Manage all DNS blocklist feeds in one unified list. Toggle, rename, delete, or add new blocklist URLs—changes are staged without interrupting DNS until you click <b>Sync Shield</b>.</p>
    <div id="blDemoSyncNotice" role="status" style="display:none;margin:0 0 14px;padding:10px 12px;border:1px solid color-mix(in srgb,var(--warn) 45%,var(--line));border-radius:8px;background:color-mix(in srgb,var(--warn) 10%,var(--panel));color:var(--tx);font-size:12px;line-height:1.5">Demo limitation: Shield feed syncing is disabled here. This demo uses isolated sample data and is not connected to a DNS resolver; syncing feeds will not update a real Shield database.</div>

    <div id="shieldBanner" class="shield-banner" hidden>
      <div class="row" style="justify-content:space-between">
        <span id="shieldStatusTxt" style="font-weight:600;color:var(--accent)">Syncing Shield Database…</span>
        <span id="shieldCountTxt" class="mono" style="color:var(--mut);font-size:12px">0 domains compiled</span>
      </div>
      <div class="shield-track"><div id="shieldFill" class="shield-fill"></div></div>
      <div id="shieldBackgroundNotice" class="shield-background-notice" role="status" aria-live="polite" hidden>
        This update is running in the background. You can keep using Bastion; the current Shield rules stay active until the new set is ready.
      </div>
    </div>

    <div id="blPendingNotice" class="bl-pending-strip hidden" hidden>
      <div class="row" style="gap:10px">
        <span class="bl-origin-pill pending">PENDING SYNC</span>
        <span id="blPendingNoticeTxt">You have staged blocklist changes waiting to be compiled into <code>shield.db</code>.</span>
      </div>
      <button type="button" class="btn sm warn" id="blPendingSyncNowBtn">Compile &amp; Sync Now</button>
    </div>

    <div class="bl-summary">
      <div class="bl-stat">
        <span>Feeds selected for next sync</span>
        <b class="mono" id="blActiveCount">0 / 0</b>
        <small id="blOriginSplitSub">0 enabled feeds</small>
      </div>
      <div class="bl-stat">
        <span>Unique rules across target groups</span>
        <b class="mono" id="ruleTotal">0</b>
        <small>O(1) In-Memory Set Active</small>
      </div>
      <div class="bl-stat">
        <span>Last Shield Sync</span>
        <b class="mono" id="blLastSync" style="font-size:15px">never</b>
        <small id="blCacheSub">Local feed cache ready</small>
      </div>
      <div class="bl-stat">
        <span>Shield &amp; Sync Engine</span>
        <b class="mono" id="blEngineState" style="font-size:15px;color:var(--ok)">Ready</b>
        <small id="blEngineDetail" hidden></small>
      </div>
    </div>

    <section class="bl-auto-update card" aria-labelledby="blAutoUpdateTitle">
      <div class="bl-auto-update-copy">
        <h2 id="blAutoUpdateTitle">Automatic blocklist updates</h2>
        <p>Check enabled feeds on a schedule in the background; the active Shield set stays in use until the update is ready. Staged feed changes still wait for manual Sync Shield.</p>
        <small id="blAutoLastUpdate" class="mono">Last update: Never</small>
        <small id="blAutoUpdateHelp" class="bl-auto-update-help" hidden></small>
      </div>
      <div class="bl-auto-update-controls">
        <label class="bl-auto-update-toggle-label" for="blAutoUpdateToggle">Auto update</label>
        <button type="button" class="tg bl-auto-update-toggle" id="blAutoUpdateToggle" role="switch" aria-checked="false" aria-label="Automatic blocklist updates" title="Automatic blocklist updates are off" disabled></button>
        <label for="blAutoUpdateInterval">Check every</label>
        <select id="blAutoUpdateInterval" aria-label="Automatic blocklist update interval">
          <option value="6">6 hours</option>
          <option value="12">12 hours</option>
          <option value="24" selected>24 hours</option>
          <option value="48">48 hours</option>
          <option value="168">7 days</option>
        </select>
      </div>
    </section>

    <div class="sec-title">
      <span>Blocklist Feeds (Adblock \`||domain^\`, Hosts \`0.0.0.0\`, or Plain Domains)</span>
      <span class="mono" id="customFeedCount" style="font-weight:normal;color:var(--mut);font-size:12px">0 feeds</span>
    </div>
    <div class="card" style="margin-bottom:14px">
      <h2>
        <span>Add Blocklist URL</span>
        <small>Checked against existing feeds for duplicates</small>
      </h2>
      <div class="row" style="align-items:flex-start">
        <input id="bn" placeholder="Feed Label (auto-detected if blank)" aria-label="Blocklist Name" style="flex:1;min-width:185px">
        <textarea id="bu" class="mono" placeholder="https://raw.githubusercontent.com/.../hosts.txt" aria-label="Blocklist URLs" rows="3" style="flex:2.5;min-width:250px;min-height:76px;resize:vertical;background:var(--panel2);border:1px solid var(--line);border-radius:7px;padding:6px 10px;color:var(--tx);font:inherit"></textarea>
        <button type="button" class="btn pri" id="badd">+ Add Feed</button>
      </div>
      <small style="display:block;margin-top:8px;color:var(--mut);font-size:11px;line-height:1.45">Paste one URL per line or separate multiple URLs with commas. Each URL is added as its own staged feed; click Sync Shield to compile them.</small>
      <div id="blDupWarnBanner" class="sec-warn-banner hidden" style="margin-top:10px;margin-bottom:0" hidden></div>
    </div>

    <div class="card">
      <div class="tw" style="max-height:460px">
        <table id="tLists"></table>
      </div>
    </div>

    <div class="term-wrap">
      <div class="term-head">
        <div class="term-dots">
          <i style="background:#ff5f56"></i>
          <i style="background:#ffbd2e"></i>
          <i style="background:#27c93f"></i>
          <span style="margin-left:6px">bastion-shield — live sync &amp; cache console</span>
        </div>
        <button type="button" class="btn sm" id="termClear" style="padding:2px 8px;font-size:11px">Clear</button>
      </div>
      <div class="term-body" id="termOut" aria-live="polite"><div class="term-line mut">[ready] Shield &amp; Sync engine idle. Toggle any feed to stage changes, then click "Sync Shield" to compile.</div></div>
    </div>
  `;

  bindBlocklistsEvents();
}

function renderSyncButtonAndBanner(sh = {}) {
  const isUpdating = Boolean(sh.updating);
  const wasUpdating = blShieldUpdating;
  blShieldUpdating = isUpdating;
  if (isUpdating && !wasUpdating) {
    blEditingId = null;
    blGroupEditingId = null;
    blGroupDraftIds = [];
    renderUnifiedFeedsTable();
  }
  const syncBtn = byId("syncShieldBtn");
  const forceBtn = byId("forceRefreshShieldBtn");
  const syncLbl = byId("syncShieldLbl");
  const syncIcon = byId("shieldSyncIcon");
  const pendingBanner = byId("blPendingNotice");
  const pendingTxt = byId("blPendingNoticeTxt");

  if (forceBtn) forceBtn.disabled = isUpdating || blSyncStartPending || blStatusLoading;

  if (syncBtn) {
    syncBtn.disabled = isUpdating || blSyncStartPending || blStatusLoading;
    syncBtn.classList.toggle("busy", isUpdating);
    if (syncIcon) syncIcon.style.display = isUpdating ? "none" : "inline-block";

    if (isUpdating) {
      syncBtn.classList.remove("sync-needed-pulse");
      if (syncLbl) syncLbl.textContent = "Syncing Shield…";
    } else if (blPendingCount > 0) {
      syncBtn.classList.add("sync-needed-pulse");
      if (syncLbl) {
        syncLbl.textContent = `Sync Needed (${blPendingCount} change${blPendingCount === 1 ? "" : "s"})`;
      }
    } else {
      syncBtn.classList.remove("sync-needed-pulse");
      if (syncLbl) syncLbl.textContent = "Sync Shield";
    }
  }

  if (pendingBanner) {
    const showPending = !isUpdating && blPendingCount > 0;
    pendingBanner.classList.toggle("hidden", !showPending);
    pendingBanner.hidden = !showPending;
    if (pendingTxt && showPending) {
      pendingTxt.innerHTML = `<b>${blPendingCount} staged change${blPendingCount === 1 ? "" : "s"}</b> waiting to be compiled. Unchanged feeds will load from local disk cache in ~1–2s.`;
    }
  }

  const banner = byId("shieldBanner");
  if (banner) {
    banner.hidden = !isUpdating;
    const backgroundNotice = byId("shieldBackgroundNotice");
    if (backgroundNotice) backgroundNotice.hidden = !isUpdating;
    if (isUpdating) {
      if (byId("shieldStatusTxt")) {
        byId("shieldStatusTxt").textContent = sh.current_source
          ? `Processing ${sh.current_source} (${sh.sources_done || 0}/${sh.sources_total || 0})…`
          : (sh.status_detail || "Compiling Shield Database…");
      }
      if (byId("shieldCountTxt")) {
        byId("shieldCountTxt").textContent = `${fmt(sh.rules_parsed || 0)} unique domains`;
      }
      if (byId("shieldFill")) {
        byId("shieldFill").style.width = `${Math.max(5, Number(sh.progress_pct || 0))}%`;
      }
    }
  }

  const stEl = byId("blEngineState");
  const dtEl = byId("blEngineDetail");
  if (stEl) {
    if (isUpdating) {
      stEl.textContent = "Syncing…";
      stEl.style.color = "var(--accent)";
    } else if (blPendingCount > 0) {
      stEl.textContent = `Pending Sync (${blPendingCount})`;
      stEl.style.color = "var(--guard)";
    } else if (sh.status === "error") {
      stEl.textContent = "Sync Error";
      stEl.style.color = "var(--blk)";
    } else if (sh.status === "warning") {
      stEl.textContent = "Warning";
      stEl.style.color = "var(--guard)";
    } else {
      stEl.textContent = sh.status_label || "Healthy";
      stEl.style.color = "var(--ok)";
    }
  }
  if (dtEl) {
    const detailStr = sh.status_detail || sh.last_error || "";
    dtEl.hidden = !detailStr;
    dtEl.textContent = detailStr;
  }
  lockBlocklistMutations();

  if (byId("blLastSync") && sh.last_completed) {
    byId("blLastSync").textContent = ago(sh.last_completed);
  }

  const termOut = byId("termOut");
  if (termOut && Array.isArray(sh.logs) && sh.logs.length) {
    const html = sh.logs.map(line => {
      const low = String(line).toLowerCase();
      const cls = low.includes("error:") ? "err" : low.includes("warning:") || low.includes("staged") ? "warn" : low.includes("complete") || low.includes("loaded") ? "ok" : "";
      return `<div class="term-line ${cls}">${esc(line)}</div>`;
    }).join("");
    if (termOut.innerHTML !== html) {
      termOut.innerHTML = html;
      termOut.scrollTop = termOut.scrollHeight;
    }
  }
}

function renderShieldState(sh) {
  if (!sh || typeof sh !== "object") return;
  if (typeof sh.pending_changes === "number") {
    blPendingCount = sh.pending_changes;
  }
  if (Array.isArray(sh.pending_feed_ids)) {
    blPendingFeedIds = new Set(sh.pending_feed_ids.map(Number));
  }
  if (!blMounted) return;
  renderSyncButtonAndBanner(sh);
}

function renderUnifiedFeedsTable() {
  const el = byId("tLists");
  if (!el) return;

  const feeds = [...blSources].sort((a, b) => {
    const enDiff = Number(Boolean(b.enabled)) - Number(Boolean(a.enabled));
    if (enDiff !== 0) return enDiff;
    return String(a.display_name || a.name || "").localeCompare(String(b.display_name || b.name || ""));
  });

  if (byId("customFeedCount")) {
    byId("customFeedCount").textContent = `${fmt(feeds.length)} feed${feeds.length === 1 ? "" : "s"}`;
  }

  if (!feeds.length) {
    el.innerHTML = `<tbody><tr><td class="empty" colspan="7">No blocklist feeds configured yet. Add a feed URL above to get started.</td></tr></tbody>`;
    return;
  }

  const colsUnified = [
    ["Enabled", r => {
      const isEn = Boolean(r.enabled);
      return `<button type="button" class="tg" data-bl-toggle="${r.id}" role="switch" aria-checked="${isEn ? "true" : "false"}" aria-label="Enable or disable ${esc(r.display_name || r.name)}" title="Toggle feed (stages change)" ${blFeedTogglePendingIds.has(Number(r.id)) ? "disabled" : ""}></button>`;
    }, "bl-col-enabled"],
    ["Label", r => {
      const isEditing = Number(blEditingId) === Number(r.id);
      if (isEditing) {
        return `<div class="row" style="gap:6px;flex-wrap:nowrap">
          <input id="blEditNameIn_${r.id}" value="${esc(r.display_name || r.name)}" style="padding:3px 7px;font-size:12px;width:195px">
          <button type="button" class="btn sm pri" data-bl-save-edit="${r.id}">Save</button>
          <button type="button" class="btn sm" data-bl-cancel-edit="${r.id}">Cancel</button>
        </div>`;
      }
      return `<div class="row" style="gap:7px;flex-wrap:nowrap">
        <b style="color:var(--tx)" title="${esc(r.description || r.display_name || r.name)}">${esc(r.display_name || r.name)}</b>
        <button type="button" class="bl-icon-btn" data-bl-edit-name="${r.id}" title="Edit feed label">✎</button>
      </div>`;
    }],
    ["Target Groups", r => {
      const isEditing = Number(blGroupEditingId) === Number(r.id);
      const selected = Array.isArray(r.target_group_ids) && r.target_group_ids.length ? r.target_group_ids : [1];
      const editorSelected = isEditing ? blGroupDraftIds : selected;
      const selectedNames = selected.map(id => blGroups.find(g => Number(g.id) === Number(id))?.name || (Number(id) === 1 ? "All" : `Group ${id}`));
      const badges = selectedNames.map(name => `<span class="bl-target-group-badge">${esc(name)}</span>`).join("");
      const options = isEditing ? blGroups.map(group => {
        const checked = editorSelected.some(id => Number(id) === Number(group.id));
        return `<label class="bl-target-group-option"><input type="checkbox" data-bl-group-choice="${Number(group.id)}" ${checked ? "checked" : ""}><span>${esc(group.name)}</span></label>`;
      }).join("") : "";
      return `<div class="bl-target-group-cell"><div class="bl-target-group-badges">${badges}</div><button type="button" class="bl-icon-btn" data-bl-edit-groups="${r.id}" aria-label="Edit target groups for ${esc(r.display_name || r.name)}">Edit</button>
      ${isEditing ? `<div class="bl-target-group-editor" data-bl-target-editor="${r.id}">
        <div class="bl-target-group-editor-head"><b>Target groups — ${esc(r.display_name || r.name)}</b><button type="button" class="bl-target-group-close" data-bl-close-groups="${r.id}" aria-label="Close group editor" title="Close">×</button></div>
        <div class="bl-target-group-options">${options}</div>
        <small>At least one group is required. Changes apply after Sync Shield.</small>
        <div class="bl-target-group-editor-actions"><button type="button" class="btn sm" data-bl-cancel-groups="${r.id}">Cancel</button><button type="button" class="btn sm pri" data-bl-save-groups="${r.id}">Save</button></div>
      </div>` : ""}</div>`;
    }, "bl-col-target-groups"],
    ["Source Domain & Path", r => {
      const hostPath = formatSourceUrlHostPath(r.url);
      return `<div class="row" style="gap:6px;flex-wrap:nowrap;max-width:390px">
        <span class="mono bl-url" title="${esc(r.url)}"><a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer">${esc(hostPath)}</a></span>
        <button type="button" class="bl-icon-btn" data-bl-copy-url="${esc(r.url)}" title="Copy full feed URL">Copy URL</button>
      </div>`;
    }, "mono"],
    ["Compiled Rules", r => {
      const isPending = Boolean(r.pending_sync || blPendingFeedIds.has(Number(r.id)));
      if (isPending) {
        return `<span class="bl-origin-pill pending">Pending Sync</span>`;
      }
      if (!r.enabled) {
        return `<span class="mono" style="color:var(--mut)">Disabled</span>`;
      }
      const cacheBadge = r.is_cached ? ` <span class="pill allow" style="font-size:10px;padding:0 6px">Cached</span>` : "";
      return `<span class="mono" style="color:var(--ok);font-weight:600">${fmt(r.domain_count || r.rule_count || 0)}</span>${cacheBadge}`;
    }, "mono"],
    ["Status / Last Sync", r => {
      const isPending = Boolean(r.pending_sync || blPendingFeedIds.has(Number(r.id)));
      if (isPending) {
        return `<span class="mono" style="color:var(--guard);font-weight:600" title="The staged feed configuration is not active until Sync Shield completes">Pending Sync</span>`;
      }
      if (r.last_error) {
        return `<span class="mono" style="color:var(--blk)" title="${esc(r.last_error)}">Error: ${esc(r.last_error.slice(0, 36))}</span>`;
      }
      return `<span class="mono" style="color:var(--mut)">${r.last_synced_at ? ago(r.last_synced_at) : "Not synced yet"}</span>`;
    }, "mono"],
    ["Actions", r => `<button type="button" class="btn sm dan" data-bl-delete="${r.id}" data-bl-del-name="${esc(r.display_name || r.name)}">Delete</button>`, "bl-col-actions"]
  ];

  tbl(el, feeds, colsUnified);
  positionBlocklistGroupEditor();
  lockBlocklistMutations();
}

function renderBlocklistsOverview(data = {}) {
  if (Object.prototype.hasOwnProperty.call(data, "demo_simulation")) {
    blDemoSimulation = Boolean(data.demo_simulation);
    const demoNotice = byId("blDemoSyncNotice");
    if (demoNotice) demoNotice.style.display = blDemoSimulation ? "block" : "none";
  }
  if (Array.isArray(data.sources)) {
    blSources = data.sources;
    allBlocklistSources = data.sources;
  }
  if (Array.isArray(data.groups)) blGroups = data.groups;
  const sh = data.shield || data.gravity || {};
  if (typeof data.pending_changes === "number") {
    blPendingCount = data.pending_changes;
  } else if (typeof sh.pending_changes === "number") {
    blPendingCount = sh.pending_changes;
  }
  if (Array.isArray(sh.pending_feed_ids)) {
    blPendingFeedIds = new Set(sh.pending_feed_ids.map(Number));
  }

  const totalFeeds = blSources.length;
  const enabledFeeds = blSources.filter(s => Boolean(s.enabled)).length;
  const cachedCount = blSources.filter(s => Boolean(s.is_cached)).length;

  if (byId("blActiveCount")) {
    byId("blActiveCount").textContent = `${enabledFeeds} / ${totalFeeds}`;
  }
  if (byId("blOriginSplitSub")) {
    byId("blOriginSplitSub").textContent = `${enabledFeeds} active feed${enabledFeeds === 1 ? "" : "s"}`;
  }
  if (typeof data.total_rules === "number" && byId("ruleTotal")) {
    byId("ruleTotal").textContent = fmt(data.total_rules);
  }
  if (byId("blCacheSub")) {
    byId("blCacheSub").textContent = `${cachedCount} feed${cachedCount === 1 ? "" : "s"} cached in cache/feeds/`;
  }

  renderUnifiedFeedsTable();
  renderSyncButtonAndBanner(sh);
  if (Object.prototype.hasOwnProperty.call(data, "auto_update")) {
    if (data.auto_update && typeof data.auto_update === "object") renderAutoUpdateControls(data.auto_update);
    else renderAutoUpdateUnavailable();
  } else if (!blAutoUpdateAvailable) {
    renderAutoUpdateUnavailable();
  }
}

function renderAutoUpdateControls(config = {}, confirmedSave = false) {
  if (blAutoUpdateSavePending && !confirmedSave) return;
  const toggle = byId("blAutoUpdateToggle");
  const interval = byId("blAutoUpdateInterval");
  const last = byId("blAutoLastUpdate");
  if (!toggle || !interval || !last) return;
  blAutoUpdateAvailable = true;
  toggle.disabled = blDemoSimulation || blAutoUpdateSavePending;
  const help = byId("blAutoUpdateHelp");
  if (help) help.hidden = true;
  const enabled = Boolean(config.enabled);
  toggle.setAttribute("aria-checked", String(enabled));
  toggle.title = `Automatic blocklist updates are ${enabled ? "on" : "off"}`;
  interval.disabled = !enabled || blDemoSimulation || blAutoUpdateSavePending;
  if (document.activeElement !== interval && config.interval_hours) {
    interval.value = String(config.interval_hours);
  }
  const stamp = Number(config.last_update_at || 0);
  last.textContent = stamp > 0 ? `Last update: ${new Date(stamp * 1000).toLocaleString()}` : "Last update: Never";
  lockBlocklistMutations();
}

function renderAutoUpdateUnavailable() {
  blAutoUpdateAvailable = false;
  const toggle = byId("blAutoUpdateToggle");
  const interval = byId("blAutoUpdateInterval");
  const help = byId("blAutoUpdateHelp");
  if (toggle) toggle.disabled = true;
  if (interval) interval.disabled = true;
  if (help) {
    help.textContent = "This Bastion server is missing the auto-update API. Copy the updated web/app.py and core/blocklists.py files to it, then restart Bastion.";
    help.hidden = false;
  }
  lockBlocklistMutations();
}

async function saveAutoUpdateSettings() {
  if (blDemoSimulation || blAutoUpdateSavePending || blShieldUpdating || blSyncStartPending) return;
  const toggle = byId("blAutoUpdateToggle");
  const interval = byId("blAutoUpdateInterval");
  if (!toggle || !interval) return;
  blAutoUpdateSavePending = true;
  toggle.disabled = true;
  interval.disabled = true;
  try {
    const res = await api("/api/blocklists", {
      action: "auto_update",
      enabled: toggle.getAttribute("aria-checked") === "true",
      interval_hours: Number(interval.value)
    });
    renderAutoUpdateControls(res.auto_update || {}, true);
    toast(res.auto_update?.enabled ? "Automatic blocklist updates enabled" : "Automatic blocklist updates disabled");
  } catch (err) {
    if (String(err.message).toLowerCase().includes("unknown action")) {
      renderAutoUpdateUnavailable();
      toast("The running Bastion server needs the updated auto-update files and a restart");
    } else {
      toast(err.message || "Could not save automatic update settings");
      loadLists();
    }
  } finally {
    blAutoUpdateSavePending = false;
    if (toggle) toggle.disabled = !blAutoUpdateAvailable || blDemoSimulation;
    if (interval) interval.disabled = !blAutoUpdateAvailable || blDemoSimulation || toggle.getAttribute("aria-checked") !== "true";
    lockBlocklistMutations();
  }
}

function startAutoUpdateStatusPolling() {
  if (blAutoUpdatePollTimer) return;
  blAutoUpdatePollTimer = setInterval(async () => {
    const root = getListsRootEl();
    if (document.hidden || !root || root.getClientRects().length === 0) return;
    try {
      const data = await api("/api/blocklists");
      blStatusLoading = false;
      if (data.auto_update) renderAutoUpdateControls(data.auto_update);
      else renderAutoUpdateUnavailable();
      renderSyncButtonAndBanner(data.shield || data.gravity || {});
    } catch (_) {}
  }, 30000);
}

async function handleStagedToggle(feedId, nextEnabled) {
  if (blShieldUpdating || blSyncStartPending) return;
  const numId = Number(feedId);
  if (blFeedTogglePendingIds.has(numId)) return;
  blFeedTogglePendingIds.add(numId);
  const target = blSources.find(s => Number(s.id) === numId);
  if (target) {
    target.enabled = nextEnabled ? 1 : 0;
    target.pending_sync = true;
  }
  blPendingFeedIds.add(numId);
  blPendingCount += 1;
  renderUnifiedFeedsTable();
  renderSyncButtonAndBanner({updating: false});

  try {
    const res = await api(`/api/blocklists/${encodeURIComponent(numId)}/toggle`, {
      id: numId,
      enabled: Boolean(nextEnabled)
    }, "PATCH");
    renderBlocklistsOverview(res);
    toast(`${nextEnabled ? "Enabled" : "Disabled"} "${target ? (target.display_name || target.name) : "Feed"}" — Click Sync Shield to apply`);
  } catch (err) {
    toast(err.message || "Failed to stage feed toggle");
    loadLists();
  } finally {
    blFeedTogglePendingIds.delete(numId);
    renderUnifiedFeedsTable();
  }
}

async function triggerShieldSyncRun(forceRefresh = false) {
  if (blShieldUpdating || blSyncStartPending) return;
  if (blDemoSimulation) {
    const message = "This is a simulated demo using isolated sample data. Shield feed syncing is unavailable here and will not update a live DNS resolver.";
    if (typeof confirmInApp === "function") {
      confirmInApp({
        title: "Shield sync unavailable in demo",
        message,
        confirmLabel: "Understood",
        cancelLabel: "Close",
        danger: false
      });
    } else {
      toast(message);
    }
    return;
  }
  const syncBtn = byId("syncShieldBtn");
  blSyncStartPending = true;
  lockBlocklistMutations();
  if (syncBtn) syncBtn.disabled = true;
  try {
    const res = await api("/api/blocklists", {
      action: forceRefresh ? "force_refresh" : "sync",
      force_refresh: Boolean(forceRefresh)
    });
    renderBlocklistsOverview(res);
    toast("Shield update started in the background. You can continue using Bastion.");
    startShieldSyncStatusPolling();
  } catch (err) {
    if (syncBtn) syncBtn.disabled = false;
    toast(err.message || "Failed to start Shield Sync");
  } finally {
    blSyncStartPending = false;
    lockBlocklistMutations();
  }
}

function startShieldSyncStatusPolling() {
  if (blPollTimer) clearInterval(blPollTimer);
  blPollTimer = setInterval(async () => {
    try {
      const d = await api("/api/blocklists");
      blStatusLoading = false;
      renderBlocklistsOverview(d);
      const sh = d.shield || d.gravity || {};
      if (!sh.updating) {
        clearInterval(blPollTimer);
        blPollTimer = null;
        if (sh.status === "error") {
          toast("Shield Sync failed — " + (sh.last_error || "check the Shield update log"));
        } else if (typeof sh.added_rules === "number" && typeof sh.removed_rules === "number") {
          toast(`Shield Sync complete — ${fmt(sh.added_rules)} added, ${fmt(sh.removed_rules)} removed; ${fmt(d.total_rules || 0)} unique rules across target groups active`);
        } else {
          toast(`Shield Sync complete — ${fmt(d.total_rules || 0)} unique domains across target groups active`);
        }
      }
    } catch (_) {
      clearInterval(blPollTimer);
      blPollTimer = null;
    }
  }, 850);
}

function bindBlocklistsEvents() {
  on(byId("syncShieldBtn"), "click", () => triggerShieldSyncRun(false));
  on(byId("blPendingSyncNowBtn"), "click", () => triggerShieldSyncRun(false));
  on(byId("forceRefreshShieldBtn"), "click", () => triggerShieldSyncRun(true));
  on(byId("blAutoUpdateToggle"), "click", async () => {
    const toggle = byId("blAutoUpdateToggle");
    if (!toggle || toggle.disabled) return;
    toggle.setAttribute("aria-checked", String(toggle.getAttribute("aria-checked") !== "true"));
    await saveAutoUpdateSettings();
  });
  on(byId("blAutoUpdateInterval"), "change", saveAutoUpdateSettings);

  on(byId("badd"), "click", async () => {
    if (blShieldUpdating || blSyncStartPending) return;
    const nameIn = byId("bn");
    const urlIn = byId("bu");
    const warnEl = byId("blDupWarnBanner");
    const name = (nameIn?.value || "").trim();
    const urls = (urlIn?.value || "").split(/[\n\r,]+/).map(url => url.trim()).filter(Boolean);

    if (warnEl) {
      warnEl.classList.add("hidden");
      warnEl.hidden = true;
      warnEl.innerHTML = "";
    }

    if (!urls.length) {
      urlIn?.focus();
      return toast("Enter a blocklist URL first");
    }

    const btn = byId("badd");
    if (btn) btn.disabled = true;
    try {
      let added = 0;
      const failures = [];
      let latest;
      for (const [index, url] of urls.entries()) {
        try {
          latest = await api("/api/blocklists/custom", {
            action: "add",
            name: name ? (urls.length > 1 ? `${name} ${index + 1}` : name) : "",
            url,
            category: "Custom"
          });
          added += 1;
        } catch (err) {
          failures.push({url, message: err.message || "Could not add blocklist URL"});
        }
      }

      if (added && !failures.length) {
        if (nameIn) nameIn.value = "";
        if (urlIn) urlIn.value = "";
      } else if (failures.length && urlIn) {
        urlIn.value = failures.map(item => item.url).join("\n");
      }
      try { latest = await api("/api/blocklists"); } catch (_) {}
      if (latest) renderBlocklistsOverview(latest);

      if (failures.length && warnEl) {
        warnEl.classList.remove("hidden");
        warnEl.hidden = false;
        const details = failures.map(item => `<li><code>${esc(item.url)}</code> — ${esc(item.message)}</li>`).join("");
        warnEl.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" style="flex:none"><path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg><div><b>${added} of ${urls.length} feeds added.</b><ul style="margin:6px 0 0;padding-left:18px">${details}</ul></div>`;
      }
      if (!failures.length) toast(`${added} feed${added === 1 ? "" : "s"} staged — click Sync Shield to compile`);
      else toast(`${added} of ${urls.length} feeds added; see details below`);
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("bu"), "keydown", e => {
    if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
      e.preventDefault();
      byId("badd")?.click();
    }
  });

  on(document, "pointerdown", e => {
    if (blGroupEditingId === null) return;
    if (e.target.closest(".bl-target-group-editor") || e.target.closest("[data-bl-edit-groups]")) return;
    blGroupEditingId = null;
    blGroupDraftIds = [];
    renderUnifiedFeedsTable();
  });
  on(document, "keydown", e => {
    if (e.key === "Escape" && blGroupEditingId !== null) {
      blGroupEditingId = null;
      blGroupDraftIds = [];
      renderUnifiedFeedsTable();
    }
  });

  on(byId("tLists"), "click", async e => {
    if ((blShieldUpdating || blSyncStartPending) && !e.target.closest("[data-bl-copy-url]")) return;
    const editGroupsBtn = e.target.closest("[data-bl-edit-groups]");
    if (editGroupsBtn) {
      const fid = Number(editGroupsBtn.dataset.blEditGroups);
      if (Number(blGroupEditingId) === fid) {
        blGroupEditingId = null;
        blGroupDraftIds = [];
      } else {
        const source = blSources.find(item => Number(item.id) === fid);
        blGroupEditingId = fid;
        blGroupDraftIds = [...(source?.target_group_ids?.length ? source.target_group_ids : [1])].map(Number);
      }
      renderUnifiedFeedsTable();
      return;
    }

    const closeGroupsBtn = e.target.closest("[data-bl-close-groups], [data-bl-cancel-groups]");
    if (closeGroupsBtn) {
      blGroupEditingId = null;
      blGroupDraftIds = [];
      renderUnifiedFeedsTable();
      return;
    }

    const saveGroupsBtn = e.target.closest("[data-bl-save-groups]");
    if (saveGroupsBtn) {
      const fid = Number(saveGroupsBtn.dataset.blSaveGroups);
      saveGroupsBtn.disabled = true;
      try {
        const res = await api("/api/blocklists", {
          action: "set_groups",
          id: fid,
          target_group_ids: blGroupDraftIds.length ? blGroupDraftIds : [1]
        });
        blGroupEditingId = null;
        blGroupDraftIds = [];
        renderBlocklistsOverview(res);
        toast(res.message || "Target groups staged for Sync Shield");
      } catch (err) {
        saveGroupsBtn.disabled = false;
        toast(err.message || "Could not save target groups");
      }
      return;
    }

    const tg = e.target.closest("[data-bl-toggle]");
    if (tg) {
      const fid = Number(tg.dataset.blToggle);
      const curOn = tg.getAttribute("aria-checked") === "true";
      handleStagedToggle(fid, !curOn);
      return;
    }

    const copyBtn = e.target.closest("[data-bl-copy-url]");
    if (copyBtn) {
      const u = copyBtn.dataset.blCopyUrl || "";
      let copied = false;
      try {
        await navigator.clipboard.writeText(u);
        copied = true;
      } catch (_) {
        // Plain-HTTP dashboards have no navigator.clipboard, so copy through a hidden field.
        const field = document.createElement("textarea");
        field.value = u;
        field.setAttribute("readonly", "");
        field.style.cssText = "position:fixed;top:0;left:0;opacity:0";
        document.body.appendChild(field);
        field.select();
        try { copied = document.execCommand("copy"); } catch (_) { copied = false; }
        field.remove();
      }
      toast(copied ? "Copied feed URL to clipboard" : `Copy failed. Select the URL manually: ${u}`);
      return;
    }

    const editBtn = e.target.closest("[data-bl-edit-name]");
    if (editBtn) {
      blEditingId = Number(editBtn.dataset.blEditName);
      renderUnifiedFeedsTable();
      setTimeout(() => byId(`blEditNameIn_${blEditingId}`)?.focus(), 20);
      return;
    }

    const cancelEditBtn = e.target.closest("[data-bl-cancel-edit]");
    if (cancelEditBtn) {
      blEditingId = null;
      renderUnifiedFeedsTable();
      return;
    }

    const saveEditBtn = e.target.closest("[data-bl-save-edit]");
    if (saveEditBtn) {
      const fid = Number(saveEditBtn.dataset.blSaveEdit);
      const newLbl = (byId(`blEditNameIn_${fid}`)?.value || "").trim();
      if (!newLbl) return toast("Label cannot be empty");
      saveEditBtn.disabled = true;
      try {
        const res = await api(`/api/blocklists/${encodeURIComponent(fid)}`, {
          action: "rename",
          id: fid,
          name: newLbl
        }, "PATCH");
        blEditingId = null;
        renderBlocklistsOverview(res);
        toast(`Renamed feed to "${newLbl}"`);
      } catch (err) {
        saveEditBtn.disabled = false;
        toast(err.message || "Failed to update label");
      }
      return;
    }

    const delBtn = e.target.closest("[data-bl-delete]");
    if (delBtn) {
      const fid = Number(delBtn.dataset.blDelete);
      const dName = delBtn.dataset.blDelName || `Feed #${fid}`;
      const accepted = await confirmInApp({
        title: "Delete blocklist feed?",
        message: `Delete "${dName}"? Its active rules remain until you Sync Shield.`,
        confirmLabel: "Delete feed"
      });
      if (!accepted || blShieldUpdating || blSyncStartPending) return;
      delBtn.disabled = true;
      try {
        const res = await api(`/api/blocklists/${encodeURIComponent(fid)}`, null, "DELETE");
        renderBlocklistsOverview(res);
        toast(`Removed "${dName}" — click Sync Shield to recompile`);
      } catch (err) {
        delBtn.disabled = false;
        toast(err.message || "Failed to delete feed");
      }
    }
  });

  on(byId("tLists"), "change", e => {
    if (blShieldUpdating || blSyncStartPending) return;
    const choice = e.target.closest("[data-bl-group-choice]");
    if (!choice || blGroupEditingId === null) return;
    const gid = Number(choice.dataset.blGroupChoice);
    if (choice.checked) {
      blGroupDraftIds = gid === 1 ? [1] : [...new Set([...blGroupDraftIds.filter(id => Number(id) !== 1), gid])];
    } else {
      blGroupDraftIds = blGroupDraftIds.filter(id => Number(id) !== gid);
      if (!blGroupDraftIds.length) blGroupDraftIds = [1];
    }
    renderUnifiedFeedsTable();
  });

  on(byId("termClear"), "click", async () => {
    if (blShieldUpdating || blSyncStartPending) return;
    try {
      await api("/api/blocklists", {action: "clear_logs"});
      if (byId("termOut")) {
        byId("termOut").innerHTML = `<div class="term-line mut">[ready] Console cleared.</div>`;
      }
    } catch (_) {}
  });
}

async function loadLists() {
  mountBlocklistsDom();
  blStatusLoading = true;
  lockBlocklistMutations();
  startAutoUpdateStatusPolling();
  try {
    const d = await api("/api/blocklists");
    blStatusLoading = false;
    renderBlocklistsOverview(d);
    const sh = d.shield || d.gravity || {};
    if (sh.updating && !blPollTimer) {
      startShieldSyncStatusPolling();
    }
  } catch (e) {
    toast("Failed to load blocklists");
  }
}
