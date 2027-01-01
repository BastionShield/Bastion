/* ---- Clients & Groups, Allow / Deny, Experimental AI & DNS Settings (`policies.js`) ---- */

let clSelectedGroupFilter = "";
let cgSelectedClientMacs = new Set();
let cgSelectedSourceGroupIds = new Set();
let pendingDeleteGroupId = null;
let pendingDeleteGroupName = "";
let activePopoverMac = "";
let activeRulePopoverPattern = "";
let whitelistEntries = [];
let aiVerdicts = [];
let aiBlocklistGroupIds = [1];
let aiBlocklistGroupDraftIds = [1];
let aiBlocklistGroupEditorOpen = false;
let expMounted = false;
let expGeminiApiKeySet = false;
let experimentalSettingsSavePending = false;
let experimentalAiLastConfirmedAt = -Infinity;
let timedServicePolicies = [];
const pendingGroupServiceToggles = new Set();
const DORMANT_CLIENT_AGE_SECONDS = 7 * 24 * 60 * 60;

function getServiceTimePolicy(scopeType, scopeId, serviceId) {
  return (timedServicePolicies || []).find(x => x.scope_type === scopeType && String(x.scope_id).toLowerCase() === String(scopeId).toLowerCase() && x.service_id === serviceId) || null;
}

function isTimedServiceBlocked(rule) {
  // The switch represents an enabled timed policy, even while its recurring
  // window is currently inactive. Enforcement still follows schedule_active.
  return Boolean(rule && rule.blocked && rule.duration_mode !== "permanent");
}

function renderServiceTimeBadge(scopeType, scopeId, serviceId, blocked = false) {
  const rule = getServiceTimePolicy(scopeType, scopeId, serviceId);
  if (!rule) return blocked ? `<span class="svc-always-active">Always active</span>` : "";
  const attrs = `data-scope-type="${esc(scopeType)}" data-scope-id="${esc(scopeId)}" data-service-id="${esc(serviceId)}"`;
  if (rule.duration_mode === "timer") {
    const seconds = Math.max(0, Number(rule.remaining_seconds || 0));
    const label = seconds >= 3600 ? `${Math.ceil(seconds / 3600)}h left` : `${Math.max(1, Math.ceil(seconds / 60))}m left`;
    return `<span class="time-status-badge" ${attrs}>⏱ ${esc(label)}</span>`;
  }
  if (rule.duration_mode === "permanent") return rule.blocked && blocked ? `<span class="svc-always-active" ${attrs}>Always active</span>` : "";
  const active = rule.schedule_active ? "Active" : "Inactive";
  return `<span class="time-status-badge" ${attrs}>📅 Scheduled (${active}) ${esc(formatPolicySchedule(rule))}</span>`;
}

setInterval(async () => {
  if (!byId("svcGrid")?.childElementCount && !byId("ciSvcGrid")?.childElementCount) return;
  try {
    const data = await api("/api/policies/services");
    if (!Array.isArray(data.timed_service_policies)) return;
    const signature = rules => (rules || []).map(rule => [rule.scope_type, rule.scope_id, rule.service_id, rule.blocked,
      rule.duration_mode, rule.schedule_active, rule.schedule_start_min, rule.schedule_end_min, rule.schedule_days].join(":"))
      .sort().join("|");
    const previousSignature = signature(timedServicePolicies);
    timedServicePolicies = data.timed_service_policies;
    const activityChanged = previousSignature !== signature(timedServicePolicies);
    if (activityChanged) {
      if (byId("svcGrid")?.childElementCount) renderServiceTogglesSection();
      if (byId("ciSvcGrid")?.childElementCount && typeof renderInspectorServicesState === "function") renderInspectorServicesState();
      return;
    }
    document.querySelectorAll(".time-status-badge[data-scope-type]").forEach(el => {
      const html = renderServiceTimeBadge(el.dataset.scopeType, el.dataset.scopeId, el.dataset.serviceId, Boolean(getServiceTimePolicy(el.dataset.scopeType, el.dataset.scopeId, el.dataset.serviceId)?.blocked));
      if (html) el.outerHTML = html; else el.remove();
    });
  } catch (_) {}
}, 30000);

let activeTimeControl = null;
const TIME_DAY_LABELS = ["M", "T", "W", "T", "F", "S", "S"];

function renderTimeScheduleControl(config = {}) {
  if (config.editor) {
    return `<div class="time-editor">
      <section class="time-editor-section" data-editor-section="timer"><h4>One-shot timer</h4>
        <div class="time-preset-pills" role="group" aria-label="Timer presets">
          <button type="button" class="cat-pill" data-time-preset="15m">15m</button><button type="button" class="cat-pill" data-time-preset="1h">1h</button>
          <button type="button" class="cat-pill" data-time-preset="4h">4h</button><button type="button" class="cat-pill" data-time-preset="tomorrow">Until Tomorrow</button>
        </div>
        <label class="time-custom-duration">Custom duration <input type="number" min="1" value="30" data-time-custom> <select data-time-unit><option value="m">Minutes</option><option value="h">Hours</option><option value="d">Days</option></select></label>
        <input type="hidden" data-time-selected-duration value="1h">
      </section>
      <section class="time-editor-section" data-editor-section="scheduled"><h4>Recurring schedule</h4>
        <div class="time-schedule-fields"><label>Start time <input type="time" value="15:00" data-time-start></label><label>End time <input type="time" value="18:00" data-time-end></label></div>
        <div class="time-day-pills" role="group" aria-label="Active days">${TIME_DAY_LABELS.map((d, i) => `<button type="button" class="cat-pill ${i < 5 ? "on" : ""}" data-time-day="${i}" aria-pressed="${i < 5}">${d}</button>`).join("")}</div>
      </section>
    </div>`;
  }
  const id = String(config.id || "time-control").replace(/[^a-zA-Z0-9_-]/g, "-");
  return `<div class="time-schedule-control" data-time-control="${esc(id)}" data-mode="permanent" data-duration="1h" data-start="900" data-end="1080" data-days="0,1,2,3,4">
    <div class="time-mode-pills" role="group" aria-label="Policy duration">
      <button type="button" class="pill-btn active" data-time-mode="permanent">Always</button>
      <button type="button" class="pill-btn" data-time-open="timer">Timer <small data-time-summary="timer">Set…</small></button>
      <button type="button" class="pill-btn" data-time-open="scheduled">Schedule <small data-time-summary="scheduled">Set…</small></button>
    </div>
  </div>`;
}

function readTimeScheduleControl(control) {
  if (!control) return {duration_mode: "permanent"};
  const duration_mode = control.dataset.mode || "permanent";
  if (duration_mode === "timer") {
    let duration = control.dataset.duration || "1h";
    if (duration === "tomorrow") {
      const now = new Date(); const midnight = new Date(now); midnight.setHours(24, 0, 0, 0);
      duration = String(Math.max(60, Math.floor((midnight.getTime() - now.getTime()) / 1000)));
    }
    return {duration_mode, duration};
  }
  if (duration_mode === "scheduled") {
    return {duration_mode, schedule_start_min: Number(control.dataset.start), schedule_end_min: Number(control.dataset.end),
      schedule_days: String(control.dataset.days || "").split(",").filter(Boolean).map(Number), timezone: ""};
  }
  return {duration_mode: "permanent"};
}

function syncTimeScheduleControl(control) {
  if (!control) return;
  const mode = control.dataset.mode || "permanent";
  control.querySelectorAll("[data-time-mode], [data-time-open]").forEach(b => {
    const value = b.dataset.timeMode || b.dataset.timeOpen;
    b.classList.toggle("active", value === mode);
  });
  const timerLabel = control.querySelector('[data-time-summary="timer"]');
  const scheduleLabel = control.querySelector('[data-time-summary="scheduled"]');
  if (timerLabel) timerLabel.textContent = control.dataset.duration === "tomorrow" ? "Tomorrow" : control.dataset.duration || "Set…";
  if (scheduleLabel) {
    const days = String(control.dataset.days || "").split(",").filter(Boolean).map(Number).sort((a, b) => a - b);
    const key = days.join(",");
    const dayText = key === "0,1,2,3,4" ? "Mon–Fri" : key === "5,6" ? "Weekends" : key === "0,1,2,3,4,5,6" ? "Daily" : days.length ? `${days.length} days` : "Set…";
    scheduleLabel.textContent = control.dataset.start ? dayText : "Set…";
  }
}

function ensureTimeScheduleDialog() {
  let dialog = byId("timeScheduleDialog");
  if (dialog) return dialog;
  dialog = document.createElement("dialog");
  dialog.id = "timeScheduleDialog";
  dialog.className = "time-schedule-dialog";
  dialog.setAttribute("aria-labelledby", "timeScheduleDialogTitle");
  dialog.innerHTML = `<div class="time-dialog-head"><div><h3 id="timeScheduleDialogTitle">Policy timing</h3><p id="timeScheduleDialogHint">Choose a timer or recurring window.</p></div><button type="button" class="time-dialog-close" data-time-cancel aria-label="Close">×</button></div>
    <div class="time-dialog-body">${renderTimeScheduleControl({editor: true})}</div>
    <div class="time-dialog-actions"><button type="button" class="btn" data-time-cancel>Cancel</button><button type="button" class="btn pri" data-time-save>Use this timing</button></div>`;
  document.body.appendChild(dialog);
  return dialog;
}

function openTimeScheduleDialog(control, mode) {
  const dialog = ensureTimeScheduleDialog();
  activeTimeControl = control;
  const selectedDuration = dialog.querySelector("[data-time-selected-duration]");
  if (selectedDuration) selectedDuration.value = control.dataset.duration || "1h";
  const custom = control.dataset.duration || "1h";
  if (/^\d+(?:\.\d+)?[mhd]$/.test(custom)) {
    const match = custom.match(/^(\d+(?:\.\d+)?)([mhd])$/);
    dialog.querySelector("[data-time-custom]").value = match[1];
    dialog.querySelector("[data-time-unit]").value = match[2];
  }
  const start = Number(control.dataset.start || 900), end = Number(control.dataset.end || 1080);
  const toTime = n => `${String(Math.floor(n / 60)).padStart(2, "0")}:${String(n % 60).padStart(2, "0")}`;
  dialog.querySelector("[data-time-start]").value = toTime(start);
  dialog.querySelector("[data-time-end]").value = toTime(end);
  const chosenDays = new Set(String(control.dataset.days || "0,1,2,3,4").split(",").map(Number));
  dialog.querySelectorAll("[data-time-day]").forEach(b => {
    const on = chosenDays.has(Number(b.dataset.timeDay));
    b.classList.toggle("on", on); b.setAttribute("aria-pressed", on ? "true" : "false");
  });
  dialog.dataset.editMode = mode;
  dialog.querySelectorAll("[data-editor-section]").forEach(section => { section.hidden = section.dataset.editorSection !== mode; });
  dialog.querySelectorAll("[data-time-preset]").forEach(b => b.classList.toggle("on", b.dataset.timePreset === control.dataset.duration));
  byId("timeScheduleDialogTitle").textContent = mode === "timer" ? "Set one-shot timer" : "Set recurring schedule";
  const serviceCard = control.closest("[data-svc-id], [data-ci-svc-toggle]");
  byId("timeScheduleDialogHint").textContent = serviceCard
    ? (mode === "timer" ? "Choose a duration; saving will block this service." : "Choose active days and times; saving will block this service.")
    : mode === "timer" ? "Choose a preset or enter a custom duration." : "Choose start and end times, then select active days.";
  dialog.querySelector("[data-time-save]").textContent = "Use this timing";
  dialog.showModal();
}

for (const [hostId, widgetId] of [["polOverrideControls", "override-main"], ["ciOverrideControls", "override-client"]]) {
  const host = byId(hostId); if (!host) continue;
  const widget = document.createElement("div"); widget.innerHTML = renderTimeScheduleControl({id: widgetId});
  const apply = host.querySelector("#bpApplyBtn, #ciApplyOverrideBtn");
  if (apply) host.insertBefore(widget.firstElementChild, apply);
}

document.addEventListener("click", e => {
  if (e.target.id === "timeScheduleDialog") { byId("timeScheduleDialog").close(); activeTimeControl = null; return; }
  const alwaysBtn = e.target.closest("[data-time-mode='permanent']");
  if (alwaysBtn) {
    const c = alwaysBtn.closest("[data-time-control]");
    c.dataset.mode = "permanent"; syncTimeScheduleControl(c); return;
  }
  const openBtn = e.target.closest("[data-time-open]");
  if (openBtn) { openTimeScheduleDialog(openBtn.closest("[data-time-control]"), openBtn.dataset.timeOpen); return; }
  const preset = e.target.closest("#timeScheduleDialog [data-time-preset]");
  if (preset) {
    const dialog = byId("timeScheduleDialog");
    dialog.querySelector("[data-time-selected-duration]").value = preset.dataset.timePreset;
    dialog.querySelectorAll("[data-time-preset]").forEach(b => b.classList.toggle("on", b === preset)); return;
  }
  const day = e.target.closest("#timeScheduleDialog [data-time-day]");
  if (day) { day.classList.toggle("on"); day.setAttribute("aria-pressed", day.classList.contains("on") ? "true" : "false"); return; }
  if (e.target.closest("#timeScheduleDialog [data-time-cancel]")) { activeTimeControl = null; byId("timeScheduleDialog")?.close(); return; }
  if (e.target.closest("#timeScheduleDialog [data-time-save]")) {
    const dialog = byId("timeScheduleDialog"), control = activeTimeControl;
    if (!control) return dialog.close();
    const mode = dialog.dataset.editMode;
    if (mode === "timer") {
      let duration = dialog.querySelector("[data-time-selected-duration]").value;
      if (duration === "custom") duration = `${Math.max(1, Number(dialog.querySelector("[data-time-custom]").value || 1))}${dialog.querySelector("[data-time-unit]").value}`;
      control.dataset.duration = duration;
    } else {
      const toMin = raw => { const [h, m] = String(raw || "").split(":").map(Number); return h * 60 + m; };
      const days = [...dialog.querySelectorAll("[data-time-day].on")].map(b => Number(b.dataset.timeDay));
      if (!days.length) return toast("Select at least one active day");
      const start = toMin(dialog.querySelector("[data-time-start]").value);
      const end = toMin(dialog.querySelector("[data-time-end]").value);
      if (start === end) return toast("Start and end times must be different");
      control.dataset.start = String(start);
      control.dataset.end = String(end);
      control.dataset.days = days.join(",");
    }
    control.dataset.mode = mode; syncTimeScheduleControl(control);
    const serviceCard = control.closest("[data-svc-id], [data-ci-svc-toggle]");
    if (serviceCard) {
      if (serviceCard.dataset.svcId) serviceCard.dataset.svcNext = "1";
      if (serviceCard.dataset.ciSvcToggle) serviceCard.dataset.ciSvcNext = "1";
      const toggle = serviceCard.querySelector("button.tg");
      activeTimeControl = null; dialog.close();
      if (toggle) toggle.click();
      return;
    }
    activeTimeControl = null; dialog.close(); return;
  }
});
document.addEventListener("input", e => {
  if (e.target.matches("#timeScheduleDialog [data-time-custom]")) {
    const hidden = byId("timeScheduleDialog")?.querySelector("[data-time-selected-duration]");
    if (hidden) hidden.value = "custom";
  }
});
document.addEventListener("change", e => {
  if (e.target.matches("#timeScheduleDialog [data-time-unit]")) {
    const hidden = byId("timeScheduleDialog")?.querySelector("[data-time-selected-duration]");
    if (hidden) hidden.value = "custom";
  }
});

function renderDeviceTypeBadgeHtml(c) {
  if (!c || !c.selected_device_type) return "";
  const devMeta = typeof getDeviceTypeIcon === "function"
    ? getDeviceTypeIcon(c.selected_device_type, c.device_type_label || c.device_type_short || "")
    : null;
  const lbl = c.device_type_short || c.device_type_label || c.selected_device_type;
  return ` <span class="fp-device-pill" title="Confirmed Device Type: ${esc(c.device_type_label || lbl)}">${devMeta ? devMeta.svg : ""}<span>${esc(lbl)}</span></span>`;
}

/* ============================================================================
 * 1. CLIENTS & GROUPS TAB (`#v-clients`)
 * ============================================================================ */

function renderGroupsBar() {
  const bar = byId("grpBar");
  const filterSel = byId("clFilterGroup");
  if (!bar) return;

  const curFilter = filterSel ? filterSel.value : clSelectedGroupFilter;

  bar.innerHTML = (groupsList || []).map(g => {
    const gid = String(g.id);
    const isAll = Boolean(g.is_builtin || Number(g.id) === 1);
    const isSel = (curFilter === "" && isAll) || (String(curFilter) === gid);
    const blkCount = Array.isArray(g.blocked_service_ids) ? g.blocked_service_ids.length : 0;
    const ksTag = g.block_all_access ? `<span class="ks-tag">BLOCK ALL</span>` : "";
    const blkTag = blkCount > 0 ? `<span class="cnt blk-cnt" title="${blkCount} blocked services">${blkCount} svc</span>` : "";
    const delBtn = !isAll
      ? `<button type="button" class="del-grp" data-del-grp-id="${g.id}" data-del-grp-name="${esc(g.name)}" title="Delete group ${esc(g.name)}">×</button>`
      : "";

    return `<div class="grp-chip ${isAll ? "builtin" : ""} ${isSel ? "active" : ""}" data-filter-gid="${isAll ? "" : g.id}">
      <span>${esc(g.name)}</span>
      <span class="cnt">${fmt(g.member_count || 0)}</span>
      ${blkTag}
      ${ksTag}
      ${delBtn}
    </div>`;
  }).join("");

  if (filterSel) {
    const opts = [`<option value="">All Devices</option>`].concat(
      (groupsList || [])
        .filter(g => !g.is_builtin && Number(g.id) !== 1)
        .map(g => `<option value="${g.id}">Group: ${esc(g.name)} (${g.member_count || 0})</option>`)
    ).join("");
    if (filterSel.innerHTML !== opts) filterSel.innerHTML = opts;
    filterSel.value = curFilter;
  }
}

function renderClientsTable() {
  const el = byId("tClients");
  if (!el) return;

  const q = (byId("clSearch")?.value || "").trim().toLowerCase();
  const fGrp = byId("clFilterGroup")?.value || clSelectedGroupFilter || "";
  const fState = byId("clFilterState")?.value || "";
  const dormantCutoff = Date.now() / 1000 - DORMANT_CLIENT_AGE_SECONDS;
  const isDormant = c => Number(c.last_seen || 0) < dormantCutoff;

  const filterClients = list => list.filter(c => {
    if (fGrp) {
      const gids = Array.isArray(c.group_ids) ? c.group_ids.map(String) : (Array.isArray(c.groups) ? c.groups.map(g => String(g.id)) : ["1"]);
      if (!gids.includes(String(fGrp))) return false;
    }
    if (fState === "active" && !c.is_active) return false;
    if (fState === "idle" && c.is_active) return false;
    if (q) {
      const ipsStr = Array.isArray(c.ips) ? c.ips.join(" ") : (c.last_ip || "");
      const hay = `${c.display_name || ""} ${c.custom_name || ""} ${c.auto_hostname || ""} ${ipsStr} ${c.mac_address || ""} ${c.subnet_label || ""} ${c.device_type_label || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  const recentClients = (clientsList || []).filter(c => !isDormant(c));
  const dormantClients = (clientsList || []).filter(isDormant);
  const filtered = filterClients(recentClients);
  const dormantFiltered = filterClients(dormantClients);

  if (byId("clTotalCount")) {
    byId("clTotalCount").textContent = `${fmt(filtered.length)} recent · ${fmt(dormantFiltered.length)} dormant`;
  }
  if (byId("clDormantCount")) byId("clDormantCount").textContent = `${fmt(dormantFiltered.length)} device${dormantFiltered.length === 1 ? "" : "s"}`;
  const purgeBtn = byId("purgeDormantBtn");
  if (purgeBtn) {
    purgeBtn.disabled = dormantClients.length === 0;
    purgeBtn.textContent = `Purge All Dormant (${fmt(dormantClients.length)})`;
  }

  const colsClients = [
    ["Device / Friendly Name", r => {
      const disp = r.display_name || r.custom_name || r.auto_hostname || r.last_ip || "Unknown";
      const ident = r.last_ip || r.mac_address || "";
      const devBadge = renderDeviceTypeBadgeHtml(r);
      const vBadge = r.subnet_label
        ? ` <span class="def-vlan-badge" style="font-size:10px;padding:1px 6px" title="Matched Subnet: ${esc(r.subnet_cidr || "")} (${esc(r.subnet_mode || "standard")})">[${esc(r.subnet_label)}]</span>`
        : "";
      return `<span class="client-link" style="font-weight:650;color:var(--tx)" data-inspect-client="${esc(ident)}" title="Click to open Client Inspector">${esc(disp)}</span>${devBadge}${vBadge}`;
    }],
    ["IP Addresses (IPv4 / IPv6)", r => {
      const ips = Array.isArray(r.ips) && r.ips.length ? r.ips : (r.last_ip ? [r.last_ip] : []);
      if (!ips.length) return "–";
      const primary = ips[0];
      const extra = ips.length > 1 ? ` <span class="pill type-pill" style="font-size:10px;padding:0 6px" title="${esc(ips.join(", "))}">+${ips.length - 1} IP${ips.length > 2 ? "s" : ""}</span>` : "";
      return `<span class="mono" title="${esc(ips.join(", "))}">${esc(primary)}</span>${extra}`;
    }, "mono"],
    ["MAC Address", r => {
      const mac = r.mac_address || "";
      return mac && !mac.startsWith("ip:")
        ? `<span class="mono" style="color:var(--accent)">${esc(mac)}</span>`
        : `<span class="mono" style="color:var(--mut)">–</span>`;
    }, "mono"],
    ["Auto Hostname (PTR)", r => `<span class="mono" style="color:var(--mut)">${esc(r.auto_hostname || "–")}</span>`, "mono"],
    ["Assigned Groups", r => renderClientGroupBadgesHtml(r, true)],
    ["Status / Last Seen", r => {
      const badge = r.is_active ? pill("allow", "Active") : pill("paused-pill", "Idle");
      return `${badge} <span class="mono" style="font-size:11px;color:var(--mut);margin-left:4px">${ago(r.last_seen)}</span>`;
    }]
  ];

  tbl(el, filtered, colsClients);
  const dormantEl = byId("tDormantClients");
  if (dormantEl) {
    tbl(dormantEl, dormantFiltered, colsClients);
    if (!dormantFiltered.length) {
      const emptyCell = dormantEl.querySelector("td.empty");
      if (emptyCell) emptyCell.textContent = dormantClients.length
        ? "No dormant devices match the current filters."
        : "No devices have been dormant for more than 7 days.";
    }
  }
}

function renderDeviceHold(state) {
  const toggle = byId("deviceHoldToggle");
  if (!toggle || !state) return;
  const pending = Array.isArray(state.pending) ? state.pending : [];
  setHeldDevices(state.enabled ? pending : []);
  toggle.checked = !!state.enabled;
  byId("deviceHoldCount").textContent = state.enabled ? `${fmt(pending.length)} waiting` : "off";
  byId("deviceHoldList").hidden = !state.enabled;
  tbl(byId("tHeldDevices"), pending, [
    // Two columns, so the Approve button stays on screen on a phone.
    ["Device", r => `<div>${esc(r.name || r.key)}</div><div class="mono" style="color:var(--mut);font-size:11px;white-space:normal;overflow-wrap:anywhere">${esc([(r.ips || []).join(", "), r.identified ? r.key : "Not identified"].filter(Boolean).join(" · "))}</div>`],
    ["", r => `<button class="btn sm ok" data-approve-device="${esc(r.key)}">Approve</button>`]
  ]);
  if (!pending.length) {
    const empty = byId("tHeldDevices").querySelector("td.empty");
    if (empty) empty.textContent = "No devices are waiting for approval.";
  }
}

async function loadDeviceHold() {
  try {
    renderDeviceHold(await api("/api/device-hold"));
  } catch (e) {
    toast("Failed to load new-device settings");
  }
}

on(byId("deviceHoldToggle"), "change", async e => {
  const toggle = e.target;
  toggle.disabled = true;
  try {
    renderDeviceHold(await api("/api/device-hold", {action: "set", enabled: toggle.checked}));
    toast(toggle.checked ? "New devices will be held for approval" : "New devices are no longer held");
  } catch (err) {
    toggle.checked = !toggle.checked;
    toast(err.message || "Could not change the new-device setting");
  } finally {
    toggle.disabled = false;
  }
});

async function handleApproveDeviceClick(e) {
  const btn = e.target.closest("[data-approve-device]");
  if (!btn) return;
  btn.disabled = true;
  try {
    renderDeviceHold(await api("/api/device-hold", {action: "approve", device: btn.dataset.approveDevice}));
    toast("Device approved");
  } catch (err) {
    btn.disabled = false;
    toast(err.message || "Could not approve the device");
  }
}
on(byId("tHeldDevices"), "click", handleApproveDeviceClick);
on(byId("bpActiveList"), "click", handleApproveDeviceClick);

// A new device can appear at any time, so keep the dashboard card current.
async function pollHeldDevices() {
  if (!isAdminUser() || document.hidden || byId("deviceHoldToggle")?.disabled) return;
  try {
    renderDeviceHold(await api("/api/device-hold"));
  } catch (_) {
    // The next poll retries; a background refresh should not raise a toast.
  }
}
setInterval(pollHeldDevices, 5000);

async function loadClientsTab() {
  loadDeviceHold();
  try {
    const d = await api("/api/clients");
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
    if (Array.isArray(d.timed_service_policies)) timedServicePolicies = d.timed_service_policies;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    renderGroupsBar();
    renderClientsTable();
    syncBypassTargetDropdown();
  } catch (e) {
    toast("Failed to load clients & groups");
  }
}

async function saveClientCustomName(ident, customName) {
  if (!ident) return null;
  try {
    const d = await api("/api/clients/rename", {
      action: "rename",
      mac_address: ident,
      custom_name: (customName || "").trim()
    });
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    renderClientsTable();
    toast(customName ? `Saved custom name "${customName.trim()}"` : "Reverted to automatic hostname");
    return d.client || null;
  } catch (e) {
    toast(e.message || "Failed to rename client");
    return null;
  }
}

/* ---- Inline Client Group Assignment Popover (`#grpPop`) ---- */
const grpPop = byId("grpPop");

function openGroupPopover(anchorBtn, mac) {
  if (!grpPop || !mac) return;
  if (!grpPop.hidden && activePopoverMac === mac) {
    closeGroupPopover();
    return;
  }
  if (byId("ruleGrpPop")) byId("ruleGrpPop").hidden = true;
  if (byId("qwPop")) byId("qwPop").hidden = true;

  activePopoverMac = mac;
  const cObj = activeInspectedClient?.mac_address === mac ? activeInspectedClient : findClientByMac(mac);
  const assignedSet = new Set(getClientAssignedGroupIds(cObj));

  const disp = (cObj && (cObj.display_name || cObj.last_ip)) || mac;
  let html = `<div class="grp-pop-head">
    <span>Assign Groups</span>
    <span class="mono" style="font-size:10px;color:var(--accent)">${esc(disp)}</span>
    <button type="button" class="grp-pop-close" data-close-client-grps aria-label="Close group assignments" title="Close">×</button>
  </div>`;

  for (const g of groupsList) {
    const gid = Number(g.id);
    const isChecked = assignedSet.has(gid);
    const isCustom = !g.is_builtin && String(g.name || "").toLowerCase() !== "all";
    const isSoleMember = isCustom && isChecked && Number(g.member_count || 0) <= 1;
    const soleMemberTitle = isSoleMember ? ` title="Cannot remove the last client from ${esc(g.name)}"` : "";
    html += `<label class="grp-pop-item">
      <input type="checkbox" data-pop-gid="${gid}" ${isChecked ? "checked" : ""} ${isSoleMember ? "disabled" : ""}${soleMemberTitle}>
      <span${soleMemberTitle}>${esc(g.name)}</span>
      <span class="mono" style="margin-left:auto;font-size:10px;color:var(--mut)">${g.is_builtin ? "Default" : (g.member_count || 0)}</span>
    </label>`;
  }
  html += `<div class="grp-pop-hint">Keep at least one group selected; clearing all selections restores "All". A custom group must also keep at least one client.</div>`;

  grpPop.innerHTML = html;
  grpPop.hidden = false;

  const rect = anchorBtn.getBoundingClientRect();
  const popW = 245;
  grpPop.style.left = Math.max(10, Math.min(rect.left, innerWidth - popW - 14)) + "px";
  grpPop.style.top = (rect.bottom + 220 > innerHeight ? Math.max(10, rect.top - 190) : rect.bottom + 6) + "px";
}

function closeGroupPopover() {
  if (!grpPop) return;
  grpPop.hidden = true;
  activePopoverMac = "";
}

on(grpPop, "click", e => {
  e.stopPropagation();
  if (e.target.closest("[data-close-client-grps]")) closeGroupPopover();
});
on(document, "pointerdown", e => {
  if (grpPop?.hidden) return;
  if (e.target.closest("#grpPop, [data-open-grp-pop]")) return;
  closeGroupPopover();
});
on(document, "keydown", e => {
  if (e.key === "Escape" && grpPop && !grpPop.hidden) closeGroupPopover();
});
on(grpPop, "change", async e => {
  const cb = e.target.closest("input[data-pop-gid]");
  if (!cb || !activePopoverMac) return;
  const targetMac = activePopoverMac;
  const gid = Number(cb.dataset.popGid);
  if (!grpPop.querySelector("input[data-pop-gid]:checked")) {
    const allGroupId = Number((groupsList || []).find(group => String(group.name || "").toLowerCase() === "all" || (group.is_builtin && Number(group.id) === 1))?.id || 1);
    const allInput = [...grpPop.querySelectorAll("input[data-pop-gid]")]
      .find(input => Number(input.dataset.popGid) === allGroupId);
    if (allInput) allInput.checked = true;
  }
  try {
    const d = await api("/api/clients", {
      action: "toggle_group",
      mac_address: targetMac,
      group_id: gid
    });
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    const savedGroupIds = new Set((d.client?.group_ids || [1]).map(Number));
    grpPop.querySelectorAll("input[data-pop-gid]").forEach(input => {
      input.checked = savedGroupIds.has(Number(input.dataset.popGid));
    });
    renderGroupsBar();
    renderClientsTable();
    if (d.client && activeInspectedClient && (activeInspectedClient.mac_address === d.client.mac_address || activeInspectedClient.last_ip === d.client.last_ip)) {
      renderInspectorHeader(d.client, inspectorQueries.length, inspectorQueries.filter(q => String(q.action).includes("block")).length);
    }
  } catch (err) {
    const savedGroupIds = new Set((findClientByMac(targetMac)?.group_ids || [1]).map(Number));
    grpPop.querySelectorAll("input[data-pop-gid]").forEach(input => {
      input.checked = savedGroupIds.has(Number(input.dataset.popGid));
    });
    toast(err.message || "Failed to update group assignment");
  }
});

async function unassignSingleGroup(mac, gid) {
  if (!mac || !gid) return;
  try {
    const d = await api("/api/clients", {
      action: "toggle_group",
      mac_address: mac,
      group_id: Number(gid)
    });
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    renderGroupsBar();
    renderClientsTable();
    if (d.client && activeInspectedClient && (activeInspectedClient.mac_address === d.client.mac_address || activeInspectedClient.last_ip === d.client.last_ip)) {
      renderInspectorHeader(d.client, inspectorQueries.length, inspectorQueries.filter(q => String(q.action).includes("block")).length);
    }
  } catch (err) {
    toast(err.message || "Could not remove client from group");
  }
}

on(byId("grpBar"), "click", e => {
  const delBtn = e.target.closest("[data-del-grp-id]");
  if (delBtn) {
    e.stopPropagation();
    pendingDeleteGroupId = Number(delBtn.dataset.delGrpId);
    pendingDeleteGroupName = delBtn.dataset.delGrpName || `Group #${pendingDeleteGroupId}`;
    if (byId("delGrpMsg")) {
      byId("delGrpMsg").textContent = `Delete group "${pendingDeleteGroupName}"? Any devices left without a custom group will automatically return to the default "All" group.`;
    }
    if (byId("delGrpModal")) byId("delGrpModal").hidden = false;
    return;
  }
  const chip = e.target.closest("[data-filter-gid]");
  if (!chip) return;
  clSelectedGroupFilter = chip.dataset.filterGid || "";
  if (byId("clFilterGroup")) byId("clFilterGroup").value = clSelectedGroupFilter;
  renderGroupsBar();
  renderClientsTable();
});

on(byId("clSearch"), "input", renderClientsTable);
on(byId("clFilterGroup"), "change", e => {
  clSelectedGroupFilter = e.target.value || "";
  renderGroupsBar();
  renderClientsTable();
});
on(byId("clFilterState"), "change", renderClientsTable);
on(byId("clFilterReset"), "click", () => {
  clSelectedGroupFilter = "";
  if (byId("clSearch")) byId("clSearch").value = "";
  if (byId("clFilterGroup")) byId("clFilterGroup").value = "";
  if (byId("clFilterState")) byId("clFilterState").value = "";
  renderGroupsBar();
  renderClientsTable();
});

const handleClientTableClick = e => {
  const inspectEl = e.target.closest("[data-inspect-client]");
  if (inspectEl && typeof openClientInspector === "function") {
    openClientInspector(inspectEl.dataset.inspectClient);
    return;
  }
  const popBtn = e.target.closest("[data-open-grp-pop]");
  if (popBtn) {
    e.stopPropagation();
    openGroupPopover(popBtn, popBtn.dataset.openGrpPop);
    return;
  }
  const rmBtn = e.target.closest("[data-unassign-mac]");
  if (rmBtn) {
    e.stopPropagation();
    unassignSingleGroup(rmBtn.dataset.unassignMac, rmBtn.dataset.unassignGid);
  }
};
on(byId("tClients"), "click", handleClientTableClick);
on(byId("tDormantClients"), "click", handleClientTableClick);

const dormantPurgeModal = byId("dormantPurgeModal");
on(byId("purgeDormantBtn"), "click", () => {
  const cutoff = Date.now() / 1000 - DORMANT_CLIENT_AGE_SECONDS;
  const count = (clientsList || []).filter(c => Number(c.last_seen || 0) < cutoff).length;
  if (!count || !dormantPurgeModal) return;
  byId("dormantPurgeCount").textContent = String(count);
  dormantPurgeModal.hidden = false;
});
on(byId("purgeDormantCancelBtn"), "click", () => { if (dormantPurgeModal) dormantPurgeModal.hidden = true; });
on(dormantPurgeModal, "click", e => { if (e.target === dormantPurgeModal) dormantPurgeModal.hidden = true; });
on(byId("purgeDormantConfirmBtn"), "click", async () => {
  const btn = byId("purgeDormantConfirmBtn");
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/clients", {action: "purge_dormant"});
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (dormantPurgeModal) dormantPurgeModal.hidden = true;
    renderGroupsBar();
    renderClientsTable();
    toast(`Purged ${fmt(d.purged_count || 0)} dormant client profile${Number(d.purged_count) === 1 ? "" : "s"}; DNS query history was retained`);
  } catch (err) {
    toast(err.message || "Could not purge dormant clients");
  } finally {
    if (btn) btn.disabled = false;
  }
});
on(document, "keydown", e => {
  if (e.key === "Escape" && dormantPurgeModal && !dormantPurgeModal.hidden) dormantPurgeModal.hidden = true;
});

on(byId("scanArpBtn"), "click", async () => {
  const btn = byId("scanArpBtn");
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/clients", {action: "discover"});
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    renderGroupsBar();
    renderClientsTable();
    toast("Completed ARP & PTR network discovery scan");
  } catch (e) {
    toast("ARP scan failed");
  } finally {
    if (btn) btn.disabled = false;
  }
});

/* ---- Create & Delete Group Modals ---- */
const createGrpModal = byId("createGrpModal");
const delGrpModal = byId("delGrpModal");

function openCreateGroupModal() {
  if (!createGrpModal) return;
  cgSelectedClientMacs.clear();
  cgSelectedSourceGroupIds.clear();
  if (byId("cgNameIn")) byId("cgNameIn").value = "";
  if (byId("cgClientSelCount")) byId("cgClientSelCount").textContent = "0 selected";
  if (byId("cgGrpSelCount")) byId("cgGrpSelCount").textContent = "0 selected";

  const clBox = byId("cgClientsList");
  if (clBox) {
    clBox.innerHTML = (clientsList || []).length
      ? clientsList.map(c => {
          const mac = c.mac_address || (c.last_ip ? `ip:${c.last_ip}` : "");
          const disp = c.display_name || c.last_ip || mac;
          const ipTxt = Array.isArray(c.ips) && c.ips.length ? c.ips.join(", ") : (c.last_ip || "");
          return `<label class="cg-item">
            <input type="checkbox" data-cg-mac="${esc(mac)}">
            <b>${esc(disp)}</b>
            <span class="sub">${esc(ipTxt)}</span>
          </label>`;
        }).join("")
      : `<div class="empty" style="padding:10px">No discovered clients yet.</div>`;
  }

  const customGroups = (groupsList || []).filter(g => !g.is_builtin && Number(g.id) !== 1);
  const srcWrap = byId("cgSourceGroupsWrap");
  const srcList = byId("cgSourceGroupsList");
  if (srcWrap && srcList) {
    if (customGroups.length > 0) {
      srcWrap.hidden = false;
      srcList.innerHTML = customGroups.map(g => `<label class="cg-item">
        <input type="checkbox" data-cg-srcgid="${g.id}">
        <b>${esc(g.name)}</b>
        <span class="sub">${g.member_count || 0} member${g.member_count === 1 ? "" : "s"}</span>
      </label>`).join("");
    } else {
      srcWrap.hidden = true;
      srcList.innerHTML = "";
    }
  }

  createGrpModal.hidden = false;
  setTimeout(() => byId("cgNameIn")?.focus(), 20);
}

on(byId("openCreateGrpBtn"), "click", openCreateGroupModal);
on(byId("cgCancelBtn"), "click", () => { if (createGrpModal) createGrpModal.hidden = true; });
on(createGrpModal, "click", e => { if (e.target === createGrpModal) createGrpModal.hidden = true; });

on(byId("cgClientsList"), "change", e => {
  const cb = e.target.closest("input[data-cg-mac]");
  if (!cb) return;
  if (cb.checked) cgSelectedClientMacs.add(cb.dataset.cgMac);
  else cgSelectedClientMacs.delete(cb.dataset.cgMac);
  if (byId("cgClientSelCount")) byId("cgClientSelCount").textContent = `${cgSelectedClientMacs.size} selected`;
});

on(byId("cgSourceGroupsList"), "change", e => {
  const cb = e.target.closest("input[data-cg-srcgid]");
  if (!cb) return;
  const gid = Number(cb.dataset.cgSrcgid);
  if (cb.checked) cgSelectedSourceGroupIds.add(gid);
  else cgSelectedSourceGroupIds.delete(gid);
  if (byId("cgGrpSelCount")) byId("cgGrpSelCount").textContent = `${cgSelectedSourceGroupIds.size} selected`;
});

on(byId("cgSaveBtn"), "click", async () => {
  const name = (byId("cgNameIn")?.value || "").trim();
  if (!name) {
    byId("cgNameIn")?.focus();
    return toast("Enter a group name");
  }
  const btn = byId("cgSaveBtn");
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/groups", {
      action: "create",
      name,
      client_macs: [...cgSelectedClientMacs],
      source_group_ids: [...cgSelectedSourceGroupIds]
    });
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (createGrpModal) createGrpModal.hidden = true;
    renderGroupsBar();
    renderClientsTable();
    if (isPolicyViewActive()) {
      renderPolicyGroupBar();
      renderServiceTogglesSection();
    }
    toast(`Created group "${name}"`);
  } catch (err) {
    toast(err.message || "Failed to create group");
  } finally {
    if (btn) btn.disabled = false;
  }
});

on(byId("delGrpCancelBtn"), "click", () => { if (delGrpModal) delGrpModal.hidden = true; });
on(delGrpModal, "click", e => { if (e.target === delGrpModal) delGrpModal.hidden = true; });
on(byId("delGrpConfirmBtn"), "click", async () => {
  if (!pendingDeleteGroupId) return;
  const btn = byId("delGrpConfirmBtn");
  if (btn) btn.disabled = true;
  try {
    const d = await api(`/api/groups/${encodeURIComponent(pendingDeleteGroupId)}`, null, "DELETE");
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (String(clSelectedGroupFilter) === String(pendingDeleteGroupId)) clSelectedGroupFilter = "";
    if (Number(activePolicyGroupId) === Number(pendingDeleteGroupId)) activePolicyGroupId = 1;
    if (delGrpModal) delGrpModal.hidden = true;
    renderGroupsBar();
    renderClientsTable();
    if (isPolicyViewActive()) loadWhitelist();
    const feedChanges = Array.isArray(d.feed_assignment_changes) ? d.feed_assignment_changes : [];
    const movedToAll = feedChanges.filter(change => change.fallback_to_all).length;
    const syncCount = feedChanges.filter(change => change.pending_sync).length;
    const aiScopeChange = d.ai_blocklist_group_change;
    const aiScopeNote = aiScopeChange?.fallback_to_all
      ? " The AI Blocklist target was moved to All and is active immediately."
      : aiScopeChange?.error
        ? ` AI Blocklist target groups could not be updated: ${aiScopeChange.error}`
        : aiScopeChange
          ? " AI Blocklist target groups were updated and are active immediately."
          : "";
    if (feedChanges.length && syncCount) {
      const fallbackMessage = movedToAll
        ? ` ${movedToAll} feed${movedToAll === 1 ? " was" : "s were"} moved to All.`
        : "";
      toast(`Deleted group "${pendingDeleteGroupName}"; ${feedChanges.length} feed target${feedChanges.length === 1 ? " was" : "s were"} updated.${fallbackMessage} Sync Shield to apply active-feed changes.${aiScopeNote}`);
    } else if (feedChanges.length) {
      toast(`Deleted group "${pendingDeleteGroupName}". Disabled feed targets were updated; no sync is needed until those feeds are enabled.${aiScopeNote}`);
    } else {
      toast(`Deleted group "${pendingDeleteGroupName}".${aiScopeNote}`);
    }
  } catch (err) {
    toast(err.message || "Failed to delete group");
  } finally {
    if (btn) btn.disabled = false;
  }
});

/* ============================================================================
 * 2. ALLOW / DENY TAB (`#v-rules`)
 * ============================================================================ */

function renderPolicyOverrideBarState() {
  const isBlockMode = polSelectedOverrideAction === "block_all";
  $$("#bpActionSeg [data-ov-action]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.ovAction === polSelectedOverrideAction);
  });
  $$("#bpDurSeg [data-ov-dur]").forEach(btn => {
    btn.classList.toggle("active", btn.dataset.ovDur === polSelectedOverrideDur);
  });
  const customWrap = byId("bpCustomWrap");
  if (customWrap) {
    const isCust = polSelectedOverrideDur === "custom";
    customWrap.classList.toggle("hidden", !isCust);
    customWrap.hidden = !isCust;
  }
  const applyBtn = byId("bpApplyBtn");
  syncTimeScheduleControl(byId("polOverrideControls")?.querySelector("[data-time-control]"));
  if (applyBtn) {
    applyBtn.classList.toggle("bypass-mode", !isBlockMode);
    applyBtn.classList.toggle("block-mode", isBlockMode);
    applyBtn.textContent = isBlockMode ? "Activate Block All Access" : "Activate Temp Bypass";
  }
}

on(byId("polOverrideControls"), "click", async e => {
  const actBtn = e.target.closest("[data-ov-action]");
  if (actBtn) {
    polSelectedOverrideAction = actBtn.dataset.ovAction || "bypass";
    renderPolicyOverrideBarState();
    return;
  }

  const durBtn = e.target.closest("[data-ov-dur]");
  if (durBtn) {
    polSelectedOverrideDur = durBtn.dataset.ovDur || "15m";
    renderPolicyOverrideBarState();
    if (polSelectedOverrideDur === "custom") {
      setTimeout(() => byId("bpCustomMins")?.focus(), 20);
    }
    return;
  }

  const applyBtn = e.target.closest("#bpApplyBtn");
  if (!applyBtn) return;

  const targetVal = (byId("bpTargetSel")?.value || "").trim();
  if (!targetVal) {
    byId("bpTargetSel")?.focus();
    return toast("Select a Client or Group first");
  }

  let durStr = polSelectedOverrideDur || "15m";
  if (durStr === "custom") {
    const mins = Math.max(1, Math.min(10080, +(byId("bpCustomMins")?.value || 45)));
    durStr = `${mins}m`;
  }
  const timing = readTimeScheduleControl(byId("polOverrideControls")?.querySelector("[data-time-control]"));
  if (timing.duration) durStr = timing.duration;

  const reason = (byId("bpReasonIn")?.value || "").trim();
  applyBtn.disabled = true;
  if (targetVal.startsWith("group:")) {
    const gid = Number(targetVal.slice(6));
    const ok = await createPolicyOverrideRequest({
      group_id: gid,
      duration: durStr,
      ...timing,
      reason,
      override_type: polSelectedOverrideAction
    });
    if (ok && byId("bpReasonIn")) byId("bpReasonIn").value = "";
  } else if (targetVal.startsWith("client:")) {
    const cip = targetVal.slice(7);
    const ok = await createPolicyOverrideRequest({
      client_ip: cip,
      duration: durStr,
      ...timing,
      reason,
      override_type: polSelectedOverrideAction
    });
    if (ok && byId("bpReasonIn")) byId("bpReasonIn").value = "";
  }
  applyBtn.disabled = false;
});

on(byId("polActiveOverridesList"), "click", e => {
  const revBtn = e.target.closest("[data-revoke-override],[data-revoke-bypass]");
  if (!revBtn) return;
  revBtn.disabled = true;
  revokeBypassById(revBtn.dataset.revokeOverride || revBtn.dataset.revokeBypass);
});

function renderPolicyGroupBar() {
  const bar = byId("polGrpBar");
  if (!bar) return;

  if (!groupsList.some(g => Number(g.id) === Number(activePolicyGroupId))) {
    activePolicyGroupId = 1;
  }
  const activeGrp = groupsList.find(g => Number(g.id) === Number(activePolicyGroupId)) || groupsList[0];

  if (byId("polActiveGrpSummary") && activeGrp) {
    const blkCnt = Array.isArray(activeGrp.blocked_service_ids) ? activeGrp.blocked_service_ids.length : 0;
    byId("polActiveGrpSummary").textContent = `Configuring Group: ${activeGrp.name} (${blkCnt} service${blkCnt === 1 ? "" : "s"} blocked)`;
  }

  bar.innerHTML = (groupsList || []).map(g => {
    const isSel = Number(g.id) === Number(activePolicyGroupId);
    const isAll = Boolean(g.is_builtin || Number(g.id) === 1);
    const blkCount = Array.isArray(g.blocked_service_ids) ? g.blocked_service_ids.length : 0;
    const ksTag = g.block_all_access ? `<span class="ks-tag">BLOCK ALL</span>` : "";
    const blkTag = blkCount > 0 ? `<span class="cnt blk-cnt">${blkCount} blocked</span>` : "";

    return `<div class="grp-chip ${isAll ? "builtin" : ""} ${isSel ? "active" : ""}" data-pol-gid="${g.id}">
      <span>${esc(g.name)}</span>
      <span class="cnt">${fmt(g.member_count || 0)}</span>
      ${blkTag}
      ${ksTag}
    </div>`;
  }).join("");
}

function ensureAdditionalServiceCategoryPills() {
  const categories = [...new Set((serviceCatalog || []).map(s => String(s.category || "").trim()).filter(Boolean))];
  const containers = [
    {id: "svcCatPills", dataKey: "cat"},
    {id: "ciSvcCatPills", dataKey: "cicat"}
  ];

  containers.forEach(({id, dataKey}) => {
    const container = byId(id);
    if (!container) return;
    categories.forEach(category => {
      const exists = [...container.querySelectorAll("button")].some(button => button.dataset[dataKey] === category);
      if (exists) return;
      const button = document.createElement("button");
      button.type = "button";
      button.className = "cat-pill";
      button.dataset[dataKey] = category;
      button.textContent = category;
      container.appendChild(button);
    });
  });
}

function renderServiceTogglesSection() {
  ensureAdditionalServiceCategoryPills();
  const grid = byId("svcGrid");
  if (!grid) return;

  const activeGrp = groupsList.find(g => Number(g.id) === Number(activePolicyGroupId)) || groupsList[0] || {id: 1, name: "All", blocked_service_ids: []};
  const blockedSet = new Set(Array.isArray(activeGrp.blocked_service_ids) ? activeGrp.blocked_service_ids : []);
  const q = (byId("svcSearch")?.value || "").trim().toLowerCase();

  const visible = (serviceCatalog || []).filter(s => {
    if (activeServiceCategory && s.category !== activeServiceCategory) return false;
    if (q) {
      const hay = `${s.name} ${s.category} ${(s.domains || []).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!visible.length) {
    grid.innerHTML = `<div class="empty" style="grid-column:1/-1">No matching services found.</div>`;
    return;
  }

  grid.innerHTML = visible.map(s => {
    const timeRule = getServiceTimePolicy("group", String(activePolicyGroupId), s.id);
    const isBlk = blockedSet.has(s.id) || isTimedServiceBlocked(timeRule);
    const hasTimedRule = Boolean(timeRule && timeRule.duration_mode !== "permanent");
    const domList = Array.isArray(s.domains) ? s.domains : [];
    const pDom = s.primary_domain || domList[0] || "";
    const iconUrl = pDom ? `https://www.google.com/s2/favicons?domain=${encodeURIComponent(pDom)}&sz=64` : "";
    const mono = s.monogram || (s.name || "SV").slice(0, 2).toUpperCase();
    const bgCol = s.color || "#3dd6f5";

    return `<div class="svc-card ${isBlk ? "blocked" : ""}" data-svc-id="${esc(s.id)}" data-svc-next="${isBlk ? 0 : 1}" title="${esc(s.name)} — ${esc(domList.join(", "))}">
      <div class="svc-ico-wrap ${iconUrl ? "" : "fallback"}">
        ${iconUrl ? `<img class="svc-ico-img" src="${esc(iconUrl)}" alt="${esc(s.name)}" loading="lazy" onerror="this.parentElement.classList.add('fallback')">` : ""}
        <div class="svc-ico-fb" style="background:${esc(bgCol)}">${esc(mono)}</div>
      </div>
      <div class="svc-meta">
        <b>${esc(s.name)}</b>
        <small>${esc(s.category)} • ${s.domain_count || domList.length} domains</small>
        ${!hasTimedRule ? renderServiceTimeBadge("group", String(activePolicyGroupId), s.id, isBlk) : ""}
      </div>
      <button type="button" class="tg dan-tg" role="switch" aria-checked="${isBlk ? "true" : "false"}" aria-label="Block ${esc(s.name)}" tabindex="-1"></button>
      ${hasTimedRule ? `<div class="svc-card-time-status">${renderServiceTimeBadge("group", String(activePolicyGroupId), s.id, isBlk)}</div>` : renderTimeScheduleControl({id: `group-${activePolicyGroupId}-${s.id}`})}
    </div>`;
  }).join("");
}

on(byId("polGrpBar"), "click", e => {
  const chip = e.target.closest("[data-pol-gid]");
  if (!chip) return;
  activePolicyGroupId = Number(chip.dataset.polGid || 1);
  renderPolicyGroupBar();
  renderServiceTogglesSection();
});

on(byId("svcSearch"), "input", renderServiceTogglesSection);
on(byId("svcCatPills"), "click", e => {
  const btn = e.target.closest("[data-cat]");
  if (!btn) return;
  activeServiceCategory = btn.dataset.cat || "";
  $$("#svcCatPills .cat-pill").forEach(b => b.classList.toggle("on", b === btn));
  renderServiceTogglesSection();
});

on(byId("svcGrid"), "click", async e => {
  if (e.target.closest(".time-schedule-control")) return;
  const card = e.target.closest("[data-svc-id]");
  if (!card) return;
  const sid = card.dataset.svcId;
  const nextBlk = Number(card.dataset.svcNext) === 1;
  const gid = activePolicyGroupId || 1;
  const pendingKey = `${gid}:${sid}`;
  if (pendingGroupServiceToggles.has(pendingKey)) return;
  pendingGroupServiceToggles.add(pendingKey);
  card.setAttribute("aria-busy", "true");

  try {
    const d = await api(`/api/groups/${encodeURIComponent(gid)}/services`, {
      group_id: gid,
      service_id: sid,
      blocked: nextBlk,
      ...readTimeScheduleControl(card.querySelector("[data-time-control]"))
    });
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
    if (Array.isArray(d.timed_service_policies)) timedServicePolicies = d.timed_service_policies;
    renderPolicyGroupBar();
    renderServiceTogglesSection();
    const svcObj = (serviceCatalog || []).find(x => x.id === sid);
    const grpObj = groupsList.find(g => Number(g.id) === Number(gid));
    toast(`${nextBlk ? "Blocked" : "Unblocked"} ${svcObj ? svcObj.name : sid} for group "${grpObj ? grpObj.name : gid}"`);
  } catch (err) {
    toast("Failed to update service policy");
  } finally {
    pendingGroupServiceToggles.delete(pendingKey);
    card.removeAttribute("aria-busy");
  }
});

on(byId("svcBlockViewBtn"), "click", async () => {
  const gid = activePolicyGroupId || 1;
  const activeGrp = groupsList.find(g => Number(g.id) === Number(gid));
  const curSet = new Set(activeGrp && Array.isArray(activeGrp.blocked_service_ids) ? activeGrp.blocked_service_ids : []);
  const q = (byId("svcSearch")?.value || "").trim().toLowerCase();
  (serviceCatalog || []).forEach(s => {
    if (activeServiceCategory && s.category !== activeServiceCategory) return;
    if (q && !`${s.name} ${s.category} ${(s.domains || []).join(" ")}`.toLowerCase().includes(q)) return;
    curSet.add(s.id);
  });
  try {
    const d = await api(`/api/groups/${encodeURIComponent(gid)}/services`, {
      group_id: gid,
      blocked_service_ids: [...curSet]
    });
    if (Array.isArray(d.groups)) groupsList = d.groups;
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (Array.isArray(d.timed_service_policies)) timedServicePolicies = d.timed_service_policies;
    renderPolicyGroupBar();
    renderServiceTogglesSection();
    toast("Blocked all services in current view");
  } catch (_) {
    toast("Failed to update services");
  }
});

on(byId("svcUnblockAllBtn"), "click", async () => {
  const gid = activePolicyGroupId || 1;
  try {
    const d = await api(`/api/groups/${encodeURIComponent(gid)}/services`, {
      group_id: gid,
      blocked_service_ids: []
    });
    if (Array.isArray(d.groups)) groupsList = d.groups;
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (Array.isArray(d.timed_service_policies)) timedServicePolicies = d.timed_service_policies;
    renderPolicyGroupBar();
    renderServiceTogglesSection();
    toast("Unblocked all services for this group");
  } catch (_) {
    toast("Failed to unblock services");
  }
});

/* ---- Custom Domain Rules (`#tWhitelist` & Multi-Group Popover `#ruleGrpPop`) ---- */
const ruleGrpPop = byId("ruleGrpPop");

function closeRuleGroupPopover() {
  if (!ruleGrpPop) return;
  ruleGrpPop.hidden = true;
  activeRulePopoverPattern = "";
}

function updateNewRuleGroupBtnLabel() {
  const lblEl = byId("nbGroupBtnLbl");
  if (!lblEl) return;
  if (!newRuleSelectedGroupIds.length || newRuleSelectedGroupIds.includes(1)) {
    lblEl.textContent = "Groups: All";
    return;
  }
  const names = newRuleSelectedGroupIds
    .map(id => (groupsList.find(g => Number(g.id) === Number(id)) || {}).name)
    .filter(Boolean);
  lblEl.textContent = names.length ? `Groups: ${names.join(", ")}` : "Groups: All";
}

function openRuleGroupPopover(anchorBtn, existingPattern = null) {
  if (!ruleGrpPop) return;
  if (!ruleGrpPop.hidden && activeRulePopoverPattern === (existingPattern || "")) {
    closeRuleGroupPopover();
    return;
  }
  if (byId("grpPop")) byId("grpPop").hidden = true;
  if (byId("qwPop")) byId("qwPop").hidden = true;

  activeRulePopoverPattern = existingPattern || "";
  const allGroupId = Number((groupsList || []).find(g => String(g.name || "").toLowerCase() === "all")?.id || 1);
  let selectedSet = new Set([allGroupId]);

  if (existingPattern) {
    const entry = whitelistEntries.find(e => e.pattern === existingPattern);
    if (entry && Array.isArray(entry.group_ids) && entry.group_ids.length) {
      selectedSet = new Set(entry.group_ids.map(Number));
    }
  } else {
    selectedSet = new Set(newRuleSelectedGroupIds.map(Number));
  }
  const availableGroupIds = new Set((groupsList || []).map(g => Number(g.id)));
  selectedSet = new Set([...selectedSet].filter(id => availableGroupIds.has(id)));
  if (!selectedSet.size) selectedSet.add(allGroupId);
  if (!activeRulePopoverPattern) {
    newRuleSelectedGroupIds = [...selectedSet];
    updateNewRuleGroupBtnLabel();
  }

  let html = `<div class="grp-pop-head">
    <span>Target Client Groups</span>
    <span class="mono" style="font-size:10px;color:var(--accent)">${existingPattern ? esc(existingPattern) : "New Rule"}</span>
    <button type="button" class="grp-pop-close" data-close-rule-grps aria-label="Close target groups">×</button>
  </div>`;

  for (const g of groupsList) {
    const gid = Number(g.id);
    const checked = selectedSet.has(gid);
    html += `<label class="grp-pop-item">
      <input type="checkbox" data-rule-pop-gid="${gid}" ${checked ? "checked" : ""}>
      <span>${esc(g.name)}</span>
    </label>`;
  }
  ruleGrpPop.innerHTML = html;
  ruleGrpPop.hidden = false;

  const rect = anchorBtn.getBoundingClientRect();
  ruleGrpPop.style.left = Math.max(10, Math.min(rect.left, innerWidth - 255)) + "px";
  ruleGrpPop.style.top = (rect.bottom + 6) + "px";
}

on(byId("nbGroupBtn"), "click", e => {
  e.stopPropagation();
  openRuleGroupPopover(e.currentTarget, null);
});

on(ruleGrpPop, "click", e => {
  e.stopPropagation();
  if (e.target.closest("[data-close-rule-grps]")) closeRuleGroupPopover();
});
on(document, "click", e => {
  if (ruleGrpPop?.hidden) return;
  if (e.target.closest("#ruleGrpPop, [data-edit-rule-grps], #nbGroupBtn")) return;
  closeRuleGroupPopover();
});
on(document, "keydown", e => {
  if (e.key === "Escape" && ruleGrpPop && !ruleGrpPop.hidden) closeRuleGroupPopover();
});
on(ruleGrpPop, "change", async e => {
  const cb = e.target.closest("input[data-rule-pop-gid]");
  if (!cb) return;
  let checkedInputs = [...ruleGrpPop.querySelectorAll("input[data-rule-pop-gid]:checked")];
  if (!checkedInputs.length) {
    const allGroupId = Number((groupsList || []).find(g => String(g.name || "").toLowerCase() === "all")?.id || 1);
    const allInput = [...ruleGrpPop.querySelectorAll("input[data-rule-pop-gid]")]
      .find(input => Number(input.dataset.rulePopGid) === allGroupId);
    if (allInput) allInput.checked = true;
    checkedInputs = allInput ? [allInput] : [];
  }
  const finalGids = checkedInputs.length
    ? checkedInputs.map(input => Number(input.dataset.rulePopGid))
    : [Number((groupsList || []).find(g => String(g.name || "").toLowerCase() === "all")?.id || 1)];

  if (!activeRulePopoverPattern) {
    newRuleSelectedGroupIds = finalGids;
    updateNewRuleGroupBtnLabel();
    return;
  }

  const entry = whitelistEntries.find(x => x.pattern === activeRulePopoverPattern);
  if (!entry) return;
  try {
    const d = await api("/api/whitelist", {
      action: "set_groups",
      pattern: entry.pattern,
      rule_action: entry.rule_action || "allow",
      source: entry.source || "Custom Rule",
      group_ids: finalGids
    });
    if (Array.isArray(d.entries)) whitelistEntries = d.entries;
    renderWhitelistTable();
    toast(`Updated groups for ${entry.pattern}`);
  } catch (err) {
    toast("Failed to update rule groups");
  }
});

function parseDomainPatternList(raw) {
  return String(raw || "").split(/[\n\r,]+/).map(pattern => pattern.trim()).filter(Boolean);
}

function ensureMultiDomainPatternInput() {
  const input = byId("nbIn");
  if (!input || input instanceof HTMLTextAreaElement) return input;
  const textarea = document.createElement("textarea");
  textarea.id = input.id;
  textarea.className = input.className;
  textarea.placeholder = input.placeholder;
  textarea.setAttribute("aria-label", input.getAttribute("aria-label") || "Custom domain patterns");
  textarea.value = input.value;
  textarea.rows = 3;
  textarea.style.cssText = input.style.cssText;
  textarea.style.minHeight = "76px";
  textarea.style.resize = "vertical";
  input.replaceWith(textarea);

  const help = document.createElement("small");
  help.id = "nbInputHelp";
  help.className = "multi-domain-pattern-help";
  help.textContent = "Paste one domain pattern per line or separate multiple patterns with commas. Each pattern is added as its own rule.";
  textarea.closest(".row")?.insertAdjacentElement("afterend", help);
  return textarea;
}

ensureMultiDomainPatternInput();

function convertDomainToRegex(raw) {
  let s = String(raw || "").trim().toLowerCase().replace(/^\*\./, "").replace(/^\.+|\.+$/g, "");
  if (!s || s.startsWith("^")) return raw;
  const escaped = s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return `^(.+\\.)?${escaped}$`;
}

on(byId("nbPreviewRegex"), "click", () => {
  const el = byId("nbIn");
  const patterns = parseDomainPatternList(el?.value);
  if (!el || !patterns.length) return;
  el.value = patterns.map(convertDomainToRegex).join("\n");
});

async function submitCustomDomainRule(ruleAction) {
  const inEl = byId("nbIn");
  const patterns = parseDomainPatternList(inEl?.value);
  if (!patterns.length) {
    inEl?.focus();
    return toast("Enter a domain, wildcard, or regex pattern first");
  }
  const addBtn = byId(ruleAction === "block" ? "nbAddBlockBtn" : "nbAddAllowBtn");
  if (addBtn) addBtn.disabled = true;
  const patternsToAdd = patterns.map(pattern => byId("nbAutoRegex")?.checked && !pattern.startsWith("^") && !pattern.startsWith("*.")
    ? convertDomainToRegex(pattern)
    : pattern);
  const failures = [];
  let added = 0;
  try {
    for (const pattern of patternsToAdd) {
      try {
        const d = await api("/api/whitelist", {
          action: "add",
          domain: pattern,
          rule_action: ruleAction,
          group_ids: newRuleSelectedGroupIds.length ? newRuleSelectedGroupIds : [1],
          source: ruleAction === "block" ? "Custom Block Rule" : "Custom Allow Rule"
        });
        if (Array.isArray(d.entries)) whitelistEntries = d.entries;
        added += 1;
      } catch (err) {
        failures.push({pattern, message: err.message || "Failed to add custom rule"});
      }
    }
    renderWhitelistTable();
    if (inEl) inEl.value = failures.map(item => item.pattern).join("\n");
    const help = byId("nbInputHelp");
    if (help) {
      help.classList.toggle("has-errors", failures.length > 0);
      help.textContent = failures.length
        ? `${added} of ${patternsToAdd.length} rules added. Failed patterns remain above for correction or retry: ${failures.map(item => `${item.pattern} — ${item.message}`).join("; ")}`
        : "Paste one domain pattern per line or separate multiple patterns with commas. Each pattern is added as its own rule.";
    }
    toast(failures.length
      ? `${added} of ${patternsToAdd.length} ${ruleAction} rules added; see the help text below the field`
      : `Added ${added} ${ruleAction.toUpperCase()} rule${added === 1 ? "" : "s"}`);
  } finally {
    if (addBtn) addBtn.disabled = false;
  }
}

on(byId("nbAddAllowBtn"), "click", () => submitCustomDomainRule("allow"));
on(byId("nbAddBlockBtn"), "click", () => submitCustomDomainRule("block"));
on(byId("nbIn"), "keydown", e => {
  if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) {
    e.preventDefault();
    submitCustomDomainRule("allow");
  }
});

function renderWhitelistTable() {
  const el = byId("tWhitelist");
  if (!el) return;

  if (byId("nbCount")) {
    byId("nbCount").textContent = `${fmt(whitelistEntries.length)} custom rule${whitelistEntries.length === 1 ? "" : "s"}`;
  }

  const grpFilterSel = byId("nbFilterGroup");
  if (grpFilterSel) {
    const curG = grpFilterSel.value;
    const gOpts = [`<option value="">All Groups</option>`].concat(
      (groupsList || []).map(g => `<option value="${g.id}">Group: ${esc(g.name)}</option>`)
    ).join("");
    if (grpFilterSel.innerHTML !== gOpts) grpFilterSel.innerHTML = gOpts;
    grpFilterSel.value = curG;
  }

  const q = (byId("nbSearch")?.value || "").trim().toLowerCase();
  const fG = byId("nbFilterGroup")?.value || "";
  const fT = byId("nbFilterType")?.value || "";
  const fR = byId("nbFilterRule")?.value || "";

  const filtered = (whitelistEntries || []).filter(r => {
    if (fG) {
      const gids = Array.isArray(r.group_ids) ? r.group_ids.map(String) : [String(r.group_id || 1)];
      if (!gids.includes(String(fG))) return false;
    }
    if (fT && r.type !== fT) return false;
    if (fR && (r.rule_action || "allow") !== fR) return false;
    if (q) {
      const hay = `${r.pattern} ${r.source || ""} ${(r.group_names || []).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  const colsWl = [
    ["Pattern", r => `<span class="mono" style="font-weight:600;color:var(--tx)">${esc(r.pattern)}</span>`, "mono"],
    ["Rule Action", r => (r.rule_action || "allow") === "block" ? pill("block_static", "Deny / Block") : pill("allow", "Allow (Protected)")],
    ["Match Type", r => pill("type-pill", r.type || "Exact")],
    ["Target Groups", r => {
      const gnames = Array.isArray(r.group_names) && r.group_names.length ? r.group_names : [r.group_name || "All"];
      const badges = gnames.map(n => `<span class="grp-badge ${n.toLowerCase() === "all" ? "all-base" : "custom-grp"}">${esc(n)}</span>`).join("");
      return `<div class="row" style="gap:4px">${badges}<button type="button" class="add-grp-btn" data-edit-rule-grps="${esc(r.pattern)}">Edit ▾</button></div>`;
    }],
    ["Note / Source", r => `<span style="color:var(--mut)">${esc(r.source || "Manual Override")}</span>`],
    ["", r => `<button type="button" class="btn sm dan" data-del-rule="${esc(r.pattern)}">Remove</button>`]
  ];

  tbl(el, filtered, colsWl);
}

on(byId("nbSearch"), "input", renderWhitelistTable);
on(byId("nbFilterGroup"), "change", renderWhitelistTable);
on(byId("nbFilterType"), "change", renderWhitelistTable);
on(byId("nbFilterRule"), "change", renderWhitelistTable);
on(byId("nbResetBtn"), "click", () => {
  if (byId("nbSearch")) byId("nbSearch").value = "";
  if (byId("nbFilterGroup")) byId("nbFilterGroup").value = "";
  if (byId("nbFilterType")) byId("nbFilterType").value = "";
  if (byId("nbFilterRule")) byId("nbFilterRule").value = "";
  renderWhitelistTable();
});

on(byId("tWhitelist"), "click", async e => {
  const grpBtn = e.target.closest("[data-edit-rule-grps]");
  if (grpBtn) {
    e.stopPropagation();
    openRuleGroupPopover(grpBtn, grpBtn.dataset.editRuleGrps);
    return;
  }
  const delBtn = e.target.closest("[data-del-rule]");
  if (!delBtn) return;
  const pat = delBtn.dataset.delRule;
  const accepted = await confirmInApp({
    title: "Remove domain rule?",
    message: `Remove the Allow / Deny rule for "${pat}"?`,
    confirmLabel: "Remove rule"
  });
  if (!accepted || !delBtn.isConnected) return;
  delBtn.disabled = true;
  try {
    const d = await api("/api/whitelist", {action: "remove", pattern: pat});
    if (Array.isArray(d.entries)) whitelistEntries = d.entries;
    renderWhitelistTable();
    toast(`Removed custom rule: ${pat}`);
  } catch (err) {
    delBtn.disabled = false;
    toast("Failed to remove rule");
  }
});


let rulesSectionsReordered = false;
function reorderBlocklistsAndRulesSections() {
  if (rulesSectionsReordered) return;
  const rulesRoot = document.querySelector('#v-rules [data-view-subpanel="rules"]') || byId("v-rules");
  if (!rulesRoot) return;

  const overrideControls = byId("polOverrideControls");
  const overrideCard = overrideControls ? overrideControls.closest(".card") : null;
  const overrideTitle = overrideCard ? overrideCard.previousElementSibling : null;

  const grpBar = byId("polGrpBar");
  const grpCard = grpBar ? grpBar.closest(".card") : null;
  const grpTitle = grpCard ? grpCard.previousElementSibling : null;
  const svcGrid = byId("svcGrid");
  const svcCard = svcGrid ? svcGrid.closest(".card") : null;

  const wlTable = byId("tWhitelist");
  const wlTableCard = wlTable ? wlTable.closest(".card") : null;
  const wlAddCard = wlTableCard ? wlTableCard.previousElementSibling : null;
  const wlTitle = wlAddCard ? wlAddCard.previousElementSibling : null;

  const anchor = rulesRoot.querySelector(".tab-description-header") || rulesRoot.querySelector("header.top");
  if (!anchor || !wlTitle || !wlAddCard || !wlTableCard || !overrideTitle || !overrideCard || !grpTitle || !grpCard || !svcCard) {
    return;
  }

  // Exact top-to-bottom sequence:
  // 1. Group-Targeted Custom Domain Rules (including add form + main table)
  // 2. Client & Group Policy Overrides
  // 3. Group Policy & Service Blocking (Select a group to configure)
  const orderedNodes = [
    wlTitle,
    wlAddCard,
    wlTableCard,
    overrideTitle,
    overrideCard,
    grpTitle,
    grpCard,
    svcCard,
  ];

  let cursor = anchor;
  for (const node of orderedNodes) {
    if (node && node.parentElement === rulesRoot) {
      cursor.insertAdjacentElement("afterend", node);
      cursor = node;
    }
  }
  rulesSectionsReordered = true;
}

async function loadWhitelist() {
  reorderBlocklistsAndRulesSections();
  renderPolicyOverrideBarState();
  try {
    const d = await api("/api/whitelist");
    if (Array.isArray(d.entries)) whitelistEntries = d.entries;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
    updateNewRuleGroupBtnLabel();
    renderPolicyGroupBar();
    renderServiceTogglesSection();
    renderWhitelistTable();
    syncBypassTargetDropdown();
  } catch (e) {
    toast("Failed to load Allow / Deny rules");
  }
}

/* ============================================================================
 * 3. EXPERIMENTAL VIEW (`#v-ai` / `#view-experimental`) — Lazy-Loaded Gemini AI
 * ============================================================================ */

function mountExperimentalView() {
  const root = byId("v-ai") || byId("view-experimental");
  if (!root || expMounted) return;
  expMounted = true;

  const h1 = root.querySelector("header.top h1");
  if (h1) h1.textContent = "Experimental";

  const desc = root.querySelector(".tab-description-header");
  if (desc) {
    desc.textContent = "Optional automatic classification for allowed DNS requests Bastion has not classified yet. Gemini runs only after you save an API key and enable Experimental AI; DNS replies do not wait for classification.";
  }

  const aggression = byId("agg");
  const aggressionBox = aggression?.closest(".ai-agg-box");
  if (aggression && aggressionBox) {
    aggressionBox.classList.add("has-help");
    aggression.setAttribute("aria-describedby", "expAggHelp");
    if (!byId("expAggHelp")) {
      const help = document.createElement("small");
      help.id = "expAggHelp";
      help.className = "exp-aggression-help";
      help.textContent = "1 = more cautious; 10 = more aggressive. It tunes Gemini's prompt, not the risk score or confidence cutoff. Higher values can increase false positives. Saved when you release.";
      aggressionBox.appendChild(help);
    }
  }

  const swBox = byId("aiTabSwitch");
  if (swBox) swBox.setAttribute("aria-checked", "false");
  if (byId("aiTabSwitchLbl")) {
    byId("aiTabSwitchLbl").textContent = "Experimental AI Disabled";
    byId("aiTabSwitchLbl").style.color = "var(--mut)";
  }

  const verdictsCard = root.querySelector(".card");
  const aiFilterBar = verdictsCard?.querySelector(".filter-bar");
  if (aiFilterBar && !byId("aiDomainSearch")) {
    const search = document.createElement("input");
    search.id = "aiDomainSearch";
    search.type = "search";
    search.className = "domain-live-search";
    search.placeholder = "Search domains…";
    search.setAttribute("aria-label", "Search AI Blocklist domains");
    const anchor = byId("aiFilterDomain");
    aiFilterBar.insertBefore(search, anchor?.nextSibling || null);
    search.addEventListener("input", renderAiVerdictsTable);
  }
  const purgeButton = byId("purgeAiBtn");
  if (verdictsCard && purgeButton && !byId("aiBlocklistHeading")) {
    const oldActions = purgeButton.parentElement;
    const heading = document.createElement("div");
    heading.id = "aiBlocklistHeading";
    heading.className = "ai-blocklist-heading";
    heading.innerHTML = "<h2>AI Blocklist</h2><div class=\"ai-blocklist-heading-actions\"></div>";
    heading.querySelector(".ai-blocklist-heading-actions").appendChild(purgeButton);
    verdictsCard.insertBefore(heading, verdictsCard.querySelector(".filter-bar"));
    if (oldActions?.classList.contains("sw") && !oldActions.children.length) oldActions.remove();
  }
  if (verdictsCard && !byId("aiBlocklistScope")) {
    const scope = document.createElement("div");
    scope.id = "aiBlocklistScope";
    scope.className = "ai-blocklist-scope";
    byId("aiBlocklistHeading")?.insertAdjacentElement("afterend", scope);
  }
  renderAiBlocklistScope();
  if (verdictsCard && !byId("expCredentialCard")) {
    const credCard = document.createElement("div");
    credCard.id = "expCredentialCard";
    credCard.className = "card";
    credCard.style.marginBottom = "16px";
    credCard.innerHTML = `
      <h2>
        <span>Gemini API Credentials &amp; Lazy-Load Control</span>
        <span id="expKeyStatusPill" class="exp-status-pill">Not Configured / Disabled</span>
      </h2>
      <div class="set-cols-2" style="margin-bottom:10px">
        <div class="set-row" style="margin-bottom:0">
          <label class="lbl" for="expGeminiKeyIn">
            <span>Gemini API Key</span>
            <span class="mono" style="font-size:10px">Stored locally in shield.db (not encrypted by Bastion) • Used only to authenticate Gemini requests</span>
          </label>
          <div class="exp-key-wrap">
            <input id="expGeminiKeyIn" type="password" class="mono" autocomplete="new-password" placeholder="Enter Gemini API Key">
            <button type="button" class="exp-eye-btn" id="expToggleEyeBtn" aria-label="Show or hide API key" title="Show / Hide API Key">
              <svg id="expEyeIconShow" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
              <svg id="expEyeIconHide" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:none"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/><line x1="1" y1="1" x2="23" y2="23"/></svg>
            </button>
          </div>
        </div>
        <div class="set-row" style="margin-bottom:0">
          <label class="lbl" for="expModelIn">
            <span>Gemini Model Identifier</span>
            <span class="mono" style="font-size:10px">Must be supported by your Gemini API access</span>
          </label>
          <input id="expModelIn" class="mono" placeholder="gemini-3.5-flash-lite" value="gemini-3.5-flash-lite">
        </div>
      </div>
      <div class="row" style="justify-content:space-between;padding-top:8px;border-top:1px solid color-mix(in srgb,var(--line) 65%,transparent)">
        <span style="font-size:11.5px;color:var(--mut)">When OFF, Bastion sends no domains to Gemini and does not queue new classifications. DNS filtering continues normally.</span>
        <div class="row" style="gap:8px">
          <button type="button" class="btn" id="clearExpKeyBtn" hidden>Remove saved key</button>
          <button type="button" class="btn pri" id="saveExpSettingsBtn">Save Experimental Settings</button>
        </div>
      </div>
    `;
    verdictsCard.insertAdjacentElement("beforebegin", credCard);
    bindExperimentalCardEvents();
  }

  const guideAnchor = byId("expCredentialCard") || verdictsCard;
  if (guideAnchor && !byId("expExplanationCard")) {
    const guide = document.createElement("section");
    guide.id = "expExplanationCard";
    guide.className = "card exp-explanation-card";
    guide.innerHTML = `
      <h2><span>How Experimental AI works</span><small>Optional · Gemini-powered</small></h2>
      <p class="exp-explanation-lead">When enabled with a saved Gemini API key, Bastion reviews unfamiliar allowed domains in the background. No manual review click is needed.</p>
      <div class="exp-explanation-grid">
        <div><b>When it runs</b><span>Bastion first applies its normal allow rules and active blocklists. Allowed, unfamiliar domains are reviewed in batches of up to 15. The DNS reply never waits for Gemini.</span></div>
        <div><b>What is sent</b><span>Google receives domain names in each classification batch and the sensitivity setting. Elevated-risk reviews can also send RDAP registration dates and registrar details plus certificate-transparency names to Gemini. The API key authenticates the request; it is not part of the prompt. Client IPs, device names, local query counts, and query timestamps stay local.</span></div>
        <div><b>What enters Domain Review</b><span>Only Gemini assessments marked medium or high risk appear in the review list. Low-risk and uncertain findings are left out. These risk labels are advisory; they do not automatically change DNS policy.</span></div>
      </div>
      <p class="exp-explanation-foot">Use the verdict list below to review, allow, block, or remove AI verdicts. <b>Purge AI Blocklist</b> clears stored AI verdicts only; it does not clear query history, curated blocklists, or custom allow/deny rules.</p>`;
    guideAnchor.insertAdjacentElement("beforebegin", guide);
  }
}

function updateExperimentalStatusBadge(keySet, enabled, lazyLoaded) {
  expGeminiApiKeySet = Boolean(keySet);
  const keyInput = byId("expGeminiKeyIn");
  if (keyInput && !window.bastionDemoSimulationMode) {
    keyInput.placeholder = expGeminiApiKeySet ? "Key saved • leave blank to keep it" : "Enter Gemini API Key";
  }
  const clearKeyButton = byId("clearExpKeyBtn");
  if (clearKeyButton) clearKeyButton.hidden = !expGeminiApiKeySet || Boolean(window.bastionDemoSimulationMode);
  const pillEl = byId("expKeyStatusPill");
  if (!pillEl) return;
  if (enabled && lazyLoaded) {
    pillEl.className = "exp-status-pill active";
    pillEl.textContent = "Enabled • Ready";
  } else if (enabled && keySet) {
    pillEl.className = "exp-status-pill standby";
    pillEl.textContent = "Enabled • Not Ready";
  } else if (keySet) {
    pillEl.className = "exp-status-pill standby";
    pillEl.textContent = "Key Saved • Disabled";
  } else {
    pillEl.className = "exp-status-pill";
    pillEl.textContent = "Not Configured / Disabled";
  }
}

function renderAiBlocklistScope() {
  const root = byId("aiBlocklistScope");
  if (!root) return;
  const groups = Array.isArray(groupsList) && groupsList.length ? groupsList : [{id: 1, name: "All", is_builtin: 1}];
  const allGroup = groups.find(group => Number(group.id) === 1) || {id: 1, name: "All", is_builtin: 1};
  const validIds = new Set(groups.map(group => Number(group.id)));
  let selected = [...new Set((aiBlocklistGroupIds || [1]).map(Number).filter(id => validIds.has(id)))];
  if (!selected.length || selected.includes(Number(allGroup.id))) selected = [Number(allGroup.id)];
  aiBlocklistGroupIds = selected;
  const names = selected.map(id => groups.find(group => Number(group.id) === id)?.name || "All");
  const badges = names.map(name => `<span class="ai-group-badge">${esc(name)}</span>`).join("");
  root.innerHTML = `<div class="ai-blocklist-scope-summary"><span class="muted">Target groups for the entire AI Blocklist</span><div class="ai-group-badges">${badges}</div><button type="button" class="btn sm" data-ai-groups-open>Edit groups</button></div>
    ${aiBlocklistGroupEditorOpen ? `<div class="ai-group-editor" role="group" aria-label="AI Blocklist target groups">
      <div class="ai-group-editor-head"><b>Apply AI Blocklist to groups</b><button type="button" class="bl-target-group-close" data-ai-groups-close aria-label="Close group editor" title="Close">×</button></div>
      <div class="ai-group-options">${groups.map(group => `<label class="ai-group-option"><input type="checkbox" data-ai-group-id="${Number(group.id)}" ${aiBlocklistGroupDraftIds.includes(Number(group.id)) ? "checked" : ""}><span>${esc(group.name)}</span></label>`).join("")}</div>
      <small>Choose one or more groups. If none are selected, All is restored. This applies immediately and does not require Sync Shield.</small>
      <div class="ai-group-editor-actions"><button type="button" class="btn sm" data-ai-groups-cancel>Cancel</button><button type="button" class="btn sm pri" data-ai-groups-save>Save groups</button></div>
    </div>` : ""}`;
}

on(document, "click", async e => {
  if (e.target.closest("[data-ai-groups-open]")) {
    aiBlocklistGroupDraftIds = [...(aiBlocklistGroupIds || [1])];
    aiBlocklistGroupEditorOpen = !aiBlocklistGroupEditorOpen;
    renderAiBlocklistScope();
    return;
  }
  if (e.target.closest("[data-ai-groups-close], [data-ai-groups-cancel]")) {
    aiBlocklistGroupEditorOpen = false;
    renderAiBlocklistScope();
    return;
  }
  const saveButton = e.target.closest("[data-ai-groups-save]");
  if (saveButton) {
    saveButton.disabled = true;
    try {
      const result = await api("/api/verdicts", {
        action: "set_target_groups",
        group_ids: aiBlocklistGroupDraftIds.length ? aiBlocklistGroupDraftIds : [1]
      });
      aiBlocklistGroupIds = Array.isArray(result.target_group_ids) ? result.target_group_ids.map(Number) : [1];
      if (Array.isArray(result.groups) && result.groups.length) groupsList = result.groups;
      aiBlocklistGroupEditorOpen = false;
      renderAiBlocklistScope();
      toast(result.message || "AI Blocklist target groups saved");
    } catch (err) {
      saveButton.disabled = false;
      toast(err.message || "Could not save AI Blocklist target groups");
    }
  }
});

on(document, "change", e => {
  const choice = e.target.closest("[data-ai-group-id]");
  if (!choice || !aiBlocklistGroupEditorOpen) return;
  const gid = Number(choice.dataset.aiGroupId);
  const allId = Number((groupsList || []).find(group => Number(group.id) === 1)?.id || 1);
  if (choice.checked) {
    aiBlocklistGroupDraftIds = gid === allId
      ? [allId]
      : [...new Set([...aiBlocklistGroupDraftIds.filter(id => id !== allId), gid])];
  } else {
    aiBlocklistGroupDraftIds = aiBlocklistGroupDraftIds.filter(id => id !== gid);
    if (!aiBlocklistGroupDraftIds.length) aiBlocklistGroupDraftIds = [allId];
  }
  renderAiBlocklistScope();
});

on(document, "pointerdown", e => {
  if (!aiBlocklistGroupEditorOpen) return;
  if (e.target.closest("#aiBlocklistScope")) return;
  aiBlocklistGroupEditorOpen = false;
  renderAiBlocklistScope();
});

on(document, "keydown", e => {
  if (e.key === "Escape" && aiBlocklistGroupEditorOpen) {
    aiBlocklistGroupEditorOpen = false;
    renderAiBlocklistScope();
  }
});

function bindExperimentalCardEvents() {
  on(byId("expToggleEyeBtn"), "click", () => {
    const inp = byId("expGeminiKeyIn");
    const showSvg = byId("expEyeIconShow");
    const hideSvg = byId("expEyeIconHide");
    if (!inp) return;
    const isHidden = inp.type === "password";
    inp.type = isHidden ? "text" : "password";
    if (showSvg) showSvg.style.display = isHidden ? "none" : "block";
    if (hideSvg) hideSvg.style.display = isHidden ? "block" : "none";
  });

  on(byId("saveExpSettingsBtn"), "click", async () => {
    if (experimentalSettingsSavePending) return;
    const btn = byId("saveExpSettingsBtn");
    const aiSwitch = byId("aiTabSwitch");
    const keyVal = (byId("expGeminiKeyIn")?.value || "").trim();
    const modelVal = (byId("expModelIn")?.value || "gemini-3.5-flash-lite").trim();
    const aggVal = Number(byId("agg")?.value || 7);
    const wantsEnabled = byId("aiTabSwitch")?.getAttribute("aria-checked") === "true";

    if (wantsEnabled && !keyVal && !expGeminiApiKeySet) {
      byId("expGeminiKeyIn")?.focus();
      return toast("Enter a Gemini API Key before enabling Experimental AI");
    }

    experimentalSettingsSavePending = true;
    if (btn) btn.disabled = true;
    if (aiSwitch) aiSwitch.disabled = true;
    try {
      const payload = {
        ai_enabled: wantsEnabled,
        model: modelVal,
        aggression: aggVal
      };
      if (keyVal) payload.gemini_api_key = keyVal;
      const res = await api("/api/experimental", payload);
      if (Boolean(res.ai_enabled) !== wantsEnabled) {
        throw new Error("Bastion did not confirm the requested Experimental AI state. The previous setting was kept.");
      }
      if (byId("expGeminiKeyIn")) byId("expGeminiKeyIn").value = "";
      if (byId("model")) byId("model").value = modelVal;
      experimentalAiLastConfirmedAt = performance.now();
      applyProtData(res);
      updateExperimentalStatusBadge(
        Boolean(res.gemini_api_key_set),
        Boolean(res.ai_enabled),
        Boolean(res.ai_lazy_loaded)
      );
      if (typeof loadDomainReview === "function") {
        if (!res.gemini_api_key_set || !res.ai_enabled) {
          domainReviewEnabled = false;
          domainReviewRows = [];
          renderDomainReviewTable();
        }
        await loadDomainReview();
      }
      toast(
        res.ai_enabled
          ? "Experimental AI saved & lazy-loaded in memory"
          : "Experimental settings saved (AI Dormant)"
      );
    } catch (err) {
      const confirmedAiState = typeof prot !== "undefined" ? Boolean(prot.ai_enabled) : false;
      if (aiSwitch) aiSwitch.setAttribute("aria-checked", confirmedAiState ? "true" : "false");
      const label = byId("aiTabSwitchLbl");
      if (label) {
        label.textContent = confirmedAiState ? "Experimental AI Enabled" : "Experimental AI Disabled";
        label.style.color = confirmedAiState ? "var(--c-ai)" : "var(--mut)";
      }
      toast(err.message || "Failed to save Experimental settings");
    } finally {
      if (btn) btn.disabled = false;
      if (aiSwitch) aiSwitch.disabled = false;
      experimentalSettingsSavePending = false;
    }
  });

  on(byId("clearExpKeyBtn"), "click", async () => {
    if (window.bastionDemoSimulationMode) return;
    const btn = byId("clearExpKeyBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/experimental", {gemini_api_key: "", ai_enabled: false});
      if (byId("expGeminiKeyIn")) byId("expGeminiKeyIn").value = "";
      if (byId("aiTabSwitch")) byId("aiTabSwitch").setAttribute("aria-checked", "false");
      if (byId("aiTabSwitchLbl")) {
        byId("aiTabSwitchLbl").textContent = "Experimental AI Disabled";
        byId("aiTabSwitchLbl").style.color = "var(--mut)";
      }
      experimentalAiLastConfirmedAt = performance.now();
      applyProtData(res);
      updateExperimentalStatusBadge(Boolean(res.gemini_api_key_set), Boolean(res.ai_enabled), Boolean(res.ai_lazy_loaded));
      if (typeof loadDomainReview === "function") await loadDomainReview();
      toast("Saved Gemini API key removed; Experimental AI is off");
    } catch (err) {
      toast(err.message || "Could not remove the saved Gemini API key");
    } finally {
      if (btn) btn.disabled = false;
    }
  });
}

on(byId("aiTabSwitch"), "click", () => {
  const sw = byId("aiTabSwitch");
  if (!sw || experimentalSettingsSavePending) return;
  const curOn = sw.getAttribute("aria-checked") === "true";
  const nextOn = !curOn;
  const keyVal = (byId("expGeminiKeyIn")?.value || "").trim();

  if (nextOn && !keyVal && !expGeminiApiKeySet) {
    byId("expGeminiKeyIn")?.focus();
    return toast("Enter your Gemini API Key first, then toggle ON and Save");
  }

  sw.setAttribute("aria-checked", nextOn ? "true" : "false");
  if (byId("aiTabSwitchLbl")) {
    byId("aiTabSwitchLbl").textContent = nextOn ? "Experimental AI Enabled" : "Experimental AI Disabled";
    byId("aiTabSwitchLbl").style.color = nextOn ? "var(--c-ai)" : "var(--mut)";
  }
  byId("saveExpSettingsBtn")?.click();
});

function configureAiRowLimit() {
  const select = byId("aiRowLimit");
  if (!select) return;
  const choices = [["500", "500 rows"], ["1000", "1000 rows"], ["1500", "1500 rows"], ["2000", "2000 rows"], ["all", "All rows"]];
  const current = choices.some(([value]) => value === select.value) ? select.value : "500";
  select.replaceChildren(...choices.map(([value, label]) => new Option(label, value)));
  select.value = current;
}
configureAiRowLimit();

function renderAiVerdictsTable() {
  const el = byId("tAi");
  if (!el) return;

  const fD = byId("aiFilterDomain")?.value || "";
  const domainSearch = byId("aiDomainSearch")?.value.trim().toLowerCase() || "";
  const fT = byId("aiFilterType")?.value || "";
  const fC = byId("aiFilterCat")?.value || "";
  const fS = byId("aiFilterState")?.value || "";
  const limitValue = String(byId("aiRowLimit")?.value || "500");

  const filtered = (aiVerdicts || []).filter(r => {
    if (fD && r.domain !== fD) return false;
    if (domainSearch && !String(r.domain || "").toLowerCase().includes(domainSearch)) return false;
    if (fT && r.type !== fT) return false;
    if (fC && r.category !== fC) return false;
    if (fS === "active" && !r.enabled) return false;
    if (fS === "allowed" && r.enabled) return false;
    return true;
  });

  if (byId("aiRuleCount")) {
    byId("aiRuleCount").textContent = `${fmt(filtered.length)} of ${fmt(aiVerdicts.length)} rules`;
  }

  const colsAi = [
    ["Domain / Pattern", r => `<span class="mono" style="font-weight:600;color:${r.enabled ? "var(--c-ai)" : "var(--ok)"}">${esc(r.domain)}</span>`, "mono"],
    ["Type", r => pill("type-pill", r.type || "Exact")],
    ["AI Category", r => pill(`${r.enabled ? "block_ai" : "allow"} ai-category-pill`, r.category || "Tracker")],
    ["Confidence", r => `<span class="mono">${Number(r.confidence || 0)}%</span>`, "mono"],
    ["Heuristic / AI Reason", r => `<span style="color:var(--mut)" title="${esc(r.reason || "")}">${esc(r.reason || "AI Classification")}</span>`],
    ["State", r => r.enabled ? pill("block_ai", "Blocking") : pill("allow", "Bypassed")],
    ["", r => `<div class="row" style="gap:6px;justify-content:flex-end;flex-wrap:nowrap">
      ${r.enabled
        ? `<button type="button" class="btn sm ok" data-ai-act="allow" data-ai-dom="${esc(r.domain)}">Allow</button>`
        : `<button type="button" class="btn sm dan" data-ai-act="block" data-ai-dom="${esc(r.domain)}" data-ai-cat="${esc(r.category || "telemetry")}">Block</button>`}
      <button type="button" class="btn sm dan" data-ai-act="delete" data-ai-dom="${esc(r.domain)}">Remove</button>
    </div>`]
  ];

  tbl(el, limitValue === "all" ? filtered : filtered.slice(0, Number(limitValue) || 500), colsAi);
}

let domainReviewRows = [];
let domainReviewEnabled = false;
let domainReviewLoading = false;
function formatDomainReviewTime(value) {
  const stamp = Number(value || 0);
  return stamp ? new Date(stamp * 1000).toLocaleString() : "Not recorded";
}
function renderDomainReviewTable() {
  const table = byId("domainReviewTable");
  if (!table) return;
  const allRows = domainReviewRows || [];
  const rows = allRows.filter(row => ["medium", "high"].includes(row.evidence?.ai_review?.risk));
  const count = byId("domainReviewCount");
  if (!domainReviewEnabled) {
    if (count) count.textContent = "Disabled";
    table.hidden = true;
    table.replaceChildren();
    if (byId("domainReviewDisabled")) byId("domainReviewDisabled").hidden = false;
    if (byId("domainReviewEmpty")) byId("domainReviewEmpty").hidden = true;
    return;
  }
  if (byId("domainReviewDisabled")) byId("domainReviewDisabled").hidden = true;
  if (count) count.textContent = `${rows.length} elevated-risk domains`;
  if (byId("domainReviewEmpty")) {
    byId("domainReviewEmpty").hidden = rows.length > 0;
    byId("domainReviewEmpty").textContent = "No moderate- or high-risk allowed domains are currently waiting for review. Gemini assesses unfamiliar allowed domains in the background when Experimental AI is on.";
  }
  table.hidden = rows.length === 0;
  const columns = [
    ["Domain & Activity", row => `<div class="domain-review-domain mono">${esc(row.domain)}</div><div class="domain-review-meta">${fmt(row.query_count)} queries · ${fmt(row.client_count)} clients</div><div class="domain-review-meta">First: ${esc(formatDomainReviewTime(row.first_seen))}<br>Latest: ${esc(formatDomainReviewTime(row.last_seen))}</div>`],
    ["Gemini review", row => {
      const review = row.evidence?.ai_review;
      if (!review) return `<span class="muted">Not reviewed</span>`;
      const riskLabel = review.risk === "medium" ? "MODERATE" : String(review.risk || "unknown").toUpperCase();
      return `<b class="domain-risk-${esc(review.risk)}">${esc(riskLabel)} risk</b><div class="domain-review-meta">${esc(review.category || "unknown")} · ${fmt(review.confidence)}% confidence</div><div class="domain-review-meta">Suggestion: ${esc(String(review.recommendation || "review").replace(/_/g, " "))}</div><div class="domain-review-meta">${esc(review.rationale || "No explanation returned.")}</div><div class="domain-review-meta">Model: ${esc(review.model || "Gemini")} · ${esc(formatDomainReviewTime(review.reviewed_at))}</div>`;
    }],
    ["Registration", row => {
      const data = row.evidence?.rdap;
      if (!data) return `<span class="muted">${["queued", "running"].includes(row.enrichment_status) ? "Review in progress…" : "Not checked"}</span>`;
      return data.status === "available"
        ? `<b>${data.domain_age_days == null ? "Age unavailable" : `${fmt(data.domain_age_days)} days old`}</b><div class="domain-review-meta">Registered: ${esc(data.registered_at || "Unknown")}</div><div class="domain-review-meta">Registrar: ${esc(data.registrar || "Not reported")}</div>`
        : `<span class="muted">Unavailable</span><div class="domain-review-meta">${esc(data.detail || "No registration response")}</div>`;
    }],
    ["Certificate names", row => {
      const data = row.evidence?.certificates;
      if (!data) return `<span class="muted">${["queued", "running"].includes(row.enrichment_status) ? "Review in progress…" : "Not checked"}</span>`;
      const names = data.related_names || [];
      return data.status === "available" ? `<b>${fmt(data.certificate_count || 0)} certificate records</b><div class="domain-review-meta">Related names: ${names.length ? names.map(esc).join(", ") : "None returned"}</div><div class="domain-review-meta">Certificate records show issuance, not trustworthiness.</div>` : `<span class="muted">Unavailable</span><div class="domain-review-meta">${esc(data.detail || "No certificate response")}</div>`;
    }],
    ["Action", row => `<div class="domain-review-actions">
      <button type="button" class="btn sm dan" data-domain-review="block" data-domain="${esc(row.domain)}">Block</button>
      <button type="button" class="btn sm ok" data-domain-review="allow" data-domain="${esc(row.domain)}">Allow</button>
      <button type="button" class="btn sm" data-domain-review="dismiss" data-domain="${esc(row.domain)}">Dismiss</button>
      ${row.last_error ? `<small class="domain-review-error">${esc(row.last_error)}</small>` : ""}
    </div>`]
  ];
  tbl(table, rows, columns);
}
async function loadDomainReview() {
  if (!isAdminUser() || domainReviewLoading) return;
  domainReviewLoading = true;
  try {
    const data = await api("/api/domain-review");
    domainReviewEnabled = data.enabled !== false;
    domainReviewRows = Array.isArray(data.domains) ? data.domains : [];
    renderDomainReviewTable();
  } catch (error) {
    if (byId("domainReviewCount")) byId("domainReviewCount").textContent = "Unavailable";
    if (byId("domainReviewEmpty")) {
      byId("domainReviewEmpty").hidden = false;
      byId("domainReviewEmpty").textContent = error.message || "Domain Review could not load.";
    }
  } finally {
    domainReviewLoading = false;
  }
}
// Domain Review markup is injected after this module initializes, so delegate
// clicks from the document instead of binding to elements that do not exist yet.
on(document, "click", async event => {
  const button = event.target.closest("[data-domain-review]");
  if (!button) return;
  const action = button.dataset.domainReview;
  const domain = button.dataset.domain;
  button.disabled = true;
  try {
    if (["block", "allow"].includes(action)) {
      const accepted = await confirmInApp({
        title: action === "block" ? "Block this domain?" : "Allow this domain?",
        message: action === "block"
          ? `Add ${domain} as an active custom deny rule for all clients. This is a direct policy rule and does not depend on Experimental AI.`
          : `Add ${domain} as an explicit allow rule for all clients. Bastion's allow rules take precedence over domain blocklists.`,
        confirmLabel: action === "block" ? "Block domain" : "Allow domain",
        cancelLabel: "Cancel",
        danger: action === "block"
      });
      if (!accepted) { button.disabled = false; return; }
    }
    await api("/api/domain-review", {action, domain});
    toast(action === "dismiss" ? `Dismissed ${domain}` : `${action === "block" ? "Blocked" : "Allowed"} ${domain}`);
    await loadDomainReview();
    if (["block", "allow"].includes(action)) loadVerdicts();
  } catch (error) {
    button.disabled = false;
    toast(error.message || "Domain Review action failed");
  }
});
function isExperimentalPanelVisible() {
  const panel = byId("domainReviewCard")?.closest('[data-settings-panel="experimental"]');
  return view === "settings" && activeSettingsTab === "experimental" && Boolean(panel && !panel.hidden);
}
setInterval(() => {
  if (!isExperimentalPanelVisible() || !isAdminUser()) return;
  loadVerdicts({silent: true});
  loadDomainReview();
}, 5000);

let verdictsLoading = false;
async function loadVerdicts({silent = false} = {}) {
  if (verdictsLoading) return;
  verdictsLoading = true;
  mountExperimentalView();
  try {
    const d = await api("/api/verdicts");
    aiVerdicts = Array.isArray(d.verdicts) ? d.verdicts : [];
    aiBlocklistGroupIds = Array.isArray(d.target_group_ids) && d.target_group_ids.length
      ? d.target_group_ids.map(Number)
      : [1];
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    renderAiBlocklistScope();

    const domSel = byId("aiFilterDomain");
    const catSel = byId("aiFilterCat");
    if (domSel) {
      const curD = domSel.value;
      const doms = [...new Set(aiVerdicts.map(x => x.domain).filter(Boolean))].sort();
      domSel.innerHTML = [`<option value="">All domains (${doms.length})</option>`]
        .concat(doms.map(v => `<option value="${esc(v)}">${esc(v)}</option>`)).join("");
      domSel.value = curD;
    }
    if (catSel) {
      const curC = catSel.value;
      const cats = [...new Set(aiVerdicts.map(x => x.category).filter(Boolean))].sort();
      catSel.innerHTML = [`<option value="">All categories</option>`]
        .concat(cats.map(v => `<option value="${esc(v)}">${esc(v)}</option>`)).join("");
      catSel.value = curC;
    }
    renderAiVerdictsTable();
  } catch (e) {
    if (!silent) toast("Failed to load AI verdicts");
  } finally {
    verdictsLoading = false;
  }
}

on(byId("aiFilterDomain"), "change", renderAiVerdictsTable);
on(byId("aiFilterType"), "change", renderAiVerdictsTable);
on(byId("aiFilterCat"), "change", renderAiVerdictsTable);
on(byId("aiFilterState"), "change", renderAiVerdictsTable);
on(byId("aiRowLimit"), "change", renderAiVerdictsTable);
on(byId("aiFilterReset"), "click", () => {
  if (byId("aiFilterDomain")) byId("aiFilterDomain").value = "";
  if (byId("aiDomainSearch")) byId("aiDomainSearch").value = "";
  if (byId("aiFilterType")) byId("aiFilterType").value = "";
  if (byId("aiFilterCat")) byId("aiFilterCat").value = "";
  if (byId("aiFilterState")) byId("aiFilterState").value = "";
  if (byId("aiRowLimit")) byId("aiRowLimit").value = "500";
  renderAiVerdictsTable();
});

on(byId("tAi"), "click", async e => {
  const btn = e.target.closest("[data-ai-act]");
  if (!btn) return;
  const act = btn.dataset.aiAct;
  const dom = btn.dataset.aiDom;
  const cat = btn.dataset.aiCat || "telemetry";
  if (act === "delete") {
    const accepted = await confirmInApp({
      title: "Remove AI Blocklist entry?",
      message: `Remove "${dom}" from the AI Blocklist? This deletes the stored AI verdict for this domain.`,
      confirmLabel: "Remove entry",
      cancelLabel: "Cancel"
    });
    if (!accepted || !btn.isConnected) return;
  }
  btn.disabled = true;
  try {
    await api("/api/verdicts", {action: act, domain: dom, category: cat});
    toast(act === "allow" ? `Allowed ${dom}` : act === "block" ? `Re-enabled block on ${dom}` : `Removed ${dom}`);
    loadVerdicts();
  } catch (err) {
    btn.disabled = false;
    toast("Action failed");
  }
});

on(byId("agg"), "input", e => {
  if (byId("aggv")) byId("aggv").textContent = e.target.value;
});
on(byId("agg"), "change", async e => {
  const val = Number(e.target.value || 7);
  try {
    await api("/api/settings", {aggression: val});
    toast(`AI Aggression set to ${val}`);
  } catch (_) {
    toast("Failed to save AI aggression");
  }
});

const purgeModal = byId("purgeModal");
on(byId("purgeAiBtn"), "click", () => { if (purgeModal) purgeModal.hidden = false; });
on(byId("purgeCancelBtn"), "click", () => { if (purgeModal) purgeModal.hidden = true; });
on(purgeModal, "click", e => { if (e.target === purgeModal) purgeModal.hidden = true; });
on(byId("purgeConfirmBtn"), "click", async () => {
  const btn = byId("purgeConfirmBtn");
  if (btn) btn.disabled = true;
  try {
    await api("/api/verdicts", {action: "purge_verdicts"});
    if (purgeModal) purgeModal.hidden = true;
    loadVerdicts();
    toast("Purged AI Blocklist");
  } catch (_) {
    toast("Failed to purge AI Blocklist");
  } finally {
    if (btn) btn.disabled = false;
  }
});

/* ============================================================================
 * 4. DNS SETTINGS TAB (`#v-settings`)
 * ============================================================================ */

function renderCacheStats(cs) {
  if (!cs || typeof cs !== "object") return;
  if (byId("cStatSize")) byId("cStatSize").textContent = `${fmt(cs.size || 0)} / ${fmt(cs.max_entries || 10000)}`;
  if (byId("cStatRate")) byId("cStatRate").textContent = `${Number(cs.hit_rate || 0).toFixed(1)}%`;
  if (byId("cStatHM")) byId("cStatHM").textContent = `${fmt(cs.hits || 0)} / ${fmt(cs.misses || 0)}`;
}

function renderUpstreamPresetsGrid() {
  $$("#upPresetsGrid .preset-card").forEach(card => {
    const pid = card.dataset.preset;
    const isOn = selectedUpstreamPresets.includes(pid);
    card.classList.toggle("on", isOn);
    const tg = card.querySelector(".tg");
    if (tg) tg.setAttribute("aria-checked", isOn ? "true" : "false");
  });
}

function renderBlockingModeSegmented() {
  $$("#blockingModeGroup [data-bmode]").forEach(btn => {
    const m = btn.dataset.bmode;
    btn.classList.toggle("active", m === selectedBlockingMode);
  });
}

async function loadSettings(section = "all") {
  mountExperimentalView();
  const settingsStartedAt = performance.now();
  try {
    const d = await api("/api/settings");
    if (Array.isArray(d.upstream_presets)) {
      selectedUpstreamPresets = d.upstream_presets;
    }
    renderUpstreamPresetsGrid();

    if (byId("customUpstreams") && document.activeElement !== byId("customUpstreams")) {
      byId("customUpstreams").value = d.custom_upstreams || "";
    }
    if (byId("routingStrategy")) {
      byId("routingStrategy").value = d.routing_strategy || "failover";
    }
    if (byId("bootstrapDns") && document.activeElement !== byId("bootstrapDns")) {
      byId("bootstrapDns").value = d.bootstrap_dns || "1.1.1.1, 9.9.9.9";
    }
    if (byId("activeUpstreamsBadge") && Array.isArray(d.active_upstreams)) {
      byId("activeUpstreamsBadge").textContent = `Active: ${d.active_upstreams.join(", ")}`;
    }

    if (byId("srvIp") && document.activeElement !== byId("srvIp")) {
      byId("srvIp").value = d.server_ip || "";
    }
    if (byId("condEnabledBtn")) {
      byId("condEnabledBtn").setAttribute("aria-checked", d.conditional_enabled ? "true" : "false");
    }
    if (byId("condRouterIp") && document.activeElement !== byId("condRouterIp")) {
      byId("condRouterIp").value = d.conditional_router_ip || "";
    }
    if (byId("condCidr") && document.activeElement !== byId("condCidr")) {
      byId("condCidr").value = d.conditional_cidr || "192.168.0.0/16";
    }
    if (byId("condDomain") && document.activeElement !== byId("condDomain")) {
      byId("condDomain").value = d.conditional_domain || "lan";
    }

    if (byId("cacheEnabledBtn")) {
      byId("cacheEnabledBtn").setAttribute("aria-checked", d.cache_enabled !== false ? "true" : "false");
    }
    if (byId("optimisticCacheBtn")) {
      byId("optimisticCacheBtn").setAttribute("aria-checked", d.optimistic_cache === true ? "true" : "false");
    }
    if (byId("cacheMaxEntries") && document.activeElement !== byId("cacheMaxEntries")) {
      byId("cacheMaxEntries").value = d.cache_max_entries || 10000;
    }
    if (byId("cacheMinTtl") && document.activeElement !== byId("cacheMinTtl")) {
      byId("cacheMinTtl").value = d.cache_min_ttl ?? 0;
    }
    if (byId("cacheMaxTtl") && document.activeElement !== byId("cacheMaxTtl")) {
      byId("cacheMaxTtl").value = d.cache_max_ttl || 86400;
    }
    if (d.cache_stats) renderCacheStats(d.cache_stats);

    if (section === "all") {
      selectedBlockingMode = d.blocking_mode || "zero_ip";
      renderBlockingModeSegmented();
    }

    if (byId("dnssecEnabledBtn")) {
      byId("dnssecEnabledBtn").setAttribute("aria-checked", d.dnssec_enabled ? "true" : "false");
    }
    if (section === "all" && byId("rateLimitQps") && document.activeElement !== byId("rateLimitQps")) {
      byId("rateLimitQps").value = d.rate_limit_qps ?? 0;
    }
    if (section === "all" && byId("model") && document.activeElement !== byId("model")) {
      byId("model").value = d.model || "gemini-3.5-flash-lite";
    }
    if (section === "all" && byId("expModelIn") && document.activeElement !== byId("expModelIn")) {
      byId("expModelIn").value = d.model || "gemini-3.5-flash-lite";
    }
    if (section === "all" && byId("expGeminiKeyIn") && document.activeElement !== byId("expGeminiKeyIn")) {
      byId("expGeminiKeyIn").value = "";
    }
    if (section === "all" && byId("agg") && d.aggression !== undefined) {
      byId("agg").value = d.aggression;
      if (byId("aggv")) byId("aggv").textContent = d.aggression;
    }

    const aiSavePending = experimentalSettingsSavePending;
    const aiRecentlySaved = settingsStartedAt <= experimentalAiLastConfirmedAt + 1000;
    if (aiSavePending || aiRecentlySaved) d.ai_enabled = prot.ai_enabled;
    applyProtData(d);
    updateExperimentalStatusBadge(
      Boolean(d.gemini_api_key_set),
      Boolean(d.ai_enabled),
      Boolean(d.ai_lazy_loaded)
    );
  } catch (e) {
    toast("Could not load DNS settings");
  }
}

let unifiedSettingsMounted = false;
let activeSettingsTab = "dns-network";
let experimentalRulesLoaded = false;
let operationalLogMode = "static";
let operationalLogCursor = 0;
let operationalLogQueryCursor = 0;
let operationalLogPollTimer = 0;
let operationalLogLastPolledAt = 0;
let operationalLogRows = [];

function moveViewChildrenTo(source, destination) {
  if (!source || !destination || source === destination) return;
  while (source.firstChild) destination.appendChild(source.firstChild);
  source.remove();
}

const SETTINGS_SECTIONS = [
  {id: "dns-network", label: "DNS & Network"},
  {id: "filtering", label: "Filtering Policies"},
  {id: "threat-detection", label: "Threat Detection"},
  {id: "event-forwarding", label: "Event Forwarding"},
  {id: "account", label: "Users & Access"},
  {id: "appearance", label: "Appearance"},
  {id: "experimental", label: "Experimental"},
  {id: "logging", label: "Logging"}
];

const SETTINGS_GUIDANCE = {
  "dns-network": [
    "These controls determine how Bastion resolves and caches DNS requests. Changes apply to the resolver after you save them.",
    "DNS filtering only applies to devices that send DNS through Bastion. A device or router with a secondary DNS server may use it as a fallback; route clients through Bastion alone or intercept outbound port 53 for consistent enforcement."
  ],
  filtering: [
    "Manage domain decisions, service restrictions, and network scopes here. Bastion evaluates emergency quarantine first, then active client overrides, client policy, group policy, and finally service rules.",
    "A client rule can be limited by a higher priority group rule. When changing inherited group service blocks from a client view, Bastion explains the group-wide effect before applying it."
  ],
  "threat-detection": [
    "Detection thresholds trade sensitivity against false alarms. Review recent detections after changing them and tune against your network’s normal traffic.",
    "The tunneling guard inspects DNS labels for unusually long, high-entropy data. Auto-isolation can temporarily block the client that triggered a detection; subnet policies are selected by the most specific matching CIDR."
  ],
  "event-forwarding": [
    "Forward selected security events to a webhook or Syslog collector for centralized monitoring. DNS request handling does not wait for delivery to the collector.",
    "Use Send Test Event to check the configured destination before relying on it for incident response."
  ],
  account: [
    "User roles control which Bastion views and actions are available. Read-only users can monitor the dashboard and change their appearance; assigned devices limit the client data they can see. Without an assignment, read-only users can see all clients but still cannot change policy.",
    "Appearance preferences are saved to each user profile and restored at sign-in."
  ],
  appearance: [
    "Choose the visual theme for this account. Your selection is saved to your profile and restored the next time you sign in."
  ],
  experimental: [
    "With a saved Gemini API key and Experimental AI turned on, Bastion reviews unfamiliar allowed domains in the background. The review list shows only moderate- and high-risk findings; low-risk domains are left out."
  ]
};

function addSettingsGuidance(panel, sectionId) {
  if (!panel || panel.querySelector(".settings-guidance")) return;
  const messages = SETTINGS_GUIDANCE[sectionId] || [];
  if (!messages.length) return;
  const box = document.createElement("aside");
  box.className = "settings-guidance";
  box.setAttribute("aria-label", `${SETTINGS_SECTIONS.find(section => section.id === sectionId)?.label || "Settings"} guidance`);
  box.innerHTML = messages.map((message, index) => `<p><b>${index === 0 ? "Purpose" : "How it works"}</b><span>${esc(message)}</span></p>`).join("");
  panel.insertBefore(box, panel.firstChild);
}

function addControlGuidance(controlId, text) {
  const control = byId(controlId);
  const row = control?.closest(".set-row, .set-row-inline");
  if (!row || row.querySelector(`[data-guidance-for="${controlId}"]`)) return;
  const note = document.createElement("small");
  note.className = "setting-control-guidance";
  note.dataset.guidanceFor = controlId;
  note.textContent = text;
  row.appendChild(note);
}

function isPolicyViewActive() {
  return view === "rules" || (view === "settings" && activeSettingsTab === "filtering");
}

function selectSettingsTab(tabId) {
  const shell = byId("unifiedSettingsShell");
  if (!shell) return;
  const previousTab = activeSettingsTab;
  if (tabId === "security-policies") tabId = "dns-network";
  if (isRegularUser() && tabId !== "appearance") tabId = "appearance";
  if (!isAdminUser() && tabId === "logging") tabId = "appearance";
  activeSettingsTab = SETTINGS_SECTIONS.some(tab => tab.id === tabId) ? tabId : "dns-network";
  shell.querySelectorAll("[data-settings-tab]").forEach(button => {
    const active = button.dataset.settingsTab === activeSettingsTab;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", String(active));
    button.tabIndex = active ? 0 : -1;
  });
  shell.querySelectorAll("[data-settings-panel]").forEach(panel => {
    panel.hidden = panel.dataset.settingsPanel !== activeSettingsTab;
  });
  if (byId("settingsSectionSelect")) byId("settingsSectionSelect").value = activeSettingsTab;
  if (activeSettingsTab === "logging" && previousTab !== "logging") {
    operationalLogCursor = 0;
    operationalLogQueryCursor = 0;
    operationalLogRows = [];
    loadOperationalLog({append: false, mode: operationalLogMode});
  }
  syncOperationalLogPolling();
  if (!isAdminUser()) return;
  if (["threat-detection", "event-forwarding", "filtering"].includes(activeSettingsTab) && typeof loadDefenseCenterTab === "function") loadDefenseCenterTab();
  if (activeSettingsTab === "filtering" && typeof loadWhitelist === "function") loadWhitelist();
  if (activeSettingsTab === "experimental" && typeof loadDomainReview === "function") loadDomainReview();
  if (activeSettingsTab === "experimental" && !experimentalRulesLoaded) {
    if (typeof loadVerdicts === "function") loadVerdicts();
    experimentalRulesLoaded = true;
  }
}

function renderOperationalLogRows(rows) {
  const body = byId("operationalLogTable")?.querySelector("tbody");
  if (!body) return;
  const sourceFilter = byId("operationalLogSource")?.value || "all";
  const safeRows = (rows || []).filter(row => sourceFilter === "all" || (sourceFilter === "dns") === (row.event_type === "dns_query")).slice().sort((a, b) => Number(b.timestamp || 0) - Number(a.timestamp || 0)).slice(0, 500);
  body.innerHTML = safeRows.map(row => {
    const details = typeof row.details === "string" ? (() => { try { return JSON.parse(row.details); } catch (_) { return {}; } })() : (row.details || {});
    const detailsText = Object.entries(details).map(([key, value]) => `${key.replace(/_/g, " ")}: ${typeof value === "object" ? JSON.stringify(value) : String(value)}`).join(" · ");
    const stamp = Number(row.timestamp || 0);
    const level = String(row.severity || "INFO").toLowerCase();
    return `<tr><td class="mono">${stamp ? esc(new Date(stamp * 1000).toLocaleString()) : "—"}</td><td><span class="operational-log-level ${esc(level)}">${esc(String(row.severity || "INFO"))}</span></td><td>${esc(row.summary || row.event_type || "Event")}</td><td class="mono">${esc(row.client_ip || "—")}</td><td class="mono operational-log-domain">${esc(row.domain || "—")}</td><td class="operational-log-details">${esc(detailsText || "—")}</td></tr>`;
  }).join("");
  const status = byId("operationalLogStatus");
  if (status) {
    const updated = operationalLogLastPolledAt ? ` · checked ${new Date(operationalLogLastPolledAt).toLocaleTimeString()}` : "";
    status.textContent = `${safeRows.length ? `${fmt(safeRows.length)} events` : "No events recorded"}${operationalLogMode === "live" ? " · live updates every 2 seconds" : " · static snapshot"}${operationalLogMode === "live" ? updated : ""}`;
  }
}

function setOperationalLogPrivacy(isDemo) {
  const note = byId("operationalLogPrivacyText");
  if (!note) return;
  note.textContent = isDemo
    ? "This isolated demo uses synthetic DNS and security events stored only in its temporary workspace. It does not contact Gemini, RDAP, Certificate Transparency, SIEM, or webhooks, and it does not forward DNS queries. Resetting the demo clears its workspace."
    : "Operational logs can include queried domains and client IPs, custom rule changes, Shield feed names and counts, AI outcomes, and warnings. They stay in this Bastion’s local cache database (up to 5,000 entries); Bastion has no Bastion-operated analytics service. DNS forwarding sends query names to your selected upstream; an EDNS Client Subnet already present in an incoming query is preserved, and the upstream sees Bastion’s network source address. When enabled, Gemini gets unfamiliar allowed domain names and the sensitivity setting; Google receives normal API connection/account metadata. For elevated-risk reviews, RDAP and crt.sh receive the domain lookup, and Gemini gets registration dates/registrar and certificate-transparency names. Local client/query counts and DNS query timestamps stay local. Blocklist publishers see Bastion's egress IP when feeds sync; ipwho.is receives the configured upstream resolver IP for geolocation. Google favicon requests include the displayed service domain and browser request metadata. Selected SIEM events can include UTC timestamp, severity, event type, client IP, domain, device label, and event-specific details such as transport/reason, subdomain entropy and length, query rates/baselines or blocked-attempt counts, or upstream country and organization. HTTPS webhooks encrypt transport; HTTP webhooks and Syslog UDP/TCP do not.";
}

async function loadOperationalLog({append = false, mode = operationalLogMode} = {}) {
  if (!isAdminUser()) return;
  const status = byId("operationalLogStatus");
  if (status && !append) status.textContent = "Loading events…";
  try {
    const params = new URLSearchParams({mode, limit: mode === "live" && (operationalLogCursor || operationalLogQueryCursor) ? "300" : "500"});
    if (mode === "live" && operationalLogCursor) params.set("after_event_id", String(operationalLogCursor));
    if (mode === "live" && operationalLogQueryCursor) params.set("after_query_id", String(operationalLogQueryCursor));
    const data = await api(`/api/logging?${params.toString()}`);
    if (activeSettingsTab !== "logging" || mode !== operationalLogMode) return;
    operationalLogLastPolledAt = Date.now();
    if (typeof data.demo_simulation === "boolean") setOperationalLogPrivacy(data.demo_simulation);
    const events = Array.isArray(data.events) ? data.events : [];
    const queries = [...(Array.isArray(data.queries) ? data.queries : []), ...(Array.isArray(data.recent_queries) ? data.recent_queries : [])];
    if (!append || mode !== "live") operationalLogRows = [];
    const knownEvents = new Set(operationalLogRows.filter(row => row.event_type !== "dns_query").map(row => Number(row.id || 0)));
    const knownQueries = new Set(operationalLogRows.filter(row => row.event_type === "dns_query").map(row => row.query_key));
    for (const row of events) {
      const id = Number(row.id || 0);
      operationalLogCursor = Math.max(operationalLogCursor, id);
      if (id && knownEvents.has(id)) continue;
      if (id) knownEvents.add(id);
      operationalLogRows.push(row);
    }
    for (const row of queries) {
      if (row.id != null) operationalLogQueryCursor = Math.max(operationalLogQueryCursor, Number(row.id || 0));
      const key = String(row.query_key || "");
      if (key && knownQueries.has(key)) continue;
      if (key) knownQueries.add(key);
      operationalLogRows.push(row);
    }
    operationalLogRows.sort((a, b) => Number(a.timestamp || 0) - Number(b.timestamp || 0));
    const systemRows = operationalLogRows.filter(row => row.event_type !== "dns_query").slice(-500);
    const dnsRows = operationalLogRows.filter(row => row.event_type === "dns_query").slice(-1000);
    operationalLogRows = [...systemRows, ...dnsRows].sort((a, b) => Number(a.timestamp || 0) - Number(b.timestamp || 0));
    renderOperationalLogRows(operationalLogRows);
    if (data.dropped_events && status) status.textContent += ` · ${fmt(data.dropped_events)} events skipped while the bounded queue was full`;
  } catch (error) {
    if (status) status.textContent = error?.message || "Could not load operational events.";
  }
}

function stopOperationalLogPolling() {
  if (operationalLogPollTimer) window.clearTimeout(operationalLogPollTimer);
  operationalLogPollTimer = 0;
}

function syncOperationalLogPolling() {
  stopOperationalLogPolling();
  if (activeSettingsTab !== "logging" || operationalLogMode !== "live" || !isAdminUser() || document.hidden) return;
  operationalLogPollTimer = window.setTimeout(async () => {
    operationalLogPollTimer = 0;
    await loadOperationalLog({append: true, mode: "live"});
    syncOperationalLogPolling();
  }, 2000);
}

// The card is not on the page yet when this runs, so look the controls up inside it, not with getElementById.
function setupOperationalLogControls(card) {
  const mode = card.querySelector("#operationalLogMode");
  const refresh = card.querySelector("#operationalLogRefresh");
  card.querySelector("#operationalLogSource")?.addEventListener("change", () => renderOperationalLogRows(operationalLogRows));
  mode?.addEventListener("change", () => {
    operationalLogMode = mode.value === "live" ? "live" : "static";
    operationalLogCursor = 0;
    operationalLogQueryCursor = 0;
    operationalLogRows = [];
    stopOperationalLogPolling();
    loadOperationalLog({append: false});
    syncOperationalLogPolling();
  });
  refresh?.addEventListener("click", () => {
    if (operationalLogMode === "live") {
      operationalLogCursor = 0;
      operationalLogQueryCursor = 0;
    }
    loadOperationalLog({append: false});
  });
  document.addEventListener("visibilitychange", syncOperationalLogPolling);
}

function setupUnifiedSettingsView() {
  const root = byId("v-settings");
  if (!root || unifiedSettingsMounted) return;
  const originalDnsContent = [...root.childNodes];
  const shell = document.createElement("div");
  shell.id = "unifiedSettingsShell";
  shell.className = "unified-settings-shell";
  const heading = document.createElement("header");
  heading.className = "unified-settings-heading";
  heading.innerHTML = '<div><h1>Settings</h1><p>Manage DNS, filtering, threat detection, event forwarding, user access, and operational logs.</p></div>';
  const tabs = document.createElement("div");
  tabs.className = "unified-settings-tabs";
  tabs.setAttribute("role", "tablist");
  tabs.setAttribute("aria-label", "Settings sections");
  tabs.setAttribute("aria-orientation", "vertical");
  const settingsNav = document.createElement("aside");
  settingsNav.className = "unified-settings-nav";
  const updateCheckButton = document.createElement("button");
  updateCheckButton.type = "button";
  updateCheckButton.id = "checkForUpdates";
  updateCheckButton.className = "unified-settings-tab unified-settings-update-check";
  updateCheckButton.title = "Check for a published Bastion update";
  updateCheckButton.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 7v5h-5"/><path d="M20 12a8 8 0 1 1-2.34-5.66L20 9"/></svg><span>Check for updates</span>';
  if (typeof window.bastionDemoSimulationMode !== "undefined" && window.bastionDemoSimulationMode) {
    updateCheckButton.disabled = true;
    updateCheckButton.setAttribute("aria-disabled", "true");
    updateCheckButton.classList.add("update-check-disabled");
    updateCheckButton.title = "Update checks are disabled in the demo";
  }
  settingsNav.append(tabs, updateCheckButton);
  const mobile = document.createElement("label");
  mobile.className = "settings-section-picker";
  mobile.innerHTML = '<span>Settings section</span><select id="settingsSectionSelect" aria-label="Settings section"></select>';
  const panelMap = {};
  for (const tab of SETTINGS_SECTIONS) {
    const button = document.createElement("button");
    button.type = "button";
    button.id = `settings-tab-${tab.id}`;
    button.className = "unified-settings-tab";
    button.setAttribute("role", "tab");
    button.setAttribute("aria-controls", `settings-panel-${tab.id}`);
    button.dataset.settingsTab = tab.id;
    button.textContent = tab.label;
    tabs.appendChild(button);
    const option = document.createElement("option");
    option.value = tab.id;
    option.textContent = tab.label;
    mobile.querySelector("select").appendChild(option);
    const panel = document.createElement("div");
    panel.id = `settings-panel-${tab.id}`;
    panel.className = "unified-settings-panel";
    panel.setAttribute("role", "tabpanel");
    panel.setAttribute("aria-labelledby", button.id);
    panel.dataset.settingsPanel = tab.id;
    panel.hidden = true;
    panelMap[tab.id] = panel;
  }
  originalDnsContent.forEach(node => panelMap["dns-network"].appendChild(node));
  const loggingCard = document.createElement("section");
  loggingCard.className = "card operational-log-card";
  const operationalLogPrivacy = typeof window.bastionDemoSimulationMode !== "undefined" && window.bastionDemoSimulationMode
    ? "This isolated demo uses synthetic DNS and security events stored only in its temporary workspace. It does not contact Gemini, RDAP, Certificate Transparency, SIEM, or webhooks, and it does not forward DNS queries. Resetting the demo clears its workspace."
    : "Operational logs can include queried domains and client IPs, custom rule changes, Shield feed names and counts, AI outcomes, and warnings. They stay in this Bastion’s local cache database (up to 5,000 entries); Bastion has no Bastion-operated analytics service. DNS forwarding sends query names to your selected upstream; an EDNS Client Subnet already present in an incoming query is preserved, and the upstream sees Bastion’s network source address. When enabled, Gemini gets unfamiliar allowed domain names and the sensitivity setting; Google receives normal API connection/account metadata. For elevated-risk reviews, RDAP and crt.sh receive the domain lookup, and Gemini gets registration dates/registrar and certificate-transparency names. Local client/query counts and DNS query timestamps stay local. Blocklist publishers see Bastion's egress IP when feeds sync; ipwho.is receives the configured upstream resolver IP for geolocation. Google favicon requests include the displayed service domain and browser request metadata. Selected SIEM events can include UTC timestamp, severity, event type, client IP, domain, and event-specific details such as transport/reason, subdomain entropy and length, query rates/baselines, or upstream country and organization. HTTPS webhooks encrypt transport; HTTP webhooks and Syslog UDP/TCP do not.";
  loggingCard.innerHTML = `
    <header class="operational-log-heading"><div><h2>Operational Logging</h2><p>Inspect DNS and security activity recorded by this Bastion.</p></div>
      <div class="operational-log-controls"><label for="operationalLogSource">Source</label><select id="operationalLogSource"><option value="all">All activity</option><option value="system">Shield, AI &amp; system</option><option value="dns">DNS queries</option></select><label for="operationalLogMode">View</label><select id="operationalLogMode"><option value="static" selected>Static snapshot</option><option value="live">Live</option></select><button type="button" class="btn sm" id="operationalLogRefresh">Refresh</button></div>
    </header>
    <p class="operational-log-help">Static snapshot holds the current list until you refresh. Live checks for DNS activity and Bastion subsystem events—such as Shield syncs, policy changes, and Experimental AI results—every two seconds while this page is open. Events enter a bounded background queue; DNS resolution does not wait for database writes.</p>
    <div class="operational-log-privacy"><b>Privacy and data handling</b><span id="operationalLogPrivacyText">${esc(operationalLogPrivacy)}</span></div>
    <div class="operational-log-status" id="operationalLogStatus" role="status">Loading events…</div>
    <div class="tw operational-log-table-wrap"><table id="operationalLogTable"><thead><tr><th>Time</th><th>Level</th><th>Event</th><th>Client</th><th>Domain</th><th>Details</th></tr></thead><tbody></tbody></table></div>`;
  panelMap.logging.appendChild(loggingCard);
  setupOperationalLogControls(loggingCard);
  const dnsTitle = panelMap["dns-network"].querySelector("header h1");
  if (dnsTitle) dnsTitle.textContent = "DNS Resolution";
  const security = byId("v-security");
  if (security) {
    security.querySelector("header h1").textContent = "Network Access & Upstream Security";
    moveViewChildrenTo(security, panelMap["dns-network"]);
  }
  const rules = byId("v-rules");
  if (rules) {
    rules.classList.remove("view", "on");
    panelMap.filtering.appendChild(rules);
  }
  moveViewChildrenTo(byId("v-appearance"), panelMap.appearance);
  moveViewChildrenTo(byId("v-ai"), panelMap.experimental);

  const addFilteringPanel = (id, label, node) => {
    if (!rules || !node) return;
    const button = document.createElement("button");
    button.type = "button";
    button.className = "view-subtab";
    button.dataset.viewSubtab = id;
    button.setAttribute("role", "tab");
    button.textContent = label;
    const panel = document.createElement("div");
    panel.className = "view-subtab-panel";
    panel.dataset.viewSubpanel = id;
    panel.hidden = true;
    panel.appendChild(node);
    rules.querySelector(".view-subtab-nav").appendChild(button);
    rules.querySelector(".view-subtab-panels").appendChild(panel);
  };
  const reviewCard = document.createElement("section");
  reviewCard.id = "domainReviewCard";
  reviewCard.className = "card domain-review-card";
  reviewCard.innerHTML = `
    <h2><span>Domain Review &amp; Enrichment</span><span class="domain-review-count" id="domainReviewCount">Loading…</span></h2>
    <p class="domain-review-intro">Gemini automatically reviews unfamiliar domains that remain allowed while Experimental AI is enabled. Only moderate- and high-risk results appear here. Reviews are advisory and never change DNS policy automatically.</p>
    <div class="domain-review-guidance">
      <div><b>What Gemini receives</b><span>Gemini receives unfamiliar allowed domain names in batches of up to 15, plus the sensitivity value. The prompt omits client IPs, device names, query counts, and timestamps; Google still receives normal API connection and account-usage metadata. The saved API key authenticates requests, and API use may incur charges.</span></div>
      <div><b>Additional evidence</b><span>For medium- or high-risk candidates, Bastion queries RDAP (starting at rdap.org) and crt.sh. Those services see the domain being looked up and Bastion’s network source address. Gemini’s second review receives the domain, name-based hint, registration date/age/registrar, certificate count, and up to 20 related names. Local query/client counts and first/last-seen timestamps are not sent.</span></div>
      <div><b>How to read the result</b><span>Gemini provides a risk level, category, confidence, recommendation, and rationale. These are advisory clues; age, name patterns, and certificates alone do not prove abuse.</span></div>
      <div><b>Nothing is blocked automatically</b><span>Risk labels are advisory. Use Block or Allow only after inspecting the evidence; those buttons add a global custom rule. Dismiss removes a finding from this queue.</span></div>
    </div>
    <div id="domainReviewDisabled" class="domain-review-disabled" hidden>Save a Gemini API key and turn on Experimental AI to enable automatic Domain Review. When Experimental AI is off, Bastion sends no new domains to Gemini.</div>
    <div class="domain-review-toolbar"><span class="muted">Only moderate- and high-risk results are listed. Low-risk domains are omitted; active AI-blocked domains are excluded.</span></div>
    <div class="tw domain-review-table-wrap"><table id="domainReviewTable"></table></div>
    <div id="domainReviewEmpty" class="domain-review-empty" hidden>No moderate- or high-risk allowed domains are currently waiting for review.</div>`;
  panelMap.experimental.appendChild(reviewCard);
  if (typeof renderExperimentalOffState === "function") renderExperimentalOffState();
  if (byId("defForwardingCard")) panelMap["event-forwarding"].appendChild(byId("defForwardingCard"));
  const tunnel = byId("defTunnelingCard");
  const status = document.createElement("section");
  status.id = "defenseOperationalStatus";
  status.className = "defense-operational-status";
  status.hidden = true;
  status.innerHTML = '<h2>Security Events &amp; Forwarding Status</h2>';
  if (byId("defAppliedSummary")) status.appendChild(byId("defAppliedSummary"));
  if (tunnel) panelMap["threat-detection"].appendChild(tunnel);
  panelMap["threat-detection"].appendChild(status);
  addFilteringPanel("subnets", "Subnet Policies", byId("defSubnetCard"));
  byId("v-defense")?.remove();

  // Relocate independent DNS options with narrow saves so hidden drafts are not submitted.
  const moveDnsOption = (controlId, title, target, payload) => {
    const row = panelMap["dns-network"].querySelector(`#${controlId}`)?.closest(".set-row");
    if (!row) return;
    const card = document.createElement("div");
    card.className = "card relocated-setting-card";
    const h2 = document.createElement("h2");
    h2.textContent = title;
    const save = document.createElement("button");
    save.type = "button";
    save.className = "btn pri";
    save.textContent = `Save ${title}`;
    save.addEventListener("click", async () => {
      if (!isAdminUser()) return;
      for (const input of row.querySelectorAll("input")) {
        if (!input.reportValidity()) return;
      }
      save.disabled = true;
      try { await api("/api/settings", payload()); toast(`${title} saved`); }
      catch (error) { toast(error.message || "Could not save settings"); }
      finally { save.disabled = false; }
    });
    card.append(h2, row, save);
    target(card);
  };
  moveDnsOption("blockingModeGroup", "Blocked DNS Responses", card => addFilteringPanel("responses", "DNS Responses", card), () => ({blocking_mode: selectedBlockingMode}));
  moveDnsOption("rateLimitQps", "Query Rate Limits", card => panelMap["threat-detection"].appendChild(card), () => ({rate_limit_qps: Number(byId("rateLimitQps").value || 0)}));
  const modelRow = panelMap["dns-network"].querySelector("#model")?.closest(".set-row");
  if (modelRow) {
    modelRow.hidden = true;
    modelRow.classList.add("hidden");
    panelMap.experimental.appendChild(modelRow);
  }
  const dnssecCard = panelMap["dns-network"].querySelector("#dnssecEnabledBtn")?.closest(".card");
  if (dnssecCard) {
    dnssecCard.querySelector("h2 span").textContent = "DNSSEC Support";
    dnssecCard.querySelectorAll(".set-cols-2").forEach(el => { if (!el.children.length) el.remove(); });
  }
  [
    ["customUpstreams", "Custom targets take priority over the selected provider presets."],
    ["routingStrategy", "Failover tries providers in order; parallel mode uses the fastest available response."],
    ["bootstrapDns", "Bootstrap addresses resolve the hostname used by encrypted DNS transports."],
    ["condEnabledBtn", "Forward matching local names to your router instead of public upstream DNS."],
    ["cacheEnabledBtn", "Keep recent answers in memory to reduce repeat lookup latency."],
    ["optimisticCacheBtn", "Serve a cached answer while refreshing it in the background."],
    ["blockingModeGroup", "Choose the DNS response clients receive when a domain is blocked."],
    ["dnssecEnabledBtn", "Validate DNSSEC signatures when upstream responses provide them."],
    ["secBindModeGroup", "Controls which network interfaces accept DNS requests; local dashboard access remains separate."],
    ["secGeoLockBtn", "Restricts configured upstream resolvers by the selected country. It does not geolocate client devices."],
    ["secProtoGroup", "DoH and DoT encrypt traffic between Bastion and its upstream resolver."],
    ["defEntropyRange", "Lower thresholds detect more encoded labels and can increase false positives."],
    ["defAutoIsolateBtn", "When enabled, a detection can trigger a temporary client quarantine."],
    ["defSubCidrIn", "More specific subnet entries take precedence over broader matching CIDRs."]
  ].forEach(([id, text]) => addControlGuidance(id, text));
  const panelWrap = document.createElement("div");
  panelWrap.className = "unified-settings-panels";
  SETTINGS_SECTIONS.forEach(tab => {
    addSettingsGuidance(panelMap[tab.id], tab.id);
    panelWrap.appendChild(panelMap[tab.id]);
  });
  shell.append(heading, mobile, settingsNav, panelWrap);
  root.replaceChildren(shell);
  tabs.addEventListener("click", event => {
    const button = event.target.closest("[data-settings-tab]");
    if (button) selectSettingsTab(button.dataset.settingsTab);
  });
  tabs.addEventListener("keydown", event => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key)) return;
    const buttons = [...tabs.querySelectorAll("button")].filter(button => !button.hidden);
    const index = buttons.indexOf(document.activeElement);
    if (index < 0) return;
    event.preventDefault();
    const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1 : (index + (event.key === "ArrowDown" ? 1 : -1) + buttons.length) % buttons.length;
    selectSettingsTab(buttons[next].dataset.settingsTab);
    buttons[next].focus();
  });
  mobile.querySelector("select").addEventListener("change", event => selectSettingsTab(event.target.value));
  unifiedSettingsMounted = true;
  selectSettingsTab("dns-network");
}

on(byId("upPresetsGrid"), "click", e => {
  const card = e.target.closest("[data-preset]");
  if (!card) return;
  const pid = card.dataset.preset;
  if (selectedUpstreamPresets.includes(pid)) {
    selectedUpstreamPresets = selectedUpstreamPresets.filter(x => x !== pid);
  } else {
    selectedUpstreamPresets.push(pid);
  }
  renderUpstreamPresetsGrid();
});

["condEnabledBtn", "cacheEnabledBtn", "optimisticCacheBtn", "dnssecEnabledBtn"].forEach(id => {
  on(byId(id), "click", e => {
    const btn = e.currentTarget;
    const cur = btn.getAttribute("aria-checked") === "true";
    btn.setAttribute("aria-checked", !cur ? "true" : "false");
  });
});

on(byId("blockingModeGroup"), "click", e => {
  const btn = e.target.closest("[data-bmode]");
  if (!btn) return;
  selectedBlockingMode = btn.dataset.bmode || "zero_ip";
  renderBlockingModeSegmented();
});

on(byId("flushDnsCacheBtn"), "click", async () => {
  const btn = byId("flushDnsCacheBtn");
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/dns-cache/flush", {action: "flush_dns_cache"});
    if (d.cache_stats) renderCacheStats(d.cache_stats);
    toast("Flushed in-memory DNS cache");
  } catch (e) {
    toast("Failed to flush DNS cache");
  } finally {
    if (btn) btn.disabled = false;
  }
});

on(byId("reloadSettingsBtn"), "click", () => {
  loadSettings("dns-network");
  toast("Reset unsaved DNS changes");
});

on(byId("save"), "click", async () => {
  const btn = byId("save");
  if (btn) btn.disabled = true;
  try {
    const payload = {
      upstream_presets: selectedUpstreamPresets,
      custom_upstreams: (byId("customUpstreams")?.value || "").trim(),
      routing_strategy: byId("routingStrategy")?.value || "failover",
      bootstrap_dns: (byId("bootstrapDns")?.value || "1.1.1.1, 9.9.9.9").trim(),
      server_ip: (byId("srvIp")?.value || "").trim(),
      conditional_enabled: byId("condEnabledBtn")?.getAttribute("aria-checked") === "true",
      conditional_router_ip: (byId("condRouterIp")?.value || "").trim(),
      conditional_cidr: (byId("condCidr")?.value || "192.168.0.0/16").trim(),
      conditional_domain: (byId("condDomain")?.value || "lan").trim(),
      cache_enabled: byId("cacheEnabledBtn")?.getAttribute("aria-checked") === "true",
      optimistic_cache: byId("optimisticCacheBtn")?.getAttribute("aria-checked") === "true",
      cache_max_entries: +(byId("cacheMaxEntries")?.value || 10000),
      cache_min_ttl: +(byId("cacheMinTtl")?.value || 0),
      cache_max_ttl: +(byId("cacheMaxTtl")?.value || 86400),
      dnssec_enabled: byId("dnssecEnabledBtn")?.getAttribute("aria-checked") === "true",
    };
    const d = await api("/api/settings", payload);
    if (Array.isArray(d.active_upstreams) && byId("activeUpstreamsBadge")) {
      byId("activeUpstreamsBadge").textContent = `Active: ${d.active_upstreams.join(", ")}`;
    }
    if (d.cache_stats) renderCacheStats(d.cache_stats);
    toast("Saved & applied DNS settings");
  } catch (err) {
    toast(err.message || "Failed to save DNS settings");
  } finally {
    if (btn) btn.disabled = false;
  }
});

if (document.readyState === 'loading') { document.addEventListener('DOMContentLoaded', reorderBlocklistsAndRulesSections); } else { reorderBlocklistsAndRulesSections(); }
