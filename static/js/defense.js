/* ---- Phase 7: Enterprise & Defense Center Modular UI (`defense.js`) ---- */

let defSiemEnabled = false;
let defSiemProtocol = "json_webhook";
let defSiemEventMask = new Set(["perimeter_drop", "tunneling_alert", "query_spike", "geo_violation"]);

let defTunnelEnabled = false;
let defTunnelEntropy = 3.8;
let defTunnelMinLen = 45;
let defTunnelAutoIsolate = false;
let defTunnelDetections = [];

let defSubnetsList = [];
let defEditingSubnetId = null;
let defNewSubnetMode = "strict_block";
let defNewSubnetBlockTel = true;
let defDomMounted = false;
let defAppliedConfig = {};
let defConfigLoaded = false;
let defLoadPromise = null;
let defStatusBusy = false;

const SIEM_EVENT_OPTIONS = [
  {id: "perimeter_drop", label: "Perimeter Drops", desc: "External WAN / unauthorized subnet probes"},
  {id: "tunneling_alert", label: "DNS Tunneling Alerts", desc: "High-entropy subdomain exfiltration & C2"},
  {id: "query_spike", label: "Client Query Spikes", desc: "Abnormal QPM surges & beaconing loops"},
  {id: "geo_violation", label: "Geofence Violations", desc: "Blocked non-domestic upstream resolvers"}
];

const SUBNET_POLICY_LABELS = {
  strict_block: {label: "Strict Block", cls: "block_static"},
  standard: {label: "Standard Shield", cls: "type-pill"},
  bypass: {label: "Bypass (Trusted)", cls: "allow"},
  audit_only: {label: "Audit Only", cls: "guard"}
};

function getDefenseRootEl() {
  return byId("v-defense") || byId("view-defense");
}

function mountDefenseCenterDom() {
  const root = getDefenseRootEl();
  if (!root || defDomMounted) return;
  defDomMounted = true;

  root.innerHTML = `
    <header class="top">
      <h1>Defense Center</h1>
      <div class="sw">
        <span class="mono" id="defHeaderBadge" style="color:var(--accent);font-size:12px">SIEM Ready • Tunneling Guard • VLAN Policy</span>
      </div>
    </header>
    <p class="tab-description-header">Configure asynchronous SIEM &amp; Syslog telemetry streaming, real-time Shannon entropy DNS exfiltration detection, and multi-VLAN CIDR policy postures.</p>

    <div id="defAppliedSummary" class="bl-summary def-summary-bar" style="margin-bottom:16px">
      <div class="bl-stat">
        <span>SIEM / Syslog Stream</span>
        <b class="mono" id="defSumSiemState" style="font-size:15px">Disabled</b>
        <small id="defSumSiemSub">Target: <b class="mono" id="defSumSiemTarget">Not configured</b></small>
      </div>
      <div class="bl-stat">
        <span>DNS Tunneling &amp; Exfiltration Guard</span>
        <b class="mono" id="defSumTunnelState" style="font-size:15px">Disabled</b>
        <small id="defSumTunnelSub">Threshold: <b class="mono" id="defSumTunnelMeta">H ≥ 3.80 • Len ≥ 45</b></small>
      </div>
      <div class="bl-stat">
        <span>Multi-VLAN Subnet Policies</span>
        <b class="mono" id="defSumSubnetsCount" style="font-size:15px;color:var(--accent)">0 active subnets</b>
        <small id="defSumSubnetsSub">Longest-prefix CIDR evaluation active</small>
      </div>
    </div>

    <div class="dns-grid def-grid-layout">
      <!-- Card 1: Automated Syslog / SIEM Forwarding -->
      <div class="card" id="defForwardingCard">
        <h2>
          <span>Automated Syslog / SIEM Forwarding</span>
          <small id="defSiemStatusPill" class="sec-pill-badge">Async Queue</small>
        </h2>

        <div class="set-row-inline">
          <div class="s-txt">
            <b>Enable Real-Time SIEM / Syslog Export</b>
            <small>Fire-and-forget async event stream (never blocks DNS port 53)</small>
          </div>
          <button type="button" class="tg" id="defSiemEnabledBtn" role="switch" aria-checked="false"></button>
        </div>
        <div class="operational-log-privacy"><b>Data sent to your destination</b><span>${window.bastionDemoSimulationMode ? "Demo mode stores synthetic events locally and disables all external SIEM, webhook, and Syslog delivery. Test Event is simulated." : "Enabled event types may send a UTC timestamp, severity, event type, client IP, and domain. Some event types also include a client name. Details vary by event: perimeter transport/reason/count; tunneling subdomain, apex, entropy, label length, unique-subdomain count and isolation status; query spike or beacon subtype, rates/counts/baseline or blocked-attempt count; or geofence upstream IP/name, country, organization and reason. HTTPS webhooks encrypt transport; HTTP webhooks and Syslog UDP/TCP send without transport encryption."}</span></div>

        <div class="set-row">
          <label class="lbl">
            <span>Transport Protocol</span>
            <span class="mono" id="defSiemProtoHint" style="font-weight:normal;color:var(--accent)">JSON Webhook (HTTP POST)</span>
          </label>
          <div class="segmented-control" id="defSiemProtoGroup" role="group" aria-label="SIEM Transport Protocol">
            <button type="button" class="pill-btn active" data-sproto="json_webhook">JSON Webhook</button>
            <button type="button" class="pill-btn" data-sproto="syslog_udp">Syslog UDP</button>
            <button type="button" class="pill-btn" data-sproto="syslog_tcp">Syslog TCP</button>
          </div>
        </div>

        <div class="set-row" id="defWebhookRow">
          <label class="lbl" for="defWebhookUrlIn">
            <span>Webhook Endpoint URL</span>
            <span class="mono" style="font-weight:normal">Discord / Slack / SIEM • Private LAN collectors supported; localhost and redirects blocked</span>
          </label>
          <input id="defWebhookUrlIn" class="mono" placeholder="https://hooks.slack.com/services/... or https://splunk.lan:8088/...">
        </div>

        <div class="set-cols-2" id="defSyslogRow">
          <div class="set-row">
            <label class="lbl" for="defSyslogHostIn">Syslog Server Host / IP</label>
            <input id="defSyslogHostIn" class="mono" placeholder="192.168.1.250 or graylog.lan">
          </div>
          <div class="set-row">
            <label class="lbl" for="defSyslogPortIn">Syslog Port (RFC 5424)</label>
            <input id="defSyslogPortIn" type="number" min="1" max="65535" value="514" class="mono">
          </div>
        </div>

        <div class="set-row">
          <label class="lbl">
            <span>Enabled Security Event Triggers</span>
            <span class="mono" id="defEventMaskCount" style="font-weight:normal">4 / 4 enabled</span>
          </label>
          <div class="def-event-grid" id="defEventMaskGrid">
            ${SIEM_EVENT_OPTIONS.map(ev => `
              <label class="def-ev-item">
                <input type="checkbox" data-siem-ev="${esc(ev.id)}" checked>
                <div class="def-ev-txt">
                  <b>${esc(ev.label)}</b>
                  <small>${esc(ev.desc)}</small>
                </div>
              </label>
            `).join("")}
          </div>
        </div>

        <div class="def-card-actions">
          <button type="button" class="btn sm" id="defSendTestSiemBtn">Send Test Event</button>
          <span class="mono" id="defSiemTestResult" style="font-size:11px;color:var(--mut)"></span>
          <button type="button" class="btn sm pri" id="defSaveSiemBtn" style="margin-left:auto">Save SIEM Config</button>
        </div>
      </div>

      <!-- Card 2: DNS Data Exfiltration & Tunneling Guard -->
      <div class="card" id="defTunnelingCard">
        <h2>
          <span>DNS Data Exfiltration &amp; Tunneling Guard</span>
          <small id="defTunnelStatusPill" class="sec-pill-badge">Shannon Entropy H(X)</small>
        </h2>

        <div class="set-row-inline">
          <div class="s-txt">
            <b>Enable Real-Time Entropy &amp; Tunneling Guard</b>
            <small>Inspects subdomain labels for covert base64/hex C2 &amp; data exfiltration</small>
          </div>
          <button type="button" class="tg" id="defTunnelEnabledBtn" role="switch" aria-checked="false"></button>
        </div>

        <div class="set-cols-2">
          <div class="set-row">
            <label class="lbl" for="defEntropyRange">
              <span>Shannon Entropy Threshold</span>
              <b class="mono" id="defEntropyVal" style="color:var(--accent)">3.80 bits/char</b>
            </label>
            <input type="range" id="defEntropyRange" min="2.5" max="5.0" step="0.05" value="3.80">
            <small style="font-size:11px;color:var(--mut)">Lower = stricter (3.80 catches hex/base32/base64 payloads)</small>
          </div>

          <div class="set-row">
            <label class="lbl" for="defMinLenIn">
              <span>Min Subdomain Label Length</span>
              <span class="mono" style="font-weight:normal">Chars (excl. apex)</span>
            </label>
            <input id="defMinLenIn" type="number" min="12" max="250" value="45" class="mono">
            <small style="font-size:11px;color:var(--mut)">Strips registered domain/TLD before measuring length</small>
          </div>
        </div>

        <div class="set-row-inline">
          <div class="s-txt">
            <b>Auto-Isolate Offending Client IP</b>
            <small>Automatically activate temporary Block All Access override upon detection</small>
          </div>
          <button type="button" class="tg dan-tg" id="defAutoIsolateBtn" role="switch" aria-checked="false"></button>
        </div>

        <div class="def-card-actions" style="margin-bottom:10px">
          <span style="font-size:11px;color:var(--mut)">Exempts ACME, DKIM, SPF, reverse ARPA &amp; push telemetry</span>
          <button type="button" class="btn sm pri" id="defSaveTunnelBtn" style="margin-left:auto">Save Tunneling Guard</button>
        </div>

        <div class="sec-title" style="margin-top:4px;margin-bottom:6px">
          <div>
            <span style="font-size:12px">Isolation &amp; Detection Log</span>
            <small style="display:block;color:var(--mut);margin-top:3px">Records each tunneling detection while the guard is enabled, whether Auto-Isolate is on or off.</small>
          </div>
          <div class="row" style="gap:6px">
            <span class="mono" id="defDetectionsCount" style="font-size:11px;color:var(--mut)">0 detections</span>
            <button type="button" class="btn sm dan" id="defClearDetectionsBtn" style="padding:2px 8px;font-size:11px">Clear all</button>
          </div>
        </div>
        <div class="tw threat-detection-log" style="max-height:260px;overflow:auto">
          <table id="tDefTunneling"></table>
        </div>
      </div>

      <!-- Card 3: Multi-VLAN / Subnet Aware Policy Mapping -->
      <div class="card" id="defSubnetCard" style="grid-column: 1 / -1">
        <h2>
          <span>Multi-VLAN / Subnet Aware Policy Mapping</span>
          <small class="sec-pill-badge ok">Longest-Prefix Match (/32 → /0)</small>
        </h2>

        <div class="def-subnet-form" id="defSubnetFormBar">
          <div class="def-sf-col" style="flex:1.3;min-width:190px">
            <label class="lbl" for="defSubCidrIn">CIDR Block (IPv4 or IPv6)</label>
            <input id="defSubCidrIn" class="mono" placeholder="e.g. 192.168.50.0/24 or fd00:50::/64">
          </div>

          <div class="def-sf-col" style="flex:1.2;min-width:170px">
            <label class="lbl" for="defSubLabelIn">VLAN / Subnet Label</label>
            <input id="defSubLabelIn" placeholder="e.g. IoT VLAN, Guest Wi-Fi, Lab">
          </div>

          <div class="def-sf-col" style="flex:1.1;min-width:175px">
            <label class="lbl" for="defSubModeSel">Security Posture Mode</label>
            <select id="defSubModeSel" style="max-width:none;width:100%">
              <option value="strict_block">Strict Block (IoT / Untrusted)</option>
              <option value="standard">Standard Shield Filtering</option>
              <option value="bypass">Bypass Filtering (Trusted / Mgmt)</option>
              <option value="audit_only">Audit Only (Log VLAN Tag Only)</option>
            </select>
          </div>

          <div class="def-sf-col def-sf-toggle">
            <label class="lbl">Block Device Telemetry</label>
            <div class="row" style="gap:8px;height:32px">
              <button type="button" class="tg" id="defSubBlockTelBtn" role="switch" aria-checked="true"></button>
              <span id="defSubBlockTelLbl" class="mono" style="font-size:11px;color:var(--ok)">Enabled</span>
            </div>
          </div>

          <div class="def-sf-col def-sf-actions">
            <label class="lbl">&nbsp;</label>
            <div class="row" style="gap:6px">
              <button type="button" class="btn pri" id="defSubSubmitBtn">+ Save Subnet Policy</button>
              <button type="button" class="btn hidden" id="defSubCancelEditBtn" hidden>Cancel</button>
            </div>
          </div>
        </div>

        <div class="tw" style="max-height:290px;margin-top:12px">
          <table id="tDefSubnets"></table>
        </div>
      </div>
    </div>
  `;

  bindDefenseCenterEvents();
  renderDefenseConfigUi();
  renderDefenseDetectionsTable();
  renderDefenseSubnetsTable();
}

function renderDefenseConfigUi() {
  if (!defDomMounted) return;

  renderAppliedDefenseStatus();

  // 2. Card 1 Controls
  const siemBtn = byId("defSiemEnabledBtn");
  if (siemBtn) siemBtn.setAttribute("aria-checked", defSiemEnabled ? "true" : "false");

  const siemPill = byId("defSiemStatusPill");
  if (siemPill) {
    siemPill.className = defSiemEnabled ? "sec-pill-badge ok" : "sec-pill-badge";
    siemPill.textContent = defSiemEnabled ? "Streaming Active" : "Standby";
  }

  $$("#defSiemProtoGroup [data-sproto]").forEach(btn => {
    const p = btn.dataset.sproto;
    const isOn = (p === defSiemProtocol);
    btn.classList.toggle("active", isOn);
    btn.classList.toggle("on", isOn);
  });

  const protoHint = byId("defSiemProtoHint");
  if (protoHint) {
    protoHint.textContent = defSiemProtocol === "json_webhook"
      ? "JSON Webhook (HTTP POST)"
      : defSiemProtocol === "syslog_tcp"
        ? "RFC 5424 Syslog over TCP"
        : "RFC 5424 Syslog over UDP";
  }

  $$("#defEventMaskGrid input[data-siem-ev]").forEach(cb => {
    cb.checked = defSiemEventMask.has(cb.dataset.siemEv);
  });
  if (byId("defEventMaskCount")) {
    byId("defEventMaskCount").textContent = `${defSiemEventMask.size} / ${SIEM_EVENT_OPTIONS.length} enabled`;
  }

  // 3. Card 2 Controls
  const tunBtn = byId("defTunnelEnabledBtn");
  if (tunBtn) tunBtn.setAttribute("aria-checked", defTunnelEnabled ? "true" : "false");

  const tunPill = byId("defTunnelStatusPill");
  if (tunPill) {
    tunPill.className = defTunnelEnabled ? "sec-pill-badge ok" : "sec-pill-badge";
    tunPill.textContent = defTunnelEnabled ? `Active (H ≥ ${Number(defTunnelEntropy).toFixed(2)})` : "Shannon Entropy H(X)";
  }

  if (byId("defEntropyRange") && document.activeElement !== byId("defEntropyRange")) {
    byId("defEntropyRange").value = Number(defTunnelEntropy).toFixed(2);
  }
  if (byId("defEntropyVal")) {
    byId("defEntropyVal").textContent = `${Number(defTunnelEntropy).toFixed(2)} bits/char`;
  }
  if (byId("defMinLenIn") && document.activeElement !== byId("defMinLenIn")) {
    byId("defMinLenIn").value = defTunnelMinLen;
  }

  const isoBtn = byId("defAutoIsolateBtn");
  if (isoBtn) isoBtn.setAttribute("aria-checked", defTunnelAutoIsolate ? "true" : "false");
}

function renderDefenseDetectionsTable() {
  const el = byId("tDefTunneling");
  if (!el) return;
  if (byId("defDetectionsCount")) {
    byId("defDetectionsCount").textContent = `${fmt(defTunnelDetections.length)} detection${defTunnelDetections.length === 1 ? "" : "s"}`;
  }

  const colsDet = [
    ["Date / Time", r => {
      const ts = Number(r.timestamp || 0) * 1000;
      return `<span class="mono" title="${esc(new Date(ts).toISOString())}">${esc(new Date(ts).toLocaleString())}</span>`;
    }, "mono"],
    ["Device", r => {
      const cip = r.client_ip || "–";
      const name = typeof clientDisplayName === "function" ? clientDisplayName(cip) : cip;
      const device = typeof clientDeviceTypeMeta === "function" ? clientDeviceTypeMeta(cip) : null;
      return `<span class="client-cell-inline" data-inspect-client="${esc(cip)}" title="Open Client Inspector">${device ? `<span class="client-inline-icon" title="${esc(device.label)}">${device.svg}</span>` : ""}<span class="client-link">${esc(name)}</span></span>`;
    }, "mono"],
    ["Client IP", r => `<span class="mono">${esc(r.client_ip || "–")}</span>`, "mono"],
    ["Queried Domain", r => `<span class="mono" title="${esc(r.domain || "")}">${esc(r.domain || "–")}</span>`, "mono"],
    ["Reason", r => `<span title="${esc(r.reason || "")}">${esc(r.reason || "High-entropy DNS activity")}</span>`],
    ["Signal", r => `<span class="pill guard">H=${Number(r.entropy || 0).toFixed(2)} • L=${Number(r.sub_length || 0)}</span>`, "mono"],
    ["Outcome", r => r.isolated ? pill("block_static", "Auto-Isolated") : pill("guard", "Detected")],
    ["", r => r.event_id
      ? `<button type="button" class="btn sm dan" data-delete-tunnel-event="${esc(r.event_id)}" aria-label="Delete this detection row" title="Delete this log entry">Delete</button>`
      : `<span class="muted">—</span>`]
  ];

  if (!defTunnelDetections.length) {
    el.innerHTML = `<tbody><tr><td class="empty" colspan="${colsDet.length}">No tunneling detections recorded while the guard was enabled.</td></tr></tbody>`;
    return;
  }
  tbl(el, defTunnelDetections, colsDet);
}

function renderDefenseSubnetsTable() {
  const el = byId("tDefSubnets");
  if (!el) return;

  if (byId("defSumSubnetsCount")) {
    byId("defSumSubnetsCount").textContent = `${fmt(defSubnetsList.length)} active subnet${defSubnetsList.length === 1 ? "" : "s"}`;
  }

  const colsSub = [
    ["CIDR Subnet", r => `<span class="mono" style="font-weight:700;color:var(--accent)">${esc(r.cidr)}</span>`, "mono"],
    ["VLAN / Label", r => `<span class="def-vlan-badge">[${esc(r.label)}]</span>`],
    ["Prefix Priority", r => `<span class="mono" style="color:var(--mut)">/${esc(r.prefix_len || (r.cidr.split("/")[1] || "24"))} (IPv${esc(r.ip_version || (r.cidr.includes(":") ? 6 : 4))})</span>`, "mono"],
    ["Policy Posture", r => {
      const m = SUBNET_POLICY_LABELS[r.policy_mode] || {label: r.policy_mode || "Standard", cls: "type-pill"};
      return pill(m.cls, m.label);
    }],
    ["Telemetry Block", r => r.block_telemetry ? pill("block_static", "Strict Telemetry Block") : pill("paused-pill", "Standard")],
    ["Actions", r => `<div class="row" style="gap:6px;flex-wrap:nowrap">
      <button type="button" class="btn sm" data-def-edit-sub="${r.id}">Edit</button>
      <button type="button" class="btn sm dan" data-def-del-sub="${r.id}" data-def-del-cidr="${esc(r.cidr)}">Delete</button>
    </div>`]
  ];

  if (!defSubnetsList.length) {
    el.innerHTML = `<tbody><tr><td class="empty" colspan="6">No VLAN / Subnet policies configured yet. Add a CIDR block above (e.g. 192.168.50.0/24 for IoT VLAN).</td></tr></tbody>`;
    return;
  }
  tbl(el, defSubnetsList, colsSub);
}

function applyEnterpriseConfigPayload(d, section = "all") {
  if (!d || typeof d !== "object") return;
  const incoming = d.config && typeof d.config === "object" ? d.config : d;
  defAppliedConfig = {...defAppliedConfig, ...incoming};
  // Detection log mutations are independent of which settings section was saved.
  // Keep delete/clear responses reflected immediately without overwriting unsaved controls.
  if (Array.isArray(incoming.tunneling_detections)) {
    defTunnelDetections = incoming.tunneling_detections;
  }
  const cfg = section === "all" ? incoming : Object.fromEntries(Object.entries(incoming).filter(([key]) =>
    key.startsWith(section === "siem" ? "siem_" : section === "tunneling" ? "tunneling_" : "__status_only__")
  ));

  if (cfg.siem_enabled !== undefined) defSiemEnabled = Boolean(cfg.siem_enabled);
  if (cfg.siem_protocol) defSiemProtocol = String(cfg.siem_protocol).toLowerCase();
  if (byId("defWebhookUrlIn") && cfg.siem_webhook_url !== undefined && document.activeElement !== byId("defWebhookUrlIn")) {
    byId("defWebhookUrlIn").value = cfg.siem_webhook_url || "";
  }
  if (byId("defSyslogHostIn") && cfg.siem_syslog_host !== undefined && document.activeElement !== byId("defSyslogHostIn")) {
    byId("defSyslogHostIn").value = cfg.siem_syslog_host || "";
  }
  if (byId("defSyslogPortIn") && cfg.siem_syslog_port !== undefined && document.activeElement !== byId("defSyslogPortIn")) {
    byId("defSyslogPortIn").value = cfg.siem_syslog_port || 514;
  }
  if (Array.isArray(cfg.siem_event_mask)) {
    defSiemEventMask = new Set(cfg.siem_event_mask.map(x => String(x).toLowerCase()));
  }

  if (cfg.tunneling_enabled !== undefined) defTunnelEnabled = Boolean(cfg.tunneling_enabled);
  if (cfg.tunneling_entropy_threshold !== undefined) defTunnelEntropy = Number(cfg.tunneling_entropy_threshold || 3.8);
  if (cfg.tunneling_min_length !== undefined) defTunnelMinLen = Number(cfg.tunneling_min_length || 45);
  if (cfg.tunneling_auto_isolate !== undefined) defTunnelAutoIsolate = Boolean(cfg.tunneling_auto_isolate);

  if (Array.isArray(d.subnets)) {
    defSubnetsList = d.subnets;
  } else if (Array.isArray(cfg.subnets)) {
    defSubnetsList = cfg.subnets;
  }

  renderDefenseConfigUi();
  renderDefenseDetectionsTable();
  renderDefenseSubnetsTable();
  renderAppliedDefenseStatus();
}

function buildEnterpriseConfigPayload(section = "all") {
  const payload = {
    siem_enabled: Boolean(defSiemEnabled),
    siem_protocol: defSiemProtocol,
    siem_webhook_url: (byId("defWebhookUrlIn")?.value || "").trim(),
    siem_syslog_host: (byId("defSyslogHostIn")?.value || "").trim(),
    siem_syslog_port: +(byId("defSyslogPortIn")?.value || 514),
    siem_event_mask: [...defSiemEventMask],
    tunneling_enabled: Boolean(defTunnelEnabled),
    tunneling_entropy_threshold: Number(byId("defEntropyRange")?.value || defTunnelEntropy || 3.8),
    tunneling_min_length: +(byId("defMinLenIn")?.value || defTunnelMinLen || 45),
    tunneling_auto_isolate: Boolean(defTunnelAutoIsolate)
  };
  return section === "all" ? payload : Object.fromEntries(Object.entries(payload).filter(([key]) =>
    key.startsWith(section === "siem" ? "siem_" : "tunneling_")
  ));
}

function resetSubnetForm() {
  defEditingSubnetId = null;
  if (byId("defSubCidrIn")) byId("defSubCidrIn").value = "";
  if (byId("defSubLabelIn")) byId("defSubLabelIn").value = "";
  if (byId("defSubModeSel")) byId("defSubModeSel").value = "strict_block";
  defNewSubnetBlockTel = true;
  if (byId("defSubBlockTelBtn")) byId("defSubBlockTelBtn").setAttribute("aria-checked", "true");
  if (byId("defSubBlockTelLbl")) {
    byId("defSubBlockTelLbl").textContent = "Enabled";
    byId("defSubBlockTelLbl").style.color = "var(--ok)";
  }
  if (byId("defSubSubmitBtn")) byId("defSubSubmitBtn").textContent = "+ Save Subnet Policy";
  const cancelBtn = byId("defSubCancelEditBtn");
  if (cancelBtn) {
    cancelBtn.classList.add("hidden");
    cancelBtn.hidden = true;
  }
}

function bindDefenseCenterEvents() {
  // Card 1: SIEM Controls
  on(byId("defSiemEnabledBtn"), "click", () => {
    defSiemEnabled = !defSiemEnabled;
    renderDefenseConfigUi();
  });

  on(byId("defSiemProtoGroup"), "click", e => {
    const btn = e.target.closest("[data-sproto]");
    if (!btn) return;
    defSiemProtocol = btn.dataset.sproto || "json_webhook";
    renderDefenseConfigUi();
  });

  on(byId("defEventMaskGrid"), "change", e => {
    const cb = e.target.closest("input[data-siem-ev]");
    if (!cb) return;
    const evId = cb.dataset.siemEv;
    if (cb.checked) defSiemEventMask.add(evId);
    else defSiemEventMask.delete(evId);
    renderDefenseConfigUi();
  });

  on(byId("defSaveSiemBtn"), "click", async () => {
    const btn = byId("defSaveSiemBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/enterprise/config", buildEnterpriseConfigPayload("siem"));
      applyEnterpriseConfigPayload(res, "siem");
      toast("SIEM & Syslog configuration saved");
    } catch (err) {
      toast(err.message || "Failed to save SIEM configuration");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("defSendTestSiemBtn"), "click", async () => {
    const btn = byId("defSendTestSiemBtn");
    const resEl = byId("defSiemTestResult");
    if (btn) btn.disabled = true;
    if (resEl) {
      resEl.textContent = "Dispatching test event…";
      resEl.style.color = "var(--accent)";
    }
    try {
      const payload = {...buildEnterpriseConfigPayload("siem"), action: "test_siem"};
      const res = await api("/api/enterprise/config", payload);
      if (res.config) applyEnterpriseConfigPayload(res.config, "siem");
      if (resEl) {
        resEl.textContent = res.message || "Test event dispatched (200 OK)";
        resEl.style.color = "var(--ok)";
      }
      toast(res.message || "Test SIEM event sent");
    } catch (err) {
      if (resEl) {
        resEl.textContent = err.message || "Test failed";
        resEl.style.color = "var(--blk)";
      }
      toast(err.message || "Failed to send test SIEM event");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  // Card 2: Tunneling Guard Controls
  on(byId("defTunnelEnabledBtn"), "click", () => {
    defTunnelEnabled = !defTunnelEnabled;
    renderDefenseConfigUi();
  });

  on(byId("defEntropyRange"), "input", e => {
    defTunnelEntropy = Number(e.target.value || 3.8);
    if (byId("defEntropyVal")) {
      byId("defEntropyVal").textContent = `${defTunnelEntropy.toFixed(2)} bits/char`;
    }
  });

  on(byId("defMinLenIn"), "change", e => {
    defTunnelMinLen = Math.max(12, Math.min(250, +(e.target.value || 45)));
    e.target.value = defTunnelMinLen;
  });

  on(byId("defAutoIsolateBtn"), "click", () => {
    defTunnelAutoIsolate = !defTunnelAutoIsolate;
    renderDefenseConfigUi();
  });

  on(byId("defSaveTunnelBtn"), "click", async () => {
    const btn = byId("defSaveTunnelBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/enterprise/config", buildEnterpriseConfigPayload("tunneling"));
      applyEnterpriseConfigPayload(res, "tunneling");
      toast("DNS Tunneling & Exfiltration Guard saved");
    } catch (err) {
      toast(err.message || "Failed to save Tunneling Guard settings");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("defClearDetectionsBtn"), "click", async () => {
    const btn = byId("defClearDetectionsBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await api("/api/enterprise/config", {action: "clear_detections"});
      applyEnterpriseConfigPayload(res, "status");
      toast("Cleared all detection log entries");
    } catch (err) {
      toast(err.message || "Failed to clear detections");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("tDefTunneling"), "click", async e => {
    const deleteBtn = e.target.closest("[data-delete-tunnel-event]");
    if (deleteBtn) {
      deleteBtn.disabled = true;
      try {
        const res = await api("/api/enterprise/config", {
          action: "delete_detection",
          event_id: deleteBtn.dataset.deleteTunnelEvent
        });
        applyEnterpriseConfigPayload(res, "status");
        toast("Detection log entry deleted");
      } catch (err) {
        deleteBtn.disabled = false;
        toast(err.message || "Could not delete detection entry");
      }
      return;
    }
    const inspectEl = e.target.closest("[data-inspect-client]");
    if (inspectEl && typeof openClientInspector === "function") {
      openClientInspector(inspectEl.dataset.inspectClient);
    }
  });

  // Card 3: Multi-VLAN / Subnet Policy Mapping Controls
  on(byId("defSubBlockTelBtn"), "click", () => {
    defNewSubnetBlockTel = !defNewSubnetBlockTel;
    const btn = byId("defSubBlockTelBtn");
    const lbl = byId("defSubBlockTelLbl");
    if (btn) btn.setAttribute("aria-checked", defNewSubnetBlockTel ? "true" : "false");
    if (lbl) {
      lbl.textContent = defNewSubnetBlockTel ? "Enabled" : "Off";
      lbl.style.color = defNewSubnetBlockTel ? "var(--ok)" : "var(--mut)";
    }
  });

  on(byId("defSubCancelEditBtn"), "click", resetSubnetForm);

  on(byId("defSubSubmitBtn"), "click", async () => {
    const cidr = (byId("defSubCidrIn")?.value || "").trim();
    const label = (byId("defSubLabelIn")?.value || "").trim();
    const policy_mode = byId("defSubModeSel")?.value || "strict_block";
    if (!cidr) {
      byId("defSubCidrIn")?.focus();
      return toast("Enter a valid IPv4 or IPv6 CIDR block (e.g. 192.168.50.0/24)");
    }
    if (!label) {
      byId("defSubLabelIn")?.focus();
      return toast("Enter a VLAN / Subnet label (e.g. IoT VLAN)");
    }

    const btn = byId("defSubSubmitBtn");
    if (btn) btn.disabled = true;
    try {
      const payload = {
        id: defEditingSubnetId,
        cidr,
        label,
        policy_mode,
        block_telemetry: Boolean(defNewSubnetBlockTel)
      };
      const res = await api("/api/enterprise/subnets", payload);
      if (Array.isArray(res.subnets)) {
        defSubnetsList = res.subnets;
      }
      resetSubnetForm();
      renderDefenseConfigUi();
      renderDefenseSubnetsTable();
      toast(`Saved subnet policy for ${cidr} [${label}]`);
    } catch (err) {
      toast(err.message || "Failed to save subnet policy");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("tDefSubnets"), "click", async e => {
    const editBtn = e.target.closest("[data-def-edit-sub]");
    if (editBtn) {
      const sid = Number(editBtn.dataset.defEditSub);
      const item = defSubnetsList.find(s => Number(s.id) === sid);
      if (!item) return;
      defEditingSubnetId = item.id;
      if (byId("defSubCidrIn")) byId("defSubCidrIn").value = item.cidr || "";
      if (byId("defSubLabelIn")) byId("defSubLabelIn").value = item.label || "";
      if (byId("defSubModeSel")) byId("defSubModeSel").value = item.policy_mode || "standard";
      defNewSubnetBlockTel = Boolean(item.block_telemetry);
      if (byId("defSubBlockTelBtn")) {
        byId("defSubBlockTelBtn").setAttribute("aria-checked", defNewSubnetBlockTel ? "true" : "false");
      }
      if (byId("defSubBlockTelLbl")) {
        byId("defSubBlockTelLbl").textContent = defNewSubnetBlockTel ? "Enabled" : "Off";
        byId("defSubBlockTelLbl").style.color = defNewSubnetBlockTel ? "var(--ok)" : "var(--mut)";
      }
      if (byId("defSubSubmitBtn")) byId("defSubSubmitBtn").textContent = "Update Subnet Policy";
      const cancelBtn = byId("defSubCancelEditBtn");
      if (cancelBtn) {
        cancelBtn.classList.remove("hidden");
        cancelBtn.hidden = false;
      }
      byId("defSubCidrIn")?.focus();
      return;
    }

    const delBtn = e.target.closest("[data-def-del-sub]");
    if (delBtn) {
      const sid = delBtn.dataset.defDelSub;
      const cidrTxt = delBtn.dataset.defDelCidr || sid;
      delBtn.disabled = true;
      try {
        const res = await api(`/api/enterprise/subnets/${encodeURIComponent(sid)}`, null, "DELETE");
        if (Array.isArray(res.subnets)) {
          defSubnetsList = res.subnets;
        }
        if (Number(defEditingSubnetId) === Number(sid)) {
          resetSubnetForm();
        }
        renderDefenseConfigUi();
        renderDefenseSubnetsTable();
        toast(`Removed subnet policy ${cidrTxt}`);
      } catch (err) {
        delBtn.disabled = false;
        toast(err.message || "Failed to delete subnet policy");
      }
    }
  });
}

async function loadDefenseCenterTab() {
  if (!isAdminUser()) return;
  if (defConfigLoaded) return;
  if (defLoadPromise) return defLoadPromise;
  defLoadPromise = loadDefenseConfiguration();
  try { await defLoadPromise; } finally { defLoadPromise = null; }
}

async function loadDefenseConfiguration() {
  mountDefenseCenterDom();
  const userId = currentUser?.id;
  try {
    const [cfgRes, subRes] = await Promise.all([
      api("/api/enterprise/config"),
      api("/api/enterprise/subnets")
    ]);
    if (!isAdminUser() || currentUser?.id !== userId) return;
    if (Array.isArray(subRes?.subnets)) {
      cfgRes.subnets = subRes.subnets;
    }
    applyEnterpriseConfigPayload(cfgRes);
    defConfigLoaded = true;
  } catch (e) {
    toast("Could not load Defense Center configuration");
  }
}

function initDefenseCenterModule() {
  mountDefenseCenterDom();
}

function renderAppliedDefenseStatus() {
  const c = defAppliedConfig;
  const values = {
    defSumSiemState: c.siem_enabled ? `Active (${String(c.siem_protocol || "").toUpperCase()})` : "Disabled",
    defSumSiemTarget: c.siem_protocol === "json_webhook" ? (c.siem_webhook_url || "Not configured") : (c.siem_syslog_host ? `${c.siem_syslog_host}:${c.siem_syslog_port || 514}` : "Not configured"),
    defSumTunnelState: c.tunneling_enabled ? (c.tunneling_auto_isolate ? "Active (Auto-Isolate)" : "Active (Blocking)") : "Disabled",
    defSumTunnelMeta: `H ≥ ${Number(c.tunneling_entropy_threshold || 3.8).toFixed(2)} • Len ≥ ${c.tunneling_min_length || 45}`,
    defSumSubnetsCount: `${defSubnetsList.length} configured subnets`
  };
  for (const [id, value] of Object.entries(values)) if (byId(id)) byId(id).textContent = value;
}

async function refreshDefenseStatus() {
  if (!isAdminUser() || view !== "settings" || activeSettingsTab !== "threat-detection" || defStatusBusy) return;
  const userId = currentUser?.id;
  defStatusBusy = true;
  try {
    await loadDefenseCenterTab();
    if (!defConfigLoaded) return;
    const data = await api("/api/enterprise/config");
    if (!isAdminUser() || currentUser?.id !== userId) return;
    const cfg = data.config || data;
    defAppliedConfig = {...defAppliedConfig, ...cfg};
    if (Array.isArray(cfg.tunneling_detections)) defTunnelDetections = cfg.tunneling_detections;
    renderAppliedDefenseStatus();
    renderDefenseDetectionsTable();
  } catch (error) { console.warn("Security event refresh failed", error); }
  finally { defStatusBusy = false; }
}
setInterval(refreshDefenseStatus, 15000);
