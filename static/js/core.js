const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
const byId = id => document.getElementById(id);
const on = (el, ev, fn) => { if (el) el.addEventListener(ev, fn); };
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const fmt = n => Number(n || 0).toLocaleString();
const fmtUptime = sec => {
  sec = Math.max(0, Math.floor(Number(sec || 0)));
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const pad = n => String(n).padStart(2, "0");
  if (d > 0) return `${d}d ${pad(h)}h ${pad(m)}m`;
  if (h > 0) return `${pad(h)}h ${pad(m)}m ${pad(s)}s`;
  return `${pad(m)}m ${pad(s)}s`;
};

function canonicalSeriesTooltip(seriesObj) {
  if (!seriesObj || seriesObj.v || seriesObj.k === "other") return "";
  const cMeta = canonicalClientsMap[seriesObj.k];
  const ips = (cMeta && Array.isArray(cMeta.ips) && cMeta.ips.length)
    ? cMeta.ips
    : (Array.isArray(seriesObj.ips) ? seriesObj.ips : []);
  const label = (cMeta && cMeta.display_name) || seriesObj.lab || seriesObj.k;
  const parts = [label];
  const deviceType = cMeta && (cMeta.selected_device_type || cMeta.device_type);
  if (deviceType && typeof getDeviceTypeIcon === "function") {
    const device = getDeviceTypeIcon(deviceType, cMeta.device_type_label || cMeta.device_label || "");
    if (device) parts.push(`Device: ${device.label}`);
  }
  if (ips.length > 1) {
    parts.push(`Merged ${ips.length} addresses: ${ips.join(", ")}`);
  } else if (ips.length === 1) {
    parts.push(`IP: ${ips[0]}`);
  }
  if (cMeta && typeof cMeta.query_count === "number") {
    parts.push(`Total queries (15m): ${fmt(cMeta.query_count)}`);
  }
  return parts.join(" • ");
}

const api = async (p, body, method = null) => {
  const opts = {
    credentials: "same-origin",
    ...(body || method ? {
      method: method || "POST",
      headers: {"Content-Type":"application/json"},
      body: body ? JSON.stringify(body) : undefined
    } : {})
  };
  const r = await fetch(p, opts);
  let data = {};
  try { data = await r.json(); } catch (_) {}
  if (r.status === 401 && !String(p).startsWith("/api/auth/")) {
    if (typeof currentUser !== "undefined") currentUser = null;
    if (typeof authNeedsBootstrap !== "undefined" && typeof data.needs_bootstrap === "boolean") {
      authNeedsBootstrap = data.needs_bootstrap;
    }
    if (typeof renderAuthGate === "function") renderAuthGate();
  }
  if (!r.ok) throw new Error(data.message || data.error || r.status);
  return data;
};

let dashboardPollTimer = null;
let updateNoticeRefreshTimer = null;
let updateNoticeBound = false;
let updateManualCheckPending = false;

async function refreshBastionVersionNotice(force = false) {
  try {
    const data = await api("/api/version" + (force ? "?check=1" : ""));
    document.querySelectorAll(".app-version-label").forEach(label => {
      label.textContent = "v" + (data.current_version || "unknown");
      label.title = data.status === "auth_required" || data.status === "auth_error"
        ? "Configure BASTION_UPDATE_TOKEN in the Bastion service environment to check private GitHub releases"
        : "Bastion version " + (data.current_version || "unknown");
    });

    const notice = byId("updateNotice");
    const message = byId("updateNoticeMessage");
    const release = byId("updateReleaseLink");
    if (data.status === "update_available") {
      if (message) message.textContent = "Version v" + data.latest_version + " is available. Bastion will not install it automatically.";
      if (release) {
        release.hidden = !data.release_url;
        release.href = data.release_url || "#";
      }
      if (notice) notice.hidden = false;
    } else if (notice) {
      notice.hidden = true;
    }

    const checkButton = byId("checkForUpdates");
    if (checkButton) {
      const disabled = data.status === "disabled";
      checkButton.disabled = disabled;
      checkButton.classList.toggle("update-check-disabled", disabled);
      checkButton.title = disabled
        ? "Update checks are disabled in the demo"
        : "Check for a published Bastion update";
    }
    if (data.status === "checking" && updateNoticeRefreshTimer == null) {
      updateNoticeRefreshTimer = setTimeout(() => {
        updateNoticeRefreshTimer = null;
        refreshBastionVersionNotice(false);
      }, 1800);
    }
    if (updateManualCheckPending && data.status === "up_to_date") {
      toast("Bastion is up to date");
      updateManualCheckPending = false;
    } else if (updateManualCheckPending && data.status === "update_available") {
      toast("Bastion update v" + data.latest_version + " is available");
      updateManualCheckPending = false;
    } else if (updateManualCheckPending && data.status === "auth_required") {
      toast("Configure BASTION_UPDATE_TOKEN on the server to check this private repository");
      updateManualCheckPending = false;
    } else if (updateManualCheckPending && data.status === "auth_error") {
      toast("GitHub rejected the update token; check its repository access");
      updateManualCheckPending = false;
    } else if (updateManualCheckPending && data.status === "release_not_found") {
      toast("No accessible published release was found; check token access and GitHub Releases");
      updateManualCheckPending = false;
    } else if (updateManualCheckPending && (data.status === "error" || data.status === "configuration_error")) {
      toast("Could not check GitHub Releases; review the server configuration");
      updateManualCheckPending = false;
    }
    return data;
  } catch (error) {
    if (updateManualCheckPending) {
      toast("Could not check for updates");
      updateManualCheckPending = false;
    }
    return null;
  }
}

function initBastionVersionNotice() {
  if (!updateNoticeBound) {
    updateNoticeBound = true;
    byId("checkForUpdates")?.addEventListener("click", async event => {
      const button = event.currentTarget;
      button.disabled = true;
      if (typeof closeMobNav === "function") closeMobNav();
      updateManualCheckPending = true;
      try {
        await refreshBastionVersionNotice(true);
      } finally {
        setTimeout(() => { button.disabled = false; }, 1800);
      }
    });
    byId("dismissUpdateNotice")?.addEventListener("click", () => {
      const notice = byId("updateNotice");
      if (notice) notice.hidden = true;
    });
  }
  if (!updateNoticeRefreshTimer) refreshBastionVersionNotice(false);
  if (!window.bastionVersionRefreshTimer) {
    window.bastionVersionRefreshTimer = setInterval(() => refreshBastionVersionNotice(false), 24 * 60 * 60 * 1000);
  }
}
let view = "overview";
let modelName = "";
let clientMap = {};
let canonicalClientsMap = {};
let clientsList = [];
let groupsList = [{id: 1, name: "All", is_builtin: 1, block_all_access: false, blocked_service_ids: [], member_count: 0}];
let serviceCatalog = [];
let activePolicyGroupId = 1;
let activeServiceCategory = "";
let newRuleSelectedGroupIds = [1];
let allBlocklistSources = [];
let activeCuratedCategory = "";
let selectedUpstreamPresets = ["cloudflare", "google"];
let selectedBlockingMode = "zero_ip";
let activeInspectedClient = null;
let inspectorQueries = [];
let activeOverrides = [];
let activeBypassesList = activeOverrides;
let bypassServerTimeOffset = 0;
let polSelectedOverrideAction = "bypass";
let polSelectedOverrideDur = "15m";
let ciSelectedOverrideAction = "bypass";
let ciSelectedOverrideDur = "15m";
let activeAnomalies = [];
let dismissedAnomalyIds = new Set();
const PROTECTION_STATE_KEY = "bastion.protection.lastConfirmedEnabled";
function readLastConfirmedProtectionState() {
  try {
    const saved = localStorage.getItem(PROTECTION_STATE_KEY);
    return saved === null ? null : saved === "true";
  } catch (_) { return null; }
}
let prot = {protection_enabled: readLastConfirmedProtectionState() ?? true, ai_enabled: false, gemini_api_key_set: false, ai_lazy_loaded: false, disabled_until: null};
let backendDisconnected = false;
let backendHasConnected = false;
let protectionBeforeBackendDisconnect = null;
let protectionRestoreInFlight = false;
const SETTINGS_SUBVIEWS = new Set(["settings"]);
let settingsPanelDataLoaded = false;

const BASTION_SUPPORT_LINKS = {
  githubSponsors: "",
  stripe: "https://buy.stripe.com/eVq28s8GL26H2hL2zx8ww00",
  paypal: "https://paypal.me/SupportBastion",
  koFi: "",
  buyMeACoffee: "https://www.buymeacoffee.com/rivenbulkyT"
};

function bindBastionSupportModal() {
  const modal = byId("supportBastionModal");
  const openButton = byId("supportBastionBtn");
  const closeButton = byId("supportBastionClose");
  if (!modal || !openButton || modal.dataset.bound === "true") return;
  modal.dataset.bound = "true";

  const platforms = [
    ["Stripe", "stripe"],
    ["PayPal", "paypal"],
    ["Buy Me a Coffee", "buyMeACoffee"],
    ["GitHub Sponsors", "githubSponsors"],
    ["Ko-fi", "koFi"]
  ];
  const platformList = byId("supportPlatformList");
  if (platformList) {
    platformList.replaceChildren();
    for (const [label, key] of platforms) {
      const url = String(BASTION_SUPPORT_LINKS[key] || "").trim();
      const safeUrl = /^https:\/\//i.test(url) ? url : "";
      if (!safeUrl) continue;
      const link = document.createElement("a");
      link.className = "btn support-platform-link";
      link.href = safeUrl;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.dataset.supportPlatform = key;
      if (key === "stripe") {
        link.setAttribute("aria-label", "Stripe payment link");
        const wordmark = document.createElement("span");
        wordmark.className = "support-stripe-wordmark";
        wordmark.setAttribute("aria-hidden", "true");
        wordmark.textContent = "stripe";
        link.appendChild(wordmark);
      } else if (key === "paypal") {
        const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        icon.setAttribute("viewBox", "0 0 28 24");
        icon.setAttribute("class", "support-paypal-icon");
        icon.setAttribute("aria-hidden", "true");
        icon.innerHTML = '<text x="1" y="19" fill="#009cde" font-family="Arial,sans-serif" font-size="19" font-style="italic" font-weight="700">P</text><text x="9" y="16" fill="#003087" font-family="Arial,sans-serif" font-size="19" font-style="italic" font-weight="700">P</text>';
        link.append(icon, document.createTextNode(label));
      } else if (key === "buyMeACoffee") {
        const icon = document.createElementNS("http://www.w3.org/2000/svg", "svg");
        icon.setAttribute("viewBox", "0 0 24 24");
        icon.setAttribute("class", "support-coffee-icon");
        icon.setAttribute("aria-hidden", "true");
        icon.innerHTML = '<path d="M4 7h13v7a5 5 0 0 1-5 5H9a5 5 0 0 1-5-5V7Z" fill="#fff" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"/><path d="M17 9h1.5a2.5 2.5 0 0 1 0 5H17M3 21h16M8 4c0-1 1-1.2 1-2M13 4c0-1 1-1.2 1-2" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/>';
        link.append(icon, document.createTextNode(label));
      } else {
        link.textContent = label;
      }
      platformList.appendChild(link);
    }
  }

  const open = () => {
    modal.hidden = false;
    closeButton?.focus();
    document.body.classList.add("support-modal-open");
  };
  const close = () => {
    modal.hidden = true;
    document.body.classList.remove("support-modal-open");
    openButton.focus();
  };
  const demoUrl = "https://bastion.projectplayground.dev";
  const shareText = "Try Bastion, a free open-source DNS security appliance: " + demoUrl;
  const copyText = async text => {
    try {
      await navigator.clipboard.writeText(text);
      toast("Copied to clipboard");
    } catch (_) {
      const input = document.createElement("textarea");
      input.value = text;
      input.setAttribute("readonly", "");
      input.style.position = "fixed";
      input.style.opacity = "0";
      document.body.appendChild(input);
      input.select();
      const copied = document.execCommand("copy");
      input.remove();
      toast(copied ? "Copied to clipboard" : "Copy failed; please copy the link manually");
    }
  };

  openButton.addEventListener("click", open);
  closeButton?.addEventListener("click", close);
  modal.addEventListener("click", event => {
    if (event.target === modal) close();
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !modal.hidden) close();
  });
  byId("supportCopyDemoBtn")?.addEventListener("click", () => copyText(demoUrl));
  byId("supportShareBtn")?.addEventListener("click", async () => {
    if (navigator.share) {
      try {
        await navigator.share({ title: "Bastion", text: shareText, url: demoUrl });
        return;
      } catch (error) {
        if (error?.name === "AbortError") return;
      }
    }
    await copyText(shareText);
  });
}

const toast = m => {
  const t = byId("toast");
  if (!t) return;
  t.textContent = m;
  t.classList.add("s");
  clearTimeout(toast.t);
  toast.t = setTimeout(() => t.classList.remove("s"), 2600);
};

function confirmInApp({title = "Confirm change", message = "Continue?", confirmLabel = "Continue", cancelLabel = "Cancel", danger = true} = {}) {
  return new Promise(resolve => {
    const backdrop = document.createElement("div");
    backdrop.className = "modal-backdrop policy-confirm-backdrop";
    backdrop.setAttribute("role", "presentation");

    const card = document.createElement("section");
    card.className = "modal-card policy-confirm-card";
    card.setAttribute("role", "dialog");
    card.setAttribute("aria-modal", "true");
    card.setAttribute("aria-label", title);

    const heading = document.createElement("h3");
    heading.textContent = title;
    const description = document.createElement("p");
    description.textContent = message;
    const actions = document.createElement("div");
    actions.className = "modal-actions";

    const cancel = document.createElement("button");
    cancel.type = "button";
    cancel.className = "btn";
    cancel.textContent = cancelLabel;
    const confirm = document.createElement("button");
    confirm.type = "button";
    confirm.className = danger ? "btn dan-solid" : "btn pri";
    confirm.textContent = confirmLabel;

    actions.append(cancel, confirm);
    card.append(heading, description, actions);
    backdrop.appendChild(card);
    document.body.appendChild(backdrop);

    let finished = false;
    const priorFocus = document.activeElement;
    const finish = accepted => {
      if (finished) return;
      finished = true;
      document.removeEventListener("keydown", onKeyDown);
      backdrop.remove();
      if (priorFocus && typeof priorFocus.focus === "function") priorFocus.focus();
      resolve(accepted);
    };
    const onKeyDown = event => {
      if (event.key === "Escape") {
        event.preventDefault();
        finish(false);
      } else if (event.key === "Tab") {
        event.preventDefault();
        (document.activeElement === confirm ? cancel : confirm).focus();
      }
    };

    cancel.addEventListener("click", () => finish(false));
    confirm.addEventListener("click", () => finish(true));
    backdrop.addEventListener("click", event => { if (event.target === backdrop) finish(false); });
    document.addEventListener("keydown", onKeyDown);
    confirm.focus();
  });
}

const ago = ts => {
  if (!ts || Number(ts) <= 0) return "never";
  const s = Math.max(0, Date.now() / 1000 - Number(ts));
  if (isNaN(s)) return String(ts);
  return s < 60 ? "just now" : s < 3600 ? Math.floor(s / 60) + " min ago" : s < 86400 ? Math.floor(s / 3600) + " h ago" : Math.floor(s / 86400) + " d ago";
};

const clock = ts => {
  const d = new Date(Number(ts) > 1e12 ? Number(ts) : Number(ts) * 1000);
  return isNaN(d) ? esc(ts) : d.toLocaleTimeString([], {hour12:false});
};
const fmtOverrideTimer = sec => {
  sec = Math.max(0, Math.ceil(Number(sec || 0)));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  const p = n => String(n).padStart(2, "0");
  if (h > 0) return `${h}h ${p(m)}m ${p(s)}s`;
  return `${m}m ${p(s)}s`;
};

const pill = (cls, label) => `<span class="pill ${esc(cls)}">${esc(label || cls)}</span>`;

function normalizeIpJs(rawIp) {
  let s = String(rawIp || "").trim().toLowerCase();
  if (s.includes("%")) s = s.split("%")[0];
  if (s.startsWith("::ffff:")) s = s.slice(7);
  return s;
}
/* ---- Shared Crisp `currentColor` Device Type SVG Icon Helper ---- */
const DEVICE_TYPE_SVG_DEFS = {
  ring_camera: {
    label: "Ring Camera / Doorbell",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="3"/><circle cx="12" cy="9" r="3"/><circle cx="12" cy="17" r="1.5"/></svg>`
  },
  wyze_camera: {
    label: "Wyze / Blink / Arlo Camera",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M23 7l-7 5 7 5V7z"/><rect x="1" y="5" width="15" height="14" rx="2"/></svg>`
  },
  security_nvr: {
    label: "Security NVR / DVR",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="7" rx="2"/><rect x="2" y="13" width="20" height="7" rx="2"/><circle cx="6" cy="7.5" r="1"/><circle cx="6" cy="16.5" r="1"/></svg>`
  },
  apple_iphone: {
    label: "Apple iPhone",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2.5"/><line x1="10" y1="5" x2="14" y2="5"/><circle cx="12" cy="18" r="1"/></svg>`
  },
  apple_ipad: {
    label: "Apple iPad",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="2" width="16" height="20" rx="2"/><circle cx="12" cy="18" r="1"/></svg>`
  },
  samsung_phone: {
    label: "Samsung Galaxy Phone / Tablet",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2"/><circle cx="12" cy="18" r="1"/></svg>`
  },
  android_device: {
    label: "Android Phone / Tablet",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2"/><line x1="9" y1="18" x2="15" y2="18"/></svg>`
  },
  apple_mac: {
    label: "Apple Mac (macOS)",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M2 20h20"/></svg>`
  },
  windows_pc: {
    label: "Windows PC / Laptop",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>`
  },
  linux_server: {
    label: "Linux Workstation / Server",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" y1="19" x2="20" y2="19"/></svg>`
  },
  raspberry_pi: {
    label: "Raspberry Pi",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><line x1="9" y1="1" x2="9" y2="4"/><line x1="15" y1="1" x2="15" y2="4"/><line x1="9" y1="20" x2="9" y2="23"/><line x1="15" y1="20" x2="15" y2="23"/></svg>`
  },
  apple_tv: {
    label: "Apple TV",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="14" rx="2"/><path d="M8 21h8"/></svg>`
  },
  samsung_tv: {
    label: "Samsung Smart TV",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="4" width="20" height="14" rx="2"/><path d="M7 21h10"/></svg>`
  },
  roku: {
    label: "Roku Streaming Player / TV",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="6" width="20" height="12" rx="2"/><polygon points="10 9 15 12 10 15 10 9"/></svg>`
  },
  fire_tv: {
    label: "Amazon Fire TV",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><polygon points="10 9 15 12 10 15 10 9"/></svg>`
  },
  sonos: {
    label: "Sonos / Smart Speaker",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="5" y="2" width="14" height="20" rx="2"/><circle cx="12" cy="14" r="4"/><line x1="12" y1="6" x2="12.01" y2="6"/></svg>`
  },
  amazon_echo: {
    label: "Amazon Echo / Alexa",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 1a3 3 0 0 0-3 3v8a3 3 0 0 0 6 0V4a3 3 0 0 0-3-3z"/><path d="M19 10v2a7 7 0 0 1-14 0v-2"/><line x1="12" y1="19" x2="12" y2="23"/></svg>`
  },
  smart_plug_iot: {
    label: "Smart Plug / IoT Device",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22v-5"/><path d="M9 8V2"/><path d="M15 8V2"/><path d="M18 8v5a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4V8Z"/></svg>`
  },
  router_ap: {
    label: "Router / Mesh Access Point",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="14" width="20" height="6" rx="2"/><path d="M6 14V9"/><path d="M18 14V9"/><path d="M9.5 6.5a3.5 3.5 0 0 1 5 0"/><circle cx="6" cy="17" r="1"/></svg>`
  },
  gaming_console: {
    label: "Gaming Console",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="12" x2="10" y2="12"/><line x1="8" y1="10" x2="8" y2="14"/><line x1="15" y1="13" x2="15.01" y2="13"/><line x1="18" y1="11" x2="18.01" y2="11"/><rect x="2" y="6" width="20" height="12" rx="4"/></svg>`
  },
  other: {
    label: "Custom Device",
    svg: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="3"/><circle cx="12" cy="12" r="3"/></svg>`
  }
};

function getDeviceTypeIcon(deviceType, customLabel = "") {
  const key = String(deviceType || "").trim().toLowerCase();
  if (!key || !DEVICE_TYPE_SVG_DEFS[key]) return null;
  const def = DEVICE_TYPE_SVG_DEFS[key];
  return {
    type: key,
    svg: def.svg,
    label: (customLabel || "").trim() || def.label
  };
}
function getCanonicalClientInfo(rawIp) {
  const ip = normalizeIpJs(rawIp);
  if (!ip) return {key: "", displayName: "–", ips: []};
  const info = clientMap[ip] || clientMap[rawIp];
  const disp = (info && info.display_name) ? String(info.display_name).trim() : ip;
  const key = (info && info.canonical_key) ? String(info.canonical_key).trim().toLowerCase() : disp.toLowerCase();
  const cMeta = canonicalClientsMap[key];
  const ips = (cMeta && Array.isArray(cMeta.ips) && cMeta.ips.length)
    ? cMeta.ips
    : (info && Array.isArray(info.ips) && info.ips.length ? info.ips : [ip]);
  return {key, displayName: (cMeta && cMeta.display_name) || disp, ips};
}

function clientDeviceTypeMeta(ip, rowObj = null) {
  if (rowObj && (rowObj.device_type || rowObj.selected_device_type)) {
    const dt = rowObj.device_type || rowObj.selected_device_type;
    const dl = rowObj.device_label || rowObj.device_type_label || "";
    return getDeviceTypeIcon(dt, dl);
  }
  if (!ip) return null;
  const nip = normalizeIpJs(ip);
  const info = clientMap[nip] || clientMap[ip];
  if (info && (info.selected_device_type || info.device_type)) {
    return getDeviceTypeIcon(info.selected_device_type || info.device_type, info.device_type_label || info.device_label || "");
  }
  const {key} = getCanonicalClientInfo(nip);
  const cMeta = key ? canonicalClientsMap[key] : null;
  if (cMeta && (cMeta.selected_device_type || cMeta.device_type)) {
    return getDeviceTypeIcon(cMeta.selected_device_type || cMeta.device_type, cMeta.device_type_label || cMeta.device_label || "");
  }
  return null;
}

function findClientByMac(mac) {
  return clientsList.find(c => c.mac_address === mac)
    || Object.values(clientMap).find(c => c.mac_address === mac)
    || (activeInspectedClient && activeInspectedClient.mac_address === mac ? activeInspectedClient : null);
}

function clientDisplayName(ip) {
  if (!ip) return "–";
  const info = clientMap[ip] || clientMap[normalizeIpJs(ip)];
  return (info && info.display_name) ? info.display_name : normalizeIpJs(ip);
}

function clientSubnetLabel(ip, rowSubnetLabel = "") {
  if (rowSubnetLabel) return rowSubnetLabel;
  if (!ip) return "";
  const info = clientMap[ip] || clientMap[normalizeIpJs(ip)];
  return (info && info.subnet_label) ? info.subnet_label : "";
}

function clientTooltip(ip) {
  if (!ip) return "";
  const nip = normalizeIpJs(ip);
  const info = clientMap[nip] || clientMap[ip];
  const cinfo = getCanonicalClientInfo(nip);
  const devMeta = clientDeviceTypeMeta(nip);
  if (!info && !cinfo.ips.length) return `IP: ${nip} • Click to inspect client`;
  const parts = [];
  if (devMeta) {
    parts.push(`Device: ${devMeta.label}`);
  }
  if (cinfo.ips.length > 1) {
    parts.push(`IPs (${cinfo.ips.length}): ${cinfo.ips.join(", ")}`);
  } else {
    parts.push(`IP: ${nip}`);
  }
  if (info && info.subnet_label) {
    parts.push(`VLAN: [${info.subnet_label}] (${info.subnet_cidr || info.subnet_mode || "policy"})`);
  }
  if (info && info.mac_address && !info.mac_address.startsWith("ip:")) parts.push(`MAC: ${info.mac_address}`);
  if (info && info.auto_hostname) parts.push(`Host: ${info.auto_hostname}`);
  if (info && Array.isArray(info.groups) && info.groups.length) parts.push(`Groups: ${info.groups.map(g => g.name).join(", ")}`);
  parts.push("Click to inspect client & traffic");
  return parts.join(" • ");
}
function getClientAssignedGroupIds(c) {
  const explicitIds = Array.isArray(c?.group_ids) ? [...new Set(c.group_ids.map(Number).filter(id => Number.isInteger(id) && id > 0))] : [];
  if (explicitIds.length) return explicitIds;
  const objectIds = Array.isArray(c?.groups) ? [...new Set(c.groups.map(group => Number(group.id)).filter(id => Number.isInteger(id) && id > 0))] : [];
  if (objectIds.length) return objectIds;
  const allGroupId = Number((groupsList || []).find(group => String(group.name || "").toLowerCase() === "all")?.id || 1);
  return [allGroupId];
}

function renderClientGroupBadgesHtml(c, allowInlineEdit = true) {
  const mac = c.mac_address || (c.last_ip ? `ip:${c.last_ip}` : "");
  const clientGroups = Array.isArray(c.groups) ? c.groups : [];
  const grps = getClientAssignedGroupIds(c).map(id =>
    clientGroups.find(group => Number(group.id) === id)
      || (groupsList || []).find(group => Number(group.id) === id)
  ).filter(Boolean);
  if (!grps.length) grps.push({id: 1, name: "All", is_builtin: 1});
  const canRemove = allowInlineEdit && grps.length > 1;

  const vlanBadge = c.subnet_label
    ? `<span class="def-vlan-badge" title="Matched Subnet Policy: ${esc(c.subnet_cidr || "")} (${esc(c.subnet_mode || "standard")})">[${esc(c.subnet_label)}]</span>`
    : "";

  const badges = grps.map(g => {
    const isAll = Boolean(g.is_builtin || (g.name || "").toLowerCase() === "all");
    const cls = isAll ? "grp-badge all-base" : "grp-badge custom-grp";
    const groupInfo = (groupsList || []).find(item => Number(item.id) === Number(g.id));
    const isLastGroupMember = !isAll && groupInfo && Number(groupInfo.member_count || 0) <= 1;
    const rmBtn = canRemove && !isLastGroupMember
      ? `<button class="rm-g" data-unassign-mac="${esc(mac)}" data-unassign-gid="${g.id}" title="Remove from ${esc(g.name)}">×</button>`
      : "";
    const title = isLastGroupMember ? ` title="This is the last client in ${esc(g.name)}; add another client before removing it"` : "";
    return `<span class="${cls}"${title}>${esc(g.name)}${rmBtn}</span>`;
  }).join("");

  const assignBtn = allowInlineEdit
    ? `<button class="add-grp-btn" data-open-grp-pop="${esc(mac)}" title="Assign or unassign groups">+ Assign</button>`
    : "";

  return `<div class="row" style="gap:4px;flex-wrap:wrap">${vlanBadge}${badges}${assignBtn}</div>`;
}

function tbl(el, list, cols) {
  if (!el) return;
  const arr = Array.isArray(list) ? list : [];
  el.innerHTML = arr.length
    ? `<thead><tr>${cols.map(c => `<th>${c[0]}</th>`).join("")}</tr></thead><tbody>${arr.map(r => `<tr class="${r._n ? "new" : ""}">${cols.map(c => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("")}</tbody>`
    : `<tbody><tr><td class="empty" colspan="${cols.length || 1}">Nothing to show yet.</td></tr></tbody>`;
}

/* ---- Animated Counters ---- */
const shown = {};
function count(id, to, dec = 0, suf = "") {
  const el = $(id), from = shown[id] || 0;
  if (!el) return;
  const safeTo = Number(to || 0);
  shown[id] = safeTo;
  const f = v => v.toFixed(dec).replace(/\B(?=(\d{3})+(?!\d))/g, dec ? "" : ",") + suf;
  if (matchMedia("(prefers-reduced-motion:reduce)").matches || from === safeTo) {
    el.textContent = f(safeTo);
    return;
  }
  const t0 = performance.now();
  (function s(t) {
    const p = Math.min(1, (t - t0) / 600);
    el.textContent = f(from + (safeTo - from) * (1 - Math.pow(1 - p, 3)));
    if (p < 1) requestAnimationFrame(s);
  })(t0);
}

const mmss = seconds => {
  const s = Math.max(0, Math.ceil(Number(seconds || 0)));
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
  const pad = n => String(n).padStart(2, "0");
  return (h ? `${h}:${pad(m)}` : pad(m)) + `:${pad(x)}`;
};

// Stays false until the server reports the saved setting, so the page does not flash grey on load.
let experimentalAiStateKnown = false;

// Grey out the Experimental results while the saved setting is off. Controls stay usable.
function renderExperimentalOffState() {
  const aiCard = byId("tAi")?.closest(".card");
  // Wait for the Experimental view to be mounted so the notice lands below the setup cards.
  if (!aiCard || !byId("expCredentialCard")) return;
  const off = experimentalAiStateKnown && !prot.ai_enabled;
  let notice = byId("expOffNotice");
  if (!notice) {
    notice = document.createElement("div");
    notice.id = "expOffNotice";
    notice.className = "exp-off-notice";
    notice.setAttribute("role", "status");
    notice.hidden = true;
    notice.textContent = window.bastionDemoSimulationMode
      ? "Experimental Demo is off. Sample verdicts are not being applied."
      : "Experimental AI is off. Saved verdicts are not being applied.";
    aiCard.before(notice);
  }
  notice.hidden = !off;
  const reviewParts = byId("domainReviewCard")?.querySelectorAll(":scope > h2, :scope > .domain-review-toolbar, :scope > .domain-review-table-wrap") || [];
  [aiCard, ...reviewParts].forEach(element => {
    element.classList.add("exp-dimmable");
    element.classList.toggle("exp-off", off);
  });
}

function renderProt() {
  const nowSec = Math.floor(Date.now() / 1000);
  let isOff = backendDisconnected || prot.protection_enabled === false;
  let remaining = null;
  if (!backendDisconnected && isOff && prot.disabled_until !== null) {
    remaining = prot.disabled_until - nowSec;
    if (remaining <= 0) {
      isOff = false;
      prot.protection_enabled = true;
      prot.disabled_until = null;
    }
  }
  const button = byId("dis");
  if (button) {
    button.classList.toggle("off", isOff);
    button.classList.toggle("backend-disconnected", backendDisconnected);
    button.disabled = backendDisconnected;
    button.setAttribute("aria-disabled", backendDisconnected ? "true" : "false");
    button.title = backendDisconnected
      ? "Backend disconnected. Shield controls are unavailable until Bastion reconnects."
      : "Shield controls";
    const label = byId("disLbl");
    const stateLabel = backendDisconnected
      ? "Backend disconnected"
      : isOff
        ? `Shield: Bypassed${prot.disabled_until === null ? "" : ` (${mmss(remaining)})`}`
        : "Shield: Active";
    if (label) label.textContent = stateLabel;
    button.setAttribute("aria-label", stateLabel);
  }
  document.body.classList.toggle("prot-off", isOff);
  document.body.classList.toggle("backend-disconnected", backendDisconnected);
  const aiOn = Boolean(prot.ai_enabled);
  const aiSwitch = byId("aiTabSwitch");
  if (aiSwitch && !(typeof experimentalSettingsSavePending !== "undefined" && experimentalSettingsSavePending)) {
    aiSwitch.setAttribute("aria-checked", aiOn ? "true" : "false");
    const label = byId("aiTabSwitchLbl");
    if (label) {
      label.textContent = aiOn ? "Experimental AI Enabled" : "Experimental AI Disabled";
      label.style.color = aiOn ? "var(--c-ai)" : "var(--mut)";
    }
  }
  renderExperimentalOffState();
}

function applyProtData(data, persistProtectionState = false) {
  if (!data) return;
  const p = data.protection || data;
  const enabled = p.protection_enabled !== undefined
    ? p.protection_enabled
    : (p.enabled !== undefined ? p.enabled : !p.disabled);
  const aiEnabled = p.ai_enabled !== undefined
    ? p.ai_enabled
    : (data.ai_enabled !== undefined ? data.ai_enabled : prot.ai_enabled);
  const until = p.disabled_until != null && p.disabled_until !== 0 ? Number(p.disabled_until) : null;
  if (p.ai_enabled !== undefined || data.ai_enabled !== undefined) experimentalAiStateKnown = true;
  prot = {
    protection_enabled: Boolean(enabled),
    ai_enabled: Boolean(aiEnabled),
    gemini_api_key_set: data.gemini_api_key_set !== undefined ? Boolean(data.gemini_api_key_set) : prot.gemini_api_key_set,
    ai_lazy_loaded: data.ai_lazy_loaded !== undefined ? Boolean(data.ai_lazy_loaded) : prot.ai_lazy_loaded,
    disabled_until: (!enabled && until) ? until : null
  };
  if (persistProtectionState) {
    try { localStorage.setItem(PROTECTION_STATE_KEY, String(prot.protection_enabled)); } catch (_) {}
  }
  renderProt();
}

function cleanupLegacyStatusFooter() {
  const oldDot = byId("live");
  const footer = oldDot?.closest("footer") || document.querySelector("footer");
  document.querySelectorAll(".backend-status-indicator").forEach(indicator => indicator.remove());
  footer?.remove();
}

function setBackendConnectionStatus(connected) {
  if (!connected) {
    if (!backendDisconnected) {
      protectionBeforeBackendDisconnect = backendHasConnected
        ? Boolean(prot.protection_enabled)
        : readLastConfirmedProtectionState();
    }
    backendDisconnected = true;
    const menu = byId("dmenu");
    if (menu) menu.hidden = true;
    byId("dis")?.setAttribute("aria-expanded", "false");
  } else {
    backendDisconnected = false;
    backendHasConnected = true;
  }
  renderProt();
}

async function applyConnectedBackendStatus(data, pollStartedAt = Infinity) {
  const shouldRestoreProtection = protectionBeforeBackendDisconnect === true;
  setBackendConnectionStatus(true);
  const aiSavePending = typeof experimentalSettingsSavePending !== "undefined" && experimentalSettingsSavePending;
  const aiRecentlySaved = typeof experimentalAiLastConfirmedAt !== "undefined"
    && pollStartedAt <= experimentalAiLastConfirmedAt + 1000;
  if (aiSavePending || aiRecentlySaved) {
    data = {...data, ai_enabled: prot.ai_enabled, protection: {...(data.protection || {}), ai_enabled: prot.ai_enabled}};
  }
  applyProtData(data, !shouldRestoreProtection);

  if (!shouldRestoreProtection) {
    protectionBeforeBackendDisconnect = null;
    return;
  }
  if (prot.protection_enabled) {
    try { localStorage.setItem(PROTECTION_STATE_KEY, "true"); } catch (_) {}
    protectionBeforeBackendDisconnect = null;
    return;
  }
  if (protectionRestoreInFlight) return;
  protectionRestoreInFlight = true;
  try {
    const result = await api("/api/status", {action: "enable", protection_enabled: true, disabled_until: null});
    applyProtData(result, true);
    protectionBeforeBackendDisconnect = null;
  } catch (error) {
    console.warn("Bastion reconnected; automatic protection restore will retry", error);
  } finally {
    protectionRestoreInFlight = false;
  }
}

async function setProtection(enable, durationSeconds = null) {
  if (backendDisconnected) return;
  protectionBeforeBackendDisconnect = null;
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = enable
    ? {action: "enable", protection_enabled: true, disabled_until: null}
    : {
        action: "disable",
        protection_enabled: false,
        seconds: durationSeconds,
        disabled_until: durationSeconds ? nowSec + durationSeconds : null
      };
  const previous = {...prot};
  applyProtData(payload);
  try {
    const result = await api("/api/status", payload);
    applyProtData(result, true);
    toast(enable ? "Protection enabled" : "Protection paused");
  } catch (error) {
    prot = previous;
    renderProt();
    toast(error.message || "Could not update Protection state");
  }
}

function bindProtectionControls() {
  const button = byId("dis");
  const menu = byId("dmenu");
  if (!button || button.dataset.bound === "1") return;
  button.dataset.bound = "1";

  button.addEventListener("click", event => {
    event.stopPropagation();
    if (!prot.protection_enabled) {
      if (menu) menu.hidden = true;
      setProtection(true);
      return;
    }
    if (!menu) return;
    if (!menu.hidden) {
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
      return;
    }
    menu.hidden = false;
    const rect = button.getBoundingClientRect();
    menu.style.left = `${Math.max(10, Math.min(rect.right - 230, innerWidth - 245))}px`;
    menu.style.top = `${Math.max(10, Math.min(rect.bottom + 6, innerHeight - menu.offsetHeight - 10))}px`;
    button.setAttribute("aria-expanded", "true");
  });

  menu?.addEventListener("click", event => {
    event.stopPropagation();
    const preset = event.target.closest("[data-s]");
    if (preset) {
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
      const seconds = Number(preset.dataset.s || 0);
      setProtection(false, seconds > 0 ? seconds : null);
      return;
    }
    if (event.target.closest("#dgo")) {
      const amount = Number(byId("dnum")?.value || 0);
      const unit = Number(byId("dun")?.value || 60);
      const seconds = amount * unit;
      if (!(seconds > 0)) {
        toast("Enter a duration above zero");
        return;
      }
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
      setProtection(false, Math.round(seconds));
    }
  });

  document.addEventListener("click", event => {
    if (menu && !event.target.closest("#dmenu, #dis")) {
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
    }
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && menu) {
      menu.hidden = true;
      button.setAttribute("aria-expanded", "false");
    }
  });
}

setInterval(() => {
  if (!prot.protection_enabled) renderProt();
}, 1000);

function startDashboardPolling() {
  if (typeof poll !== "function") return;
  if (typeof currentUser === "undefined" || !currentUser || currentUser.must_change_password) {
    return;
  }
  initBastionVersionNotice();
  poll();
  if (!dashboardPollTimer) {
    dashboardPollTimer = setInterval(() => {
      if (typeof currentUser === "undefined" || !currentUser || currentUser.must_change_password) {
        stopDashboardPolling();
        return;
      }
      poll();
    }, typeof POLL !== "undefined" ? POLL : 1000);
  }
}

function stopDashboardPolling() {
  if (dashboardPollTimer) {
    clearInterval(dashboardPollTimer);
    dashboardPollTimer = null;
  }
}

function createOperationalSubtabs(rootId, tabs) {
  const root = byId(rootId);
  if (!root || root.dataset.subtabsReady === "true") return;
  root.dataset.subtabsReady = "true";
  const originalContent = [...root.childNodes];
  const nav = document.createElement("div");
  nav.className = "view-subtab-nav";
  nav.setAttribute("role", "tablist");
  const panels = document.createElement("div");
  panels.className = "view-subtab-panels";

  tabs.forEach((tab, index) => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `view-subtab${index === 0 ? " active" : ""}`;
    button.setAttribute("role", "tab");
    button.setAttribute("aria-selected", index === 0 ? "true" : "false");
    button.dataset.viewSubtab = tab.id;
    button.textContent = tab.label;
    nav.appendChild(button);

    const panel = document.createElement("div");
    panel.className = "view-subtab-panel";
    panel.dataset.viewSubpanel = tab.id;
    panel.hidden = index !== 0;
    if (index === 0) originalContent.forEach(node => panel.appendChild(node));
    (tab.sources || []).forEach(sourceId => moveViewChildrenTo(byId(sourceId), panel));
    panels.appendChild(panel);
  });
  root.append(nav, panels);
  nav.addEventListener("click", event => {
    const button = event.target.closest("[data-view-subtab]");
    if (button) selectOperationalSubtab(root, button.dataset.viewSubtab);
  });
}

function selectOperationalSubtab(root, tabId) {
  if (!root) return;
  root.querySelectorAll("[data-view-subtab]").forEach(button => {
    const active = button.dataset.viewSubtab === tabId;
    button.classList.toggle("active", active);
    button.setAttribute("aria-selected", active ? "true" : "false");
  });
  root.querySelectorAll("[data-view-subpanel]").forEach(panel => {
    panel.hidden = panel.dataset.viewSubpanel !== tabId;
  });
  if (root.id === "v-rules" && tabId === "blocklists" && typeof loadLists === "function") loadLists();
}

function setupUnifiedOperationalViews() {
  createOperationalSubtabs("v-rules", [
    {id: "rules", label: "Allow / Deny"},
    {id: "blocklists", label: "Blocklists", sources: ["v-lists"]}
  ]);
}

function applyUnifiedTopNavigation() {
  const home = document.querySelector('nav [data-v="overview"] span');
  if (home) home.textContent = "Dashboard";
  // These legacy views remain available through Settings routes, but must not
  // appear as separate primary navigation entries.
  document.querySelectorAll('nav [data-v="rules"], nav [data-v="lists"], nav [data-v="defense"]').forEach(item => item.remove());

  const settingsButton = byId("navSettingsToggle");
  byId("navSettingsSub")?.remove();
  if (settingsButton) {
    settingsButton.dataset.v = "settings";
    settingsButton.setAttribute("aria-label", "Open Settings");
    settingsButton.removeAttribute("aria-expanded");
    settingsButton.removeAttribute("aria-controls");
    settingsButton.querySelector(".nav-chev")?.remove();
  }
}

const BASTION_THEMES = [
  ["dark", "Bastion Dark", "Dark", "Deep charcoal slate and cyan.", "#0b1220", "#111a2e", "#0e1628", "#dbe5f7", "#3dd6f5", "#2ee59d"],
  ["black", "Pure Black", "OLED Dark", "True black surfaces with white controls.", "#000000", "#0c0c0c", "#000000", "#f5f5f5", "#f5f5f5", "#34d399"],
  ["slate", "Slate Gray", "Dark", "Cool blue-gray with bright cyan.", "#252d3c", "#323c4f", "#1a202c", "#ffffff", "#33d1ff", "#2cf08c"],
  ["ocean", "Ocean Teal", "Dark", "Deep teal with aqua accents.", "#003845", "#004d5f", "#002732", "#ffffff", "#00f5d4", "#3dfc8b"],
  ["forest", "Forest Green", "Dark", "Rich green with lime accents.", "#04361a", "#074b25", "#022611", "#ffffff", "#a6ff00", "#2dfca0"],
  ["purple", "Royal Purple", "Dark", "Deep purple with pink accents.", "#1f0060", "#2e0889", "#14003f", "#ffffff", "#f862ff", "#1ff5d0"],
  ["espresso", "Espresso Brown", "Dark", "Warm brown with orange accents.", "#321703", "#48240a", "#210e00", "#ffffff", "#ff9500", "#3ef08a"],
  ["light", "Bastion Light", "Light", "Crisp daylight slate and teal.", "#e9eef6", "#ffffff", "#f4f7fc", "#17233c", "#0a8fb0", "#0e9f6e"],
  ["sand", "Warm Sand & Terracotta", "Warm Light", "Warm sand with terracotta accents.", "#f4efe6", "#fbf8f3", "#efe9de", "#2b2520", "#c85a32", "#1f8a5b"],
  ["sage", "Sage", "Light", "Soft green-gray with deep green.", "#e7eee7", "#fbfdfb", "#dde8de", "#18291f", "#1f6b45", "#067a50"],
  ["lavender", "Lavender", "Light", "Pale violet with purple accents.", "#eeebf8", "#fdfcff", "#e6e1f5", "#231c3d", "#6d3fd1", "#067a50"],
  ["rose", "Rose", "Light", "Soft blush with berry accents.", "#f8eaee", "#fffbfc", "#f3dee4", "#3a1a26", "#a8246a", "#067a50"],
  ["crisp", "Crisp White", "Light", "Pure white, black text, and strong borders.", "#ffffff", "#ffffff", "#f2f2f2", "#000000", "#0047c2", "#046c42"]
].map(([id, name, mode, desc, bgMain, bgCard, bgSidebar, textPrimary, accent, ok]) => ({id, name, mode, desc, bgMain, bgCard, bgSidebar, textPrimary, accent, ok}));

function getActiveThemeId() {
  const current = String(document.documentElement.dataset.theme || "").toLowerCase();
  if (BASTION_THEMES.some(theme => theme.id === current)) return current;
  const saved = String(localStorage.getItem("bastion_theme") || localStorage.getItem("warden_theme") || "").toLowerCase();
  return BASTION_THEMES.some(theme => theme.id === saved) ? saved : "dark";
}

function restoreSavedTheme() {
  const saved = String(localStorage.getItem("bastion_theme") || localStorage.getItem("warden_theme") || "").trim().toLowerCase();
  if (BASTION_THEMES.some(theme => theme.id === saved)) document.documentElement.dataset.theme = saved;
  renderAppearanceThemeGrid();
}

function restoreUserAppearance(user = currentUser) {
  let themeId = String(user?.appearance_theme || "").trim().toLowerCase();
  if (!BASTION_THEMES.some(theme => theme.id === themeId)) {
    themeId = getActiveThemeId();
    if (user?.id) {
      user.appearance_theme = themeId;
      persistAppearanceTheme(themeId);
    }
  }
  document.documentElement.dataset.theme = themeId;
  localStorage.setItem("bastion_theme", themeId);
  renderAppearanceThemeGrid();
  if (typeof draw === "function") draw();
}

function renderAppearanceThemeGrid() {
  const grid = byId("themeSwatchGrid");
  const activeId = getActiveThemeId();
  const activeTheme = BASTION_THEMES.find(theme => theme.id === activeId) || BASTION_THEMES[0];
  const heading = document.querySelector('#unifiedSettingsShell [data-settings-panel="appearance"] .sec-title span:first-child') || byId("v-appearance")?.querySelector(".sec-title span:first-child");
  if (heading) heading.textContent = `Theme & Color Palette Gallery (${BASTION_THEMES.length} Built-In Themes)`;
  const description = document.querySelector('#unifiedSettingsShell [data-settings-panel="appearance"] .tab-description-header') || byId("v-appearance")?.querySelector(".tab-description-header");
  if (description) description.textContent = "Your selected theme applies immediately and is saved to your Bastion account for your next sign-in.";
  if (byId("activeThemeBadge")) byId("activeThemeBadge").textContent = `Active Theme: ${activeTheme.name}`;
  if (!grid) return;
  grid.innerHTML = BASTION_THEMES.map(theme => {
    const active = theme.id === activeId;
    return `<button type="button" class="theme-swatch-card ${active ? "active" : ""}" role="radio" aria-checked="${active}" data-theme-id="${esc(theme.id)}">
      <div class="theme-swatch-preview" style="background:${esc(theme.bgMain)}"><div class="theme-swatch-side" style="background:${esc(theme.bgSidebar)}"><i style="width:72%;background:${esc(theme.accent)}"></i><i style="width:85%;background:${esc(theme.textPrimary)};opacity:.35"></i><i style="width:65%;background:${esc(theme.textPrimary)};opacity:.35"></i></div><div class="theme-swatch-canvas"><div class="theme-swatch-bars"><span style="width:38%;background:${esc(theme.textPrimary)};opacity:.85"></span><span style="width:22%;background:${esc(theme.accent)};margin-left:auto"></span></div><div class="theme-swatch-mini-card" style="background:${esc(theme.bgCard)}"><span style="height:5px;width:55%;border-radius:99px;background:${esc(theme.accent)};display:block"></span><div class="theme-swatch-dots"><i style="background:${esc(theme.bgMain)}"></i><i style="background:${esc(theme.bgCard)}"></i><i style="background:${esc(theme.accent)}"></i><i style="background:${esc(theme.ok)}"></i></div></div></div></div>
      <div class="theme-swatch-info"><div class="theme-swatch-head"><b>${esc(theme.name)}</b><span class="theme-mode-tag">${esc(active ? `Active • ${theme.mode}` : theme.mode)}</span></div><span class="theme-swatch-desc">${esc(theme.desc)}</span></div>
    </button>`;
  }).join("");
}

let appearanceSaveQueue = Promise.resolve();
let appearanceSaveVersion = 0;

function persistAppearanceTheme(themeId) {
  const userId = Number(currentUser?.id);
  if (!userId || typeof api !== "function") return;
  const version = ++appearanceSaveVersion;
  appearanceSaveQueue = appearanceSaveQueue
    .catch(() => {})
    .then(async () => {
      if (Number(currentUser?.id) !== userId) return;
      const result = await api("/api/auth/appearance", {theme_id: themeId});
      if (Number(currentUser?.id) === userId && version === appearanceSaveVersion && result?.user) {
        currentUser = result.user;
      }
    });
  appearanceSaveQueue.catch(error => {
    if (Number(currentUser?.id) === userId && version === appearanceSaveVersion && typeof toast === "function") {
      toast(error.message || "Theme applied, but account save failed");
    }
  });
}

function applyTheme(themeId, showNotice = false) {
  const theme = BASTION_THEMES.find(item => item.id === String(themeId || "").toLowerCase()) || BASTION_THEMES[0];
  document.documentElement.dataset.theme = theme.id;
  localStorage.setItem("bastion_theme", theme.id);
  renderAppearanceThemeGrid();
  if (typeof draw === "function") draw();
  persistAppearanceTheme(theme.id);
  if (showNotice && typeof toast === "function") toast(`Theme applied: ${theme.name}`);
}

function closeMobNav() {
  document.body.classList.remove("nav-open");
  byId("backdrop")?.classList.remove("show");
}

function show(nextView) {
  const settingsRoute = {rules: "filtering", lists: "filtering", defense: "threat-detection", security: "dns-network", ai: "experimental", appearance: "appearance"}[nextView];
  let targetView = settingsRoute ? "settings" : nextView;
  if (typeof isRegularUser === "function" && isRegularUser() && !["overview", "settings"].includes(targetView)) {
    targetView = "settings";
  }
  if (!byId(`v-${targetView}`)) return;
  view = targetView;
  closeMobNav();
  for (const id of ["grpPop", "ruleGrpPop", "qwPop"]) if (byId(id)) byId(id).hidden = true;
  document.querySelectorAll("main .view").forEach(el => el.classList.toggle("on", el.id === `v-${targetView}`));
  document.querySelectorAll("nav [data-v]").forEach(btn => btn.classList.toggle("on", btn.dataset.v === targetView));
  byId("navSettingsToggle")?.classList.toggle("has-active", targetView === "settings");

  if (settingsRoute) selectSettingsTab(settingsRoute);
  if (nextView === "lists") selectOperationalSubtab(byId("v-rules"), "blocklists");
  else if (nextView === "rules") selectOperationalSubtab(byId("v-rules"), "rules");

  if (targetView === "clients" && typeof loadClientsTab === "function") loadClientsTab();
  else if (targetView === "rules" && typeof loadWhitelist === "function") loadWhitelist();
  else if (targetView === "defense" && typeof loadDefenseCenterTab === "function") loadDefenseCenterTab();
  else if (targetView === "settings" && !settingsPanelDataLoaded) {
    if (typeof isRegularUser !== "function" || !isRegularUser()) {
      if (typeof loadSettings === "function") loadSettings();
      if (typeof loadSecurityTab === "function") loadSecurityTab();
      if (typeof loadDefenseCenterTab === "function") loadDefenseCenterTab();
      if (typeof loadWhitelist === "function") loadWhitelist();
      if (typeof loadLists === "function") loadLists();
    } else if (typeof selectSettingsTab === "function") {
      selectSettingsTab("appearance");
    }
    renderAppearanceThemeGrid();
    settingsPanelDataLoaded = true;
  } else if (targetView === "overview" && typeof draw === "function") draw();
}

function bindNavigationShell() {
  // Experimental AI is controlled only from the Experimental view.
  byId("aiToggleBtn")?.remove();
  cleanupLegacyStatusFooter();
  const nav = document.querySelector("nav");
  if (!nav || nav.dataset.bound === "1") return;
  nav.dataset.bound = "1";
  applyUnifiedTopNavigation();

  byId("mobToggle")?.addEventListener("click", () => {
    document.body.classList.toggle("nav-open");
    byId("backdrop")?.classList.toggle("show", document.body.classList.contains("nav-open"));
  });
  byId("backdrop")?.addEventListener("click", closeMobNav);
  nav.querySelectorAll("[data-v]").forEach(button => button.addEventListener("click", () => show(button.dataset.v)));
  [byId("brandNav"), byId("brandMob")].forEach(brand => {
    brand?.addEventListener("click", () => show("overview"));
    brand?.addEventListener("keydown", event => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        show("overview");
      }
    });
  });
  byId("collapse")?.addEventListener("click", () => {
    document.body.classList.toggle("collapsed");
    if (typeof draw === "function") setTimeout(draw, 230);
  });
  byId("themeSwatchGrid")?.addEventListener("click", event => {
    const card = event.target.closest("[data-theme-id]");
    if (card) applyTheme(card.dataset.themeId, true);
  });
  renderAppearanceThemeGrid();
}

async function initBastionDashboard() {
  const initOptional = (name, init) => {
    try {
      if (typeof init === "function") init();
    } catch (error) {
      console.error(`Bastion startup: ${name} failed`, error);
    }
  };

  // Theme defaults are also applied by the small inline bootstrap in index.html.
  initOptional("theme restore", typeof restoreSavedTheme === "function" ? restoreSavedTheme : null);
  initOptional("Defense Center", typeof initDefenseCenterModule === "function" ? initDefenseCenterModule : null);
  initOptional("Blocklists", typeof mountBlocklistsDom === "function" ? mountBlocklistsDom : null);
  initOptional("Experimental view", typeof mountExperimentalView === "function" ? mountExperimentalView : null);
  // The operational views are already present in index.html; older releases injected them here.
  initOptional("operational views", typeof setupUnifiedOperationalViews === "function" ? setupUnifiedOperationalViews : null);
  initOptional("Settings view", typeof setupUnifiedSettingsView === "function" ? setupUnifiedSettingsView : null);
  initOptional("navigation", bindNavigationShell);
  initOptional("protection controls", bindProtectionControls);
  initOptional("support modal", bindBastionSupportModal);

  if (typeof checkAuthSession === "function") {
    try {
      await checkAuthSession();
    } catch (error) {
      console.error("Bastion startup: auth session check failed", error);
      if (typeof renderAuthGate === "function") renderAuthGate();
    }
  }
  if (typeof mountUserProfilePanel === "function" && typeof currentUser !== "undefined" && currentUser) {
    mountUserProfilePanel();
  }
  if (typeof currentUser !== "undefined" && currentUser && !currentUser.must_change_password) {
    startDashboardPolling();
  }
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", initBastionDashboard);
} else {
  setTimeout(initBastionDashboard, 0);
}
