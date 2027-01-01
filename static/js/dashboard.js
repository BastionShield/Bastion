/* ---- Rolling Charts (Deduplicated by Canonical Client Key + Click-to-Inspect) ---- */
const WIN = 60000, POLL = 1000, CLIENT_IDLE_TIMEOUT_SEC = 900;
const ACT = [["allow","--c-allow","Allowed"],["block_static","--c-static","Blocked"]];
const visibleActionSeries = () => chA.series;
const CPAL = ["#3dd6f5","#ff7ac6","#b6e354","#ffa05c","#8f9bff","#4de0c0","#e6d35b","#c78cff"];
const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
const colr = s => s.v ? (css(s.v) || s.col || "#3dd6f5") : (s.col || "#3dd6f5");
const mk = (id, series) => ({c:$(id), hist:[], series, smax:1, hitTargets:[]});
const chA = mk("#chartA", ACT.map(([k, v, lab]) => ({k, v, lab})));
const chC = mk("#chartC", []);
const clientLastActiveSec = {};
let rows = [], seen = new Set(), prevA = null, prevC = null, prevT = 0;
const acc = {a:{}, c:{}}, allowed = new Set();
const knownClients = new Set();
let topClientRankingModal = null;
let domainClientRankingModal = null;
let enforcementAssuranceModal = null;
let latestDashboardStats = null;
let enforcementAssuranceTrigger = null;
let activeDomainClientRequestId = 0;
const topClientRankings = {blockedDomains: [], allowedDomains: [], busiestClients: []};
const TOP_CLIENT_CATEGORIES = {
  blockedDomains: {label: "Top Blocked", icon: "🔴", title: "Top Blocked Domains", color: "blocked", metric: "blocked"},
  allowedDomains: {label: "Top Allowed", icon: "🟢", title: "Top Allowed Domains", color: "allowed", metric: "allowed"},
  busiestClients: {label: "Top Client", icon: "⚡", title: "Busiest Clients", color: "busiest", metric: "total"}
};
const DASHBOARD_KPI_CARD_KEYS = [
  ["blocked", "query-action-stat-blocked"], ["queries", "query-action-stat-queries"],
  ["resolver", "query-action-stat-resolver"],
  ["top_blocked", "query-action-stat-top-blocked"], ["top_client", "query-action-stat-client-top"],
  ["latency", "query-action-stat-latency"], ["top_allowed", "query-action-stat-top-allowed"],
  ["rules", "query-action-stat-rules"], ["cache", "query-action-stat-cache"],
  ["uptime", "query-action-stat-uptime"]
];
const DASHBOARD_KPI_DEFAULT_ORDER = ["blocked", "queries", "resolver", "top_blocked", "top_client", "latency", "top_allowed", "rules"];
const DASHBOARD_KPI_MAX_CARDS = 8;
const DASHBOARD_KPI_CARD_OPTIONS = [
  ["blocked", "Blocked", "Blocked DNS requests and their share of all queries."],
  ["queries", "Total Queries", "Total DNS requests recorded by Bastion."],
  ["resolver", "System Health", "Current QPS, CPU temperature, and one-minute CPU load."],
  ["top_blocked", "Top Blocked", "Most requested blocked domain; opens its ranking details."],
  ["top_client", "Top Clients", "Most active clients; opens the client rankings."],
  ["latency", "Upstream Latency", "Recent average response time from upstream DNS."],
  ["top_allowed", "Top Allowed", "Most requested allowed domain; opens its ranking details."],
  ["rules", "Shield Rules", "Unique compiled domains across all feed target groups; each client receives feeds assigned to its groups."],
  ["cache", "DNS Cache Hit Rate", "Percentage of DNS requests served from Bastion’s local cache."],
  ["uptime", "Bastion Uptime", "Time since the current Bastion process started."]
];
const LEGACY_DASHBOARD_KPI_ORDER = ["queries", "latency", "blocked", "top_blocked", "top_allowed", "top_client", "rules"];
function configureQueryRowLimit() {
  const select = byId("rowLimit");
  if (!select) return;
  const choices = [["500", "500 rows"], ["1000", "1000 rows"], ["1500", "1500 rows"], ["2000", "2000 rows"], ["all", "All, 2000 per page"]];
  const current = choices.some(([value]) => value === select.value) ? select.value : "500";
  select.replaceChildren(...choices.map(([value, label]) => new Option(label, value)));
  select.value = current;
}
configureQueryRowLimit();
let dashboardKpiSaveQueue = Promise.resolve();
let dashboardKpiDragging = false;
let dashboardKpiSuppressClickUntil = 0;
let dashboardKpiPositionModal = null;
let dashboardKpiCardsModal = null;
let dashboardKpiCardsReturnFocus = null;
let dashboardKpiMeasureCanvas = null;
let dashboardKpiWidthFitQueued = false;
let dashboardKpiWidthResizeBound = false;

function syncDashboardKpiCardWidth(workspace = byId("dashboardKpiWorkspace"), stats = byId("queryActionStats")) {
  if (!workspace || !stats) return;
  if (!dashboardKpiWidthResizeBound) {
    dashboardKpiWidthResizeBound = true;
    window.addEventListener("resize", () => syncDashboardKpiCardWidth(), {passive: true});
  }
  if (!dashboardKpiMeasureCanvas) dashboardKpiMeasureCanvas = document.createElement("canvas");
  const context = dashboardKpiMeasureCanvas.getContext("2d");
  if (!context) return;
  let widest = 0;
  const cards = [...stats.children].filter(card => !card.hidden);
  const metricSelectors = ".query-action-stat-value,.query-action-stat-ranking-name,.query-action-stat-ranking-count,.query-action-stat-detail,.query-action-stat-micro-value,.query-action-stat-rate";
  cards.forEach(card => {
    card.querySelectorAll(metricSelectors).forEach(metric => {
      const savedSize = metric.style.fontSize;
      metric.style.fontSize = "";
      const style = getComputedStyle(metric);
      const text = (metric.textContent || "").trim();
      if (text && style.display !== "none") {
        context.font = `${style.fontStyle} ${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
        const spacing = Number.parseFloat(style.letterSpacing) || 0;
        const textWidth = context.measureText(text).width + Math.max(0, text.length - 1) * spacing;
        widest = Math.max(widest, textWidth);
      }
      metric.style.fontSize = savedSize;
    });
  });
  const width = Math.max(180, Math.min(210, Math.ceil(widest + 76)));
  const topOrBottom = workspace.classList.contains("dashboard-kpi-top") || workspace.classList.contains("dashboard-kpi-bottom");
  const desktopFitEligible = cards.length >= 7 && cards.length <= 8 && topOrBottom && !window.matchMedia("(max-width: 900px)").matches && stats.clientWidth > 0;
  let targetWidth = width;
  if (desktopFitEligible) {
    const gap = Number.parseFloat(getComputedStyle(stats).columnGap) || 10;
    const fitWidth = Math.max(72, Math.floor((stats.clientWidth - gap * (cards.length - 1)) / cards.length));
    const fitSignature = `${cards.length}:${fitWidth}`;
    if (stats.dataset.desktopFitSignature !== fitSignature) {
      stats.dataset.desktopFitSignature = fitSignature;
      stats.dataset.desktopCardWidthMode = "fit";
    }
    if (stats.dataset.desktopCardWidthMode !== "scroll") targetWidth = Math.min(width, fitWidth);
  } else {
    delete stats.dataset.desktopFitSignature;
    delete stats.dataset.desktopCardWidthMode;
  }
  const widthValue = `${targetWidth}px`;
  if (workspace.style.getPropertyValue("--dashboard-kpi-card-width").trim() !== widthValue) {
    workspace.style.setProperty("--dashboard-kpi-card-width", widthValue);
    dashboardKpiCardsModal?.style.setProperty("--dashboard-kpi-card-width", widthValue);
    if (!dashboardKpiWidthFitQueued) {
      dashboardKpiWidthFitQueued = true;
      requestAnimationFrame(() => {
        dashboardKpiWidthFitQueued = false;
        fitDashboardKpiText();
      });
    }
  }
}

function normalizeDashboardKpiPosition(position) {
  const value = String(position || "").toLowerCase();
  return ["left", "top", "right", "bottom"].includes(value) ? value : "right";
}

function setDashboardKpiPositionClasses(workspace, position) {
  const normalized = normalizeDashboardKpiPosition(position);
  workspace.dataset.kpiPosition = normalized;
  workspace.classList.toggle("dashboard-kpi-left", normalized === "left");
  workspace.classList.toggle("dashboard-kpi-top", normalized === "top");
  workspace.classList.toggle("dashboard-kpi-bottom", normalized === "bottom");
  syncDashboardKpiCardWidth(workspace);
  syncDashboardPrioritySectionsPlacement(workspace);
}

function displayedDashboardKpiPosition(workspace) {
  const position = normalizeDashboardKpiPosition(workspace?.dataset.kpiPosition || currentUser?.dashboard_kpi_position);
  return window.matchMedia("(max-width: 900px)").matches && (position === "left" || position === "right") ? "top" : position;
}

function syncDashboardPrioritySectionsPlacement(workspace = byId("dashboardKpiWorkspace")) {
  const overrides = byId("activeOverridesSection");
  const alerts = byId("anomalyAlertsSection");
  const overview = byId("v-overview");
  const rail = workspace?.querySelector("#dashboardKpiRail");
  if (!overrides || !overview || !workspace || !rail) return;

  workspace.classList.toggle("dashboard-has-active-overrides", !overrides.hidden && !overrides.classList.contains("hidden") && overrides.style.display !== "none");
  workspace.classList.toggle("dashboard-has-intelligence-alerts", Boolean(alerts && !alerts.hidden && !alerts.classList.contains("hidden") && alerts.style.display !== "none"));
  const position = normalizeDashboardKpiPosition(workspace.dataset.kpiPosition || currentUser?.dashboard_kpi_position);
  if (position === "top") {
    if (overrides.parentElement !== workspace || overrides.previousElementSibling !== rail) {
      workspace.insertBefore(overrides, rail.nextSibling);
    }
    if (alerts && (alerts.parentElement !== workspace || alerts.previousElementSibling !== overrides)) {
      workspace.insertBefore(alerts, overrides.nextSibling);
    }
  } else {
    if (alerts && (alerts.parentElement !== overview || alerts.nextElementSibling !== workspace)) {
      overview.insertBefore(alerts, workspace);
    }
    const nextSection = alerts || workspace;
    if (overrides.parentElement !== overview || overrides.nextElementSibling !== nextSection) {
      overview.insertBefore(overrides, nextSection);
    }
  }
}

function ensureDashboardKpiPositionModal(workspace) {
  if (!dashboardKpiPositionModal) {
    dashboardKpiPositionModal = document.createElement("div");
    dashboardKpiPositionModal.id = "dashboardKpiPositionModal";
    dashboardKpiPositionModal.className = "modal-backdrop dashboard-kpi-position-modal";
    dashboardKpiPositionModal.hidden = true;
    dashboardKpiPositionModal.setAttribute("role", "dialog");
    dashboardKpiPositionModal.setAttribute("aria-modal", "true");
    dashboardKpiPositionModal.setAttribute("aria-labelledby", "dashboardKpiPositionTitle");
    dashboardKpiPositionModal.innerHTML = [
      '<div class="modal-card dashboard-kpi-position-card">',
      '<div class="modal-header"><h3 id="dashboardKpiPositionTitle">Overview placement</h3><button type="button" class="btn sm modal-close-btn" data-kpi-position-close aria-label="Close placement options">×</button></div>',
      '<p class="dashboard-kpi-position-help">Click a placement area in the dashboard preview. The outline updates to show where Overview will go. Your choice is saved to your profile.</p>',
      '<div class="dashboard-kpi-position-preview" aria-label="Full dashboard layout preview">',
      '<aside class="dashboard-kpi-layout-sidebar" aria-hidden="true"><div class="dashboard-kpi-sidebar-nav"><span></span><span></span><span></span><span></span></div><div class="dashboard-kpi-sidebar-footer"><span></span><span></span></div></aside>',
      '<div class="dashboard-kpi-layout-page">',
      '<button type="button" class="dashboard-kpi-placement-target dashboard-kpi-placement-top" data-kpi-placement="top" aria-label="Place Overview at the top of the page"><span class="dashboard-kpi-placement-name">Top</span><strong class="dashboard-kpi-placement-card">Overview</strong></button>',
      '<button type="button" class="dashboard-kpi-placement-target dashboard-kpi-placement-left" data-kpi-placement="left" aria-label="Place Overview on the left side of the page"><span class="dashboard-kpi-placement-name">Left</span><strong class="dashboard-kpi-placement-card">Overview</strong></button>',
      '<div class="dashboard-kpi-layout-content" aria-label="Dashboard charts and live traffic">',
      '<div class="dashboard-kpi-preview-panel dashboard-kpi-preview-chart"><strong>Query Actions</strong><div class="dashboard-kpi-preview-bars" aria-hidden="true"><i></i><i></i><i></i><i></i><i></i><i></i><i></i><i></i></div></div>',
      '<div class="dashboard-kpi-preview-panel dashboard-kpi-preview-chart"><strong>Client Activity</strong><div class="dashboard-kpi-preview-line" aria-hidden="true"></div></div>',
      '<div class="dashboard-kpi-preview-panel dashboard-kpi-preview-traffic"><strong>Live Traffic</strong><span aria-hidden="true"></span><span aria-hidden="true"></span><span aria-hidden="true"></span></div>',
      '</div>',
      '<button type="button" class="dashboard-kpi-placement-target dashboard-kpi-placement-right" data-kpi-placement="right" aria-label="Place Overview on the right side of the page"><span class="dashboard-kpi-placement-name">Right</span><strong class="dashboard-kpi-placement-card">Overview</strong></button>',
      '<button type="button" class="dashboard-kpi-placement-target dashboard-kpi-placement-bottom" data-kpi-placement="bottom" aria-label="Place Overview at the bottom of the full page"><span class="dashboard-kpi-placement-name">Bottom · full page</span><strong class="dashboard-kpi-placement-card">Overview</strong></button>',
      '</div></div>',
      '<div class="dashboard-kpi-position-footer"><span data-kpi-position-current></span><button type="button" class="btn sm" data-kpi-position-close>Done</button></div>',
      '</div>'
    ].join("");
    document.body.appendChild(dashboardKpiPositionModal);
    dashboardKpiPositionModal.addEventListener("click", event => {
      if (event.target === dashboardKpiPositionModal || event.target.closest("[data-kpi-position-close]")) {
        dashboardKpiPositionModal.hidden = true;
        return;
      }
      const choice = event.target.closest("[data-kpi-placement]");
      if (!choice || !dashboardKpiPositionModal.contains(choice)) return;
      const nextPosition = choice.dataset.kpiPlacement;
      if (window.matchMedia("(max-width: 900px)").matches && (nextPosition === "left" || nextPosition === "right")) return;
      setDashboardKpiPositionClasses(workspace, nextPosition);
      if (currentUser) currentUser.dashboard_kpi_position = nextPosition;
      updateDashboardKpiPositionPreview(workspace);
      const stats = byId("queryActionStats");
      if (stats) saveDashboardKpiUserPreferences(workspace, stats);
    });
    dashboardKpiPositionModal.addEventListener("keydown", event => {
      if (event.key === "Escape") dashboardKpiPositionModal.hidden = true;
    });
    window.addEventListener("resize", () => {
      if (!dashboardKpiPositionModal?.hidden) updateDashboardKpiPositionPreview(workspace);
    }, {passive: true});
  }
  return dashboardKpiPositionModal;
}

function updateDashboardKpiPositionPreview(workspace) {
  if (!dashboardKpiPositionModal || dashboardKpiPositionModal.hidden) return;
  const position = displayedDashboardKpiPosition(workspace);
  const preview = dashboardKpiPositionModal.querySelector(".dashboard-kpi-position-preview");
  const status = dashboardKpiPositionModal.querySelector("[data-kpi-position-current]");
  preview?.setAttribute("data-placement", position);
  if (status) status.textContent = (window.matchMedia("(max-width: 900px)").matches ? "Current mobile placement: " : "Current placement: ") + position;
  const mobileSide = window.matchMedia("(max-width: 900px)").matches;
  dashboardKpiPositionModal.querySelectorAll("[data-kpi-placement]").forEach(button => {
    const placement = button.dataset.kpiPlacement;
    const unavailable = mobileSide && (placement === "left" || placement === "right");
    button.hidden = unavailable;
    button.setAttribute("aria-pressed", String(placement === position));
    button.classList.toggle("is-current", placement === position);
  });
}

function openDashboardKpiPositionModal(workspace) {
  const modal = ensureDashboardKpiPositionModal(workspace);
  modal.hidden = false;
  updateDashboardKpiPositionPreview(workspace);
  const position = displayedDashboardKpiPosition(workspace);
  modal.querySelector(`[data-kpi-placement="${position}"]`)?.focus();
}

function ensureDashboardKpiCardsModal() {
  if (dashboardKpiCardsModal) return dashboardKpiCardsModal;
  const modal = document.createElement("div");
  modal.id = "dashboardKpiCardsModal";
  modal.className = "modal-backdrop dashboard-kpi-cards-modal";
  modal.hidden = true;
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  modal.setAttribute("aria-labelledby", "dashboardKpiCardsTitle");
  modal.innerHTML = [
    '<div class="modal-card med dashboard-kpi-cards-card">',
    '<div class="modal-header"><h3 id="dashboardKpiCardsTitle">Overview cards</h3><button type="button" class="btn sm modal-close-btn" data-kpi-cards-close aria-label="Close card options">×</button></div>',
    '<p class="dashboard-kpi-cards-help">Choose which metrics appear in Overview. You can show 1 to 8 cards. Your selection and order are saved to your user profile.</p>',
    '<div class="dashboard-kpi-card-options" role="group" aria-label="Available Overview cards"></div>',
    '<div class="dashboard-kpi-cards-status"><span data-kpi-cards-count aria-live="polite"></span><span data-kpi-cards-error hidden></span></div>',
    '<div class="dashboard-kpi-cards-footer"><button type="button" class="btn sm" data-kpi-cards-cancel>Cancel</button><button type="button" class="btn sm primary" data-kpi-cards-apply>Apply</button></div>',
    '</div>'
  ].join("");
  const options = modal.querySelector(".dashboard-kpi-card-options");
  options.innerHTML = DASHBOARD_KPI_CARD_OPTIONS.map(([key, label, description]) =>
    `<label class="dashboard-kpi-card-option"><input type="checkbox" data-kpi-card-option value="${key}" aria-label="Include ${label}"><span class="dashboard-kpi-option-preview" data-kpi-preview="${key}" aria-hidden="true"></span><span class="dashboard-kpi-card-option-copy"><small>${description}</small></span></label>`
  ).join("");
  modal.addEventListener("change", event => {
    const checkbox = event.target.closest("[data-kpi-card-option]");
    if (!checkbox) return;
    const selected = modal.querySelectorAll("[data-kpi-card-option]:checked").length;
    if (selected < 1 || selected > DASHBOARD_KPI_MAX_CARDS) checkbox.checked = !checkbox.checked;
    updateDashboardKpiCardsModal(modal);
  });
  modal.addEventListener("click", event => {
    if (event.target === modal || event.target.closest("[data-kpi-cards-close], [data-kpi-cards-cancel]")) {
      closeDashboardKpiCardsModal();
      return;
    }
    if (event.target.closest("[data-kpi-cards-apply]")) applyDashboardKpiCardSelection(modal);
  });
  modal.addEventListener("keydown", event => {
    if (event.key === "Escape") closeDashboardKpiCardsModal();
  });
  document.body.appendChild(modal);
  dashboardKpiCardsModal = modal;
  return modal;
}

function updateDashboardKpiCardsModal(modal) {
  if (!modal) return;
  const checkboxes = [...modal.querySelectorAll("[data-kpi-card-option]")];
  const selected = checkboxes.filter(input => input.checked).length;
  const count = modal.querySelector("[data-kpi-cards-count]");
  const apply = modal.querySelector("[data-kpi-cards-apply]");
  const error = modal.querySelector("[data-kpi-cards-error]");
  if (count) count.textContent = `${selected} of ${DASHBOARD_KPI_MAX_CARDS} selected · Choose at least 1`;
  if (error) error.hidden = true;
  if (apply) apply.disabled = selected < 1 || selected > DASHBOARD_KPI_MAX_CARDS;
  checkboxes.forEach(input => {
    input.disabled = input.checked ? selected <= 1 : selected >= DASHBOARD_KPI_MAX_CARDS;
    input.closest(".dashboard-kpi-card-option")?.classList.toggle("is-selected", input.checked);
  });
}

function openDashboardKpiCardsModal(workspace, rail, stats, trigger) {
  const clientChart = byId("lgC");
  if (clientChart) ensureClientTopClientStat(clientChart);
  const modal = ensureDashboardKpiCardsModal();
  dashboardKpiCardsReturnFocus = trigger || null;
  const active = new Set([...stats.children].filter(card => !card.hidden).map(dashboardKpiCardKey));
  syncDashboardKpiCardWidth(workspace, stats);
  modal.style.setProperty("--dashboard-kpi-card-width", workspace.style.getPropertyValue("--dashboard-kpi-card-width") || "210px");
  renderDashboardKpiCardPreviews(modal, stats);
  modal.querySelectorAll("[data-kpi-card-option]").forEach(input => { input.checked = active.has(input.value); });
  modal.hidden = false;
  updateDashboardKpiCardsModal(modal);
  modal.querySelector("[data-kpi-cards-close]")?.focus();
}

function renderDashboardKpiCardPreviews(modal, stats) {
  modal.querySelectorAll("[data-kpi-preview]").forEach(host => {
    const key = host.dataset.kpiPreview;
    const source = [...stats.children].find(card => dashboardKpiCardKey(card) === key);
    if (!source) {
      host.replaceChildren();
      return;
    }
    const previewRail = document.createElement("div");
    previewRail.className = "dashboard-kpi-selector-preview-rail dashboard-kpi-rail";
    previewRail.setAttribute("aria-hidden", "true");
    const previewCard = document.createElement("div");
    previewCard.className = source.className;
    previewCard.innerHTML = source.innerHTML;
    previewCard.hidden = false;
    previewCard.removeAttribute("id");
    previewCard.removeAttribute("data-ranking-category");
    previewCard.removeAttribute("data-open-assurance");
    previewCard.removeAttribute("data-open-blocklists");
    previewCard.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
    previewCard.querySelectorAll(".dashboard-kpi-drag-handle").forEach(node => node.remove());
    previewRail.appendChild(previewCard);
    host.replaceChildren(previewRail);
  });
}

function closeDashboardKpiCardsModal() {
  if (!dashboardKpiCardsModal) return;
  dashboardKpiCardsModal.hidden = true;
  const trigger = dashboardKpiCardsReturnFocus;
  dashboardKpiCardsReturnFocus = null;
  trigger?.focus();
}

function applyDashboardKpiCardSelection(modal) {
  const stats = byId("queryActionStats");
  const workspace = byId("dashboardKpiWorkspace");
  const rail = byId("dashboardKpiRail");
  if (!stats || !workspace || !rail) return;
  const selected = new Set([...modal.querySelectorAll("[data-kpi-card-option]:checked")].map(input => input.value));
  const error = modal.querySelector("[data-kpi-cards-error]");
  if (selected.size < 1 || selected.size > DASHBOARD_KPI_MAX_CARDS) {
    if (error) {
      error.textContent = `Choose between 1 and ${DASHBOARD_KPI_MAX_CARDS} cards.`;
      error.hidden = false;
    }
    return;
  }
  const existingOrder = [...stats.children]
    .filter(card => !card.hidden)
    .map(dashboardKpiCardKey)
    .filter(key => key && selected.has(key));
  const nextOrder = [...existingOrder];
  DASHBOARD_KPI_CARD_OPTIONS.forEach(([key]) => {
    if (selected.has(key) && !nextOrder.includes(key)) nextOrder.push(key);
  });
  if (currentUser) currentUser.dashboard_kpi_order = nextOrder;
  applyDashboardKpiUserPreferences(workspace, rail, stats);
  saveDashboardKpiUserPreferences(workspace, stats);
  closeDashboardKpiCardsModal();
}

function ensureDashboardKpiGroupDrag(workspace, rail, stats) {
  if (!workspace || !rail || !stats) return;
  const heading = rail.querySelector("#dashboardKpiHeading");
  if (heading && !heading.dataset.groupDragControlAdded) {
    heading.dataset.groupDragControlAdded = "true";
    const oldText = [...heading.childNodes].find(node => node.nodeType === Node.TEXT_NODE && node.textContent.trim());
    const title = document.createElement("span");
    title.className = "dashboard-kpi-heading-title";
    const previousTitle = oldText?.textContent.trim();
    title.textContent = !previousTitle || previousTitle === "Overview" ? "Overview" : previousTitle;
    oldText?.remove();
    const handle = document.createElement("button");
    handle.type = "button";
    handle.className = "dashboard-kpi-group-drag-handle";
    handle.setAttribute("aria-label", "Drag Overview to another dashboard position");
    handle.title = "Drag Overview to another dashboard position";
    handle.innerHTML = '<svg viewBox="0 0 12 18" aria-hidden="true"><circle cx="3" cy="3" r="1.2"/><circle cx="9" cy="3" r="1.2"/><circle cx="3" cy="9" r="1.2"/><circle cx="9" cy="9" r="1.2"/><circle cx="3" cy="15" r="1.2"/><circle cx="9" cy="15" r="1.2"/></svg>';
    heading.insertBefore(handle, heading.firstChild);
    heading.insertBefore(title, handle.nextSibling);
  }
  if (workspace.dataset.dashboardGroupDragBound) return;
  workspace.dataset.dashboardGroupDragBound = "true";
  let pending = null;
  const removeDropOverlay = () => {
    workspace.querySelector(".dashboard-kpi-position-drop-overlay")?.remove();
    workspace.classList.remove("is-kpi-position-dragging");
    rail.classList.remove("is-kpi-group-drag-source");
  };
  const makeDropOverlay = () => {
    const overlay = document.createElement("div");
    overlay.className = "dashboard-kpi-position-drop-overlay";
    overlay.setAttribute("role", "group");
    overlay.setAttribute("aria-label", "Dashboard placement drop targets");
    const zones = [
      ["top", "Top of page"], ["left", "Left"], ["right", "Right"], ["bottom", "Bottom of full page"]
    ];
    zones.forEach(([position, label]) => {
      if (window.matchMedia("(max-width: 900px)").matches && (position === "left" || position === "right")) return;
      const zone = document.createElement("div");
      zone.className = "dashboard-kpi-position-drop-zone";
      zone.dataset.kpiGroupDrop = position;
      zone.textContent = label;
      overlay.appendChild(zone);
    });
    workspace.appendChild(overlay);
    return overlay;
  };
  const placeGhost = (ghost, state, clientX, clientY) => {
    const left = clientX - state.offsetX * state.scale;
    const top = clientY - state.offsetY * state.scale;
    ghost.style.transform = `translate3d(${left}px, ${top}px, 0) scale(${state.scale})`;
  };
  workspace.addEventListener("pointerdown", event => {
    const handle = event.target.closest(".dashboard-kpi-group-drag-handle");
    if (!handle || !rail.contains(handle) || (event.button !== undefined && event.button !== 0)) return;
    event.preventDefault();
    event.stopPropagation();
    const rect = rail.getBoundingClientRect();
    pending = {
      handle,
      startX: event.clientX,
      startY: event.clientY,
      offsetX: event.clientX - rect.left,
      offsetY: event.clientY - rect.top,
      width: rect.width,
      height: rect.height,
      scale: Math.max(.35, Math.min(.72, (window.innerHeight - 80) / Math.max(rect.height, 1), (window.innerWidth - 40) / Math.max(rect.width, 1))),
      active: false,
      ghost: null,
      overlay: null
    };
    try { handle.setPointerCapture(event.pointerId); } catch {}
  });
  document.addEventListener("pointermove", event => {
    if (!pending) return;
    if (!pending.active && Math.hypot(event.clientX - pending.startX, event.clientY - pending.startY) > 6) {
      pending.active = true;
      dashboardKpiDragging = true;
      workspace.classList.add("is-kpi-position-dragging");
      rail.classList.add("is-kpi-group-drag-source");
      pending.overlay = makeDropOverlay();
      const ghost = rail.cloneNode(true);
      ghost.removeAttribute("id");
      ghost.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
      ghost.querySelectorAll("button").forEach(button => { button.disabled = true; button.tabIndex = -1; });
      ghost.classList.remove("is-kpi-group-drag-source");
      ghost.classList.add("dashboard-kpi-group-drag-preview");
      ghost.setAttribute("aria-hidden", "true");
      ghost.inert = true;
      ghost.style.width = `${pending.width}px`;
      ghost.style.height = `${pending.height}px`;
      workspace.appendChild(ghost);
      pending.ghost = ghost;
    }
    if (!pending.active) return;
    event.preventDefault();
    placeGhost(pending.ghost, pending, event.clientX, event.clientY);
    const zone = document.elementFromPoint(event.clientX, event.clientY)?.closest("[data-kpi-group-drop]");
    pending.overlay.querySelectorAll("[data-kpi-group-drop]").forEach(node => node.classList.toggle("is-drop-target", node === zone));
  }, {passive: false});
  const finish = event => {
    if (!pending) return;
    const state = pending;
    pending = null;
    const dropZone = state.active && event?.type !== "pointercancel"
      ? document.elementFromPoint(event.clientX, event.clientY)?.closest("[data-kpi-group-drop]")
      : null;
    if (dropZone && state.overlay?.contains(dropZone)) {
      const position = normalizeDashboardKpiPosition(dropZone.dataset.kpiGroupDrop);
      setDashboardKpiPositionClasses(workspace, position);
      if (currentUser) currentUser.dashboard_kpi_position = position;
    }
    removeDropOverlay();
    dashboardKpiDragging = false;
    if (state.ghost) {
      if (dropZone && typeof state.ghost.animate === "function") {
        const destination = rail.getBoundingClientRect();
        const fromTransform = state.ghost.style.transform;
        const animation = state.ghost.animate([
          {transform: fromTransform, opacity: .94},
          {transform: `translate3d(${destination.left}px, ${destination.top}px, 0) scale(${state.scale})`, opacity: .12}
        ], {duration: 150, easing: "cubic-bezier(.2,.75,.25,1)"});
        animation.onfinish = () => state.ghost.remove();
        animation.oncancel = animation.onfinish;
      } else {
        state.ghost.remove();
      }
    }
    if (state.active) {
      dashboardKpiSuppressClickUntil = Date.now() + 500;
      if (dropZone) saveDashboardKpiUserPreferences(workspace, stats);
    }
  };
  document.addEventListener("pointerup", finish);
  document.addEventListener("pointercancel", finish);
}

function dashboardKpiCardKey(card) {
  return DASHBOARD_KPI_CARD_KEYS.find(([, className]) => card?.classList.contains(className))?.[0] || "";
}

function applyDashboardKpiUserPreferences(workspace, rail, stats) {
  if (!workspace || !rail || !stats) return;
  setDashboardKpiPositionClasses(workspace, currentUser?.dashboard_kpi_position);
  const savedOrder = Array.isArray(currentUser?.dashboard_kpi_order) ? currentUser.dashboard_kpi_order : [];
  let legacyIndex = -1;
  const isLegacyDefault = savedOrder.length >= 6 && savedOrder.every(key => {
    const index = LEGACY_DASHBOARD_KPI_ORDER.indexOf(key);
    if (index <= legacyIndex) return false;
    legacyIndex = index;
    return true;
  });
  const validKeys = new Set(DASHBOARD_KPI_CARD_KEYS.map(([key]) => key));
  const storedOrder = [...new Set(savedOrder.map(String).filter(key => validKeys.has(key)))].slice(0, DASHBOARD_KPI_MAX_CARDS);
  const orderToApply = storedOrder.length && !isLegacyDefault ? storedOrder : DASHBOARD_KPI_DEFAULT_ORDER;
  if (!dashboardKpiDragging) {
    const selectedKeys = new Set(orderToApply);
    const cards = [...stats.children];
    cards.forEach(card => { card.hidden = !selectedKeys.has(dashboardKpiCardKey(card)); });
    const orderedCards = [
      ...orderToApply.map(key => cards.find(card => dashboardKpiCardKey(card) === key)).filter(Boolean),
      ...cards.filter(card => !selectedKeys.has(dashboardKpiCardKey(card)))
    ];
    if (orderedCards.some((card, index) => stats.children[index] !== card)) stats.replaceChildren(...orderedCards);
  }

  if (!rail.dataset.positionControlAdded) {
    rail.dataset.positionControlAdded = "true";
    const heading = rail.querySelector("#dashboardKpiHeading");
    const actions = document.createElement("span");
    actions.className = "dashboard-kpi-position-actions";
    const placement = document.createElement("button");
    placement.type = "button";
    placement.className = "dashboard-kpi-placement-btn";
    placement.dataset.kpiPositionOpen = "true";
    placement.setAttribute("aria-label", "Choose Overview placement");
    placement.title = "Choose Overview placement";
    placement.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/></svg>';
    const cardsButton = document.createElement("button");
    cardsButton.type = "button";
    cardsButton.className = "dashboard-kpi-cards-btn";
    cardsButton.dataset.kpiCardsOpen = "true";
    cardsButton.setAttribute("aria-label", "Choose Overview cards");
    cardsButton.title = "Choose Overview cards";
    cardsButton.innerHTML = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 6h16M4 12h16M4 18h16"/><circle cx="9" cy="6" r="2"/><circle cx="15" cy="12" r="2"/><circle cx="11" cy="18" r="2"/></svg><span>Cards</span>';
    actions.append(placement, cardsButton);
    heading?.appendChild(actions);
  }

  if (rail.dataset.positionModalClickBound !== "true") {
    rail.dataset.positionModalClickBound = "true";
    rail.addEventListener("click", event => {
      const positionTrigger = event.target.closest("[data-kpi-position-open]");
      const cardsTrigger = event.target.closest("[data-kpi-cards-open]");
      if (!positionTrigger && !cardsTrigger) return;
      event.preventDefault();
      event.stopPropagation();
      if (positionTrigger && rail.contains(positionTrigger)) openDashboardKpiPositionModal(workspace);
      else if (cardsTrigger && rail.contains(cardsTrigger)) openDashboardKpiCardsModal(workspace, rail, stats, cardsTrigger);
    });
  }

  syncDashboardKpiCardWidth(workspace, stats);
  ensureDashboardKpiGroupDrag(workspace, rail, stats);

  for (const card of [...stats.children]) {
    if (card.matches("[data-ranking-category], .query-action-stat-link") && !card.querySelector(".dashboard-kpi-click-arrow")) {
      const arrow = document.createElement("span");
      arrow.className = "dashboard-kpi-click-arrow";
      arrow.setAttribute("aria-hidden", "true");
      arrow.textContent = "↗";
      card.appendChild(arrow);
    }
    if (card.dataset.dashboardDragHandleAdded) continue;
    card.dataset.dashboardDragHandleAdded = "true";
    const label = card.querySelector(".query-action-stat-label");
    if (!label) continue;
    const handle = document.createElement("span");
    handle.className = "dashboard-kpi-drag-handle";
    handle.setAttribute("aria-hidden", "true");
    handle.title = "Drag to reorder. Focus the card and press Alt+Up or Alt+Down to move it.";
    handle.innerHTML = '<svg viewBox="0 0 12 18" aria-hidden="true"><circle cx="3" cy="3" r="1.2"/><circle cx="9" cy="3" r="1.2"/><circle cx="3" cy="9" r="1.2"/><circle cx="9" cy="9" r="1.2"/><circle cx="3" cy="15" r="1.2"/><circle cx="9" cy="15" r="1.2"/></svg>';
    handle.draggable = false;
    card.appendChild(handle);
    const labelIcon = label.querySelector("svg");
    if (labelIcon && !card.querySelector(":scope > .dashboard-kpi-watermark")) {
      const watermark = document.createElement("span");
      watermark.className = "dashboard-kpi-watermark";
      watermark.setAttribute("aria-hidden", "true");
      watermark.appendChild(labelIcon.cloneNode(true));
      card.prepend(watermark);
    }
    if (card.tagName !== "BUTTON" && !card.matches('.query-action-stat-link[aria-disabled="true"]') && !card.hasAttribute("tabindex")) card.tabIndex = 0;
  }

  if (stats.dataset.dashboardReorderBound) return;
  stats.dataset.dashboardReorderBound = "true";
  let dragCard = null, startY = 0, dragging = false;
  let dragOffsetX = 0, dragOffsetY = 0, pointerDragPreview = null;
  const clearPointerDragPreview = () => {
    pointerDragPreview?.remove();
    pointerDragPreview = null;
  };
  const createPointerDragPreview = (card, clientX, clientY) => {
    const rect = card.getBoundingClientRect();
    pointerDragPreview = card.cloneNode(true);
    pointerDragPreview.removeAttribute("id");
    pointerDragPreview.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
    pointerDragPreview.classList.add("dashboard-kpi-drag-preview");
    pointerDragPreview.setAttribute("aria-hidden", "true");
    pointerDragPreview.inert = true;
    pointerDragPreview.style.width = `${rect.width}px`;
    pointerDragPreview.style.height = `${rect.height}px`;
    const previewHost = card.closest(".dashboard-kpi-rail") || stats.parentElement || document.body;
    previewHost.appendChild(pointerDragPreview);
    movePointerDragPreview(clientX, clientY);
  };
  const movePointerDragPreview = (clientX, clientY) => {
    if (!pointerDragPreview) return;
    pointerDragPreview.style.transform = `translate3d(${clientX - dragOffsetX}px, ${clientY - dragOffsetY}px, 0)`;
  };
  stats.addEventListener("pointerdown", event => {
    if (event.button !== undefined && event.button !== 0) return;
    if (!event.target.closest(".dashboard-kpi-drag-handle")) return;
    const card = event.target.closest(".query-action-stat");
    if (!card) return;
    event.preventDefault();
    event.stopPropagation();
    try { event.target.setPointerCapture(event.pointerId); } catch {}
    dragCard = card;
    startY = event.clientY;
    const rect = card.getBoundingClientRect();
    dragOffsetX = event.clientX - rect.left;
    dragOffsetY = event.clientY - rect.top;
    dragging = false;
    dashboardKpiDragging = true;
  });
  document.addEventListener("pointermove", event => {
    if (!dragCard) return;
    if (Math.abs(event.clientY - startY) > 5) dragging = true;
    if (!dragging) return;
    if (!pointerDragPreview) {
      createPointerDragPreview(dragCard, event.clientX, event.clientY);
      dragCard.classList.add("is-kpi-dragging");
    }
    movePointerDragPreview(event.clientX, event.clientY);
    const target = document.elementFromPoint(event.clientX, event.clientY)?.closest(".query-action-stat");
    if (!target || target === dragCard || target.parentElement !== stats) return;
    const rect = target.getBoundingClientRect();
    stats.insertBefore(dragCard, event.clientY < rect.top + rect.height / 2 ? target : target.nextSibling);
  });
  const finishCardDrag = event => {
    if (!dragCard) return;
    const card = dragCard;
    const ghost = pointerDragPreview;
    const wasDragged = dragging;
    dragCard = null;
    pointerDragPreview = null;
    dragging = false;
    dashboardKpiDragging = false;
    if (wasDragged) {
      dashboardKpiSuppressClickUntil = Date.now() + 500;
      if (ghost && event?.type !== "pointercancel" && typeof ghost.animate === "function") {
        const rect = card.getBoundingClientRect();
        const fromTransform = ghost.style.transform;
        const animation = ghost.animate([
          {transform: fromTransform, opacity: .96},
          {transform: `translate3d(${rect.left}px, ${rect.top}px, 0)`, opacity: .18}
        ], {duration: 150, easing: "cubic-bezier(.2,.75,.25,1)"});
        animation.onfinish = () => {
          ghost.remove();
          card.classList.remove("is-kpi-dragging");
        };
        animation.oncancel = animation.onfinish;
      } else {
        ghost?.remove();
        card.classList.remove("is-kpi-dragging");
      }
      saveDashboardKpiUserPreferences(workspace, stats);
    } else {
      ghost?.remove();
      card.classList.remove("is-kpi-dragging");
    }
  };
  document.addEventListener("pointerup", finishCardDrag);
  document.addEventListener("pointercancel", finishCardDrag);
  stats.addEventListener("click", event => {
    if (Date.now() < dashboardKpiSuppressClickUntil) return;
    const card = event.target.closest("[data-ranking-category]");
    if (card && stats.contains(card)) openRankingModal(card.dataset.rankingCategory);
  });
  stats.addEventListener("keydown", event => {
    if (!event.altKey || !["ArrowUp", "ArrowDown"].includes(event.key)) return;
    const card = event.target.closest(".query-action-stat");
    if (!card) return;
    event.preventDefault();
    const sibling = event.key === "ArrowUp" ? card.previousElementSibling : card.nextElementSibling;
    if (!sibling) return;
    stats.insertBefore(card, event.key === "ArrowUp" ? sibling : sibling.nextSibling);
    saveDashboardKpiUserPreferences(workspace, stats);
  });
}

function saveDashboardKpiUserPreferences(workspace, stats) {
  const userId = Number(currentUser?.id);
  if (!userId || typeof api !== "function") return;
  const order = [...stats.children].filter(card => !card.hidden).map(dashboardKpiCardKey).filter(Boolean);
  const position = normalizeDashboardKpiPosition(workspace.dataset.kpiPosition);
  currentUser.dashboard_kpi_order = order;
  currentUser.dashboard_kpi_position = position;
  dashboardKpiSaveQueue = dashboardKpiSaveQueue.catch(() => {}).then(async () => {
    if (Number(currentUser?.id) !== userId) return;
    const result = await api("/api/auth/dashboard-preferences", {
      dashboard_kpi_order: order,
      dashboard_kpi_position: position,
      dashboard_section_order: normalizedDashboardSectionOrder(currentUser?.dashboard_section_order)
    });
    if (Number(currentUser?.id) === userId && result?.user) currentUser = result.user;
  });
  dashboardKpiSaveQueue.catch(error => {
    if (Number(currentUser?.id) === userId && typeof toast === "function") toast(error.message || "Dashboard layout could not be saved");
  });
}

function normalizeActionFilterOptions() {
  for (const id of ["fAction", "ciFilterAction"]) {
    const select = byId(id);
    if (!select) continue;
    for (const option of [...select.options]) {
      if (option.value === "allow") option.textContent = "Allowed";
      else if (option.value === "blocked") option.textContent = "Blocked";
      else if (option.value === "block_static" || option.value === "block_ai") option.remove();
    }
  }
}

normalizeActionFilterOptions();

// Keep dashboard totals beside the Query Actions chart legend; the footer is
// removed after its connection indicator is relocated into the brand bars.
for (const id of ["k0", "k1", "k3", "sRules"]) {
  const footerValue = byId(id);
  const footerItem = footerValue?.closest("footer > span");
  if (footerItem) footerItem.remove();
}

let history24Enabled = false, history24Timer = null, history24InFlight = false, history24ResizeBound = false;
let history24Modes = {actions: false, clients: false};
let history24HideLabels = {actions: false, clients: false};
let history24Data = null, history24ClientSeries = [], history24PreferenceOwner = "";
let trafficDomainSearchTimer = null;

function ensureDashboardCardHeadings() {
  const moveHeading = (card, content, id, title) => {
    if (!card || !content) return null;
    const heading = byId(id) || [...document.querySelectorAll("#v-overview > .sec-title")]
      .find(el => (el.querySelector("span")?.textContent || "").trim().toLowerCase() === title.toLowerCase());
    if (!heading?.classList.contains("sec-title")) return null;
    heading.id = id;
    heading.classList.add("dashboard-card-heading");
    heading.style.marginTop = "0";
    card.classList.add("dashboard-component-card");
    if (heading.parentElement !== card) card.insertBefore(heading, content);
    return heading;
  };
  const chartA = byId("chartA"), chartC = byId("chartC");
  const cardA = chartA?.closest(".card"), cardC = chartC?.closest(".card");
  cardA?.classList.add("dashboard-chart-card");
  cardC?.classList.add("dashboard-chart-card");
  moveHeading(cardA, chartA, "dashboardActionHeading", "Query Actions");
  const clientHeading = moveHeading(cardC, chartC, "dashboardClientHeading", "Client Activity");
  if (cardC && clientHeading) cardC.style.marginTop = "0";

  const trafficTable = byId("tw"), trafficCard = trafficTable?.closest(".card");
  const filterBar = trafficCard?.querySelector(".filter-bar");
  if (filterBar && !byId("fDomainSearch")) {
    const search = document.createElement("input");
    search.id = "fDomainSearch";
    search.type = "search";
    search.className = "domain-live-search";
    search.placeholder = "Search domains…";
    search.setAttribute("aria-label", "Search live traffic domains");
    const anchor = byId("fDomain");
    filterBar.insertBefore(search, anchor?.nextSibling || null);
    search.addEventListener("input", () => {
      clearTimeout(trafficDomainSearchTimer);
      trafficDomainSearchTimer = setTimeout(() => renderRows(true), 120);
    });
  }
  const trafficHeading = moveHeading(trafficCard, filterBar, "dashboardTrafficHeading", "Live traffic");
  if (trafficCard && trafficHeading) trafficCard.style.marginTop = "18px";
}

const DASHBOARD_SECTION_DEFAULT_ORDER = ["clients", "actions", "traffic"];
let dashboardSectionDragBound = false;
let dashboardSectionDragState = null;

function normalizedDashboardSectionOrder(order) {
  const valid = new Set(DASHBOARD_SECTION_DEFAULT_ORDER);
  const result = [...new Set((Array.isArray(order) ? order : []).map(String).filter(key => valid.has(key)))];
  DASHBOARD_SECTION_DEFAULT_ORDER.forEach(key => { if (!result.includes(key)) result.push(key); });
  return result;
}

function ensureDashboardSectionReorder() {
  const content = byId("dashboardChartContent");
  const trafficCard = byId("tw")?.closest(".card");
  if (!content || !trafficCard) return;
  const elements = {
    actions: byId("chartA")?.closest(".card"),
    clients: byId("chartC")?.closest(".card"),
    traffic: trafficCard
  };
  if (Object.values(elements).some(card => !card)) return;

  let stack = byId("dashboardReorderableSections");
  if (!stack) {
    stack = document.createElement("div");
    stack.id = "dashboardReorderableSections";
    stack.className = "dashboard-reorderable-sections";
    const anchor = elements.actions;
    content.insertBefore(stack, anchor);
    DASHBOARD_SECTION_DEFAULT_ORDER.forEach(key => stack.appendChild(elements[key]));
  }
  for (const key of DASHBOARD_SECTION_DEFAULT_ORDER) {
    const card = elements[key];
    card.dataset.dashboardSectionKey = key;
    const heading = card.querySelector(".dashboard-card-heading");
    if (heading && !heading.querySelector("[data-dashboard-section-drag-handle]")) {
      const handle = document.createElement("button");
      handle.type = "button";
      handle.className = "dashboard-section-drag-handle";
      handle.dataset.dashboardSectionDragHandle = "true";
      handle.setAttribute("aria-label", `Drag ${key === "actions" ? "Query Actions" : key === "clients" ? "Client Activity" : "Live Traffic"} up or down`);
      handle.title = "Drag this section up or down. Use Alt+Up or Alt+Down when focused.";
      handle.innerHTML = '<svg viewBox="0 0 12 18" aria-hidden="true"><circle cx="3" cy="3" r="1.2"/><circle cx="9" cy="3" r="1.2"/><circle cx="3" cy="9" r="1.2"/><circle cx="9" cy="9" r="1.2"/><circle cx="3" cy="15" r="1.2"/><circle cx="9" cy="15" r="1.2"/></svg>';
      heading.insertBefore(handle, heading.firstChild);
    }
  }
  applyDashboardSectionOrder(stack, currentUser?.dashboard_section_order);
  if (dashboardSectionDragBound) return;
  dashboardSectionDragBound = true;

  const getCard = target => target?.closest("[data-dashboard-section-key]");
  const orderFromDom = () => [...stack.children].map(card => card.dataset.dashboardSectionKey).filter(key => DASHBOARD_SECTION_DEFAULT_ORDER.includes(key));
  const saveOrder = () => {
    const order = orderFromDom();
    if (currentUser) currentUser.dashboard_section_order = order;
    const workspace = byId("dashboardKpiWorkspace"), stats = byId("queryActionStats");
    if (workspace && stats) saveDashboardKpiUserPreferences(workspace, stats);
  };
  const clearGhost = state => {
    if (state?.ghost) state.ghost.remove();
    state?.card?.classList.remove("is-dashboard-section-dragging", "is-dashboard-section-dragging-hidden");
  };
  const placeGhost = (state, clientY) => {
    if (state.ghost) state.ghost.style.transform = `translate3d(${state.left}px, ${clientY - state.offsetY}px, 0)`;
  };

  stack.addEventListener("pointerdown", event => {
    const handle = event.target.closest("[data-dashboard-section-drag-handle]");
    if (!handle || !stack.contains(handle) || (event.button !== undefined && event.button !== 0)) return;
    const card = getCard(handle);
    if (!card) return;
    event.preventDefault();
    event.stopPropagation();
    const rect = card.getBoundingClientRect();
    dashboardSectionDragState = {
      card, handle, pointerId: event.pointerId, startY: event.clientY,
      offsetY: event.clientY - rect.top, left: rect.left,
      width: rect.width, height: rect.height, active: false, ghost: null,
      graphMode: (card.dataset.dashboardSectionKey === "actions" && history24Modes.actions) || (card.dataset.dashboardSectionKey === "clients" && history24Modes.clients)
    };
    try { handle.setPointerCapture(event.pointerId); } catch {}
  });
  document.addEventListener("pointermove", event => {
    const state = dashboardSectionDragState;
    if (!state || event.pointerId !== state.pointerId) return;
    if (!state.active && Math.abs(event.clientY - state.startY) > 6) {
      state.active = true;
      state.card.classList.add(state.graphMode ? "is-dashboard-section-dragging-hidden" : "is-dashboard-section-dragging");
      const ghost = state.card.cloneNode(true);
      ghost.removeAttribute("id");
      ghost.querySelectorAll("[id]").forEach(node => node.removeAttribute("id"));
      ghost.querySelectorAll("[data-dashboard-section-drag-handle]").forEach(node => node.remove());
      const sourceCanvases = state.card.querySelectorAll("canvas");
      ghost.querySelectorAll("canvas").forEach((canvas, index) => {
        const source = sourceCanvases[index];
        if (!source) return;
        if (state.graphMode) {
          if (source.hidden) {
            canvas.remove();
            return;
          }
          // A transformed canvas can composite separately from its card in Safari.
          // Use a still image so the 24h bars stay inside the moving preview.
          const snapshot = document.createElement("img");
          snapshot.className = "dashboard-section-chart-snapshot";
          snapshot.alt = "";
          snapshot.setAttribute("aria-hidden", "true");
          snapshot.style.height = `${source.getBoundingClientRect().height}px`;
          try { snapshot.src = source.toDataURL("image/png"); } catch { canvas.remove(); return; }
          canvas.replaceWith(snapshot);
          return;
        }
        if (!canvas.getContext) return;
        canvas.width = source.width;
        canvas.height = source.height;
        try { canvas.getContext("2d").drawImage(source, 0, 0); } catch {}
      });
      ghost.removeAttribute("data-dashboard-section-key");
      ghost.classList.add("dashboard-section-drag-preview");
      ghost.setAttribute("aria-hidden", "true");
      ghost.inert = true;
      ghost.style.width = `${state.width}px`;
      ghost.style.height = `${state.height}px`;
      document.body.appendChild(ghost);
      state.ghost = ghost;
    }
    if (!state.active) return;
    event.preventDefault();
    placeGhost(state, event.clientY);
    const target = getCard(document.elementFromPoint(event.clientX, event.clientY));
    if (!target || target === state.card || target.parentElement !== stack) return;
    const rect = target.getBoundingClientRect();
    stack.insertBefore(state.card, event.clientY < rect.top + rect.height / 2 ? target : target.nextSibling);
  }, {passive: false});
  const finish = event => {
    const state = dashboardSectionDragState;
    if (!state || (event?.pointerId !== undefined && event.pointerId !== state.pointerId)) return;
    dashboardSectionDragState = null;
    const wasDrag = state.active;
    const destination = state.card.getBoundingClientRect();
    if (wasDrag && event?.type !== "pointercancel" && state.ghost?.animate) {
      const animation = state.ghost.animate([
        {transform: state.ghost.style.transform, opacity: .96},
        {transform: `translate3d(${destination.left}px, ${destination.top}px, 0)`, opacity: .16}
      ], {duration: 150, easing: "cubic-bezier(.2,.75,.25,1)"});
      animation.onfinish = () => clearGhost(state);
      animation.oncancel = animation.onfinish;
    } else clearGhost(state);
    if (wasDrag) {
      const hiddenUntilPreviewFinishes = state.graphMode && state.ghost?.animate && event?.type !== "pointercancel";
      if (!hiddenUntilPreviewFinishes) state.card.classList.remove("is-dashboard-section-dragging", "is-dashboard-section-dragging-hidden");
      if (event?.type !== "pointercancel") saveOrder();
    }
  };
  document.addEventListener("pointerup", finish);
  document.addEventListener("pointercancel", finish);
  stack.addEventListener("keydown", event => {
    if (!event.altKey || !["ArrowUp", "ArrowDown"].includes(event.key)) return;
    const card = getCard(event.target);
    if (!card || !stack.contains(card)) return;
    const sibling = event.key === "ArrowUp" ? card.previousElementSibling : card.nextElementSibling;
    if (!sibling || !sibling.matches("[data-dashboard-section-key]")) return;
    event.preventDefault();
    stack.insertBefore(card, event.key === "ArrowUp" ? sibling : sibling.nextSibling);
    saveOrder();
  });
}

function applyDashboardSectionOrder(stack, order) {
  if (!stack) return;
  const normalized = normalizedDashboardSectionOrder(order);
  const cards = new Map([...stack.children].filter(card => card.dataset.dashboardSectionKey).map(card => [card.dataset.dashboardSectionKey, card]));
  normalized.forEach(key => { const card = cards.get(key); if (card) stack.appendChild(card); });
}

function history24PreferenceKey(graph = "") {
  const demoSession = window.bastionDemoSimulationMode && window.bastionDemoSessionId
    ? String(window.bastionDemoSessionId).replace(/[^a-z0-9_-]/gi, "_")
    : "";
  const owner = String(currentUser?.id || currentUser?.username || "default").trim().toLowerCase().replace(/[^a-z0-9_-]/g, "_");
  const base = demoSession ? `bastion.demo.chartMode.${demoSession}` : `bastion.dashboard.chartMode.${owner}`;
  return graph ? `${base}.${graph}` : base;
}

function setup24HourChartToggle() {
  removeDashboardSideCards();
  ensureDashboardCardHeadings();
  const graphA = byId("chartA"), graphC = byId("chartC");
  const cardA = graphA?.closest(".card"), cardC = graphC?.closest(".card");
  const overview = byId("v-overview");
  if (!cardA || !cardC || !overview) return;

  let topControls = byId("dashboardTopControls");
  if (!topControls) {
    topControls = document.createElement("div");
    topControls.id = "dashboardTopControls";
    topControls.className = "dashboard-top-controls";
    overview.insertBefore(topControls, overview.firstChild);
  }
  const protectionButton = byId("dis");
  if (protectionButton && protectionButton.parentElement !== topControls) {
    const oldControls = protectionButton.parentElement;
    topControls.appendChild(protectionButton);
    if (oldControls?.classList.contains("hdr-controls") && !oldControls.children.length) oldControls.remove();
  }

  byId("history24ChartBetween")?.remove();
  byId("history24ChartControls")?.remove();
  byId("history24ChartToggle")?.remove();
  byId("history24ChartStatus")?.remove();
  ensure24HourCanvas(cardA, "chartA24h", "Today's query actions in 10-minute buckets");
  ensure24HourCanvas(cardC, "chartC24h", "Today's client queries in 10-minute buckets");
  ensureHistory24GraphToggle(cardA, "actions");
  ensureHistory24GraphToggle(cardC, "clients");
  ensureDashboardKpiWorkspace(overview, topControls);
  ensureDashboardSectionReorder();
  const owner = String(currentUser?.id || currentUser?.username || "default");
  if (history24PreferenceOwner !== owner) {
    history24PreferenceOwner = owner;
    let shared = null, action = null, clients = null;
    try {
      shared = localStorage.getItem(history24PreferenceKey());
      action = localStorage.getItem(history24PreferenceKey("actions"));
      clients = localStorage.getItem(history24PreferenceKey("clients"));
    } catch (_) {}
    history24Modes = {
      actions: action === null ? (shared === null ? true : shared === "24h") : action === "24h",
      clients: clients === null ? (shared === null ? false : shared === "24h") : clients === "24h"
    };
    let actionHideLabels = null, clientHideLabels = null;
    try {
      actionHideLabels = localStorage.getItem(history24PreferenceKey("actions-hide-labels"));
      clientHideLabels = localStorage.getItem(history24PreferenceKey("clients-hide-labels"));
    } catch (_) {}
    history24HideLabels = {actions: actionHideLabels === "true", clients: clientHideLabels === "true"};
    history24Enabled = history24Modes.actions || history24Modes.clients;
    applyHistory24GraphVisibility();
    updateHistory24Controls();
    syncHistory24RefreshTimer();
  }
  if (!history24ResizeBound) {
    history24ResizeBound = true;
    window.addEventListener("resize", () => { if (history24Enabled) draw24HourCharts(); });
  }
}

function ensureDashboardKpiWorkspace(overview, topControls) {
  if (!overview) return;
  let workspace = byId("dashboardKpiWorkspace");
  if (!workspace) {
    workspace = document.createElement("div");
    workspace.id = "dashboardKpiWorkspace";
    workspace.className = "dashboard-kpi-workspace";
    const rail = document.createElement("aside");
    rail.id = "dashboardKpiRail";
    rail.className = "dashboard-kpi-rail";
    rail.setAttribute("aria-labelledby", "dashboardKpiHeading");
    rail.innerHTML = '<h2 class="dashboard-kpi-heading" id="dashboardKpiHeading">Overview</h2><div class="dashboard-kpi-cards" id="dashboardKpiCards"></div>';
    const content = document.createElement("div");
    content.id = "dashboardChartContent";
    content.className = "dashboard-chart-content";
    workspace.append(content, rail);
  }
  // The workspace may still be detached here, so resolve its children from
  // the workspace itself instead of document.getElementById/byId.
  const rail = workspace.querySelector("#dashboardKpiRail");
  const content = workspace.querySelector("#dashboardChartContent");
  if (!rail || !content) return;
  let heading = rail.querySelector("#dashboardKpiHeading");
  if (!heading) {
    heading = document.createElement("h2");
    heading.id = "dashboardKpiHeading";
    heading.className = "dashboard-kpi-heading";
    heading.textContent = "Overview";
    rail.prepend(heading);
  }
  let cards = rail.querySelector("#dashboardKpiCards");
  if (!cards) {
    cards = document.createElement("div");
    cards.id = "dashboardKpiCards";
    cards.className = "dashboard-kpi-cards";
    for (const child of [...rail.children]) if (child !== heading) cards.appendChild(child);
    rail.appendChild(cards);
  }

  for (const child of [...overview.children]) {
    if (child === workspace || child.id === "anomalyAlertsSection" || child.id === "activeOverridesSection" || child === topControls) continue;
    content.appendChild(child);
  }
  const alertSection = byId("anomalyAlertsSection");
  if (topControls) overview.insertBefore(topControls, alertSection?.parentElement === overview ? alertSection.nextSibling : overview.firstChild);
  const anchor = topControls?.parentElement === overview ? topControls.nextSibling : overview.firstChild;
  overview.insertBefore(workspace, anchor || null);
  const stats = byId("queryActionStats");
  if (stats && stats.parentElement !== cards) cards.appendChild(stats);
  if (stats) applyDashboardKpiUserPreferences(workspace, rail, stats);
  syncDashboardPrioritySectionsPlacement(workspace);
}

function ensure24HourCanvas(card, id, label) {
  let canvas = byId(id);
  if (!canvas) {
    canvas = document.createElement("canvas");
    canvas.id = id;
    canvas.className = "history-24-chart-canvas";
    canvas.setAttribute("aria-label", label);
    canvas.hidden = true;
    const footerEl = card.querySelector(".history-24-chart-footer");
    const legendEl = card.querySelector(".lg");
    card.insertBefore(canvas, footerEl || legendEl || null);
  }
  return canvas;
}

function ensureHistory24GraphToggle(card, graph) {
  const id = graph === "actions" ? "history24ActionToggle" : "history24ClientToggle";
  const controlId = graph === "actions" ? "history24ActionControls" : "history24ClientControls";
  const legendEl = card.querySelector(".lg");
  if (!legendEl) return;
  let footer = card.querySelector(".history-24-chart-footer");
  if (!footer) {
    footer = document.createElement("div");
    footer.className = "history-24-chart-footer";
    legendEl.parentElement.insertBefore(footer, legendEl);
    footer.appendChild(legendEl);
  }
  let controls = byId(controlId);
  if (!controls) {
    controls = document.createElement("div");
    controls.id = controlId;
    controls.className = "history-24-graph-controls";
  }
  if (controls.parentElement !== footer) footer.appendChild(controls);
  let toggle = byId(id);
  if (!toggle) {
    toggle = document.createElement("label");
    toggle.id = id;
    toggle.className = "history-24-graph-toggle";
    toggle.dataset.chartMode = graph;
    const input = document.createElement("input");
    input.type = "checkbox";
    input.className = "history-24-switch-input";
    input.setAttribute("role", "switch");
    input.addEventListener("change", () => set24HourGraphMode(graph, input.checked));
    const liveLabel = document.createElement("span");
    liveLabel.className = "history-24-switch-label history-24-switch-live";
    liveLabel.textContent = "Live Stream";
    const track = document.createElement("span");
    track.className = "history-24-switch-track";
    track.setAttribute("aria-hidden", "true");
    const thumb = document.createElement("span");
    thumb.className = "history-24-switch-thumb";
    track.appendChild(thumb);
    const barsLabel = document.createElement("span");
    barsLabel.className = "history-24-switch-label history-24-switch-24h";
    barsLabel.textContent = "24h";
    toggle.append(liveLabel, input, track, barsLabel);
  }
  toggle.title = `Switch ${graph === "actions" ? "Query Actions" : "Client Activity"} between live stream and 24-hour bars`;
  if (toggle.parentElement !== controls) controls.appendChild(toggle);

  const hideControlId = graph === "actions" ? "history24ActionHideLabels" : "history24ClientHideLabels";
  let hideControl = byId(hideControlId);
  if (!hideControl) {
    hideControl = document.createElement("label");
    hideControl.id = hideControlId;
    hideControl.className = "history-24-hide-label-control";
    const hideInput = document.createElement("input");
    hideInput.type = "checkbox";
    hideInput.className = "history-24-hide-label-input";
    hideInput.setAttribute("aria-label", `Hide floating labels on ${graph === "actions" ? "Query Actions" : "Client Activity"}`);
    hideInput.addEventListener("change", () => {
      if (history24Modes[graph]) return;
      history24HideLabels[graph] = hideInput.checked;
      try { localStorage.setItem(history24PreferenceKey(`${graph}-hide-labels`), String(hideInput.checked)); } catch (_) {}
      draw();
    });
    const hideText = document.createElement("span");
    hideText.textContent = "Hide labels";
    hideControl.append(hideInput, hideText);
  }
  if (hideControl.parentElement !== controls) controls.insertBefore(hideControl, toggle);
}

function applyHistory24GraphVisibility() {
  [["chartA", "chartA24h", history24Modes.actions], ["chartC", "chartC24h", history24Modes.clients]].forEach(([liveId, barsId, enabled]) => {
    const live = byId(liveId), bars = byId(barsId);
    if (live) live.hidden = Boolean(enabled);
    if (bars) bars.hidden = !enabled;
  });
  history24Enabled = history24Modes.actions || history24Modes.clients;
}

function updateHistory24Controls() {
  [["actions", "history24ActionToggle", "Query Actions"], ["clients", "history24ClientToggle", "Client Activity"]].forEach(([graph, id, label]) => {
    const toggle = byId(id);
    const input = toggle?.querySelector(".history-24-switch-input");
    if (!toggle || !input) return;
    const enabled = history24Modes[graph];
    input.checked = enabled;
    input.setAttribute("aria-checked", String(enabled));
    input.setAttribute("aria-label", `${label}: ${enabled ? "24-hour bars" : "Live Stream"}`);
    toggle.classList.toggle("is-24h", enabled);
    const hideControlId = graph === "actions" ? "history24ActionHideLabels" : "history24ClientHideLabels";
    const hideControl = byId(hideControlId);
    const hideInput = hideControl?.querySelector(".history-24-hide-label-input");
    if (hideInput) {
      hideInput.checked = Boolean(history24HideLabels[graph]);
      hideInput.disabled = enabled;
      hideInput.setAttribute("aria-checked", String(Boolean(history24HideLabels[graph])));
      hideControl.classList.toggle("is-disabled", enabled);
      hideControl.title = enabled ? "Floating labels are only available on the live stream" : "Hide floating peak labels on this live chart";
    }
  });
}

function persistHistory24Modes() {
  try {
    localStorage.setItem(history24PreferenceKey("actions"), history24Modes.actions ? "24h" : "live");
    localStorage.setItem(history24PreferenceKey("clients"), history24Modes.clients ? "24h" : "live");
    localStorage.setItem(history24PreferenceKey(), history24Modes.actions === history24Modes.clients ? (history24Modes.actions ? "24h" : "live") : "mixed");
  } catch (_) {}
}

function syncHistory24RefreshTimer() {
  history24Enabled = history24Modes.actions || history24Modes.clients;
  if (history24Timer) clearInterval(history24Timer);
  history24Timer = null;
  if (!history24Enabled) return;
  refresh24HourCharts();
  history24Timer = setInterval(() => {
    if (typeof currentUser === "undefined" || !currentUser) {
      clearInterval(history24Timer);
      history24Timer = null;
      return;
    }
    if (!document.hidden && view === "overview") refresh24HourCharts();
  }, 60000);
}

function set24HourGraphMode(graph, enabled) {
  if (!(graph in history24Modes)) return;
  const bars = byId(graph === "actions" ? "chartA24h" : "chartC24h");
  if (enabled && !bars) return;
  history24Modes[graph] = Boolean(enabled);
  applyHistory24GraphVisibility();
  updateHistory24Controls();
  persistHistory24Modes();
  syncHistory24RefreshTimer();
  if (!enabled) {
    legend(chC, byId("lgC"));
    draw();
  }
}
async function refresh24HourCharts() {
  if (!history24Enabled || history24InFlight) return;
  history24InFlight = true;
  try {
    const payload = await api("/api/chart-history/24h");
    if (!history24Enabled) return;
    history24Data = build24HourChartData(payload);
    window.BastionClientViews?.ingestDay(payload);
    window.BastionHistorySettings?.ingestDay(payload);
    history24ClientSeries = history24Data.clientSeries;
    draw24HourCharts();
    legend(chC, byId("lgC"));
  } catch (error) {
    console.warn("Bastion 24-hour chart refresh failed", error);
  } finally {
    history24InFlight = false;
  }
}

function build24HourChartData(payload) {
  const buckets = Array.isArray(payload?.buckets) && payload.buckets.length
    ? payload.buckets : Array.from({length: 144}, (_, i) => i);
  const actions = buckets.map(() => ({allow: 0, block_static: 0}));
  const clients = new Map();
  for (const row of Array.isArray(payload?.rows) ? payload.rows : []) {
    let i = Number(row.bucket_index);
    // Accept earlier hourly/minute payloads during staged Bastion updates.
    if (!Number.isInteger(i) && Number.isFinite(Number(row.minute_index))) i = Math.floor(Number(row.minute_index) / 10);
    if (!Number.isInteger(i) && Number.isFinite(Number(row.hour_index))) i = Number(row.hour_index) * 6;
    if (!Number.isInteger(i) && Number.isFinite(Number(row.hour_ts))) i = new Date(Number(row.hour_ts) * 1000).getHours() * 6;
    if (!Number.isInteger(i) || i < 0 || i >= buckets.length) continue;
    const qty = Math.max(0, Number(row.qty) || 0), rawAction = String(row.action_key || "allow");
    const action = rawAction === "allow" || rawAction === "guard" ? "allow" : rawAction.includes("block") ? "block_static" : rawAction;
    if (Object.prototype.hasOwnProperty.call(actions[i], action)) actions[i][action] += qty;
    const ip = normalizeIpJs(row.client_ip);
    if (!ip) continue;
    const info = getCanonicalClientInfo(ip), key = info.key || ip;
    if (!clients.has(key)) clients.set(key, {k:key, lab:info.displayName || ip, ips:new Set(), counts:buckets.map(() => 0), total:0});
    const item = clients.get(key);
    item.ips.add(ip); item.counts[i] += qty; item.total += qty;
  }
  const ranked = [...clients.values()].sort((a,b) => b.total-a.total || a.lab.localeCompare(b.lab));
  const series = ranked.slice(0,6).map((item,i) => ({k:item.k, lab:item.lab, col:CPAL[i], ips:[...item.ips], counts:item.counts, total:item.total}));
  if (ranked.length > 6) {
    const counts = buckets.map((_,i) => ranked.slice(6).reduce((sum,item) => sum+item.counts[i],0));
    series.push({k:"other", lab:"other clients", col:"#7b8bab", ips:[], counts, total:counts.reduce((a,b)=>a+b,0)});
  }
  return {buckets, actions, clientSeries:series, hourMarks:payload?.hour_marks || []};
}

function draw24HourCharts() {
  if (!history24Enabled || !history24Data) return;
  if (history24Modes.actions) {
    draw24HourCanvas(byId("chartA24h"), history24Data.buckets,
      visibleActionSeries().map(s => ({key:s.k, col:colr(s)})), history24Data.actions, "actions", history24Data.hourMarks);
  }
  if (history24Modes.clients) {
    const clients = history24ClientSeries.map(s => ({key:s.k, col:s.col}));
    const clientBuckets = history24Data.buckets.map((_,i) => Object.fromEntries(history24ClientSeries.map(s => [s.k,s.counts[i]])));
    draw24HourCanvas(byId("chartC24h"), history24Data.buckets, clients, clientBuckets, "clients", history24Data.hourMarks);
  }
}

function draw24HourCanvas(canvas, minutes, series, buckets, chartKind = "clients", hourMarks = []) {
  if (!canvas || canvas.hidden || !canvas.clientWidth) return;
  const dpr=Math.min(2,window.devicePixelRatio||1), w=canvas.clientWidth, h=canvas.clientHeight;
  canvas.width=Math.round(w*dpr); canvas.height=Math.round(h*dpr);
  const g=canvas.getContext("2d"); g.setTransform(dpr,0,0,dpr,0,0); g.clearRect(0,0,w,h);
  const count=minutes.length || 144;
  const x0=40,x1=w-12,top=10,bottom=h-30,pw=Math.max(1,x1-x0),ph=Math.max(1,bottom-top),step=pw/count;
  const totals=buckets.map(b=>series.reduce((sum,s)=>sum+(Number(b[s.key])||0),0)), max=Math.max(1,...totals);
  const grid=css("--border-color")||css("--line")||"#223052", text=css("--text-muted")||css("--mut")||"#7b8bab";
  g.font=`10px ${css("--mono")||"monospace"}`; g.textAlign="right"; g.textBaseline="middle";
  for(let tick=0;tick<=4;tick++){const value=max*(1-tick/4),y=top+ph*tick/4;g.beginPath();g.moveTo(x0,y);g.lineTo(x1,y);g.strokeStyle=grid;g.lineWidth=1;g.stroke();g.fillStyle=text;g.fillText(formatChartQty(value),x0-7,y)}
  g.textAlign="center";g.textBaseline="top";g.fillStyle=text;
  const marks=hourMarks.length ? hourMarks : minutes.filter(i=>i%6===0).map(i=>({bucket_index:i,label:`${String(Math.floor(i/6)).padStart(2,"0")}:00`}));
  const everyHour=w<480?4:3;
  for(let n=0;n<marks.length;n+=everyHour){
    const mark=marks[n], i=Number(mark.bucket_index);
    if(!Number.isFinite(i) || i<0 || i>=count-5)continue;
    g.fillText(mark.label,x0+pw*i/count,bottom+6);
  }
  g.textAlign="right";g.fillText("24:00",x1,bottom+6);
  if(!series.length || !totals.some(value=>value>0)){
    g.textAlign="center";g.textBaseline="middle";g.fillText("No saved queries in this 24-hour window",w/2,top+ph/2);return;
  }
  const barWidth=Math.max(0.55,step*.9);
  for(let i=0;i<count;i++){
    const x=x0+pw*(i+.5)/count;
    let y=bottom;
    for(const s of series){
      const value=Number(buckets[i]?.[s.key]||0),barHeight=value/max*ph;
      if(barHeight<=0)continue;
      const barY=y-barHeight;
      g.fillStyle=s.col;g.fillRect(x-barWidth/2,barY,barWidth,barHeight);
      y=barY;
    }
  }
}

function formatChartQty(value) {
  const n=Number(value)||0;
  if(n>=1000000)return `${(n/1000000).toFixed(1)}m`;
  if(n>=10000)return `${Math.round(n/1000)}k`;
  if(n>=1000)return `${(n/1000).toFixed(1)}k`;
  return `${Math.round(n)}`;
}

function clearClientScopedDashboardCache() {
  clientsList = [];
  clientMap = {};
  canonicalClientsMap = {};
  rows = [];
  seen.clear();
  knownClients.clear();
  topClientRankings.blockedDomains = [];
  topClientRankings.allowedDomains = [];
  topClientRankings.busiestClients = [];
  chA.hist = [];
  for (const key of Object.keys(clientLastActiveSec)) delete clientLastActiveSec[key];
  if (chC) {
    chC.hist = [];
    chC.series = [];
    clientShownKeys = new Set();
    clientOtherKeys = [];
    chC.hitTargets = [];
    chC.smax = 1;
  }
  if (byId("fClient")) byId("fClient").value = "";
  if (typeof renderRows === "function") renderRows(true);
  if (typeof renderActiveOverrides === "function") renderActiveOverrides([]);
  dashboardChartsHydrated = false;
}

let inFlightPoll = false;
let dashboardChartsHydrated = false;
let dashboardChartResumePending = false;
let activeInspectorFingerprint = null;

function resumeDashboardCharts() {
  if (document.hidden) return;
  dashboardChartResumePending = true;
  if (typeof currentUser !== "undefined" && currentUser && !currentUser.must_change_password) poll();
}
document.addEventListener("visibilitychange", resumeDashboardCharts);
window.addEventListener("focus", resumeDashboardCharts);
window.addEventListener("pageshow", e => { if (e.persisted) resumeDashboardCharts(); });

function push(ch, r, pointPerfTs = performance.now()) {
  const nowPerf = performance.now();
  const pv = ch.hist[ch.hist.length - 1];
  const v = {};
  const pushKeys = new Set(ch.series.map(s => s.k));
  if (ch === chC) for (const k of Object.keys(r)) pushKeys.add(k);
  for (const k of pushKeys) {
    const x = Number(r[k] || 0);
    v[k] = pv && pv.v[k] != null ? pv.v[k] + 0.3 * (x - pv.v[k]) : x;
  }
  if (pv && pointPerfTs <= pv.t + 80) {
    pv.v = v;
  } else {
    ch.hist.push({t: pointPerfTs, v});
  }
  while (ch.hist.length && ch.hist[0].t < nowPerf - WIN - 10000) ch.hist.shift();
}

function calibrateChartScale(ch, minBase = 1) {
  let m = minBase;
  for (const p of ch.hist) {
    for (const s of ch.series) {
      m = Math.max(m, Number(p.v[s.k] || 0));
    }
  }
  ch.smax = Math.max(minBase, m * 1.2);
}

/* ---- Top active clients: the busiest 7 are drawn by name (A-Z); the rest are combined as "Others" ---- */
const CLIENT_SLOTS = 8, CLIENT_RANK_MS = 5000, OTHERS_COLOR = "#7b8bab";
const clientColorByKey = new Map();
let clientShownKeys = new Set(), clientOtherKeys = [], clientRankAt = 0;

function clientBusyScore(k) {
  const m = canonicalClientsMap[k];
  if (m && typeof m.query_count === "number") return m.query_count;
  let sum = 0;
  for (const p of chC.hist) sum += Number(p.v[k] || 0);
  return sum;
}
const clientSortLabel = k => String((canonicalClientsMap[k] && canonicalClientsMap[k].display_name) || k).toLowerCase();
function byClientName(a, b) {
  const x = clientSortLabel(a), y = clientSortLabel(b);
  if (x !== y) return x < y ? -1 : 1;
  return a < b ? -1 : (a > b ? 1 : 0);
}
function activeClientKeys(serverNowSec) {
  return Object.keys(clientLastActiveSec).filter(k => k && (serverNowSec - clientLastActiveSec[k]) <= CLIENT_IDLE_TIMEOUT_SEC);
}

// 8 or fewer active clients: all of them, A-Z. More: the 7 busiest, A-Z, plus "Others" as the 8th row.
// A client only changes places when another is clearly busier, and the ranking is refreshed every few seconds.
function refreshClientSeries(keys, force = false) {
  const keySet = new Set(keys);
  const prev = clientShownKeys;
  let shown;
  if (keySet.size <= CLIENT_SLOTS) {
    shown = new Set(keySet);
  } else {
    const keep = [...prev].filter(k => keySet.has(k));
    if (!force && Date.now() - clientRankAt < CLIENT_RANK_MS && keep.length === CLIENT_SLOTS - 1) {
      shown = new Set(keep);
    } else {
      const score = new Map([...keySet].map(k => [k, clientBusyScore(k)]));
      const rank = (a, b) => (score.get(b) - score.get(a)) || byClientName(a, b);
      const chosen = keep.sort(rank).slice(0, CLIENT_SLOTS - 1);
      const rest = [...keySet].filter(k => !chosen.includes(k)).sort(rank);
      while (chosen.length < CLIENT_SLOTS - 1 && rest.length) chosen.push(rest.shift());
      for (const challenger of rest) {
        const weakest = chosen.reduce((w, k) => rank(k, w) > 0 ? k : w, chosen[0]);
        if (score.get(challenger) > score.get(weakest) * 1.25 + 3) chosen[chosen.indexOf(weakest)] = challenger;
        else break;
      }
      clientRankAt = Date.now();
      shown = new Set(chosen);
    }
  }

  const used = new Set();
  for (const k of shown) {
    const c = clientColorByKey.get(k);
    if (c && !used.has(c)) used.add(c); else clientColorByKey.delete(k);
  }
  for (const k of shown) {
    if (clientColorByKey.has(k)) continue;
    const c = CPAL.find(x => !used.has(x)) || CPAL[0];
    clientColorByKey.set(k, c);
    used.add(c);
  }

  const old = new Map(chC.series.map(s => [s.k, s]));
  const series = [...shown].sort(byClientName).map(k => {
    const m = canonicalClientsMap[k];
    const s = old.get(k) || {k};
    s.col = clientColorByKey.get(k);
    s.lab = (m && m.display_name) ? m.display_name : k;
    s.ips = (m && Array.isArray(m.ips)) ? m.ips : [];
    return s;
  });
  clientOtherKeys = [...keySet].filter(k => !shown.has(k)).sort(byClientName);
  if (clientOtherKeys.length) series.push({k: "other", col: OTHERS_COLOR, lab: `Others (${clientOtherKeys.length})`, ips: []});

  const changed = shown.size !== prev.size || [...shown].some(k => !prev.has(k));
  chC.series = series;
  clientShownKeys = shown;
  if (changed || force) {
    for (const p of chC.hist) {
      let sum = 0;
      for (const [k, val] of Object.entries(p.v)) if (k !== "other" && !shown.has(k)) sum += Number(val || 0);
      p.v.other = sum;
    }
  }
}

function hydrateDashboardChartsFromHistory(s, nowPerf, serverNowSec) {
  const clientHist = Array.isArray(s.client_activity_history) ? s.client_activity_history.slice(-60) : [];
  const liveKeys = new Set(activeClientKeys(serverNowSec));
  for (const pt of clientHist) {
    const cmap = (pt && typeof pt.clients === "object" && pt.clients) ? pt.clients : {};
    for (const rawKey of Object.keys(cmap)) {
      const ckey = String(rawKey || "").trim().toLowerCase();
      if (ckey) liveKeys.add(ckey);
    }
  }
  refreshClientSeries([...liveKeys], true);

  const actionsHist = Array.isArray(s.query_actions_history) ? s.query_actions_history.slice(-60) : [];
  if (actionsHist.length > 0) {
    chA.hist = [];
    for (const pt of actionsHist) {
      const ptTs = Number(pt.ts || serverNowSec);
      const ageMs = Math.max(0, (serverNowSec - ptTs) * 1000);
      const perfT = nowPerf - ageMs;
      push(chA, {
        allow: Number(pt.allow || 0) + Number(pt.allowed || 0),
        block_static: Number(pt.block_static || 0) + Number(pt.block_ai || 0)
      }, perfT);
    }
    calibrateChartScale(chA, 1);
  }

  if (clientHist.length > 0) {
    chC.hist = [];
    for (const pt of clientHist) {
      const ptTs = Number(pt.ts || serverNowSec);
      const ageMs = Math.max(0, (serverNowSec - ptTs) * 1000);
      const perfT = nowPerf - ageMs;
      const cmap = (pt && typeof pt.clients === "object" && pt.clients) ? pt.clients : {};
      const rc = {};
      let otherSum = 0;
      for (const [rawKey, qVal] of Object.entries(cmap)) {
        const ckey = String(rawKey || "").trim().toLowerCase();
        if (!ckey) continue;
        rc[ckey] = (rc[ckey] || 0) + Number(qVal || 0);
      }
      for (const [k, val] of Object.entries(rc)) if (!clientShownKeys.has(k)) otherSum += val;
      if (clientOtherKeys.length) rc.other = otherSum;
      push(chC, rc, perfT);
    }
    calibrateChartScale(chC, 1);
  }

  dashboardChartsHydrated = true;
  draw();
}

function valueAt(ch, k, te) {
  const H = ch.hist;
  for (let i = H.length - 1; i >= 0; i--) {
    if (H[i].t <= te) {
      const a = H[i], b = H[i + 1];
      if (!b) return a.v[k] || 0;
      const f = (te - a.t) / (b.t - a.t);
      return (a.v[k] || 0) * (1 - f) + (b.v[k] || 0) * f;
    }
  }
  return H.length ? H[0].v[k] || 0 : 0;
}


/* ---- 60fps Smooth-Gliding Floating Peak Labels (`#chartA` and `#chartC`) ---- */
const clientPeakTrackers = new Map(); // canonicalKey -> { peakT, peakVal, renderY, fadeStartPerf, initialized }
const PEAK_SVG_PATH_CACHE = new Map();

function getDeviceSvgPath2D(svgStr) {
  if (!svgStr || typeof Path2D === "undefined") return null;
  if (PEAK_SVG_PATH_CACHE.has(svgStr)) return PEAK_SVG_PATH_CACHE.get(svgStr);
  const paths = [];
  try {
    const tmp = document.createElement("div");
    tmp.innerHTML = svgStr;
    tmp.querySelectorAll("path,rect,circle,line,polyline,polygon").forEach(el => {
      const tag = el.tagName.toLowerCase();
      const p = new Path2D();
      if (tag === "path") {
        const d = el.getAttribute("d");
        if (d) paths.push(new Path2D(d));
      } else if (tag === "rect") {
        const x = +(el.getAttribute("x") || 0), y = +(el.getAttribute("y") || 0);
        const w = +(el.getAttribute("width") || 0), h = +(el.getAttribute("height") || 0);
        const rx = +(el.getAttribute("rx") || 0);
        if (p.roundRect) p.roundRect(x, y, w, h, rx);
        else p.rect(x, y, w, h);
        paths.push(p);
      } else if (tag === "circle") {
        const cx = +(el.getAttribute("cx") || 0), cy = +(el.getAttribute("cy") || 0), r = +(el.getAttribute("r") || 0);
        p.arc(cx, cy, r, 0, Math.PI * 2);
        paths.push(p);
      } else if (tag === "line") {
        p.moveTo(+(el.getAttribute("x1") || 0), +(el.getAttribute("y1") || 0));
        p.lineTo(+(el.getAttribute("x2") || 0), +(el.getAttribute("y2") || 0));
        paths.push(p);
      } else if (tag === "polyline" || tag === "polygon") {
        const pts = (el.getAttribute("points") || "").trim().split(/[\s,]+/).map(Number);
        if (pts.length >= 4) {
          p.moveTo(pts[0], pts[1]);
          for (let i = 2; i + 1 < pts.length; i += 2) p.lineTo(pts[i], pts[i + 1]);
          if (tag === "polygon") p.closePath();
          paths.push(p);
        }
      }
    });
  } catch (_) {}
  PEAK_SVG_PATH_CACHE.set(svgStr, paths);
  return paths;
}

function drawCanvasRoundedRect(g, x, y, w, h, r) {
  const rad = Math.min(r, w / 2, h / 2);
  g.beginPath();
  if (g.roundRect) {
    g.roundRect(x, y, w, h, rad);
  } else {
    g.moveTo(x + rad, y);
    g.arcTo(x + w, y, x + w, y + h, rad);
    g.arcTo(x + w, y + h, x, y + h, rad);
    g.arcTo(x, y + h, x, y, rad);
    g.arcTo(x, y, x + w, y, rad);
    g.closePath();
  }
}

function truncateCanvasText(g, text, maxWidth) {
  const str = String(text || "");
  if (!str || g.measureText(str).width <= maxWidth) return str;
  const ell = "…";
  let lo = 0, hi = str.length;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (g.measureText(str.slice(0, mid) + ell).width <= maxWidth) lo = mid;
    else hi = mid - 1;
  }
  return str.slice(0, Math.max(1, lo)) + ell;
}

function renderFloatingPeakPills(g, ch, H, X0, X1, top, bot, te, xs, Y, canvasWidth) {
  const isActionChart = ch === chA;
  const graph = isActionChart ? "actions" : "clients";
  if ((!isActionChart && ch !== chC) || history24HideLabels[graph] || !Array.isArray(H) || !H.length || !Array.isArray(ch.series) || !ch.series.length) return;

  const nowPerf = performance.now();
  const visibleLeftT = te - WIN;
  const maxVisibleCap = canvasWidth < 480 ? 4 : 6;
  const activeSeriesKeys = new Set();
  const candidates = [];

  for (const s of ch.series) {
    if (!s || (isActionChart ? !s.v : s.v) || !s.k || (!isActionChart && s.k === "other")) continue;
    const trackerKey = isActionChart ? `action:${s.k}` : s.k;
    activeSeriesKeys.add(trackerKey);

    // Scan visible 60s window for the highest peak vertex
    let bestIdx = -1;
    let bestVal = 0;
    for (let i = 0; i < H.length; i++) {
      const pt = H[i];
      if (pt.t < visibleLeftT || pt.t > te + POLL * 0.5) continue;
      const val = Number(pt.v[s.k] || 0);
      if (val > bestVal) {
        bestVal = val;
        bestIdx = i;
      }
    }

    if (bestIdx < 0 || bestVal <= 0.001) {
      clientPeakTrackers.delete(trackerKey);
      continue;
    }

    let tracker = clientPeakTrackers.get(trackerKey);
    let trackedPt = null;

    // Hysteresis: keep tracking the same peak as it glides leftward until it exits left edge or a strictly taller spike arrives
    if (tracker && tracker.peakT >= visibleLeftT) {
      let existingIdx = -1;
      for (let i = 0; i < H.length; i++) {
        if (Math.abs(H[i].t - tracker.peakT) <= 90) {
          existingIdx = i;
          break;
        }
      }
      if (existingIdx >= 0) {
        const curTrackedVal = Number(H[existingIdx].v[s.k] || 0);
        if (curTrackedVal > 0.001 && bestVal <= curTrackedVal + 1e-6) {
          trackedPt = H[existingIdx];
          tracker.peakT = trackedPt.t;
          tracker.peakVal = curTrackedVal;
        }
      }
    }

    if (!trackedPt) {
      trackedPt = H[bestIdx];
      const isTransition = Boolean(tracker);
      tracker = {
        peakT: trackedPt.t,
        peakVal: bestVal,
        renderY: tracker ? tracker.renderY : null,
        fadeStartPerf: isTransition ? nowPerf : (nowPerf - 200),
      };
      clientPeakTrackers.set(trackerKey, tracker);
    }

    // Suppress floating pills for low-intensity peaks relative to the current chart scale.
    const normalizedPeak = Number(tracker.peakVal || 0) / Math.max(1, Number(ch.smax) || 1);
    if (normalizedPeak <= 0.15) continue;

    // Exact 60fps sub-second coordinates locked to xs(t)
    const peakX = Math.max(X0, Math.min(X1, xs(tracker.peakT)));
    const peakY = Math.max(top + 2, Math.min(bot - 2, Y(tracker.peakVal)));
    const cMeta = isActionChart ? null : canonicalClientsMap[s.k];
    const label = isActionChart ? (s.lab || s.k) : ((cMeta && cMeta.display_name) || s.lab || s.k);
    const targetIdent = isActionChart ? "" : resolveClientActivityTarget(s);
    const devMeta = isActionChart ? null : ((cMeta && (cMeta.selected_device_type || cMeta.device_type))
      ? getDeviceTypeIcon(cMeta.selected_device_type || cMeta.device_type, cMeta.device_type_label || cMeta.device_label || "")
      : clientDeviceTypeMeta(targetIdent));
    const pillLabel = isActionChart
      ? `${label} · ${Math.round(tracker.peakVal).toLocaleString()} q/s`
      : label;

    candidates.push({
      s,
      key: trackerKey,
      label,
      pillLabel,
      isActionChart,
      color: colr(s),
      devMeta,
      tracker,
      peakVal: tracker.peakVal,
      peakX,
      peakY,
    });
  }

  for (const staleK of [...clientPeakTrackers.keys()]) {
    if (!activeSeriesKeys.has(staleK)) clientPeakTrackers.delete(staleK);
  }

  if (!candidates.length) return;

  // Sort by peak height descending so tallest spikes claim natural positions first
  candidates.sort((a, b) => b.peakVal - a.peakVal || a.label.localeCompare(b.label));
  const selected = candidates.slice(0, maxVisibleCap);

  const pillH = 20;
  const padX = 7;
  const iconSlotW = 14;
  const maxLabelW = item => item.isActionChart
    ? (canvasWidth < 480 ? 116 : 164)
    : (canvasWidth < 480 ? 78 : 112);
  const margin = 4;
  const ceilingY = top + 2;
  const floorY = bot - pillH - 2;

  g.save();
  g.font = "600 10.5px " + (css("--sans") || "sans-serif");
  g.textBaseline = "middle";
  g.textAlign = "left";

  const placedBoxes = [];

  for (const item of selected) {
    const dispText = truncateCanvasText(g, item.pillLabel, maxLabelW(item));
    const textW = g.measureText(dispText).width;
    const pillW = Math.ceil(padX + iconSlotW + textW + padX);

    const targetX = Math.max(X0 + 4, Math.min(X1 - pillW - 4, item.peakX - pillW / 2));
    let targetY = Math.max(ceilingY, Math.min(floorY, item.peakY - 14 - pillH));

    const overlapsAny = (bx, by) => placedBoxes.some(box =>
      bx < box.x + box.w + margin &&
      bx + pillW + margin > box.x &&
      by < box.y + box.h + margin &&
      by + pillH + margin > box.y
    );

    if (overlapsAny(targetX, targetY)) {
      const nearCeiling = item.peakY < top + 24;
      const step = pillH + margin;
      let resolved = false;

      if (!nearCeiling) {
        for (let tryY = targetY - step; tryY >= ceilingY; tryY -= step) {
          if (!overlapsAny(targetX, tryY)) {
            targetY = tryY;
            resolved = true;
            break;
          }
        }
      }
      if (!resolved) {
        for (let tryY = targetY + step; tryY <= floorY; tryY += step) {
          if (!overlapsAny(targetX, tryY)) {
            targetY = tryY;
            resolved = true;
            break;
          }
        }
      }
      if (!resolved && nearCeiling) {
        for (let tryY = targetY - step; tryY >= ceilingY; tryY -= step) {
          if (!overlapsAny(targetX, tryY)) {
            targetY = tryY;
            break;
          }
        }
      }
    }

    placedBoxes.push({x: targetX, y: targetY, w: pillW, h: pillH});

    // Smooth 60fps Y-Lerp
    if (item.tracker.renderY == null || isNaN(item.tracker.renderY)) {
      item.tracker.renderY = targetY;
    } else {
      item.tracker.renderY += (targetY - item.tracker.renderY) * 0.25;
    }
    const renderY = item.tracker.renderY;

    // 180ms smooth fade-in on peak transition
    const fadeProgress = Math.min(1, Math.max(0, (nowPerf - item.tracker.fadeStartPerf) / 180));
    g.globalAlpha = fadeProgress;

    const pillBottomY = renderY + pillH;
    const naturalBottomY = item.peakY - 14;

    // Subtle 1px translucent connector line when nudged away from natural peak offset
    if (Math.abs(naturalBottomY - pillBottomY) > 6) {
      const anchorX = Math.max(targetX + 6, Math.min(targetX + pillW - 6, item.peakX));
      g.beginPath();
      g.moveTo(anchorX, pillBottomY);
      g.lineTo(item.peakX, item.peakY);
      g.strokeStyle = item.color;
      g.globalAlpha = fadeProgress * 0.48;
      g.lineWidth = 1;
      g.stroke();
      g.globalAlpha = fadeProgress;
    }

    // Small peak vertex dot on the curve
    g.beginPath();
    g.arc(item.peakX, item.peakY, 2.6, 0, Math.PI * 2);
    g.fillStyle = item.color;
    g.fill();

    // Floating pill background & border
    const cardBg = css("--bg-card") || css("--panel") || "#111a2e";
    const borderCol = css("--border-color") || css("--line") || "#223052";
    const textCol = css("--text-primary") || css("--tx") || "#dbe5f7";

    drawCanvasRoundedRect(g, targetX, renderY, pillW, pillH, 99);
    g.fillStyle = cardBg;
    g.fill();
    g.lineWidth = 1;
    g.strokeStyle = item.color;
    g.globalAlpha = fadeProgress * 0.65;
    g.stroke();
    g.globalAlpha = fadeProgress;

    // Left marker: tinted Device Type Icon OR colored square swatch fallback
    const iconX = targetX + padX;
    const iconCenterY = renderY + pillH / 2;
    const svgPaths = !item.isActionChart && item.devMeta ? getDeviceSvgPath2D(item.devMeta.svg) : null;
    if (svgPaths && svgPaths.length) {
      g.save();
      g.translate(iconX, iconCenterY - 6);
      g.scale(0.5, 0.5);
      g.strokeStyle = item.color;
      g.lineWidth = 2.4;
      g.lineCap = "round";
      g.lineJoin = "round";
      for (const p2d of svgPaths) g.stroke(p2d);
      g.restore();
    } else {
      g.fillStyle = item.color;
      drawCanvasRoundedRect(g, iconX + 1, iconCenterY - 4, 8, 8, 2);
      g.fill();
    }

    // Peak series label and value
    g.fillStyle = textCol;
    g.fillText(dispText, iconX + iconSlotW, iconCenterY + 0.5);
  }

  g.restore();
}

function drawChart(ch) {
  const c = ch.c;
  if (!c || !c.offsetWidth) return;
  const nowPerf = performance.now();
  const dpr = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
  if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) {
    c.width = Math.round(w * dpr);
    c.height = Math.round(h * dpr);
  }
  const g = c.getContext("2d");
  g.setTransform(dpr, 0, 0, dpr, 0, 0);
  g.clearRect(0, 0, w, h);
  const X0 = 34, X1 = w - 16, top = 8, bot = h - 16, te = nowPerf - POLL * 1.2;
  const xs = t => X0 + (X1 - X0) * (1 - (te - t) / WIN);
  // Reuse the visible-history buffer so Safari does not allocate a new array
  // for every canvas frame. The history itself is already bounded by push().
  const H = ch._visibleHistory || (ch._visibleHistory = []);
  H.length = 0;
  const historyCutoff = te - WIN - POLL * 2;
  for (const point of ch.hist) {
    if (point.t > historyCutoff) H.push(point);
  }
  const seriesToDraw = ch === chA ? visibleActionSeries() : ch.series;
  let m = 1;
  for (const p of H) {
    if (p.t <= te + POLL) {
      for (const s of seriesToDraw) m = Math.max(m, p.v[s.k] || 0);
    }
  }
  ch.smax += (m * 1.2 - ch.smax) * 0.04;
  const max = ch.smax, Y = v => top + (bot - top) * (1 - v / max);
  g.font = "10px " + (css("--mono") || "monospace");
  g.lineWidth = 1;
  g.strokeStyle = css("--border-color") || css("--line") || "#223052";
  g.fillStyle = css("--text-muted") || css("--mut") || "#7b8bab";
  for (let i = 0; i <= 4; i++) {
    const y = top + (bot - top) * i / 4;
    g.beginPath();
    g.moveTo(X0, y);
    g.lineTo(X1, y);
    g.stroke();
    g.fillText((max * (1 - i / 4)).toFixed(1), 0, y + 3);
  }
  g.fillText("60 s ago", X0 + 2, h - 3);
  g.textAlign = "right";
  g.fillText("now", X1, h - 3);
  g.textAlign = "left";
  g.save();
  g.beginPath();
  g.rect(X0, 0, X1 - X0, h - 14);
  g.clip();
  if (H.length > 1) {
    seriesToDraw.forEach(s => {
      const color = colr(s);
      const first = H[0];
      const firstX = xs(first.t), firstY = Y(first.v[s.k] || 0);
      g.beginPath();
      g.moveTo(firstX, firstY);
      for (let i = 1; i < H.length - 1; i++) {
        const point = H[i], next = H[i + 1];
        const pointX = xs(point.t), pointY = Y(point.v[s.k] || 0);
        const nextX = xs(next.t), nextY = Y(next.v[s.k] || 0);
        g.quadraticCurveTo(pointX, pointY, (pointX + nextX) / 2, (pointY + nextY) / 2);
      }
      const last = H[H.length - 1];
      const lastX = xs(last.t), lastY = Y(last.v[s.k] || 0);
      g.lineTo(lastX, lastY);
      g.lineJoin = "round";
      g.lineCap = "round";
      g.strokeStyle = color;
      g.globalAlpha = 1;
      g.lineWidth = 2;
      g.stroke();
      g.lineTo(lastX, bot);
      g.lineTo(firstX, bot);
      g.closePath();
      const hexMatch = color.slice(1).match(/../g);
      if (hexMatch && hexMatch.length >= 3) {
        const [r, gg, b] = hexMatch.map(v => parseInt(v, 16));
        const gd = g.createLinearGradient(0, top, 0, bot);
        gd.addColorStop(0, `rgba(${r},${gg},${b},.30)`);
        gd.addColorStop(1, `rgba(${r},${gg},${b},.02)`);
        g.fillStyle = gd;
        g.fill();
      }
    });
  }
  g.restore();
  renderFloatingPeakPills(g, ch, H, X0, X1, top, bot, te, xs, Y, w);
  ch.hitTargets = [];
  if (H.length) {
    seriesToDraw.forEach(s => {
      const y = Y(valueAt(ch, s.k, te));
      g.beginPath();
      g.moveTo(X1 + 2, y);
      g.lineTo(X1 + 11, y - 5);
      g.lineTo(X1 + 11, y + 5);
      g.closePath();
      g.fillStyle = colr(s);
      g.fill();
      ch.hitTargets.push({k: s.k, x: X1 + 6, y, r: 14});
    });
  }
}

const draw = () => {
  drawChart(chA);
  drawChart(chC);
  if (typeof legend === "function") {
    legend(chA, byId("lgA"));
    legend(chC, byId("lgC"));
  }
};

function resolveClientActivityTarget(seriesOrKey) {
  const ckey = typeof seriesOrKey === "string"
    ? seriesOrKey.trim().toLowerCase()
    : String(seriesOrKey?.k || "").trim().toLowerCase();
  if (!ckey || ckey === "other") return "";

  const cMeta = canonicalClientsMap[ckey];
  if (cMeta) {
    if (Array.isArray(cMeta.ips) && cMeta.ips.length) return cMeta.ips[0];
    if (cMeta.mac_address) return cMeta.mac_address;
  }
  if (typeof seriesOrKey === "object" && seriesOrKey && Array.isArray(seriesOrKey.ips) && seriesOrKey.ips.length) {
    return seriesOrKey.ips[0];
  }
  const fromList = clientsList.find(c =>
    String(c.canonical_key || "").toLowerCase() === ckey
    || String(c.display_name || "").trim().toLowerCase() === ckey
    || normalizeIpJs(c.last_ip || "") === ckey
  );
  if (fromList) return fromList.last_ip || fromList.mac_address || ckey;

  const fromMap = Object.values(clientMap || {}).find(c =>
    String(c.canonical_key || "").toLowerCase() === ckey
    || String(c.display_name || "").trim().toLowerCase() === ckey
    || normalizeIpJs(c.last_ip || "") === ckey
  );
  if (fromMap) return fromMap.last_ip || fromMap.mac_address || ckey;

  return ckey;
}

function getActiveBlockedServiceIds(clientIp, clientMeta = null) {
  const nip = normalizeIpJs(clientIp || "");
  const info = clientMap[nip] || clientMap[clientIp] || null;
  const {key} = nip ? getCanonicalClientInfo(nip) : {key: ""};
  const canonical = clientMeta || (key ? canonicalClientsMap[key] : null);
  const ids = new Set([
    ...(Array.isArray(info?.active_blocked_services) ? info.active_blocked_services : []),
    ...(Array.isArray(canonical?.active_blocked_services) ? canonical.active_blocked_services : [])
  ]);
  return [...ids];
}

function renderBlockedServiceIcons(serviceIds) {
  const ids = [...new Set((serviceIds || []).map(id => String(id || "").trim()).filter(Boolean))];
  if (!ids.length) return "";
  const services = ids.map(id => serviceCatalog.find(service => service.id === id) || {id, name: id, monogram: id.slice(0, 2).toUpperCase(), color: "#64748b"});
  const names = services.map(service => service.name || service.id);
  const tooltip = `Blocked: ${names.join(", ")}`;
  const icons = services.slice(0, 3).map(service => {
    const domain = service.primary_domain || (Array.isArray(service.domains) ? service.domains[0] : "") || "";
    const src = domain ? `https://www.google.com/s2/favicons?domain=${encodeURIComponent(domain)}&sz=64` : "";
    const monogram = service.monogram || String(service.name || service.id).slice(0, 2).toUpperCase();
    return `<span class="client-blocked-service-icon ${src ? "" : "fallback"}" title="Blocked: ${esc(service.name || service.id)}" aria-label="Blocked: ${esc(service.name || service.id)}">${src ? `<img src="${esc(src)}" alt="" loading="lazy" onerror="this.parentElement.classList.add('fallback')">` : ""}<span class="client-blocked-service-fallback" style="background:${esc(service.color || "#64748b")}">${esc(monogram)}</span></span>`;
  }).join("");
  const overflow = services.length > 3 ? `<span class="service-overflow-badge" title="${esc(tooltip)}">+${services.length - 3}</span>` : "";
  return `<span class="client-blocked-services" title="${esc(tooltip)}" aria-label="${esc(tooltip)}">${icons}${overflow}</span>`;
}

const previousQueryActionStats = {};

function removeDashboardSideCards() {
  const overview = byId("v-overview");
  if (!overview) return;
  const actionCard = byId("chartA")?.closest(".card");
  const clientCard = byId("chartC")?.closest(".card");
  const actionLayout = byId("dashboardActionLayout");
  const clientLayout = byId("dashboardClientLayout");
  if (actionLayout && actionCard) {
    overview.insertBefore(actionCard, actionLayout);
    actionLayout.remove();
  }
  if (clientLayout && clientCard) {
    overview.insertBefore(clientCard, clientLayout);
    clientLayout.remove();
  }
  byId("dashboardMiddleStats")?.remove();
  byId("dashboardClientRankings")?.remove();
}

function ensureQueryActionStats(el) {
  if (!el) return;
  if (!byId("dashboardKpiWorkspace")) {
    if (typeof setup24HourChartToggle === "function") setup24HourChartToggle();
    if (!byId("dashboardKpiWorkspace")) ensureDashboardKpiWorkspace(byId("v-overview"), byId("dashboardTopControls"));
  }
  let stats = byId("queryActionStats");
  if (!stats) {
    stats = document.createElement("div");
    stats.id = "queryActionStats";
    stats.className = "query-action-stats";
    stats.innerHTML = `
      <span class="query-action-stat query-action-stat-queries"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M4 18V6m0 12h16M8 15l3-4 3 2 5-7"/></svg>Total Queries</span><b class="query-action-stat-value" id="queryActionTotal">0</b></span>
      <button type="button" class="query-action-stat query-action-stat-resolver" data-open-assurance aria-haspopup="dialog" aria-label="Open Enforcement Assurance details" title="View Bastion enforcement assurance"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 13a9 9 0 1 1 18 0"/><path d="M12 13l5-5M5 18h14"/><circle cx="12" cy="13" r="1"/></svg>System Health</span><span class="query-action-resolver-metrics"><span class="query-action-resolver-metric"><small>QPS</small><b class="query-action-stat-micro-value" id="queryActionQps">0.0</b></span><span class="query-action-resolver-metric"><small>CPU Temp</small><b class="query-action-stat-micro-value" id="queryActionCpuTemp">—</b></span><span class="query-action-resolver-metric"><small>CPU Load (1m)</small><b class="query-action-stat-micro-value" id="queryActionCpuLoad">0.00</b></span></span><span class="dashboard-kpi-click-arrow" aria-hidden="true">↗</span></button>
      <span class="query-action-stat query-action-stat-latency" title="Average upstream DNS response latency from recent measurements"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 13a9 9 0 1 1 18 0"/><path d="M12 13l5-5M5 18h14"/><circle cx="12" cy="13" r="1"/></svg>Upstream Latency</span><b class="query-action-stat-value" id="queryActionLatency">—</b></span>
      <span class="query-action-stat query-action-stat-blocked"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 20 6v5c0 5-3.3 8.2-8 10-4.7-1.8-8-5-8-10V6l8-3Z"/><path d="m9 9 6 6m0-6-6 6"/></svg>Blocked</span><span class="query-action-stat-reading"><b class="query-action-stat-value" id="queryActionBlocked">0</b><small class="query-action-stat-rate" id="queryActionBlockedRate">(0.0%)</small></span></span>
      <button type="button" class="query-action-stat query-action-stat-top-blocked" data-ranking-category="blockedDomains"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="10.8" cy="10.8" r="6.8"/><path d="m16 16 5 5"/></svg>Top Blocked</span><b class="query-action-stat-ranking-name" id="queryActionTopBlockedName">Waiting for data</b><small class="query-action-stat-ranking-count" id="queryActionTopBlockedQty">—</small></button>
      <button type="button" class="query-action-stat query-action-stat-top-allowed" data-ranking-category="allowedDomains"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m7 12 3.2 3.2L17 8.5"/></svg>Top Allowed</span><b class="query-action-stat-ranking-name" id="queryActionTopAllowedName">Waiting for data</b><small class="query-action-stat-ranking-count" id="queryActionTopAllowedQty">—</small></button>
      <span class="query-action-stat query-action-stat-cache"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v7c0 1.7 3.6 3 8 3s8-1.3 8-3V5M4 12v7c0 1.7 3.6 3 8 3s8-1.3 8-3v-7"/></svg>DNS Cache Hit Rate</span><b class="query-action-stat-value" id="queryActionCacheRate">—</b></span>
      <span class="query-action-stat query-action-stat-uptime"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>Bastion Uptime</span><b class="query-action-stat-value" id="queryActionUptime">—</b></span>
      <span class="query-action-stat query-action-stat-rules query-action-stat-link" data-open-blocklists role="button" tabindex="-1" aria-disabled="true" aria-label="View Shield Rules" title="Shield rules are not available to this account"><span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 20 6v5c0 5-3.3 8.2-8 10-4.7-1.8-8-5-8-10V6l8-3Z"/><path d="m8 12 2.5 2.5L16 9"/></svg>Shield rules</span><b class="query-action-stat-value" id="queryActionRules">0</b></span>
    `;
  }
  const statsHost = byId("dashboardKpiCards") || byId("dashboardKpiRail") || el;
  if (stats.parentElement !== statsHost) statsHost.appendChild(stats);
  const workspace = byId("dashboardKpiWorkspace"), rail = byId("dashboardKpiRail");
  if (workspace && rail) applyDashboardKpiUserPreferences(workspace, rail, stats);
  renderQueryRankingCards();
}

function renderQueryRankingCards() {
  const cards = [
    ["blockedDomains", "queryActionTopBlockedName", "queryActionTopBlockedQty"],
    ["allowedDomains", "queryActionTopAllowedName", "queryActionTopAllowedQty"]
  ];
  for (const [category, nameId, qtyId] of cards) {
    const entry = topClientRankings[category]?.[0];
    const name = byId(nameId), qty = byId(qtyId);
    const button = name?.closest("[data-ranking-category]");
    if (!name || !qty || !button) continue;
    const nextName = entry?.name || "Waiting for data";
    const nextQty = entry ? `${fmt(entry.count)} queries` : "—";
    if (name.textContent !== nextName) name.textContent = nextName;
    if (qty.textContent !== nextQty) qty.textContent = nextQty;
    button.title = entry ? `${entry.name}: ${fmt(entry.count)} queries. Click to view rankings.` : "Waiting for ranking data";
  }
  syncDashboardKpiCardWidth();
  fitDashboardKpiText();
}

function ensureEnforcementAssuranceModal() {
  if (enforcementAssuranceModal) return enforcementAssuranceModal;
  enforcementAssuranceModal = document.createElement("div");
  enforcementAssuranceModal.id = "enforcementAssuranceModal";
  enforcementAssuranceModal.className = "modal-backdrop enforcement-assurance-modal";
  enforcementAssuranceModal.hidden = true;
  enforcementAssuranceModal.setAttribute("role", "dialog");
  enforcementAssuranceModal.setAttribute("aria-modal", "true");
  enforcementAssuranceModal.setAttribute("aria-labelledby", "enforcementAssuranceTitle");
  enforcementAssuranceModal.innerHTML = `<div class="modal-card med enforcement-assurance-card"><div class="modal-header"><h3 id="enforcementAssuranceTitle">Enforcement Assurance</h3><button class="btn sm modal-close-btn" type="button" data-assurance-close aria-label="Close enforcement assurance">×</button></div><div class="modal-body"><p class="enforcement-assurance-intro">A live summary of Bastion’s own resolver and Shield state. These checks do not verify how every client sends DNS traffic.</p><div class="enforcement-assurance-checks" id="enforcementAssuranceChecks"></div><p class="enforcement-assurance-limit">This view cannot confirm that every device uses Bastion or detect encrypted DNS, VPN, or secondary-resolver bypasses that do not pass through Bastion.</p></div></div>`;
  document.body.appendChild(enforcementAssuranceModal);
  const close = () => {
    enforcementAssuranceModal.hidden = true;
    enforcementAssuranceTrigger?.focus();
  };
  enforcementAssuranceModal.addEventListener("click", event => {
    if (event.target === enforcementAssuranceModal || event.target.closest("[data-assurance-close]")) close();
  });
  enforcementAssuranceModal.addEventListener("keydown", event => {
    if (event.key === "Escape") close();
  });
  return enforcementAssuranceModal;
}

function renderEnforcementAssurance(stats = latestDashboardStats) {
  const modal = ensureEnforcementAssuranceModal();
  const host = modal.querySelector("#enforcementAssuranceChecks");
  if (!host || !stats) return;
  const listeners = stats.dns_listeners || {};
  const shield = stats.shield || stats.gravity || {};
  const telemetry = stats.telemetry || {};
  const rules = Number(stats.total_rules || 0);
  const latencyStamp = Number(telemetry.upstream_latency_ts || 0);
  const sampleAge = latencyStamp > 0 ? Math.max(0, Date.now() / 1000 - latencyStamp) : Infinity;
  const latency = Number(telemetry.latency_ms || 0);
  const listenerOk = listeners.udp === true && listeners.tcp === true;
  const syncLabel = shield.updating ? "Sync in progress" : shield.last_error ? "Last sync reported an error" : Number(shield.pending_changes || 0) > 0 ? `${Number(shield.pending_changes)} staged change(s) pending` : shield.last_completed ? `Last completed ${ago(shield.last_completed)}` : "No completed sync recorded";
  const syncState = shield.last_error || Number(shield.pending_changes || 0) > 0 ? "warning" : shield.updating ? "working" : shield.last_completed ? "ok" : "unknown";
  const upstreamState = latency > 0 && sampleAge <= 60 ? "ok" : sampleAge <= 60 && latencyStamp > 0 ? "warning" : "unknown";
  const upstreamLabel = latency > 0 && sampleAge <= 60 ? `Recent response observed · ${latency.toFixed(1)} ms` : "No upstream response observed in the last minute";
  const protectionOn = stats.protection_enabled === true;
  const items = [
    {label: "DNS listeners", state: listenerOk ? "ok" : listeners.state === "starting" ? "working" : "warning", value: listenerOk ? `UDP and TCP active on port ${Number(listeners.port || 53)}${listeners.ipv6 ? " · dual-stack" : " · IPv4-only"}` : "One or more DNS listeners are not confirmed active"},
    {label: "Runtime Shield rules", state: rules > 0 ? "ok" : "warning", value: `${fmt(rules)} rules currently loaded in memory`},
    {label: "Shield feed state", state: syncState, value: syncLabel},
    {label: "Upstream path", state: upstreamState, value: upstreamLabel},
    {label: "Protection", state: protectionOn ? "ok" : "warning", value: protectionOn ? "Shield enforcement is enabled" : "Protection is currently bypassed"}
  ];
  host.innerHTML = items.map(item => `<div class="enforcement-assurance-row"><span class="enforcement-assurance-indicator ${item.state}" aria-hidden="true"></span><span class="enforcement-assurance-copy"><b>${esc(item.label)}</b><small>${esc(item.value)}</small></span><span class="enforcement-assurance-state ${item.state}">${item.state === "ok" ? "Ready" : item.state === "working" ? "Working" : item.state === "warning" ? "Check" : "Unknown"}</span></div>`).join("");
}

on(document, "click", event => {
  const trigger = event.target.closest("[data-open-assurance]");
  if (!trigger || Date.now() < dashboardKpiSuppressClickUntil) return;
  enforcementAssuranceTrigger = trigger;
  renderEnforcementAssurance();
  const modal = ensureEnforcementAssuranceModal();
  modal.hidden = false;
  modal.querySelector("[data-assurance-close]")?.focus();
});

function ensureClientTopClientStat(el) {
  if (!el || el !== byId("lgC")) return;
  let stats = byId("queryActionStats");
  if (!stats) {
    ensureQueryActionStats(byId("lgA"));
    stats = byId("queryActionStats");
  }
  if (!stats) return;
  let card = byId("clientTopClientCard");
  if (!card) {
    card = document.createElement("button");
    card.id = "clientTopClientCard";
    card.type = "button";
    card.className = "query-action-stat query-action-stat-client-top";
    card.dataset.rankingCategory = "busiestClients";
    card.innerHTML = '<span class="query-action-stat-label"><svg viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="13" rx="2"/><path d="M8 21h8m-4-4v4"/></svg>Top Clients</span><b class="query-action-stat-ranking-name" id="clientTopClientName">Waiting for data</b><small class="query-action-stat-ranking-count" id="clientTopClientQty">—</small>';
  }
  const shieldCard = stats.querySelector(".query-action-stat-rules");
  if (card.parentElement !== stats) stats.insertBefore(card, shieldCard || null);
  const entry = topClientRankings.busiestClients?.[0];
  const name = byId("clientTopClientName"), qty = byId("clientTopClientQty");
  card.title = entry ? `${entry.name}: ${fmt(entry.count)} queries. Click to view rankings.` : "Waiting for ranking data";
  const nextNameHtml = entry ? `${topClientIconHtml(entry)}<span class="query-action-stat-ranking-name-text">${esc(entry.name)}</span>` : "Waiting for data";
  const nextQty = entry ? `${fmt(entry.count)} queries` : "—";
  if (name && name.innerHTML !== nextNameHtml) name.innerHTML = nextNameHtml;
  if (qty && qty.textContent !== nextQty) qty.textContent = nextQty;
  fitDashboardKpiText();
  const workspace = byId("dashboardKpiWorkspace"), rail = byId("dashboardKpiRail");
  if (workspace && rail) applyDashboardKpiUserPreferences(workspace, rail, stats);
}

function updateQueryActionStats(totalQueries, blockedQueries, blockRate, shieldRules, latencyMs, telemetry = {}, cacheStats = {}, uptimeSeconds = 0) {
  const latency = Number(latencyMs);
  const cacheRate = Number(cacheStats?.hit_rate);
  const uptime = Number(uptimeSeconds);
  const qps = Number(telemetry?.qps);
  const cpuTemp = telemetry?.cpu_temp_c === null || telemetry?.cpu_temp_c === undefined ? NaN : Number(telemetry.cpu_temp_c);
  const cpuLoad = Number(telemetry?.load_avg);
  const values = {
    total: fmt(totalQueries),
    resolverQps: Number.isFinite(qps) ? qps.toFixed(1) : "—",
    resolverCpuTemp: Number.isFinite(cpuTemp) ? cpuTemp.toFixed(1) + " °C" : "—",
    resolverCpuLoad: Number.isFinite(cpuLoad) ? cpuLoad.toFixed(2) : "—",
    latency: Number.isFinite(latency) && latency > 0 ? `${latency.toFixed(1)} ms` : "—",
    cacheRate: Number.isFinite(cacheRate) ? `${cacheRate.toFixed(1)}%` : "—",
    uptime: formatDashboardUptime(uptime),
    blocked: fmt(blockedQueries),
    chartBlockedRate: `(${Number(blockRate || 0).toFixed(1)}%)`,
    rules: fmt(shieldRules)
  };
  const ids = {
    total: ["queryActionTotal"],
    resolverQps: ["queryActionQps"],
    resolverCpuTemp: ["queryActionCpuTemp"],
    resolverCpuLoad: ["queryActionCpuLoad"],
    latency: ["queryActionLatency"],
    cacheRate: ["queryActionCacheRate"],
    uptime: ["queryActionUptime"],
    blocked: ["queryActionBlocked"],
    chartBlockedRate: ["queryActionBlockedRate"],
    rules: ["queryActionRules"]
  };
  const blocklistLinks = document.querySelectorAll("[data-open-blocklists]");
  const canOpenBlocklists = typeof isAdminUser === "function" && isAdminUser();
  blocklistLinks.forEach(link => {
    link.setAttribute("aria-disabled", String(!canOpenBlocklists));
    link.tabIndex = canOpenBlocklists ? 0 : -1;
    link.title = canOpenBlocklists ? "View Shield Rules" : "Shield rules are not available to this account";
  });
  for (const [key, value] of Object.entries(values)) {
    for (const id of ids[key]) {
      const el = byId(id);
      if (!el) continue;
      if (Object.prototype.hasOwnProperty.call(previousQueryActionStats, key) && previousQueryActionStats[key] !== value) {
        el.classList.remove("query-stat-glow");
        void el.offsetWidth;
        el.classList.add("query-stat-glow");
      }
    }
    previousQueryActionStats[key] = value;
    for (const id of ids[key]) {
      const el = byId(id);
      if (el) el.textContent = value;
    }
  }
  syncDashboardKpiCardWidth();
  fitDashboardKpiText();
}

function formatDashboardUptime(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  const totalSeconds = Math.floor(seconds);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const remainingSeconds = totalSeconds % 60;
  const pad = value => String(value).padStart(2, "0");
  return `${pad(hours)}:${pad(minutes)}:${pad(remainingSeconds)}`;
}

function fitDashboardKpiText() {
  document.querySelectorAll(".dashboard-kpi-rail .query-action-stat-value, .dashboard-kpi-rail .query-action-stat-micro-value, .dashboard-kpi-rail .query-action-stat-ranking-name, .dashboard-kpi-rail .query-action-stat-ranking-count, .dashboard-kpi-rail .query-action-stat-detail").forEach(el => {
    el.style.fontSize = "";
    let size = parseFloat(getComputedStyle(el).fontSize) || 14;
    const minSize = el.classList.contains("query-action-stat-value") ? 13 : 9;
    while (el.scrollWidth > el.clientWidth + 1 && size > minSize) {
      size -= 1;
      el.style.fontSize = `${size}px`;
    }
  });
  const stats = byId("queryActionStats");
  if (stats?.dataset.desktopCardWidthMode === "fit" && !window.matchMedia("(max-width: 900px)").matches) {
    const dataSelectors = ".query-action-stat-value,.query-action-stat-micro-value,.query-action-stat-rate,.query-action-stat-ranking-name,.query-action-stat-ranking-count,.query-action-stat-detail";
    const clippedData = [...stats.children].filter(card => !card.hidden).some(card =>
      [...card.querySelectorAll(dataSelectors)].some(el => el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 1)
    );
    if (clippedData) {
      stats.dataset.desktopCardWidthMode = "scroll";
      const workspace = byId("dashboardKpiWorkspace");
      if (workspace) syncDashboardKpiCardWidth(workspace, stats);
    }
  }
}

let dashboardKpiFitFrame = 0;
window.addEventListener("resize", () => {
  if (dashboardKpiFitFrame) cancelAnimationFrame(dashboardKpiFitFrame);
  dashboardKpiFitFrame = requestAnimationFrame(() => {
    dashboardKpiFitFrame = 0;
    fitDashboardKpiText();
  });
}, { passive: true });

on(document, "click", event => {
  const link = event.target.closest("[data-open-blocklists]");
  if (!link || Date.now() < dashboardKpiSuppressClickUntil || link.getAttribute("aria-disabled") === "true" || typeof isAdminUser !== "function" || !isAdminUser()) return;
  if (typeof show === "function") show("lists");
});
on(document, "keydown", event => {
  const link = event.target.closest("[data-open-blocklists]");
  if (!link || link.getAttribute("aria-disabled") === "true" || typeof isAdminUser !== "function" || !isAdminUser() || !["Enter", " "].includes(event.key)) return;
  event.preventDefault();
  if (typeof show === "function") show("lists");
});

function legend(ch, el) {
  if (!el) return;
  const actionLegend = el === byId("lgA");
  const sourceSeries = ch === chC && history24Modes.clients ? history24ClientSeries : ch.series;
  if (!sourceSeries.length) {
    const emptySig = history24Modes.clients ? "__empty24h__" : "__empty__";
    if (el._lastSig !== emptySig) {
      el._lastSig = emptySig;
      el.innerHTML = `<span style="color:var(--mut)">${history24Modes.clients ? "No client queries today" : "Waiting for active clients…"}</span>`;
    }
    if (actionLegend) ensureQueryActionStats(el);
    else ensureClientTopClientStat(el);
    return;
  }

  const seenLabels = new Set();
  const sigParts = [];
  const descriptors = [];

  const seriesToShow = ch === chA ? visibleActionSeries() : sourceSeries;
  for (const s of seriesToShow) {
    const isClientSeries = (ch === chC) && !s.v && s.k !== "other";
    const cMeta = isClientSeries ? canonicalClientsMap[s.k] : null;
    const label = s.v ? s.lab : (s.k === "other" ? (s.lab || "Others") : ((cMeta && cMeta.display_name) || s.lab || s.k));
    const normLbl = String(label || "").trim().toLowerCase();
    if (seenLabels.has(normLbl)) continue;
    seenLabels.add(normLbl);

    const colorStr = colr(s);
    const targetIdent = isClientSeries ? resolveClientActivityTarget(s) : "";
    const devMeta = isClientSeries
      ? ((cMeta && (cMeta.selected_device_type || cMeta.device_type))
          ? getDeviceTypeIcon(cMeta.selected_device_type || cMeta.device_type, cMeta.device_type_label || cMeta.device_label || "")
          : clientDeviceTypeMeta(targetIdent))
      : null;
    const blockedServices = isClientSeries ? getActiveBlockedServiceIds(targetIdent, cMeta) : [];

    sigParts.push(`${s.k}|${label}|${colorStr}|${targetIdent}|${devMeta ? devMeta.type : ""}|${blockedServices.join(",")}`);
    descriptors.push({s, isClientSeries, label, colorStr, targetIdent, devMeta, blockedServices});
  }

  const nextSig = sigParts.join(";;");
  if (el._lastSig === nextSig) {
    if (actionLegend) ensureQueryActionStats(el);
    else ensureClientTopClientStat(el);
    return;
  }
  el._lastSig = nextSig;

  el.innerHTML = descriptors.map(({s, isClientSeries, label, colorStr, targetIdent, devMeta, blockedServices}) => {
    const baseTip = canonicalSeriesTooltip(s);
    if (isClientSeries) {
      const inspectorAvailable = !(typeof isRegularUser === "function" && isRegularUser());
      const tipStr = inspectorAvailable
        ? (baseTip ? `${baseTip} • Click to inspect client` : `Click to inspect ${label}`)
        : (baseTip || label);
      const markerHtml = devMeta
        ? `<span class="lg-device-icon" style="color:${colorStr}" title="${esc(devMeta.label)}">${devMeta.svg}</span>`
        : `<b style="background:${colorStr}"></b>`;
      const inspectAttrs = inspectorAvailable
        ? `role="button" tabindex="0" data-inspect-client="${esc(targetIdent)}" data-canon-key="${esc(s.k)}"`
        : "";
      return `<span class="lg-client-pill" ${inspectAttrs} title="${esc(tipStr)}">${markerHtml}<span class="mono lg-client-lbl">${esc(label)}</span>${renderBlockedServiceIcons(blockedServices)}</span>`;
    }
    if (!s.v && s.k === "other") {
      return `<span class="lg-client-pill lg-others" role="button" tabindex="0" aria-haspopup="dialog" aria-expanded="false" data-others-trigger title="${esc(OTHERS_HINT)}"><b style="background:${colorStr}"></b><span class="mono lg-client-lbl">${esc(label)}</span></span>`;
    }
    const tip = baseTip ? ` title="${esc(baseTip)}"` : "";
    return `<span${tip}><b style="background:${colorStr}"></b><span class="${s.v ? "" : "mono"}">${esc(label)}</span></span>`;
  }).join("");
  if (actionLegend) ensureQueryActionStats(el);
  else ensureClientTopClientStat(el);
}

/* ---- "Others" popup: hover or focus on desktop, tap on touch ---- */
const OTHERS_HINT = "Others combines the active clients that are not among the 7 busiest. Hover, tap or press Enter to see who they are.";
let othersPop = null, othersAnchor = null, othersPinned = false, othersHideTimer = 0, othersHtml = "";

function othersPopupHtml() {
  const n = clientOtherKeys.length;
  const items = clientOtherKeys.map(k => {
    const m = canonicalClientsMap[k] || null;
    const target = resolveClientActivityTarget(k);
    const label = (m && m.display_name) || k;
    const dev = (m && (m.selected_device_type || m.device_type))
      ? getDeviceTypeIcon(m.selected_device_type || m.device_type, m.device_type_label || m.device_label || "")
      : clientDeviceTypeMeta(target);
    const icon = dev ? `<span class="lg-device-icon others-pop-icon" title="${esc(dev.label)}">${dev.svg}</span>` : `<b class="others-pop-dot"></b>`;
    return `<li>${icon}<span class="mono others-pop-name" title="${esc(label)}">${esc(label)}</span>${renderBlockedServiceIcons(getActiveBlockedServiceIds(target, m))}</li>`;
  }).join("");
  return `<div class="others-pop-head">${n} more active client${n === 1 ? "" : "s"}, combined as Others. Icons show blocked services.</div><ul class="others-pop-list" tabindex="0">${items}</ul>`;
}

function positionOthersPopup() {
  if (!othersPop || othersPop.hidden || !othersAnchor || !othersAnchor.isConnected) return;
  const card = othersPop.parentNode;
  const cr = card.getBoundingClientRect(), ar = othersAnchor.getBoundingClientRect();
  othersPop.style.maxHeight = `${Math.max(110, Math.min(260, cr.height - 12))}px`;
  const w = othersPop.offsetWidth, h = othersPop.offsetHeight;
  const left = Math.max(6, Math.min(ar.left - cr.left, cr.width - w - 6));
  let top = ar.bottom - cr.top + 4;
  if (top + h > cr.height - 6) top = ar.top - cr.top - h - 4;
  top = Math.max(6, Math.min(top, cr.height - h - 6));
  othersPop.style.left = `${left}px`;
  othersPop.style.top = `${top}px`;
}

function showOthersPopup(anchor, pinned) {
  const card = anchor.closest(".card");
  if (!card || !clientOtherKeys.length) return;
  clearTimeout(othersHideTimer);
  if (!othersPop) {
    othersPop = document.createElement("div");
    othersPop.className = "others-pop";
    othersPop.setAttribute("role", "dialog");
    othersPop.setAttribute("aria-label", "Clients combined as Others");
    othersPop.hidden = true;
    othersPop.addEventListener("mouseenter", () => clearTimeout(othersHideTimer));
    othersPop.addEventListener("mouseleave", () => scheduleOthersHide());
  }
  if (othersPop.parentNode !== card) card.appendChild(othersPop);
  if (othersAnchor && othersAnchor !== anchor) othersAnchor.setAttribute("aria-expanded", "false");
  othersAnchor = anchor;
  if (pinned !== undefined) othersPinned = pinned;
  othersHtml = othersPopupHtml();
  othersPop.innerHTML = othersHtml;
  othersPop.hidden = false;
  anchor.setAttribute("aria-expanded", "true");
  positionOthersPopup();
}

function hideOthersPopup() {
  clearTimeout(othersHideTimer);
  othersPinned = false;
  if (othersPop) othersPop.hidden = true;
  if (othersAnchor) othersAnchor.setAttribute("aria-expanded", "false");
}

function scheduleOthersHide() {
  clearTimeout(othersHideTimer);
  if (othersPinned) return;
  othersHideTimer = setTimeout(hideOthersPopup, 220);
}

function refreshOthersPopup() {
  if (!othersPop || othersPop.hidden) return;
  if (!clientOtherKeys.length) { hideOthersPopup(); return; }
  if (!othersAnchor || !othersAnchor.isConnected) {
    const next = othersPop.parentNode && othersPop.parentNode.querySelector("[data-others-trigger]");
    if (!next) { hideOthersPopup(); return; }
    othersAnchor = next;
    next.setAttribute("aria-expanded", "true");
  }
  const html = othersPopupHtml();
  if (html !== othersHtml) {
    const list = othersPop.querySelector(".others-pop-list");
    const scroll = list ? list.scrollTop : 0;
    othersHtml = html;
    othersPop.innerHTML = html;
    const fresh = othersPop.querySelector(".others-pop-list");
    if (fresh) fresh.scrollTop = scroll;
  }
  positionOthersPopup();
}

document.addEventListener("mouseover", e => {
  const t = e.target instanceof Element ? e.target.closest("[data-others-trigger]") : null;
  if (!t || !window.matchMedia("(hover:hover)").matches) return;
  if (!othersPinned) showOthersPopup(t);
});
document.addEventListener("mouseout", e => {
  const t = e.target instanceof Element ? e.target.closest("[data-others-trigger]") : null;
  if (t && window.matchMedia("(hover:hover)").matches) scheduleOthersHide();
});
document.addEventListener("focusin", e => {
  const t = e.target instanceof Element ? e.target.closest("[data-others-trigger]") : null;
  if (t && !othersPinned) showOthersPopup(t);
});
document.addEventListener("click", e => {
  const el = e.target instanceof Element ? e.target : null;
  const t = el && el.closest("[data-others-trigger]");
  if (t) {
    e.preventDefault();
    if (othersPop && !othersPop.hidden && othersPinned && othersAnchor === t) hideOthersPopup();
    else showOthersPopup(t, true);
    return;
  }
  if (othersPop && !othersPop.hidden && !(el && othersPop.contains(el))) hideOthersPopup();
});
document.addEventListener("keydown", e => {
  const el = e.target instanceof Element ? e.target : null;
  if (e.key === "Escape" && othersPop && !othersPop.hidden) {
    const back = othersAnchor;
    hideOthersPopup();
    if (back && back.isConnected) back.focus();
    return;
  }
  const t = el && el.closest("[data-others-trigger]");
  if (t && (e.key === "Enter" || e.key === " ")) {
    e.preventDefault();
    if (othersPop && !othersPop.hidden && othersPinned && othersAnchor === t) hideOthersPopup();
    else showOthersPopup(t, true);
  }
});
window.addEventListener("resize", () => positionOthersPopup());

function handleLegendClientClick(e) {
  const pillEl = e.target.closest(".lg-client-pill[data-inspect-client], [data-inspect-client]");
  if (!pillEl) return;
  e.preventDefault();
  e.stopPropagation();
  const ckey = pillEl.dataset.canonKey || "";
  const ident = (ckey && resolveClientActivityTarget(ckey)) || pillEl.dataset.inspectClient || "";
  if (ident && ident !== "other" && typeof openClientInspector === "function") {
    openClientInspector(ident);
  }
}

on(byId("lgC"), "click", handleLegendClientClick);

on(byId("lgC"), "keydown", e => {
  if (e.key !== "Enter" && e.key !== " ") return;
  handleLegendClientClick(e);
});

/* ---- Interactive Canvas Hit-Testing for Client Activity Graph (`#chartC`) ---- */
function findHitClientSeriesOnCanvas(e) {
  const canvas = chC.c;
  if (!canvas || !Array.isArray(chC.hitTargets) || !chC.hitTargets.length) return null;
  const rect = canvas.getBoundingClientRect();
  const cx = e.clientX - rect.left;
  const cy = e.clientY - rect.top;

  let best = null;
  let bestDist = Infinity;
  for (const ht of chC.hitTargets) {
    if (!ht.k || ht.k === "other") continue;
    const dx = cx - ht.x;
    const dy = cy - ht.y;
    const dist = Math.hypot(dx, dy);
    if (dist <= 22 && dist < bestDist) {
      bestDist = dist;
      best = ht;
    }
  }
  return best;
}

on(byId("chartC"), "mousemove", e => {
  if (typeof isRegularUser === "function" && isRegularUser()) {
    if (chC.c) chC.c.style.cursor = "default";
    return;
  }
  const hit = findHitClientSeriesOnCanvas(e);
  if (chC.c) {
    chC.c.style.cursor = hit ? "pointer" : "default";
  }
});

on(byId("chartC"), "click", e => {
  if (typeof isRegularUser === "function" && isRegularUser()) return;
  const hit = findHitClientSeriesOnCanvas(e);
  if (!hit) return;
  const ident = resolveClientActivityTarget(hit.k);
  if (ident && ident !== "other" && typeof openClientInspector === "function") {
    openClientInspector(ident);
  }
});

(function loop() {
  if (view === "overview") draw();
  requestAnimationFrame(loop);
})();
addEventListener("resize", draw);

/* ---- Unified Active Overrides Helpers & Renderers (Temp Bypass + Block All Access) ---- */
function getNowServerSec() {
  return (Date.now() / 1000) + bypassServerTimeOffset;
}

function isOverrideStillValid(b, nowSec = getNowServerSec()) {
  if (!b) return false;
  if (b.is_indefinite || b.expires_at === null || b.expires_at === undefined) return true;
  return (Number(b.expires_at) - nowSec) > 0;
}

function getValidActiveBypasses() {
  const nowSec = getNowServerSec();
  const source = Array.isArray(activeOverrides) ? activeOverrides : (activeBypassesList || []);
  return source.filter(b => isOverrideStillValid(b, nowSec));
}

function setSharedActiveOverrides(nextList) {
  const arr = Array.isArray(nextList) ? nextList : [];
  activeOverrides = arr;
  activeBypassesList = arr;
  return arr;
}

function findActiveOverrideForGroupId(gid, overrideType = null) {
  const numGid = Number(gid);
  const valid = getValidActiveBypasses();
  for (const b of valid) {
    if (b.schedule_active === false) continue;
    const bType = b.override_type || "bypass";
    if (overrideType && bType !== overrideType) continue;
    if (b.group_id != null && (Number(b.group_id) === numGid || Number(b.group_id) === 1)) {
      return b;
    }
  }
  return null;
}

function findActiveOverrideForClientObj(c, overrideType = null) {
  if (!c) return null;
  const valid = getValidActiveBypasses();
  if (!valid.length) return null;

  const lastIp = normalizeIpJs(c.last_ip || "");
  const cinfo = lastIp ? getCanonicalClientInfo(lastIp) : {key: "", ips: []};
  const ckey = String(c.canonical_key || cinfo.key || (c.display_name || "").trim().toLowerCase());
  const allClientIps = new Set(
    [lastIp, ...(Array.isArray(c.ips) ? c.ips : []), ...(cinfo.ips || [])]
      .map(normalizeIpJs)
      .filter(Boolean)
  );

  let groupIds = Array.isArray(c.group_ids) && c.group_ids.length ? c.group_ids.map(Number) : null;
  if (!groupIds && lastIp && clientMap[lastIp] && Array.isArray(clientMap[lastIp].group_ids)) {
    groupIds = clientMap[lastIp].group_ids.map(Number);
  }
  const clientGroupSet = new Set(groupIds && groupIds.length ? groupIds : [1]);

  for (const b of valid) {
    if (b.schedule_active === false) continue;
    const bType = b.override_type || "bypass";
    if (overrideType && bType !== overrideType) continue;
    if (b.group_id == null) {
      if (ckey && b.canonical_key && String(b.canonical_key).toLowerCase() === ckey) {
        return {override: b, via: "direct", type: bType};
      }
      const bIps = [normalizeIpJs(b.client_ip), ...(Array.isArray(b.client_ips) ? b.client_ips.map(normalizeIpJs) : [])].filter(Boolean);
      if (bIps.some(ip => allClientIps.has(ip))) {
        return {override: b, via: "direct", type: bType};
      }
    }
  }

  for (const b of valid) {
    if (b.schedule_active === false) continue;
    const bType = b.override_type || "bypass";
    if (overrideType && bType !== overrideType) continue;
    if (b.group_id != null) {
      const bgid = Number(b.group_id);
      if (bgid === 1 || clientGroupSet.has(bgid)) {
        const gObj = groupsList.find(g => Number(g.id) === bgid);
        const gName = b.group_name || (gObj ? gObj.name : (bgid === 1 ? "All" : `Group #${bgid}`));
        return {override: b, via: "group", groupName: gName, type: bType};
      }
    }
  }

  return null;
}

function syncBypassTargetDropdown() {
  const sel = byId("bpTargetSel");
  if (!sel || document.activeElement === sel) return;
  const curVal = sel.value;

  const grpOpts = groupsList.map(g => {
    const tag = g.is_builtin ? "All Devices" : `Group (${g.member_count || 0} devices)`;
    return `<option value="group:${g.id}">Group: ${esc(g.name)} — ${esc(tag)}</option>`;
  });

  const seenCanon = new Set();
  const clientOpts = [];
  const canonEntries = Object.values(canonicalClientsMap || {});
  if (canonEntries.length) {
    canonEntries.sort((a, b) => (b.last_seen || 0) - (a.last_seen || 0));
    for (const c of canonEntries) {
      const primaryIp = (Array.isArray(c.ips) && c.ips[0]) || "";
      if (!primaryIp || seenCanon.has(c.key)) continue;
      seenCanon.add(c.key);
      const disp = c.display_name || primaryIp;
      const label = disp !== primaryIp ? `${disp} (${primaryIp})` : primaryIp;
      clientOpts.push(`<option value="client:${esc(primaryIp)}">Device: ${esc(label)}</option>`);
    }
  } else {
    for (const ip of [...knownClients].sort()) {
      const disp = clientDisplayName(ip);
      const label = (disp && disp !== ip) ? `${disp} (${ip})` : ip;
      clientOpts.push(`<option value="client:${esc(ip)}">Device: ${esc(label)}</option>`);
    }
  }

  const nextHtml = [
    `<option value="">Select Client or Group…</option>`,
    `<optgroup label="Client Groups">${grpOpts.join("")}</optgroup>`,
    clientOpts.length ? `<optgroup label="Individual Devices">${clientOpts.join("")}</optgroup>` : ""
  ].join("");

  if (sel.innerHTML !== nextHtml) {
    sel.innerHTML = nextHtml;
  }
  if (curVal) sel.value = curVal;
}

function buildOverrideBadgesHtml(uniqueValid, nowServerSec) {
  return uniqueValid.map(b => {
    const isBlockAll = (b.override_type || "bypass") === "block_all";
    const badgeCls = isBlockAll
      ? "override-badge bypass-badge block-all block-all-badge"
      : "override-badge bypass-badge bypass";
    const typeTag = isBlockAll ? "BLOCK ALL ACCESS" : "TEMP BYPASS";
    const isScheduled = b.duration_mode === "scheduled";
    const isIndef = Boolean(b.is_indefinite || (b.expires_at === null || b.expires_at === undefined) && !isScheduled);
    const remSec = isIndef ? 0 : Math.max(0, Math.ceil(Number(b.expires_at) - nowServerSec));
    const timerTxt = isScheduled
      ? `${b.schedule_active === false ? "Scheduled (Inactive)" : "Scheduled • Active"} ${formatPolicySchedule(b)}`
      : isIndef ? "Always Active" : `⏱ ${fmtOverrideTimer(remSec)} left`;
    const reasonHtml = b.reason ? `<span class="b-reason">• ${esc(b.reason)}</span>` : "";

    return `<div class="${badgeCls}">
      <span class="b-tag">${typeTag}</span>
      <span>${esc(b.target_label || b.client_ip || "Target")}</span>
      ${reasonHtml}
      <span class="b-timer">${esc(timerTxt)}</span>
      <button type="button" class="b-rev" data-revoke-override="${b.id}" data-revoke-bypass="${b.id}" title="Revoke override immediately">×</button>
    </div>`;
  }).join("");
}

// Devices held for approval share the dashboard's override card. Admins only.
let heldDevices = [];

function setHeldDevices(list) {
  heldDevices = Array.isArray(list) ? list : [];
  renderActiveOverrides();
}

function buildHeldBadgesHtml(list) {
  return list.map(d => {
    const ip = (d.ips || [])[0] || "";
    const label = ip && d.name !== ip ? `${d.name} (${ip})` : (d.name || d.key);
    return `<div class="override-badge bypass-badge block-all block-all-badge">
      <span class="b-tag">NEW DEVICE</span>
      <span>${esc(label)}</span>
      <span class="b-reason">• ${esc(d.identified ? d.key : "Not identified")}</span>
      <span class="b-timer">Waiting for approval</span>
      <button type="button" class="b-rev-btn" data-approve-device="${esc(d.key)}">Approve</button>
    </div>`;
  }).join("");
}

function formatPolicySchedule(rule) {
  if (!rule || rule.schedule_start_min == null || rule.schedule_end_min == null) return "";
  const names = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const days = String(rule.schedule_days || "").split(",").map(Number).filter(n => Number.isInteger(n) && n >= 0 && n <= 6).map(n => names[n]);
  const time = n => `${String(Math.floor(Number(n) / 60)).padStart(2, "0")}:${String(Number(n) % 60).padStart(2, "0")}`;
  const dayText = days.length === 7 ? "Daily" : days.join(" ");
  return `${dayText} ${time(rule.schedule_start_min)}–${time(rule.schedule_end_min)}`;
}

function renderActiveOverrides(overridesList = null) {
  if (Array.isArray(overridesList)) {
    setSharedActiveOverrides(overridesList);
  }
  const nowServerSec = getNowServerSec();
  const valid = getValidActiveBypasses();

  const seenKeys = new Set();
  const uniqueValid = [];
  for (const b of valid) {
    const otype = b.override_type || "bypass";
    const uKey = b.group_id != null ? `${otype}:g:${b.group_id}` : `${otype}:c:${b.canonical_key || b.client_ip || b.id}`;
    if (seenKeys.has(uKey)) continue;
    seenKeys.add(uKey);
    uniqueValid.push(b);
  }

  const dashWrap = byId("activeOverridesSection") || byId("activeOverridesWrap");
  const dashList = byId("bpActiveList");
  const dashCount = byId("bpActiveCount");

  const held = isAdminUser() ? heldDevices : [];

  if (dashWrap && dashList) {
    if (uniqueValid.length === 0 && held.length === 0) {
      dashWrap.classList.add("hidden");
      dashWrap.hidden = true;
      dashWrap.style.display = "none";
      dashList.innerHTML = "";
      delete dashList.dataset.rendered;
      if (dashCount) dashCount.textContent = "0 active overrides";
    } else {
      dashWrap.classList.remove("hidden");
      dashWrap.hidden = false;
      dashWrap.style.display = "block";
      if (dashCount) {
        const hasBlockAll = uniqueValid.some(x => (x.override_type || "bypass") === "block_all");
        const parts = [];
        if (held.length) parts.push(`${held.length} device${held.length === 1 ? "" : "s"} waiting`);
        if (uniqueValid.length) parts.push(`${uniqueValid.length} active override${uniqueValid.length === 1 ? "" : "s"}`);
        dashCount.textContent = parts.join(" · ");
        dashCount.style.color = hasBlockAll || held.length ? "var(--blk)" : "var(--guard)";
      }
      // Rewrite only on change, so an Approve button is not replaced mid-click.
      const badges = buildHeldBadgesHtml(held) + buildOverrideBadgesHtml(uniqueValid, nowServerSec);
      if (dashList.dataset.rendered !== badges) {
        dashList.dataset.rendered = badges;
        dashList.innerHTML = badges;
      }
    }
  }
  syncDashboardPrioritySectionsPlacement();

  const polList = byId("polActiveOverridesList") || byId("polOverridesList");
  const polCount = byId("polOverridesCount");
  if (polCount) {
    polCount.textContent = uniqueValid.length
      ? `${uniqueValid.length} active override${uniqueValid.length === 1 ? "" : "s"}`
      : "No active overrides";
    polCount.style.color = uniqueValid.length ? "var(--guard)" : "var(--mut)";
  }
  if (polList) {
    if (uniqueValid.length === 0) {
      polList.classList.add("hidden");
      polList.hidden = true;
      polList.style.display = "none";
      polList.innerHTML = "";
    } else {
      polList.classList.remove("hidden");
      polList.hidden = false;
      polList.style.display = "flex";
      polList.innerHTML = buildOverrideBadgesHtml(uniqueValid, nowServerSec);
    }
  }

  const ciModal = byId("clientInspectModal");
  if (ciModal && !ciModal.hidden) {
    renderInspectorBypassState();
  }
}

const renderBypassSection = renderActiveOverrides;

function renderInspectorBypassState() {
  if (!activeInspectedClient) return;
  const statusEl = byId("ciOverrideStatus");
  const actionSeg = byId("ciActionSeg");
  const durSeg = byId("ciDurSeg");
  const customWrap = byId("ciCustomWrap");
  const applyBtn = byId("ciApplyOverrideBtn");
  if (typeof syncTimeScheduleControl === "function") syncTimeScheduleControl(byId("ciOverrideControls")?.querySelector("[data-time-control]"));

  const nowSec = getNowServerSec();
  const activeHit = findActiveOverrideForClientObj(activeInspectedClient, null);

  if (statusEl) {
    if (activeHit && activeHit.override) {
      const b = activeHit.override;
      const isBlockAll = activeHit.type === "block_all";
      const isIndef = Boolean(b.is_indefinite || b.expires_at == null);
      const remSec = isIndef ? 0 : Math.max(0, Math.ceil(Number(b.expires_at) - nowSec));
      const timerTxt = isIndef ? "Indefinite" : fmtOverrideTimer(remSec);
      const detailTxt = activeHit.via === "group"
        ? `via ${activeHit.groupName} (${timerTxt})`
        : timerTxt;
      const statusLabel = isBlockAll
        ? `Blocked All Access — ${detailTxt}`
        : `Temp Bypass Active — ${detailTxt}`;
      const badgeCls = isBlockAll
        ? "override-badge bypass-badge block-all block-all-badge"
        : "override-badge bypass-badge bypass";
      const tagTxt = isBlockAll ? "BLOCKED" : "BYPASS";

      statusEl.classList.remove("hidden");
      statusEl.hidden = false;
      statusEl.style.display = "inline-flex";
      statusEl.innerHTML = `<div class="${badgeCls}">
        <span class="b-tag">${tagTxt}</span>
        <span>${esc(statusLabel)}</span>
        <button type="button" class="b-rev-btn" data-ci-revoke-override="${b.id}" title="Revoke override immediately">Revoke ×</button>
      </div>`;
    } else {
      statusEl.classList.add("hidden");
      statusEl.hidden = true;
      statusEl.style.display = "none";
      statusEl.innerHTML = "";
    }
  }

  const isBlockMode = ciSelectedOverrideAction === "block_all";
  if (actionSeg) {
    actionSeg.querySelectorAll("[data-ci-action]").forEach(btn => {
      const act = btn.dataset.ciAction;
      btn.classList.toggle("active", act === ciSelectedOverrideAction);
      btn.disabled = Boolean(activeHit && activeHit.via === "group");
    });
  }

  if (durSeg) {
    durSeg.querySelectorAll("[data-ci-dur]").forEach(btn => {
      const d = btn.dataset.ciDur;
      btn.classList.toggle("active", d === ciSelectedOverrideDur);
      btn.disabled = Boolean(activeHit && activeHit.via === "group");
    });
  }

  if (customWrap) {
    const showCustom = ciSelectedOverrideDur === "custom" && !(activeHit && activeHit.via === "group");
    customWrap.classList.toggle("hidden", !showCustom);
    customWrap.hidden = !showCustom;
  }

  if (applyBtn) {
    applyBtn.classList.toggle("bypass-mode", !isBlockMode);
    applyBtn.classList.toggle("block-mode", isBlockMode);

    if (activeHit && activeHit.via === "group") {
      applyBtn.disabled = true;
      applyBtn.textContent = `Override Active via "${activeHit.groupName}"`;
    } else if (activeHit && activeHit.type === ciSelectedOverrideAction) {
      applyBtn.disabled = true;
      applyBtn.textContent = isBlockMode ? "Block All Access Active" : "Temp Bypass Active";
    } else {
      applyBtn.disabled = false;
      applyBtn.textContent = isBlockMode ? "Block All Access" : "Activate Temp Bypass";
    }
  }
}

setInterval(() => {
  if (activeOverrides && activeOverrides.length) {
    renderActiveOverrides();
  }
}, 1000);

async function revokeBypassById(bid) {
  const numId = Number(bid);
  const prevList = [...activeOverrides];
  setSharedActiveOverrides(activeOverrides.filter(b => Number(b.id) !== numId));
  renderActiveOverrides();

  try {
    const res = await api(`/api/bypass/${encodeURIComponent(numId)}`, null, "DELETE");
    if (res.server_time) {
      bypassServerTimeOffset = Number(res.server_time) - (Date.now() / 1000);
    }
    if (Array.isArray(res.groups) && res.groups.length) {
      groupsList = res.groups;
      if (isPolicyViewActive() && typeof renderPolicyGroupBar === "function") {
        renderPolicyGroupBar();
        renderServiceTogglesSection();
      }
      if (typeof renderGroupsBar === "function") renderGroupsBar();
    }
    const nextList = res.active_overrides || res.active_bypasses;
    if (Array.isArray(nextList)) {
      renderActiveOverrides(nextList);
    }
    toast("Override revoked — normal Shield policy resumed");
  } catch (err) {
    renderActiveOverrides(prevList);
    toast("Failed to revoke override");
  }
}

async function createPolicyOverrideRequest({client_ip = null, group_id = null, duration = "15m", reason = "", override_type = "bypass", closeInspector = false, duration_mode = "timer", schedule_start_min, schedule_end_min, schedule_days, timezone = ""}) {
  const isBlockAll = override_type === "block_all";
  const typeLabel = isBlockAll ? "Block All Access" : "Temp Bypass";
  const durLabel = duration_mode === "scheduled" ? "Scheduled" : duration_mode === "permanent" ? "Always Active" : String(duration);

  const payload = {
    override_type,
    duration: (duration === "indefinite") ? "indefinite" : duration,
    duration_mode,
    schedule_start_min,
    schedule_end_min,
    schedule_days,
    timezone,
    reason: (reason || "").trim() || `${typeLabel} (${durLabel})`
  };
  if (group_id !== null && group_id !== undefined && String(group_id) !== "") {
    payload.group_id = Number(group_id);
  } else if (client_ip) {
    payload.client_ip = normalizeIpJs(client_ip);
  } else {
    return toast("Select a Client or Group first");
  }

  try {
    const res = await api("/api/bypass/create", payload);
    if (res.server_time) {
      bypassServerTimeOffset = Number(res.server_time) - (Date.now() / 1000);
    }
    if (Array.isArray(res.groups) && res.groups.length) {
      groupsList = res.groups;
      if (isPolicyViewActive() && typeof renderPolicyGroupBar === "function") {
        renderPolicyGroupBar();
        renderServiceTogglesSection();
      }
      if (typeof renderGroupsBar === "function") renderGroupsBar();
    }
    const returnedList = res.active_overrides || res.active_bypasses;
    if (Array.isArray(returnedList)) {
      renderActiveOverrides(returnedList);
    } else if (res.override) {
      renderActiveOverrides([...activeOverrides, res.override]);
    } else {
      renderActiveOverrides();
    }

    if (closeInspector && byId("clientInspectModal")) {
      byId("clientInspectModal").hidden = true;
      if (byId("grpPop")) byId("grpPop").hidden = true;
      if (byId("qwPop")) byId("qwPop").hidden = true;
    }

    toast(`${typeLabel} active (${durLabel})`);
    return true;
  } catch (err) {
    toast(err.message || `Failed to activate ${typeLabel}`);
    return false;
  }
}

on(byId("bpActiveList"), "click", e => {
  const revBtn = e.target.closest("[data-revoke-override],[data-revoke-bypass]");
  if (!revBtn) return;
  revBtn.disabled = true;
  revokeBypassById(revBtn.dataset.revokeOverride || revBtn.dataset.revokeBypass);
});

/* ---- Phase 5 & Phase 7: Main Dashboard Live Intelligence Alerts Banner ---- */
function renderAnomalyAlerts(anomaliesList = null) {
  if (Array.isArray(anomaliesList)) {
    activeAnomalies = anomaliesList;
  }
  const wrap = byId("anomalyAlertsSection");
  const listEl = byId("anomalyAlertsList");
  const countEl = byId("anomalyActiveCount");
  if (!wrap || !listEl) return;

  const visible = (activeAnomalies || []).filter(a => a && a.id && !dismissedAnomalyIds.has(a.id));
  if (visible.length === 0) {
    wrap.classList.add("hidden");
    wrap.hidden = true;
    wrap.style.display = "none";
    listEl.innerHTML = "";
    if (countEl) countEl.textContent = "0 active alerts";
    syncDashboardPrioritySectionsPlacement();
    return;
  }

  wrap.classList.remove("hidden");
  wrap.hidden = false;
  wrap.style.display = "block";
  if (countEl) {
    countEl.textContent = `${visible.length} active alert${visible.length === 1 ? "" : "s"}`;
  }

  const nextHtml = visible.map(a => {
    const isDanger = a.severity === "danger" || a.type === "blocked_beaconing" || a.type === "tunneling_alert";
    const cardCls = isDanger ? "anomaly-card danger" : "anomaly-card";
    const typeTag = a.type === "tunneling_alert"
      ? "DNS TUNNELING"
      : a.type === "blocked_beaconing"
        ? "BEACONING LOOP"
        : a.type === "upstream_surge"
          ? "UPSTREAM SURGE"
          : a.type === "geofence_block"
            ? "GEOFENCE BLOCK"
            : "QUERY SPIKE";

    const clientHtml = a.client_name
      ? `<span class="client-link mono" style="font-weight:700;color:var(--tx)" data-inspect-client="${esc(a.client_ip || a.client_key)}" title="Click to inspect ${esc(a.client_name)}">${esc(a.client_name)}</span>`
      : `<b>${esc(a.title || "System Alert")}</b>`;

    const domainHtml = a.domain
      ? `<span class="mono" style="color:var(--blk);font-weight:600">${esc(a.domain)}</span>`
      : "";

    const metricHtml = a.metric
      ? `<span class="a-metric">${esc(a.metric)}</span>`
      : "";

    return `<div class="${cardCls}">
      <div class="a-main">
        <span class="a-tag">${typeTag}</span>
        ${clientHtml}
        ${domainHtml}
        ${metricHtml}
        <span class="a-detail">${esc(a.detail || "")}</span>
      </div>
      <button type="button" class="a-dismiss" data-dismiss-anomaly="${esc(a.id)}" title="Dismiss alert">×</button>
    </div>`;
  }).join("");

  if (listEl.innerHTML !== nextHtml) {
    listEl.innerHTML = nextHtml;
  }
  syncDashboardPrioritySectionsPlacement();
}

async function dismissAnomalyById(aid) {
  if (!aid) return;
  dismissedAnomalyIds.add(aid);
  activeAnomalies = (activeAnomalies || []).filter(a => a.id !== aid);
  renderAnomalyAlerts();
  try {
    const res = await api("/api/anomalies/dismiss", {id: aid});
    if (Array.isArray(res.anomalies)) {
      renderAnomalyAlerts(res.anomalies);
    }
  } catch (_) {}
}

on(byId("anomalyAlertsList"), "click", e => {
  const inspectEl = e.target.closest("[data-inspect-client]");
  if (inspectEl) {
    openClientInspector(inspectEl.dataset.inspectClient);
    return;
  }
  const disBtn = e.target.closest("[data-dismiss-anomaly]");
  if (disBtn) {
    disBtn.disabled = true;
    dismissAnomalyById(disBtn.dataset.dismissAnomaly);
  }
});

/* ---- Phase 4: Group-Scoped Quick-Whitelist Popover (#qwPop) ---- */
const qwPop = byId("qwPop");
let activeQwDomain = "";
let activeQwClientIp = "";

function openQuickWhitelistPopover(anchorBtn, domain, clientIp = "") {
  if (!qwPop || !domain) return;
  if (!qwPop.hidden && activeQwDomain === domain && activeQwClientIp === normalizeIpJs(clientIp)) {
    closeQuickWhitelistPopover();
    return;
  }
  if (byId("grpPop")) byId("grpPop").hidden = true;
  if (byId("ruleGrpPop")) byId("ruleGrpPop").hidden = true;

  activeQwDomain = domain;
  activeQwClientIp = normalizeIpJs(clientIp);

  const clientInfo = activeQwClientIp ? clientMap[activeQwClientIp] : null;
  const clientCustomGroups = (clientInfo && Array.isArray(clientInfo.groups))
    ? clientInfo.groups.filter(g => !g.is_builtin && Number(g.id) !== 1)
    : [];

  let html = `<div class="grp-pop-head">
    <span>Whitelist Domain</span>
    <span class="mono" style="font-size:10px;color:var(--ok);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(domain)}</span>
    <button type="button" class="grp-pop-close" data-qw-close aria-label="Close whitelist group picker" title="Close">×</button>
  </div>`;

  html += `<button type="button" class="qw-opt-btn" data-qw-gid="1" data-qw-gname="All">
    <span>Allow Globally (All Devices)</span>
    <small>Group: All</small>
  </button>`;

  for (const cg of clientCustomGroups) {
    html += `<button type="button" class="qw-opt-btn" data-qw-gid="${cg.id}" data-qw-gname="${esc(cg.name)}">
      <span>Allow for "${esc(cg.name)}"</span>
      <small>Client's Group</small>
    </button>`;
  }

  const shownGids = new Set([1, ...clientCustomGroups.map(g => Number(g.id))]);
  for (const g of groupsList) {
    if (shownGids.has(Number(g.id))) continue;
    html += `<button type="button" class="qw-opt-btn" data-qw-gid="${g.id}" data-qw-gname="${esc(g.name)}">
      <span>Allow for Group "${esc(g.name)}"</span>
      <small>${g.member_count || 0} devices</small>
    </button>`;
  }

  html += `<div class="grp-pop-hint">Applies immediately to in-memory Shield &amp; saves to custom rules.</div>`;
  qwPop.innerHTML = html;
  qwPop.hidden = false;

  const rect = anchorBtn.getBoundingClientRect();
  const popW = 260;
  const left = Math.max(10, Math.min(rect.right - popW, innerWidth - popW - 14));
  const top = (rect.bottom + 220 > innerHeight) ? Math.max(10, rect.top - 180) : (rect.bottom + 6);
  qwPop.style.left = left + "px";
  qwPop.style.top = top + "px";
}

function closeQuickWhitelistPopover() {
  if (!qwPop) return;
  qwPop.hidden = true;
  activeQwDomain = "";
  activeQwClientIp = "";
}

on(document, "pointerdown", e => {
  if (qwPop?.hidden) return;
  if (e.target.closest("#qwPop, [data-qw-open]")) return;
  closeQuickWhitelistPopover();
});
on(document, "keydown", e => {
  if (e.key === "Escape" && qwPop && !qwPop.hidden) closeQuickWhitelistPopover();
});

on(qwPop, "click", async e => {
  e.stopPropagation();
  if (e.target.closest("[data-qw-close]")) {
    closeQuickWhitelistPopover();
    return;
  }
  const optBtn = e.target.closest("[data-qw-gid]");
  if (!optBtn || !activeQwDomain) return;

  const gid = Number(optBtn.dataset.qwGid || 1);
  const gname = optBtn.dataset.qwGname || "All";
  const dom = activeQwDomain;
  closeQuickWhitelistPopover();

  try {
    await api("/api/whitelist", {
      action: "add",
      domain: dom,
      rule_action: "allow",
      group_ids: [gid],
      source: `Quick-Whitelisted via Live Log (${gname})`
    });
    allowed.add(dom);
    toast(`Whitelisted ${dom} for group "${gname}"`);
    if (isPolicyViewActive() && typeof loadWhitelist === "function") loadWhitelist();
    if ((view === "settings" && activeSettingsTab === "experimental") && typeof loadVerdicts === "function") loadVerdicts();
    if (byId("clientInspectModal") && !byId("clientInspectModal").hidden) {
      refreshClientInspector();
    }
  } catch (err) {
    toast("Whitelist failed: " + (err.message || ""));
  }
});

/* ---- Live Traffic Table ---- */

/* ---- Compact Top Client Strip & Rankings ---- */

function ensureTopClientUI() {
  byId("topClientsStrip")?.remove();

  if (!topClientRankingModal) {
    topClientRankingModal = document.createElement("div");
    topClientRankingModal.id = "topClientRankingModal";
    topClientRankingModal.className = "modal-backdrop top-client-ranking-modal";
    topClientRankingModal.hidden = true;
    topClientRankingModal.setAttribute("role", "dialog");
    topClientRankingModal.setAttribute("aria-modal", "true");
    topClientRankingModal.setAttribute("aria-labelledby", "topClientRankingTitle");
    topClientRankingModal.innerHTML = `
      <div class="modal-card med top-client-ranking-card">
        <div class="modal-header">
          <h3 id="topClientRankingTitle"><span>Client Rankings</span></h3>
          <button class="btn sm modal-close-btn" type="button" data-ranking-close aria-label="Close rankings">×</button>
        </div>
        <div class="modal-body top-client-ranking-body" id="topClientRankingList"></div>
      </div>`;
    document.body.appendChild(topClientRankingModal);
    topClientRankingModal.addEventListener("click", e => {
      if (e.target === topClientRankingModal || e.target.closest("[data-ranking-close]")) {
        topClientRankingModal.hidden = true;
        return;
      }
      const clientRow = e.target.closest("[data-ranking-client]");
      if (clientRow) {
        const ident = clientRow.dataset.rankingClient;
        topClientRankingModal.hidden = true;
        if (ident && typeof openClientInspector === "function") openClientInspector(ident);
        return;
      }
      const domainRow = e.target.closest("[data-ranking-domain]");
      if (domainRow) openDomainClientRankingModal(activeTopRankingCategory, domainRow.dataset.rankingDomain);
    });
    topClientRankingModal.addEventListener("keydown", e => {
      if (e.key === "Escape") topClientRankingModal.hidden = true;
      const clientRow = e.target.closest("[data-ranking-client]");
      if (clientRow && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        const ident = clientRow.dataset.rankingClient;
        topClientRankingModal.hidden = true;
        if (ident && typeof openClientInspector === "function") openClientInspector(ident);
      }
      const domainRow = e.target.closest("[data-ranking-domain]");
      if (domainRow && (e.key === "Enter" || e.key === " ")) {
        e.preventDefault();
        openDomainClientRankingModal(activeTopRankingCategory, domainRow.dataset.rankingDomain);
      }
    });
  }

  if (!domainClientRankingModal) {
    domainClientRankingModal = document.createElement("div");
    domainClientRankingModal.id = "domainClientRankingModal";
    domainClientRankingModal.className = "modal-backdrop top-client-ranking-modal domain-client-ranking-modal";
    domainClientRankingModal.hidden = true;
    domainClientRankingModal.setAttribute("role", "dialog");
    domainClientRankingModal.setAttribute("aria-modal", "true");
    domainClientRankingModal.setAttribute("aria-labelledby", "domainClientRankingTitle");
    domainClientRankingModal.innerHTML = `
      <div class="modal-card med top-client-ranking-card domain-client-ranking-card">
        <div class="modal-header">
          <h3 id="domainClientRankingTitle"><span>Clients for domain</span></h3>
          <button class="btn sm modal-close-btn" type="button" data-ranking-close aria-label="Close client rankings">×</button>
        </div>
        <div class="modal-body top-client-ranking-body" id="domainClientRankingList"></div>
      </div>`;
    document.body.appendChild(domainClientRankingModal);
    domainClientRankingModal.addEventListener("click", e => {
      if (e.target === domainClientRankingModal || e.target.closest("[data-ranking-close]")) {
        domainClientRankingModal.hidden = true;
        activeDomainClientRequestId++;
      }
    });
    domainClientRankingModal.addEventListener("keydown", e => {
      if (e.key === "Escape") {
        domainClientRankingModal.hidden = true;
        activeDomainClientRequestId++;
      }
    });
  }

}

ensureTopClientUI();

function aggregateTopClientRankings(queryRows, canonicalActionCounts = null, topDomainActionCounts = null) {
  const clientBuckets = new Map();
  const getBucket = (rawKey, ip = "", row = null) => {
    const key = String(rawKey || ip).trim().toLowerCase();
    if (!key) return null;
    let bucket = clientBuckets.get(key);
    if (bucket) return bucket;
    const meta = canonicalClientsMap[key] || {};
    const nip = normalizeIpJs(ip || (Array.isArray(meta.ips) ? meta.ips[0] : ""));
    const ipInfo = clientMap[nip] || {};
    const canonical = nip ? getCanonicalClientInfo(nip) : {displayName: key};
    bucket = {
      key,
      name: meta.display_name || canonical.displayName || ipInfo.display_name || nip || key,
      target: (Array.isArray(meta.ips) && meta.ips[0]) || meta.mac_address || ipInfo.last_ip || nip || key,
      deviceType: meta.selected_device_type || meta.device_type || ipInfo.selected_device_type || ipInfo.device_type || row?.device_type || row?.selected_device_type || "",
      deviceLabel: meta.device_type_label || meta.device_label || ipInfo.device_type_label || ipInfo.device_label || row?.device_label || row?.device_type_label || "",
      total: 0,
      blocked: 0,
      allowed: 0
    };
    clientBuckets.set(key, bucket);
    return bucket;
  };

  if (canonicalActionCounts && typeof canonicalActionCounts === "object" && Object.keys(canonicalActionCounts).length) {
    for (const [key, counts] of Object.entries(canonicalActionCounts)) {
      const bucket = getBucket(key);
      if (!bucket) continue;
      bucket.total = Number(counts?.total || 0);
      bucket.blocked = Number(counts?.blocked || 0);
      bucket.allowed = Number(counts?.allowed || 0);
    }
  } else {
    for (const row of (Array.isArray(queryRows) ? queryRows : [])) {
      const ip = normalizeIpJs(row?.client_ip || "");
      if (!ip) continue;
      const canonical = getCanonicalClientInfo(ip);
      const bucket = getBucket(canonical.key || ip, ip, row);
      if (!bucket) continue;
      bucket.total += 1;
      const action = String(row.action || "allow").toLowerCase();
      if (action.startsWith("block")) bucket.blocked += 1;
      else if (action === "allow" || action === "allowed" || action === "guard") bucket.allowed += 1;
    }
  }

  const clientRanked = [...clientBuckets.values()];
  const sortClients = (field) => clientRanked
    .filter(client => client[field] > 0)
    .map(client => ({...client, count: client[field]}))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  topClientRankings.busiestClients = sortClients("total").map(client => ({...client, type: "Client"}));

  const recentDomainBuckets = new Map();
  for (const row of (Array.isArray(queryRows) ? queryRows : [])) {
    const domain = String(row?.domain || "").trim().toLowerCase().replace(/\.+$/, "");
    if (!domain) continue;
    const bucket = recentDomainBuckets.get(domain) || {key: domain, name: domain, total: 0, blocked: 0, allowed: 0};
    bucket.total += 1;
    const action = String(row.action || "allow").toLowerCase();
    if (action.startsWith("block")) bucket.blocked += 1;
    else if (action === "allow" || action === "allowed" || action === "guard") bucket.allowed += 1;
    recentDomainBuckets.set(domain, bucket);
  }
  const domainBuckets = new Map(recentDomainBuckets);
  for (const field of ["blocked", "allowed"]) {
    const top = topDomainActionCounts?.[field];
    const domain = String(top?.domain || "").trim().toLowerCase().replace(/\.+$/, "");
    const count = Number(top?.count || 0);
    if (domain && count > 0) {
      domainBuckets.set(domain, {key: domain, name: domain, total: count, [field]: count, blocked: field === "blocked" ? count : 0, allowed: field === "allowed" ? count : 0});
    }
  }
  const domainRankings = [...domainBuckets.values()];
  const sortDomains = field => domainRankings
    .filter(domain => domain[field] > 0)
    .map(domain => ({...domain, count: domain[field], type: field === "blocked" ? "Blocked domain" : "Allowed domain"}))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  topClientRankings.blockedDomains = sortDomains("blocked");
  topClientRankings.allowedDomains = sortDomains("allowed");
}

function topClientIconHtml(client) {
  if (!client) return "";
  const meta = typeof getDeviceTypeIcon === "function"
    ? getDeviceTypeIcon(client.deviceType, client.deviceLabel)
    : null;
  return meta ? `<span class="client-inline-icon" title="${esc(meta.label)}">${meta.svg}</span>` : "";
}

function renderRankingTable(category, rankings) {
  const cfg = TOP_CLIENT_CATEGORIES[category];
  if (!cfg) return "";
  if (!rankings.length) return `<div class="empty">No rankings available for this category.</div>`;
  return `<div class="tw top-client-ranking-table-wrap"><table class="top-client-ranking-table">
    <thead><tr><th>Rank</th><th>Target</th><th>Qty</th></tr></thead>
    <tbody>${rankings.map((entry, index) => {
      const isClient = cfg.metric === "total";
      const target = isClient
        ? `<span class="client-cell-inline">${topClientIconHtml(entry)}<span class="client-inline-name">${esc(entry.name)}</span></span>`
        : `<span class="mono">${esc(entry.name || entry.domain)}</span>`;
      const row = `<td class="mono">#${index + 1}</td><td>${target}</td><td class="mono ranking-qty">${fmt(entry.count)}</td>`;
      if (isClient && !(typeof isRegularUser === "function" && isRegularUser())) {
        return `<tr class="top-client-ranking-clickable" role="button" tabindex="0" data-ranking-client="${esc(entry.target)}">${row}</tr>`;
      }
      if (!isClient) {
        return `<tr class="top-client-ranking-clickable" role="button" tabindex="0" data-ranking-domain="${esc(entry.name || entry.domain)}">${row}</tr>`;
      }
      return `<tr>${row}</tr>`;
    }).join("")}</tbody>
  </table></div>`;
}

function renderDomainClientRankingTable(clients) {
  if (!clients.length) return `<div class="empty">No client queries found for this domain.</div>`;
  const grouped = new Map();
  for (const item of clients) {
    const ip = normalizeIpJs(item.client_ip || "");
    if (!ip) continue;
    const canonical = getCanonicalClientInfo(ip);
    const key = canonical.key || ip;
    let client = grouped.get(key);
    if (!client) {
      const meta = canonicalClientsMap[key] || {};
      const ipInfo = clientMap[ip] || {};
      client = {
        key,
        name: meta.display_name || canonical.displayName || ipInfo.display_name || ip,
        target: (Array.isArray(meta.ips) && meta.ips[0]) || meta.mac_address || ipInfo.last_ip || ip,
        deviceType: meta.selected_device_type || meta.device_type || ipInfo.selected_device_type || ipInfo.device_type || "",
        deviceLabel: meta.device_type_label || meta.device_label || ipInfo.device_type_label || ipInfo.device_label || "",
        count: 0
      };
      grouped.set(key, client);
    }
    client.count += Number(item.count || 0);
  }
  const rankings = [...grouped.values()].sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
  if (!rankings.length) return `<div class="empty">No client queries found for this domain.</div>`;
  return `<div class="tw top-client-ranking-table-wrap"><table class="top-client-ranking-table">
    <thead><tr><th>Rank</th><th>Client</th><th>Qty</th></tr></thead>
    <tbody>${rankings.map((entry, index) => {
      const target = `<span class="client-cell-inline">${topClientIconHtml(entry)}<span class="client-inline-name">${esc(entry.name)}</span></span>`;
      const cells = `<td class="mono">#${index + 1}</td><td>${target}</td><td class="mono ranking-qty">${fmt(entry.count)}</td>`;
      return `<tr>${cells}</tr>`;
    }).join("")}</tbody>
  </table></div>`;
}

async function openDomainClientRankingModal(category, rawDomain) {
  ensureTopClientUI();
  const cfg = TOP_CLIENT_CATEGORIES[category];
  const domain = String(rawDomain || "").trim().toLowerCase().replace(/\.+$/, "");
  if (!cfg || !domain || !domainClientRankingModal) return;
  const requestId = ++activeDomainClientRequestId;
  const card = domainClientRankingModal.querySelector(".domain-client-ranking-card");
  card?.setAttribute("data-ranking-category", category);
  const title = byId("domainClientRankingTitle");
  const list = byId("domainClientRankingList");
  if (title) title.textContent = `Clients querying ${domain}`;
  if (list) list.innerHTML = `<div class="empty">Loading client rankings…</div>`;
  domainClientRankingModal.hidden = false;
  domainClientRankingModal.querySelector("[data-ranking-close]")?.focus();
  try {
    const data = await api(`/api/rankings?category=${encodeURIComponent(category)}&domain=${encodeURIComponent(domain)}`);
    if (requestId !== activeDomainClientRequestId || domainClientRankingModal.hidden) return;
    if (list) list.innerHTML = renderDomainClientRankingTable(Array.isArray(data.clients) ? data.clients : []);
  } catch (error) {
    if (requestId === activeDomainClientRequestId && list) list.innerHTML = `<div class="empty">Could not load client rankings.</div>`;
  }
}

let activeTopRankingCategory = "";
async function openRankingModal(category) {
  ensureTopClientUI();
  const cfg = TOP_CLIENT_CATEGORIES[category];
  if (!cfg || !topClientRankingModal) return;
  activeTopRankingCategory = category;
  topClientRankingModal.querySelector(".top-client-ranking-card")?.setAttribute("data-ranking-category", category);
  const title = byId("topClientRankingTitle");
  const list = byId("topClientRankingList");
  if (title) title.innerHTML = `<span>${esc(cfg.title)}</span>`;
  if (list) list.innerHTML = cfg.metric === "total" ? renderRankingTable(category, topClientRankings[category] || []) : `<div class="empty">Loading rankings…</div>`;
  topClientRankingModal.hidden = false;
  topClientRankingModal.querySelector("[data-ranking-close]")?.focus();

  if (cfg.metric !== "total") {
    try {
      const data = await api(`/api/rankings?category=${encodeURIComponent(category)}`);
      if (activeTopRankingCategory !== category || topClientRankingModal.hidden) return;
      const rankings = Array.isArray(data.rankings) ? data.rankings.map(item => ({
        key: String(item.domain || ""),
        name: String(item.domain || ""),
        count: Number(item.count || 0),
        type: String(item.type || "Domain")
      })) : [];
      topClientRankings[category] = rankings;
      if (list) list.innerHTML = renderRankingTable(category, rankings);
    } catch (e) {
      if (activeTopRankingCategory === category && list) list.innerHTML = `<div class="empty">Could not load rankings.</div>`;
    }
  }
}

function displayAction(action) {
  return canonicalActionFilterValue(action) === "blocked" ? "blocked" : "allowed";
}

// Keep older action codes and normalized history statuses aligned in filters.
function canonicalActionFilterValue(action) {
  const value = String(action || "allow").trim().toLowerCase().replace(/[\s-]+/g, "_");
  if (["allow", "allowed", "guard"].includes(value)) return "allow";
  if (value.includes("block") || value === "deny" || value === "denied") return "blocked";
  return value;
}

function displayCategory(category) {
  if (!category) return "–";
  const normalized = String(category).trim();
  if (["protected", "legitimate"].includes(normalized.toLowerCase())) return "legitimate";
  return category;
}

function displayBlocklist(r) {
  const actionDetail = String(r.action_detail || r.action || "").toLowerCase();
  const dispAct = displayAction(actionDetail);
  if (dispAct === "allowed") return "-";
  if (r.blocklist && r.blocklist !== "-") return r.blocklist;
  if (actionDetail === "block_ai") return "AI Blocklist";
  if (actionDetail === "block_static") return "Shield Blocklist";
  return "-";
}

function getActionColor(action) {
  const raw = String(action || "").toLowerCase();
  const disp = displayAction(raw);
  if (raw === "block_ai") return "var(--c-ai)";
  if (disp === "allowed") return "var(--c-allow)";
  if (disp === "blocked") return "var(--c-static)";
  return "var(--tx)";
}

const colsTr = [
  ["Time", r => `<span style="color:${getActionColor(r.action_detail || r.action)}">${clock(r.timestamp)}</span>`, "mono"],
  ["Client", r => {
    const dispName = clientDisplayName(r.client_ip);
    const tip = clientTooltip(r.client_ip);
    const devMeta = clientDeviceTypeMeta(r.client_ip, r);
    const iconHtml = devMeta
      ? `<span class="client-inline-icon" title="${esc(devMeta.label)}">${devMeta.svg}</span>`
      : "";
    const vTag = typeof clientSubnetLabel === "function" ? clientSubnetLabel(r.client_ip, r.subnet_label) : (r.subnet_label || "");
    const vlanHtml = vTag ? `<span class="def-vlan-badge" style="font-size:10px;padding:1px 5px">[${esc(vTag)}]</span>` : "";
    const blockedServices = getActiveBlockedServiceIds(r.client_ip, canonicalClientsMap[getCanonicalClientInfo(r.client_ip).key]);
    const readonly = typeof isRegularUser === "function" && isRegularUser();
    const inspectAttrs = readonly ? "" : `data-inspect-client="${esc(r.client_ip)}"`;
    const nameClass = readonly ? "client-inline-name" : "client-inline-name client-link";
    return `<span class="client-cell-inline" style="color:${getActionColor(r.action_detail || r.action)}" ${inspectAttrs}>${iconHtml}<span class="${nameClass}" title="${esc(tip)}">${esc(dispName)}</span>${renderBlockedServiceIcons(blockedServices)}${vlanHtml}</span>`;
  }, "mono col-client"],
  ["Domain", r => `<span style="color:${getActionColor(r.action_detail || r.action)}">${esc(r.domain)}</span>`, "mono"],
  ["Decision", r => {
    const blocked = displayAction(r.action_detail || r.action) === "blocked";
    return pill(blocked ? "block_static" : "allow", blocked ? "Blocked" : "Allowed");
  }],
  ["Matched by", r => `<span style="color:${getActionColor(r.action_detail || r.action)}" title="${esc(displayBlocklist(r))}">${esc(displayBlocklist(r))}</span>`, "mono"],
  ["Category", r => `<span style="color:${getActionColor(r.action_detail || r.action)}">${esc(displayCategory(r.category))}</span>`, "traffic-col-category"],
  ["Type", r => `<span style="color:${getActionColor(r.action_detail || r.action)}">${esc(r.qtype)}</span>`, "mono traffic-col-type"],
  ["Rule", r => {
    const disp = displayAction(r.action);
    const isBlocked = disp === "blocked";
    if (isBlocked) {
      return `<button class="btn sm ok" data-qw-open="${esc(r.domain)}" data-qw-client="${esc(r.client_ip || "")}" title="Whitelist globally or for a specific group">Allow ▾</button>`;
    } else {
      return `<button class="btn sm dan" data-action-toggle="block" data-domain="${esc(r.domain)}">Block</button>`;
    }
  }, "traffic-col-rule"]
];

function syncFilterOptions(statsData = null) {
  const selC = byId("fClient"), selD = byId("fDomain"), selCat = byId("fCategory");
  if (!selC || !selD || !selCat) return;
  const curC = selC.value, curD = selD.value, curCat = selCat.value;

  if (statsData) {
    if (Array.isArray(statsData.all_clients)) statsData.all_clients.forEach(ip => { if (ip) knownClients.add(normalizeIpJs(ip)); });
    if (statsData.client_counts) Object.keys(statsData.client_counts).forEach(ip => { if (ip) knownClients.add(normalizeIpJs(ip)); });
  }
  rows.forEach(r => { if (r.client_ip) knownClients.add(normalizeIpJs(r.client_ip)); });
  if (curC) knownClients.add(curC);

  const clients = [...knownClients].sort();
  const domains = [...new Set(rows.map(r => r.domain).filter(Boolean))].sort();
  const cats = [...new Set(rows.map(r => displayCategory(r.category)).filter(Boolean))].sort();

  const clientList = [...clients];
  if (curC && !clientList.includes(curC)) clientList.unshift(curC);
  const clientHtml = [`<option value="">All clients</option>`]
    .concat(clientList.map(ip => {
      const disp = clientDisplayName(ip);
      const vTag = typeof clientSubnetLabel === "function" ? clientSubnetLabel(ip) : "";
      const vSuffix = vTag ? ` [${vTag}]` : "";
      const label = (disp && disp !== ip) ? `${disp} (${ip})${vSuffix}` : `${ip}${vSuffix}`;
      return `<option value="${esc(ip)}">${esc(label)}</option>`;
    }))
    .join("");
  if (selC.innerHTML !== clientHtml) selC.innerHTML = clientHtml;
  selC.value = curC;

  const populate = (sel, items, defLabel, cur) => {
    const list = [...items];
    if (cur && !list.includes(cur)) list.unshift(cur);
    const nextHtml = [`<option value="">${defLabel}</option>`]
      .concat(list.map(v => `<option value="${esc(v)}">${esc(v)}</option>`))
      .join("");
    if (sel.innerHTML !== nextHtml) sel.innerHTML = nextHtml;
    sel.value = cur;
  };

  populate(selD, domains, "All domains", curD);
  populate(selCat, cats, "All categories", curCat);
  syncBypassTargetDropdown();
}

const trafficHistoryQuery = {
  filterKey: "",
  rows: [],
  total: 0,
  cursor: 0,
  hasMore: false,
  loading: false,
  lastFetch: 0,
  requestId: 0,
  error: ""
};
let trafficHistoryPager = null;

function currentTrafficFilters() {
  const rowLimit = String(byId("rowLimit")?.value || "500");
  return {
    client: byId("fClient")?.value || "",
    domain: byId("fDomain")?.value || "",
    domainSearch: byId("fDomainSearch")?.value.trim() || "",
    category: byId("fCategory")?.value || "",
    action: byId("fAction")?.value || "",
    limit: rowLimit === "all" ? "all" : Math.max(500, Math.min(2000, Number(rowLimit) || 500))
  };
}

function hasTrafficFilters(filters) {
  return Boolean(filters.client || filters.domain || filters.domainSearch || filters.category || filters.action);
}

function ensureTrafficHistoryPager(twEl) {
  if (trafficHistoryPager?.isConnected) return trafficHistoryPager;
  const pager = document.createElement("div");
  pager.id = "trafficHistoryPager";
  pager.className = "traffic-history-paging";
  const status = document.createElement("span");
  status.className = "traffic-history-paging-status mono";
  const more = document.createElement("button");
  more.type = "button";
  more.className = "btn sm";
  more.textContent = "Load more";
  more.addEventListener("click", () => loadFilteredTrafficHistory(true));
  pager.append(status, more);
  twEl.insertAdjacentElement("afterend", pager);
  trafficHistoryPager = pager;
  return pager;
}

function updateTrafficHistoryPager() {
  const status = trafficHistoryPager?.querySelector(".traffic-history-paging-status");
  const more = trafficHistoryPager?.querySelector("button");
  if (!trafficHistoryPager || !status || !more) return;
  trafficHistoryPager.hidden = !trafficHistoryQuery.filterKey;
  status.textContent = trafficHistoryQuery.loading
    ? "Loading matching history…"
    : trafficHistoryQuery.error
      ? trafficHistoryQuery.error
      : `Showing ${fmt(trafficHistoryQuery.rows.length)} of ${fmt(trafficHistoryQuery.total)} matching queries`;
  more.hidden = !trafficHistoryQuery.hasMore || Boolean(trafficHistoryQuery.error);
  more.disabled = trafficHistoryQuery.loading;
  more.textContent = trafficHistoryQuery.loading ? "Loading…" : "Load more";
}

function renderFilteredTrafficRows() {
  const visibleCols = typeof isRegularUser === "function" && isRegularUser() ? colsTr.slice(0, -1) : colsTr;
  const table = byId("tTr");
  if (trafficHistoryQuery.error && !trafficHistoryQuery.rows.length) {
    table.innerHTML = `<tbody><tr><td class="empty" colspan="${visibleCols.length}">${esc(trafficHistoryQuery.error)}</td></tr></tbody>`;
  } else if (trafficHistoryQuery.loading && !trafficHistoryQuery.rows.length) {
    table.innerHTML = `<tbody><tr><td class="empty" colspan="${visibleCols.length}">Loading matching query history…</td></tr></tbody>`;
  } else {
    tbl(table, trafficHistoryQuery.rows, visibleCols);
  }
  updateTrafficHistoryPager();
}

async function loadFilteredTrafficHistory(append = false) {
  const filters = currentTrafficFilters();
  const key = JSON.stringify(filters);
  if (!hasTrafficFilters(filters) || trafficHistoryQuery.loading) return;
  const cursor = append ? trafficHistoryQuery.cursor : 0;
  const requestId = ++trafficHistoryQuery.requestId;
  trafficHistoryQuery.loading = true;
  trafficHistoryQuery.error = "";
  updateTrafficHistoryPager();
  if (!append && !trafficHistoryQuery.rows.length) renderFilteredTrafficRows();
  const params = new URLSearchParams({
    client: filters.client,
    domain: filters.domain,
    domain_contains: filters.domainSearch,
    category: filters.category,
    action: filters.action,
    limit: String(filters.limit),
    cursor: String(cursor)
  });
  try {
    const result = await api("/api/query-history?" + params.toString());
    if (requestId !== trafficHistoryQuery.requestId || key !== trafficHistoryQuery.filterKey) return;
    const pageRows = Array.isArray(result.rows) ? result.rows : [];
    trafficHistoryQuery.rows = append
      ? trafficHistoryQuery.rows.concat(pageRows)
      : pageRows;
    trafficHistoryQuery.total = Number(result.total || 0);
    trafficHistoryQuery.cursor = Number(result.next_cursor || 0);
    trafficHistoryQuery.hasMore = Boolean(result.has_more);
    trafficHistoryQuery.lastFetch = Date.now();
  } catch (error) {
    if (requestId === trafficHistoryQuery.requestId) {
      trafficHistoryQuery.error = error?.message || "Could not load matching query history.";
    }
  } finally {
    if (requestId === trafficHistoryQuery.requestId) {
      trafficHistoryQuery.loading = false;
      renderFilteredTrafficRows();
    }
  }
}

function renderRows(force) {
  const twEl = byId("tw");
  if (!twEl) return;
  const hov = !force && (twEl.matches(":hover") || (qwPop && !qwPop.hidden));
  const holdEl = byId("hold");
  if (holdEl) holdEl.hidden = !hov;
  if (hov) return;

  const filters = currentTrafficFilters();
  const filterKey = JSON.stringify(filters);
  if (hasTrafficFilters(filters)) {
    ensureTrafficHistoryPager(twEl);
    if (trafficHistoryQuery.filterKey !== filterKey) {
      trafficHistoryQuery.requestId++;
      trafficHistoryQuery.filterKey = filterKey;
      trafficHistoryQuery.rows = [];
      trafficHistoryQuery.total = 0;
      trafficHistoryQuery.cursor = 0;
      trafficHistoryQuery.hasMore = false;
      trafficHistoryQuery.error = "";
      trafficHistoryQuery.loading = false;
      loadFilteredTrafficHistory(false);
      return;
    }
    if (trafficHistoryQuery.loading) return;
    renderFilteredTrafficRows();
    // The server returns at most 2000 rows per page. After "Load more", stop
    // auto-refreshing so the extra pages are not replaced by the first one.
    const pageIsComplete = filters.limit === "all"
      ? !trafficHistoryQuery.hasMore || trafficHistoryQuery.rows.length > 2000
      : trafficHistoryQuery.rows.length > filters.limit;
    if (!pageIsComplete && (force || Date.now() - trafficHistoryQuery.lastFetch > 5000)) {
      loadFilteredTrafficHistory(false);
    }
    return;
  }

  if (trafficHistoryQuery.filterKey) {
    trafficHistoryQuery.requestId++;
    trafficHistoryQuery.filterKey = "";
    trafficHistoryQuery.rows = [];
    trafficHistoryQuery.total = 0;
    trafficHistoryQuery.cursor = 0;
    trafficHistoryQuery.hasMore = false;
    trafficHistoryQuery.loading = false;
    trafficHistoryQuery.error = "";
  }
  if (trafficHistoryPager) trafficHistoryPager.hidden = true;
  const limit = filters.limit;

  const filtered = rows.filter(r => {
    const filterAct = canonicalActionFilterValue(r.action);
    const dispCat = displayCategory(r.category);
    if (filters.client && normalizeIpJs(r.client_ip) !== filters.client) return false;
    if (filters.domain && r.domain !== filters.domain) return false;
    if (filters.domainSearch && !String(r.domain || "").toLowerCase().includes(filters.domainSearch.toLowerCase())) return false;
    if (filters.category && dispCat !== filters.category) return false;
    if (filters.action && filterAct !== canonicalActionFilterValue(filters.action)) return false;
    return true;
  });
  const visibleCols = typeof isRegularUser === "function" && isRegularUser() ? colsTr.slice(0, -1) : colsTr;
  tbl(byId("tTr"), limit === "all" ? filtered : filtered.slice(0, limit), visibleCols);
}

on(byId("fClient"), "change", () => renderRows(true));
on(byId("fDomain"), "change", () => renderRows(true));
on(byId("fDomainSearch"), "input", () => renderRows(true));
on(byId("fCategory"), "change", () => renderRows(true));
on(byId("fAction"), "change", () => renderRows(true));
on(byId("rowLimit"), "change", () => renderRows(true));
on(byId("fReset"), "click", () => {
  if (byId("fClient")) byId("fClient").value = "";
  if (byId("fDomain")) byId("fDomain").value = "";
  if (byId("fDomainSearch")) byId("fDomainSearch").value = "";
  if (byId("fCategory")) byId("fCategory").value = "";
  if (byId("fAction")) byId("fAction").value = "";
  if (byId("rowLimit")) byId("rowLimit").value = "500";
  renderRows(true);
});

on(byId("tTr"), "click", async e => {
  const inspectEl = e.target.closest("[data-inspect-client]");
  if (inspectEl) {
    openClientInspector(inspectEl.dataset.inspectClient);
    return;
  }

  const qwBtn = e.target.closest("[data-qw-open]");
  if (qwBtn) {
    e.stopPropagation();
    openQuickWhitelistPopover(qwBtn, qwBtn.dataset.qwOpen, qwBtn.dataset.qwClient || "");
    return;
  }

  const btn = e.target.closest("[data-action-toggle]");
  if (!btn) return;
  const act = btn.dataset.actionToggle, d = btn.dataset.domain;
  btn.disabled = true;
  try {
    if (act === "block") {
      await api("/api/whitelist", {action:"add", domain:d, rule_action:"block", group_ids:[1], source:"Blocked via Live Traffic"});
      toast(`${d} added as Block rule (All)`);
    } else {
      await api("/api/whitelist", {action:"add", domain:d, rule_action:"allow", group_ids:[1], source:"Allowed via Live Traffic"});
      allowed.add(d);
      toast(`${d} added as Allow rule (All)`);
    }
    if (isPolicyViewActive() && typeof loadWhitelist === "function") loadWhitelist();
    if ((view === "settings" && activeSettingsTab === "experimental") && typeof loadVerdicts === "function") loadVerdicts();
  } catch (x) {
    btn.disabled = false;
    toast("Action failed: " + (x.message || ""));
  }
});

/* ---- Single-Client Inspector Modal (with User-Confirmed Device Fingerprinting Card) ---- */
const clientInspectModal = byId("clientInspectModal");

const colsClientTraffic = [
  ["Time", r => `<span style="color:${getActionColor(r.action_detail || r.action)}">${clock(r.timestamp)}</span>`, "mono"],
  ["Domain", r => `<span class="ci-dom-cell" style="color:${getActionColor(r.action_detail || r.action)}" title="${esc(r.domain)}">${esc(r.domain)}</span>`, "mono"],
  ["Decision", r => {
    const blocked = displayAction(r.action_detail || r.action) === "blocked";
    return pill(blocked ? "block_static" : "allow", blocked ? "Blocked" : "Allowed");
  }],
  ["Matched by", r => `<span style="color:${getActionColor(r.action_detail || r.action)}" title="${esc(displayBlocklist(r))}">${esc(displayBlocklist(r))}</span>`, "mono"],
  ["Rule", r => {
    const disp = displayAction(r.action);
    const isBlocked = disp === "blocked";
    return isBlocked
      ? `<button class="btn sm ok" data-qw-open="${esc(r.domain)}" data-qw-client="${esc(r.client_ip || "")}">Allow ▾</button>`
      : `<button class="btn sm dan" data-ci-toggle="block" data-domain="${esc(r.domain)}">Block</button>`;
  }]
];

const CI_COLGROUP = `<colgroup><col class="ci-col-time"><col class="ci-col-domain"><col class="ci-col-decision"><col class="ci-col-match"><col class="ci-col-rule"></colgroup>`;

function ensureInspectorFingerprintPanel() {
  if (byId("ciFingerprintPanel")) return byId("ciFingerprintPanel");
  const renameEl = document.querySelector("#clientInspectModal .inspector-rename");
  if (!renameEl || !renameEl.parentElement) return null;

  const panel = document.createElement("div");
  panel.id = "ciFingerprintPanel";
  panel.className = "inspector-fp-panel";
  panel.innerHTML = `
    <div class="io-panel-head">
      <div class="io-title">
        <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2a10 10 0 0 1 10 10c0 5.52-4.48 10-10 10S2 17.52 2 12"/><path d="M12 6a6 6 0 0 1 6 6"/><path d="M12 10a2 2 0 0 1 2 2"/><path d="M2 12h4"/></svg>
        <span>Device Identity &amp; Classification</span>
        <span id="ciFpSavedBadge" class="fp-device-pill hidden" hidden></span>
      </div>
      <span class="mono" style="font-size:11px;color:var(--mut)">Human-in-the-loop • Bastion never auto-assigns</span>
    </div>

    <div class="fp-clues-strip" id="ciFpCluesStrip">
      <div class="fp-clue-item">
        <span>Detected MAC</span>
        <b class="mono" id="ciFpMacVal">–</b>
      </div>
      <div class="fp-clue-item">
        <span>MAC OUI Vendor</span>
        <b id="ciFpVendorVal">–</b>
      </div>
      <div class="fp-clue-item" style="flex:2;min-width:220px">
        <span>Bastion Passive Clues (Click pill to pre-select)</span>
        <div class="row" id="ciFpSuggestionsList" style="gap:6px;margin-top:2px"></div>
      </div>
    </div>

    <div class="fp-selector-bar">
      <select id="ciFpDeviceSelect" aria-label="Select Device Type">
        <option value="">Unassigned / Select Device Type…</option>
      </select>
      <input id="ciFpCustomLabelIn" placeholder="Optional custom label (e.g. Front Door Ring, Living Room TV)…" style="flex:1;min-width:190px">
      <button type="button" class="btn sm pri" id="ciFpSaveBtn">Save Device Type</button>
      <button type="button" class="btn sm" id="ciFpClearBtn">Clear</button>
    </div>
  `;

  renameEl.insertAdjacentElement("afterend", panel);
  bindInspectorFingerprintEvents();
  return panel;
}

function renderInspectorFingerprintPanel(fp) {
  const panel = ensureInspectorFingerprintPanel();
  if (!panel || !fp) return;
  activeInspectorFingerprint = fp;

  const savedBadge = byId("ciFpSavedBadge");
  if (savedBadge) {
    if (fp.selected_device_type) {
      const devMeta = getDeviceTypeIcon(fp.selected_device_type, fp.selected_device_type_label);
      savedBadge.classList.remove("hidden");
      savedBadge.hidden = false;
      savedBadge.innerHTML = `${devMeta ? devMeta.svg : ""}<span>${esc(fp.selected_device_type_label || fp.selected_device_type)}</span>`;
    } else {
      savedBadge.classList.add("hidden");
      savedBadge.hidden = true;
      savedBadge.innerHTML = "";
    }
  }

  if (byId("ciFpMacVal")) {
    byId("ciFpMacVal").textContent = fp.detected_mac || "Unavailable / Routed";
  }
  if (byId("ciFpVendorVal")) {
    const vTxt = fp.mac_vendor || "Unavailable / Routed Subnet";
    byId("ciFpVendorVal").innerHTML = fp.is_randomized_mac
      ? `<span class="pill guard" title="Locally administered MAC bit set">${esc(vTxt)}</span>`
      : `<span class="mono" style="color:var(--tx)">${esc(vTxt)}</span>`;
  }

  const suggList = byId("ciFpSuggestionsList");
  const suggestions = Array.isArray(fp.suggestions) ? fp.suggestions : [];
  if (suggList) {
    if (!suggestions.length) {
      suggList.innerHTML = `<span style="font-size:11px;color:var(--mut)">No passive DNS or OUI signatures matched yet.</span>`;
    } else {
      suggList.innerHTML = suggestions.map(s => {
        const devMeta = getDeviceTypeIcon(s.type, s.label);
        const tag = s.source === "dns_pattern"
          ? `DNS Pattern: ${s.label} (${s.confidence}%)`
          : s.source === "hostname"
            ? `Hostname: ${s.label} (${s.confidence}%)`
            : `MAC Vendor: ${s.label}`;
        return `<button type="button" class="fp-clue-pill" data-fp-pick-type="${esc(s.type)}" title="${esc(s.reason || "")}">
          ${devMeta ? devMeta.svg : ""}<span>${esc(tag)}</span>
        </button>`;
      }).join("");
    }
  }

  const sel = byId("ciFpDeviceSelect");
  if (sel) {
    const curSelected = fp.selected_device_type || "";
    const catalog = Array.isArray(fp.catalog) ? fp.catalog : [];
    const byCat = {};
    for (const item of catalog) {
      const cat = item.category || "Other";
      if (!byCat[cat]) byCat[cat] = [];
      byCat[cat].push(item);
    }

    let optsHtml = `<option value="">Unassigned / Select Device Type…</option>`;
    if (suggestions.length) {
      optsHtml += `<optgroup label="Suggested Matches (Passive Clues)">`;
      for (const s of suggestions) {
        const prefix = s.source === "mac_oui" ? "MAC Vendor" : "Suggested";
        optsHtml += `<option value="${esc(s.type)}">${esc(prefix)}: ${esc(s.label)} (${s.confidence}%)</option>`;
      }
      optsHtml += `</optgroup>`;
    }

    for (const [catName, items] of Object.entries(byCat)) {
      optsHtml += `<optgroup label="${esc(catName)}">`;
      for (const it of items) {
        optsHtml += `<option value="${esc(it.id)}">${esc(it.label)}</option>`;
      }
      optsHtml += `</optgroup>`;
    }

    if (sel.innerHTML !== optsHtml) {
      sel.innerHTML = optsHtml;
    }
    sel.value = curSelected;
  }

  const custIn = byId("ciFpCustomLabelIn");
  if (custIn && document.activeElement !== custIn) {
    custIn.value = fp.custom_device_label || "";
  }
}

function bindInspectorFingerprintEvents() {
  on(byId("ciFpSuggestionsList"), "click", e => {
    const pillBtn = e.target.closest("[data-fp-pick-type]");
    if (!pillBtn) return;
    const dtype = pillBtn.dataset.fpPickType || "";
    const sel = byId("ciFpDeviceSelect");
    if (sel && dtype) {
      sel.value = dtype;
      sel.focus();
      toast("Pre-selected suggested device type — click Save Device Type to confirm");
    }
  });

  on(byId("ciFpSaveBtn"), "click", async () => {
    if (!activeInspectedClient) return;
    const ident = activeInspectedClient.last_ip || activeInspectedClient.mac_address;
    const selType = (byId("ciFpDeviceSelect")?.value || "").trim();
    const custLbl = (byId("ciFpCustomLabelIn")?.value || "").trim();
    const btn = byId("ciFpSaveBtn");
    if (btn) btn.disabled = true;
    try {
      const res = await api(`/api/clients/${encodeURIComponent(ident)}/device-type`, {
        selected_device_type: selType || null,
        custom_device_label: custLbl || null
      });
      if (Array.isArray(res.clients)) clientsList = res.clients;
      if (res.client_map && typeof res.client_map === "object") clientMap = res.client_map;
      if (res.fingerprint) {
        renderInspectorFingerprintPanel(res.fingerprint);
        activeInspectedClient.selected_device_type = res.fingerprint.selected_device_type;
        activeInspectedClient.device_type_label = res.fingerprint.selected_device_type_label;
        activeInspectedClient.device_type_short = res.fingerprint.custom_device_label || res.fingerprint.selected_device_type_label;
        const ckey = String(res.fingerprint.client_key || "").toLowerCase();
        if (ckey && canonicalClientsMap[ckey]) {
          canonicalClientsMap[ckey].selected_device_type = res.fingerprint.selected_device_type;
          canonicalClientsMap[ckey].device_type_label = res.fingerprint.selected_device_type_label;
          canonicalClientsMap[ckey].device_type_short = res.fingerprint.custom_device_label || res.fingerprint.selected_device_type_label;
        }
        renderInspectorHeader(activeInspectedClient, inspectorQueries.length, inspectorQueries.filter(q => String(q.action).includes("block")).length);
      }
      if (typeof renderClientsTable === "function") renderClientsTable();
      renderRows(true);
      legend(chC, byId("lgC"));
      toast(selType ? `Saved device type: ${res.fingerprint?.selected_device_type_label || selType}` : "Cleared device type assignment");
    } catch (err) {
      toast(err.message || "Failed to save device type");
    } finally {
      if (btn) btn.disabled = false;
    }
  });

  on(byId("ciFpClearBtn"), "click", async () => {
    if (byId("ciFpDeviceSelect")) byId("ciFpDeviceSelect").value = "";
    if (byId("ciFpCustomLabelIn")) byId("ciFpCustomLabelIn").value = "";
    byId("ciFpSaveBtn")?.click();
  });
}

function syncInspectorDomainDropdown() {
  const sel = byId("ciFilterDomain");
  if (!sel) return;
  const curVal = sel.value;
  const counts = {};
  for (const r of inspectorQueries) {
    if (r.domain) counts[r.domain] = (counts[r.domain] || 0) + 1;
  }
  const uniqueDomains = Object.keys(counts).sort();
  if (curVal && !counts[curVal]) uniqueDomains.unshift(curVal);
  const nextHtml = [`<option value="">All Domains (${uniqueDomains.length})</option>`]
    .concat(uniqueDomains.map(d => `<option value="${esc(d)}">${esc(d)}${counts[d] ? ` (${counts[d]})` : ""}</option>`))
    .join("");
  if (sel.innerHTML !== nextHtml) sel.innerHTML = nextHtml;
  sel.value = curVal;
}

function renderInspectorTrafficTable() {
  const selDom = (byId("ciFilterDomain")?.value || "").trim();
  const fAct = byId("ciFilterAction")?.value || "";
  const filtered = inspectorQueries.filter(r => {
    const filterAct = canonicalActionFilterValue(r.action);
    if (selDom && r.domain !== selDom) return false;
    if (fAct && filterAct !== canonicalActionFilterValue(fAct)) return false;
    return true;
  });
  if (byId("ciFilteredCount")) byId("ciFilteredCount").textContent = `${fmt(filtered.length)} of ${fmt(inspectorQueries.length)} shown`;
  const el = byId("tClientTraffic");
  if (!el) return;
  el.innerHTML = filtered.length
    ? `${CI_COLGROUP}<thead><tr>${colsClientTraffic.map(c => `<th>${c[0]}</th>`).join("")}</tr></thead><tbody>${filtered.map(r => `<tr class="${r._n ? "new" : ""}">${colsClientTraffic.map(c => `<td class="${c[2] || ""}">${c[1](r)}</td>`).join("")}</tr>`).join("")}</tbody>`
    : `${CI_COLGROUP}<tbody><tr><td class="empty" colspan="${colsClientTraffic.length}">Nothing to show yet.</td></tr></tbody>`;
}

on(byId("ciFilterDomain"), "change", renderInspectorTrafficTable);
on(byId("ciFilterAction"), "change", renderInspectorTrafficTable);
on(byId("ciFilterReset"), "click", () => {
  if (byId("ciFilterDomain")) byId("ciFilterDomain").value = "";
  if (byId("ciFilterAction")) byId("ciFilterAction").value = "";
  renderInspectorTrafficTable();
});

function renderInspectorHeader(c, totalQ = 0, blockedQ = 0) {
  activeInspectedClient = c;
  ensureInspectorFingerprintPanel();
  const disp = c.display_name || c.custom_name || c.auto_hostname || c.last_ip || "Unknown";
  const vlanTitleSuffix = c.subnet_label ? ` [${c.subnet_label}]` : "";
  const devSuffix = c.selected_device_type
    ? ` • ${c.device_type_short || c.device_type_label}`
    : "";
  const ips = Array.isArray(c.ips) && c.ips.length ? c.ips : (c.last_ip ? [c.last_ip] : []);
  if (byId("ciHeaderName")) byId("ciHeaderName").textContent = `${disp}${vlanTitleSuffix}${devSuffix} — Client Inspector`;
  if (byId("ciMetaDisplay")) byId("ciMetaDisplay").textContent = `${disp}${vlanTitleSuffix}`;
  if (byId("ciMetaIp")) {
    byId("ciMetaIp").textContent = ips.length ? ips.join(", ") : "–";
    byId("ciMetaIp").title = ips.join(", ");
  }
  if (byId("ciMetaMac")) byId("ciMetaMac").textContent = c.mac_address || "–";
  if (byId("ciMetaHost")) byId("ciMetaHost").textContent = c.auto_hostname || "–";
  if (byId("ciMetaGroups")) byId("ciMetaGroups").innerHTML = renderClientGroupBadgesHtml(c, true);
  if (byId("ciMetaSeen")) byId("ciMetaSeen").textContent = c.last_seen ? `${ago(c.last_seen)} (${c.is_active ? "Active" : "Idle"})` : "–";
  const cIn = byId("ciCustomNameIn");
  if (cIn && document.activeElement !== cIn) cIn.value = c.custom_name || "";
  if (cIn) cIn.placeholder = c.auto_hostname || c.last_ip || "Enter custom name…";
  const rate = totalQ ? ((blockedQ / totalQ) * 100).toFixed(1) : "0.0";
  if (byId("ciTrafficStats")) byId("ciTrafficStats").textContent = `${fmt(totalQ)} queries • ${fmt(blockedQ)} blocked (${rate}%)`;
  renderInspectorBypassState();
  renderInspectorServicesState();
}

let activeInspectorServiceCategory = "";

function getClientGroupInheritedServicesMap(c) {
  if (!c) return {};
  const map = {};
  const hasEffectiveGroupMap = c.group_blocked_services_map && typeof c.group_blocked_services_map === "object";
  if (hasEffectiveGroupMap) {
    for (const [sid, gname] of Object.entries(c.group_blocked_services_map)) {
      if (sid && gname) map[sid] = gname;
    }
  }
  if (!hasEffectiveGroupMap) {
    const rawGids = Array.isArray(c.group_ids) && c.group_ids.length
      ? c.group_ids.map(Number)
      : (Array.isArray(c.groups) && c.groups.length ? c.groups.map(g => Number(g.id)) : [1]);
    const sortedGids = [...new Set(rawGids)].sort((a, b) => (a === 1 ? 1 : 0) - (b === 1 ? 1 : 0) || a - b);

    for (const gid of sortedGids) {
      const grp = groupsList.find(g => Number(g.id) === Number(gid));
      if (!grp || !Array.isArray(grp.blocked_service_ids)) continue;
      for (const sid of grp.blocked_service_ids) {
        if (sid && !map[sid]) {
          map[sid] = grp.name || (gid === 1 ? "All" : `Group #${gid}`);
        }
      }
    }
  }
  const clientId = String(c.mac_address || c.last_ip || "").toLowerCase();
  for (const rule of timedServicePolicies || []) {
    if (rule.scope_type === "client" && String(rule.scope_id || "").toLowerCase() === clientId
        && rule.duration_mode === "permanent" && !rule.blocked) {
      delete map[rule.service_id];
    }
  }
  return map;
}

function getClientGroupsBlockingService(c, serviceId) {
  if (!c || !serviceId) return [];
  const rawIds = Array.isArray(c.group_ids) && c.group_ids.length
    ? c.group_ids.map(Number)
    : (Array.isArray(c.groups) && c.groups.length ? c.groups.map(g => Number(g.id)) : [1]);
  const groupIds = [...new Set(rawIds)].filter(Number.isFinite);
  return groupIds
    .map(id => groupsList.find(g => Number(g.id) === id))
    .filter(group => Array.isArray(group?.blocked_service_ids) && group.blocked_service_ids.includes(serviceId));
}

function renderInspectorServicesState() {
  if (typeof ensureAdditionalServiceCategoryPills === "function") ensureAdditionalServiceCategoryPills();
  const grid = byId("ciSvcGrid");
  if (!grid || !activeInspectedClient) return;

  const inheritedMap = getClientGroupInheritedServicesMap(activeInspectedClient);
  const directSet = new Set(
    Array.isArray(activeInspectedClient.blocked_service_ids)
      ? activeInspectedClient.blocked_service_ids
      : []
  );
  const hasEffectiveServiceList = Array.isArray(activeInspectedClient.effective_blocked_service_ids);
  const effectiveServiceSet = new Set(hasEffectiveServiceList ? activeInspectedClient.effective_blocked_service_ids : []);

  const inheritedCount = Object.keys(inheritedMap).length;
  const effectiveDirectSet = new Set(directSet);
  if (typeof getServiceTimePolicy === "function" && typeof isTimedServiceBlocked === "function") {
    for (const service of serviceCatalog || []) {
      const rule = getServiceTimePolicy("client", String(activeInspectedClient.mac_address || activeInspectedClient.last_ip || ""), service.id);
      if (isTimedServiceBlocked(rule)) effectiveDirectSet.add(service.id);
    }
  }
  let directOnlyCount = 0;
  for (const sid of effectiveDirectSet) {
    if (!inheritedMap[sid]) directOnlyCount++;
  }
  const totalBlocked = hasEffectiveServiceList ? effectiveServiceSet.size : inheritedCount + directOnlyCount;

  const sumEl = byId("ciSvcSummary");
  if (sumEl) {
    if (totalBlocked === 0) {
      sumEl.textContent = "0 blocked";
      sumEl.style.color = "var(--mut)";
    } else {
      const parts = [];
      if (inheritedCount > 0) parts.push(`${inheritedCount} via group`);
      if (directOnlyCount > 0) parts.push(`${directOnlyCount} client`);
      sumEl.textContent = `${totalBlocked} blocked (${parts.join(", ")})`;
      sumEl.style.color = "var(--blk)";
    }
  }

  const q = (byId("ciSvcSearch")?.value || "").trim().toLowerCase();
  const visibleServices = (serviceCatalog || []).filter(s => {
    if (activeInspectorServiceCategory && s.category !== activeInspectorServiceCategory) return false;
    if (q) {
      const hay = `${s.name} ${s.category} ${(s.domains || []).join(" ")}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!visibleServices.length) {
    grid.innerHTML = `<div class="empty" style="grid-column:1/-1;padding:12px">No matching services in this view.</div>`;
    return;
  }

  grid.innerHTML = visibleServices.map(s => {
    const groupVia = inheritedMap[s.id] || "";
    const isLockedByGroup = Boolean(groupVia);
    const isClientBlocked = directSet.has(s.id);
    const policyGroup = isLockedByGroup ? groupsList.find(g => g.name === groupVia) : null;
    const timeScopeType = isLockedByGroup ? "group" : "client";
    const timeScopeId = isLockedByGroup ? String(policyGroup?.id || "") : String(activeInspectedClient.mac_address || activeInspectedClient.last_ip || "");
    const timeRule = getServiceTimePolicy(timeScopeType, timeScopeId, s.id);
    const hasTimedRule = Boolean(timeRule && timeRule.duration_mode !== "permanent");
    const isBlk = (hasEffectiveServiceList ? effectiveServiceSet.has(s.id) : (isLockedByGroup || isClientBlocked))
      || isTimedServiceBlocked(timeRule);

    const domList = Array.isArray(s.domains) ? s.domains : [];
    const pDom = s.primary_domain || domList[0] || "";
    const iconUrl = pDom ? `https://www.google.com/s2/favicons?domain=${encodeURIComponent(pDom)}&sz=64` : "";
    const mono = s.monogram || (s.name || "SV").slice(0, 2).toUpperCase();
    const bgCol = s.color || "#3dd6f5";

    const cardCls = `svc-card ${isBlk ? "blocked" : ""} ${isLockedByGroup ? "group-inherited" : ""}`.trim();
    const tip = isLockedByGroup
      ? `${s.name} is blocked via group "${groupVia}". Removing it here will change the group policy for every member.`
      : `${s.name} (${s.category}) — ${domList.join(", ")}`;

    const subHtml = isLockedByGroup
      ? `<span class="svc-lock-badge" title="Inherited from group ${esc(groupVia)}">Blocked via ${esc(groupVia)}</span>${!hasTimedRule ? `<span class="svc-always-active">Always active</span>` : ""}`
      : isClientBlocked
        ? `${!hasTimedRule ? `<span class="svc-always-active">Always active</span>` : ""}`
        : `<small>${esc(s.category)} • ${s.domain_count || domList.length} domains</small>`;

    const dataAttrs = `data-ci-svc-toggle="${esc(s.id)}" data-ci-svc-next="${isBlk ? 0 : 1}"${isLockedByGroup ? ` data-ci-svc-inherited="1" data-ci-svc-group="${esc(groupVia)}"` : ""}`;

    return `<div class="${cardCls}" ${dataAttrs} title="${esc(tip)}">
      <div class="svc-ico-wrap ${iconUrl ? "" : "fallback"}">
        ${iconUrl ? `<img class="svc-ico-img" src="${esc(iconUrl)}" alt="${esc(s.name)}" loading="lazy" onerror="this.parentElement.classList.add('fallback')">` : ""}
        <div class="svc-ico-fb" style="background:${esc(bgCol)}">${esc(mono)}</div>
      </div>
      <div class="svc-meta">
        <b>${esc(s.name)}</b>
        ${subHtml}
      </div>
      <button type="button" class="tg dan-tg" role="switch" aria-checked="${isBlk ? "true" : "false"}" aria-label="Block ${esc(s.name)}" tabindex="-1"></button>
      ${hasTimedRule ? `<div class="svc-card-time-status">${renderServiceTimeBadge(timeScopeType, timeScopeId, s.id, isBlk)}</div>` : !isLockedByGroup ? renderTimeScheduleControl({id: `client-${activeInspectedClient.mac_address || activeInspectedClient.last_ip}-${s.id}`}) : ""}
    </div>`;
  }).join("");
}

const pendingClientServiceToggles = new Set();
async function toggleClientServiceBlock(sid, nextBlk, timing = {duration_mode: "permanent"}, groupRemovalIds = []) {
  if (!activeInspectedClient || !sid) return;

  const ident = activeInspectedClient.mac_address || activeInspectedClient.last_ip;
  if (!ident) return;
  const pendingKey = `${ident}:${sid}`;
  if (pendingClientServiceToggles.has(pendingKey)) return;
  pendingClientServiceToggles.add(pendingKey);

  const prevList = Array.isArray(activeInspectedClient.blocked_service_ids)
    ? [...activeInspectedClient.blocked_service_ids]
    : [];
  if (!groupRemovalIds.length) {
    const curSet = new Set(prevList);
    if (nextBlk) curSet.add(sid);
    else curSet.delete(sid);
    activeInspectedClient.blocked_service_ids = [...curSet];
    renderInspectorServicesState();
  }

  try {
    let d;
    if (groupRemovalIds.length) {
      for (const groupId of groupRemovalIds) {
        d = await api(`/api/groups/${encodeURIComponent(groupId)}/services`, {
          group_id: groupId,
          service_id: sid,
          blocked: false
        });
        if (Array.isArray(d.groups)) groupsList = d.groups;
        if (Array.isArray(d.clients)) clientsList = d.clients;
        if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
        if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
        if (Array.isArray(d.timed_service_policies) && typeof timedServicePolicies !== "undefined") timedServicePolicies = d.timed_service_policies;
      }
      const refreshed = await api(`/api/clients/${encodeURIComponent(ident)}/services`, {client: ident});
      d = {...d, ...refreshed};
    } else {
      d = await api(`/api/clients/${encodeURIComponent(ident)}/services`, {
        client: ident,
        service_id: sid,
        blocked: nextBlk,
        ...timing
      });
    }
    if (d.client) {
      activeInspectedClient = d.client;
    }
    if (Array.isArray(d.clients)) clientsList = d.clients;
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (d.client_map && typeof d.client_map === "object") clientMap = d.client_map;
    if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
    if (Array.isArray(d.timed_service_policies) && typeof timedServicePolicies !== "undefined") timedServicePolicies = d.timed_service_policies;

    renderInspectorServicesState();
    const svcObj = (serviceCatalog || []).find(x => x.id === sid);
    const disp = activeInspectedClient.display_name || activeInspectedClient.last_ip || "client";
    toast(groupRemovalIds.length
      ? `Removed ${svcObj ? svcObj.name : sid} block from ${groupRemovalIds.length === 1 ? "the group" : `${groupRemovalIds.length} groups`}`
      : (nextBlk ? `Blocked ${svcObj ? svcObj.name : sid} for ${disp}` : `Unblocked ${svcObj ? svcObj.name : sid} for ${disp}`));
  } catch (err) {
    if (!groupRemovalIds.length) {
      activeInspectedClient.blocked_service_ids = prevList;
      renderInspectorServicesState();
    } else {
      try {
        const refreshed = await api(`/api/clients/${encodeURIComponent(ident)}/services`, {client: ident});
        if (refreshed.client) activeInspectedClient = refreshed.client;
        if (Array.isArray(refreshed.groups)) groupsList = refreshed.groups;
        if (Array.isArray(refreshed.timed_service_policies) && typeof timedServicePolicies !== "undefined") timedServicePolicies = refreshed.timed_service_policies;
        renderInspectorServicesState();
      } catch (_) {}
    }
    toast(err.message || "Failed to update client service block");
  } finally {
    pendingClientServiceToggles.delete(pendingKey);
  }
}

on(byId("ciSvcSearch"), "input", renderInspectorServicesState);
on(byId("ciSvcCatPills"), "click", e => {
  const btn = e.target.closest("[data-cicat]");
  if (!btn) return;
  activeInspectorServiceCategory = btn.dataset.cicat || "";
  $$("#ciSvcCatPills .cat-pill").forEach(b => b.classList.toggle("on", b === btn));
  renderInspectorServicesState();
});

on(byId("ciSvcGrid"), "click", async e => {
  if (e.target.closest(".time-schedule-control")) return;
  const card = e.target.closest("[data-ci-svc-toggle]");
  if (!card) return;
  const sid = card.dataset.ciSvcToggle;
  const nextBlk = Number(card.dataset.ciSvcNext) === 1;
  const isInherited = card.dataset.ciSvcInherited === "1" && !nextBlk;
  if (isInherited) {
    const groups = getClientGroupsBlockingService(activeInspectedClient, sid);
    if (!groups.length) {
      toast("This inherited service rule changed. Refresh the client inspector and try again.");
      return;
    }
    const names = groups.map(group => group.name || `Group #${group.id}`);
    const direct = (activeInspectedClient.blocked_service_ids || []).includes(sid);
    const directNote = direct ? " The client also has its own block, so this client may remain blocked after the group rule is removed." : "";
    const scope = names.length === 1 ? `group “${names[0]}”` : `groups “${names.join("”, “")}”`;
    const serviceName = (serviceCatalog || []).find(service => service.id === sid)?.name || sid;
    const message = `${serviceName} is blocked by ${scope}. Enabling it here removes the group block for every device in ${names.length === 1 ? "that group" : "those groups"}, not just this client.${directNote}`;
    const memberCount = group => {
      const reported = Number(group.member_count);
      if (Number.isFinite(reported) && reported > 0) return reported;
      const knownClients = (clientsList || []).filter(client =>
        (client.group_ids || client.groups?.map(item => item.id) || []).some(id => Number(id) === Number(group.id))
      );
      return knownClients.length || null;
    };
    const hasOtherMembers = groups.some(group => {
      const count = memberCount(group);
      return count == null || count > 1;
    });
    if (hasOtherMembers && !await confirmInApp({
        title: "Enable Service for the Group?",
        message,
        confirmLabel: "Enable for Everyone",
        danger: true
      })) return;
    toggleClientServiceBlock(sid, false, {duration_mode: "permanent"}, groups.map(group => group.id));
    return;
  }
  toggleClientServiceBlock(sid, nextBlk, readTimeScheduleControl(card.querySelector("[data-time-control]")));
});

async function handleInspectorOverrideClick(e) {
  const revBtn = e.target.closest("[data-ci-revoke-override]");
  if (revBtn) {
    revBtn.disabled = true;
    await revokeBypassById(revBtn.dataset.ciRevokeOverride);
    return;
  }

  const actionBtn = e.target.closest("[data-ci-action]");
  if (actionBtn && !actionBtn.disabled) {
    ciSelectedOverrideAction = actionBtn.dataset.ciAction || "bypass";
    renderInspectorBypassState();
    return;
  }

  const durBtn = e.target.closest("[data-ci-dur]");
  if (durBtn && !durBtn.disabled) {
    ciSelectedOverrideDur = durBtn.dataset.ciDur || "15m";
    renderInspectorBypassState();
    if (ciSelectedOverrideDur === "custom") {
      setTimeout(() => byId("ciCustomMins")?.focus(), 20);
    }
    return;
  }

  const applyBtn = e.target.closest("#ciApplyOverrideBtn");
  if (!applyBtn || applyBtn.disabled || !activeInspectedClient) return;

  const otype = ciSelectedOverrideAction || "bypass";
  const existingHit = findActiveOverrideForClientObj(activeInspectedClient, null);
  if (existingHit) {
    if (existingHit.via === "group") {
      const gLabel = existingHit.type === "block_all" ? "in Block All Access" : "on Temp Bypass";
      return toast(`Client is already ${gLabel} via group "${existingHit.groupName}"`);
    }
    if (existingHit.type === otype) {
      const cLabel = otype === "block_all" ? "in Block All Access" : "on Temp Bypass";
      return toast(`Client is already ${cLabel}`);
    }
  }

  let durStr = ciSelectedOverrideDur || "15m";
  if (durStr === "custom") {
    const mins = Math.max(1, Math.min(10080, +(byId("ciCustomMins")?.value || 45)));
    durStr = `${mins}m`;
  }
  const timing = readTimeScheduleControl(byId("ciOverrideControls")?.querySelector("[data-time-control]"));
  if (timing.duration) durStr = timing.duration;

  const targetIp = normalizeIpJs(
    activeInspectedClient.last_ip
    || (Array.isArray(activeInspectedClient.ips) && activeInspectedClient.ips[0])
    || ""
  );
  if (!targetIp) return toast("Could not determine client IP");

  applyBtn.disabled = true;
  await createPolicyOverrideRequest({
    client_ip: targetIp,
    duration: durStr,
    ...timing,
    reason: `Client Inspector (${durStr === "indefinite" ? "Indefinite" : durStr})`,
    override_type: otype,
    closeInspector: true
  });
  applyBtn.disabled = false;
}

on(byId("ciBypassWrap"), "click", handleInspectorOverrideClick);
on(byId("ciCustomMins"), "keydown", e => {
  if (e.key === "Enter") {
    e.preventDefault();
    byId("ciApplyOverrideBtn")?.click();
  }
});

on(byId("ciMetaGroups"), "click", e => {
  const popBtn = e.target.closest("[data-open-grp-pop]");
  if (popBtn && typeof openGroupPopover === "function") { e.stopPropagation(); openGroupPopover(popBtn, popBtn.dataset.openGrpPop); return; }
  const rmBtn = e.target.closest("[data-unassign-mac]");
  if (rmBtn && typeof unassignSingleGroup === "function") { e.stopPropagation(); unassignSingleGroup(rmBtn.dataset.unassignMac, rmBtn.dataset.unassignGid); }
});

async function refreshClientInspector(targetIdent = null) {
  const ident = targetIdent || activeInspectedClient?.last_ip || activeInspectedClient?.mac_address;
  if (!ident) return;
  try {
    const [d, fpRes] = await Promise.all([
      api(`/api/client-traffic?client=${encodeURIComponent(ident)}`),
      api(`/api/clients/${encodeURIComponent(ident)}/fingerprint`).catch(() => null)
    ]);
    if (d.server_time) {
      bypassServerTimeOffset = Number(d.server_time) - (Date.now() / 1000);
    }
    if (Array.isArray(d.groups) && d.groups.length) groupsList = d.groups;
    if (Array.isArray(d.services) && d.services.length) serviceCatalog = d.services;
    if (Array.isArray(d.timed_service_policies) && typeof timedServicePolicies !== "undefined") timedServicePolicies = d.timed_service_policies;
    const nextOverrides = d.active_overrides || d.active_bypasses;
    if (Array.isArray(nextOverrides)) {
      renderActiveOverrides(nextOverrides);
    }
    if (d.client) renderInspectorHeader(d.client, d.total_queries || 0, d.total_blocked || 0);
    const fpObj = fpRes || d.fingerprint;
    if (fpObj) renderInspectorFingerprintPanel(fpObj);
    inspectorQueries = Array.isArray(d.queries) ? d.queries : [];
    syncInspectorDomainDropdown();
    renderInspectorTrafficTable();
  } catch (e) {
    toast("Could not load client traffic");
  }
}

function openClientInspector(clientIpOrMac) {
  if (typeof isRegularUser === "function" && isRegularUser()) return;
  if (!clientIpOrMac || !clientInspectModal) return;
  ensureInspectorFingerprintPanel();
  ciSelectedOverrideAction = "bypass";
  ciSelectedOverrideDur = "15m";
  const prevIdent = activeInspectedClient?.last_ip || activeInspectedClient?.mac_address;
  if (prevIdent !== clientIpOrMac) {
    if (byId("ciFilterDomain")) byId("ciFilterDomain").innerHTML = `<option value="">All Domains</option>`;
    if (byId("ciFilterDomain")) byId("ciFilterDomain").value = "";
    if (byId("ciFilterAction")) byId("ciFilterAction").value = "";
  }
  clientInspectModal.hidden = false;
  const nip = normalizeIpJs(clientIpOrMac);
  const canonMeta = canonicalClientsMap[nip];
  const fromList = clientsList.find(c =>
    c.mac_address === clientIpOrMac
    || normalizeIpJs(c.last_ip || "") === nip
    || String(c.canonical_key || "").toLowerCase() === nip
    || String(c.display_name || "").trim().toLowerCase() === nip
  );
  const cached = clientMap[nip] || clientMap[clientIpOrMac] || fromList || (canonMeta ? {
    mac_address: canonMeta.mac_address || `ip:${(canonMeta.ips && canonMeta.ips[0]) || nip}`,
    last_ip: (canonMeta.ips && canonMeta.ips[0]) || nip,
    ips: canonMeta.ips || [nip],
    auto_hostname: "",
    custom_name: "",
    display_name: canonMeta.display_name || nip,
    canonical_key: canonMeta.key || nip,
    groups: canonMeta.groups || [{id: 1, name: "All", is_builtin: 1}],
    group_ids: Array.isArray(canonMeta.groups) ? canonMeta.groups.map(g => g.id) : [1],
    blocked_service_ids: [],
    group_blocked_services_map: {},
    selected_device_type: canonMeta.selected_device_type || null,
    device_type_label: canonMeta.device_type_label || "",
    device_type_short: canonMeta.device_type_short || "",
    last_seen: canonMeta.last_seen || (Date.now() / 1000),
    is_active: true
  } : {
    mac_address: `ip:${nip}`,
    last_ip: nip,
    ips: [nip],
    auto_hostname: "",
    custom_name: "",
    display_name: clientDisplayName(nip),
    groups: [{id: 1, name: "All", is_builtin: 1}],
    group_ids: [1],
    blocked_service_ids: [],
    group_blocked_services_map: {},
    selected_device_type: null,
    device_type_label: "",
    device_type_short: "",
    last_seen: Date.now() / 1000,
    is_active: true
  });
  renderInspectorHeader(cached, 0, 0);
  inspectorQueries = [];
  if (byId("tClientTraffic")) byId("tClientTraffic").innerHTML = `${CI_COLGROUP}<tbody><tr><td class="empty" colspan="5">Loading client traffic…</td></tr></tbody>`;
  refreshClientInspector(clientIpOrMac);
}

on(byId("ciCloseBtn"), "click", () => {
  if (clientInspectModal) clientInspectModal.hidden = true;
  if (byId("grpPop")) byId("grpPop").hidden = true;
  if (qwPop) qwPop.hidden = true;
});
on(byId("ciRefreshBtn"), "click", () => refreshClientInspector());
on(clientInspectModal, "click", e => {
  if (e.target === clientInspectModal) {
    clientInspectModal.hidden = true;
    if (byId("grpPop")) byId("grpPop").hidden = true;
    if (qwPop) qwPop.hidden = true;
  }
});
on(byId("ciSaveNameBtn"), "click", async () => {
  if (!activeInspectedClient || typeof saveClientCustomName !== "function") return;
  const ident = activeInspectedClient.mac_address || activeInspectedClient.last_ip;
  const updated = await saveClientCustomName(ident, byId("ciCustomNameIn")?.value);
  if (updated) await refreshClientInspector(updated.last_ip || updated.mac_address);
});
on(byId("ciCustomNameIn"), "keydown", e => { if (e.key === "Enter") { e.preventDefault(); byId("ciSaveNameBtn")?.click(); } });

on(byId("tClientTraffic"), "click", async e => {
  const qwBtn = e.target.closest("[data-qw-open]");
  if (qwBtn) {
    e.stopPropagation();
    openQuickWhitelistPopover(qwBtn, qwBtn.dataset.qwOpen, qwBtn.dataset.qwClient || activeInspectedClient?.last_ip || "");
    return;
  }
  const btn = e.target.closest("[data-ci-toggle]");
  if (!btn) return;
  const act = btn.dataset.ciToggle, d = btn.dataset.domain;
  btn.disabled = true;
  try {
    if (act === "block") {
      await api("/api/whitelist", {action:"add", domain:d, rule_action:"block", group_ids:[1], source:"Blocked via Client Inspector"});
      toast(`${d} added as Block rule (All)`);
    } else {
      await api("/api/whitelist", {action:"add", domain:d, rule_action:"allow", group_ids:[1], source:"Allowed via Client Inspector"});
      allowed.add(d);
      toast(`${d} added as Allow rule (All)`);
    }
    await refreshClientInspector();
    if (isPolicyViewActive() && typeof loadWhitelist === "function") loadWhitelist();
  } catch (err) {
    btn.disabled = false;
    toast("Action failed");
  }
});

/* ---- Clear Query History Modal ---- */
const clrModal = byId("clrModal");
on(byId("clrh"), "click", () => { if (clrModal) clrModal.hidden = false; });
on(byId("clrCancelBtn"), "click", () => { if (clrModal) clrModal.hidden = true; });
on(clrModal, "click", e => { if (e.target === clrModal) clrModal.hidden = true; });
on(byId("clrConfirmBtn"), "click", async () => {
  const btn = byId("clrConfirmBtn");
  btn.disabled = true;
  try {
    await api("/api/verdicts", {action:"clear_history"});
    rows = []; seen.clear(); prevA = null; prevC = null; chC.series = []; chC.hist = []; chA.hist = []; clientShownKeys = new Set(); clientOtherKeys = [];
    Object.keys(clientLastActiveSec).forEach(k => delete clientLastActiveSec[k]);
    renderAnomalyAlerts([]);
    if (clrModal) clrModal.hidden = true;
    toast("Query history cleared");
    window.BastionHistorySettings?.checkPending();
    poll();
    if (history24Enabled) refresh24HourCharts();
  } catch (e) {
    toast("Failed to clear query history");
  }
  btn.disabled = false;
});

/* ---- First-Sync Warning: shown while no blocklist feed rules are loaded ---- */
function renderFeedSyncBanner(stats) {
  const banner = byId("feedSyncBanner");
  if (!banner) return;
  const missing = stats?.total_rules === 0;
  banner.hidden = !missing;
  if (!missing) return;
  const shield = stats.shield || stats.gravity || {};
  const admin = isAdminUser();
  let message;
  if (shield.updating) {
    message = "A sync is in progress. Feed blocking starts when it completes successfully.";
  } else {
    message = "Feed-based blocking is not active. Your own Allow / Deny block rules still apply. "
      + (admin
        ? "Open Blocklists, check that at least one feed is enabled, and click Sync Shield."
        : "Ask an administrator to sync the blocklists.");
    if (shield.last_error) message += " The last sync reported an error.";
  }
  const text = byId("feedSyncBannerText");
  if (text && text.textContent !== message) text.textContent = message;
  const button = byId("feedSyncBannerBtn");
  if (button) button.hidden = !admin;
}

/* ---- Non-Overlapping 1-Second In-Memory Telemetry Polling ---- */
async function poll() {
  if (inFlightPoll) return;
  const pollStartedAt = performance.now();
  inFlightPoll = true;
  let statsReceived = false;
  try {
    const s = await api("/api/stats");
    statsReceived = true;
    latestDashboardStats = s;
    renderFeedSyncBanner(s);
    if (enforcementAssuranceModal && !enforcementAssuranceModal.hidden) renderEnforcementAssurance(s);
    const now = performance.now();
    const serverNowSec = Number(s.server_time || (Date.now() / 1000));
    bypassServerTimeOffset = serverNowSec - (Date.now() / 1000);

    if (s.client_map && typeof s.client_map === "object") clientMap = s.client_map;
    if (s.canonical_clients && typeof s.canonical_clients === "object") canonicalClientsMap = s.canonical_clients;
    if (Array.isArray(s.groups) && s.groups.length) groupsList = s.groups;
    if (Array.isArray(s.services) && s.services.length) serviceCatalog = s.services;
    const polledOverrides = s.active_overrides || s.active_bypasses;
    if (Array.isArray(polledOverrides)) {
      renderActiveOverrides(polledOverrides);
    }
    if (Array.isArray(s.anomalies)) {
      renderAnomalyAlerts(s.anomalies);
    }
    if (s.security && typeof ingestSecurityStatusFromStats === "function") {
      ingestSecurityStatusFromStats(s.security);
    }

    rows = (Array.isArray(s.recent_queries) ? s.recent_queries : []).map(r => {
      const nip = normalizeIpJs(r.client_ip);
      r.client_ip = nip;
      const k = String(r.timestamp || "") + String(r.domain || "") + nip;
      r._n = seen.size > 0 && !seen.has(k);
      seen.add(k);
      return r;
    });
    ensureTopClientUI();
    aggregateTopClientRankings(rows, s.canonical_client_action_counts, s.top_domain_action_counts);
    if (seen.size > 800) {
      seen.clear();
      rows.forEach(r => seen.add(String(r.timestamp || "") + String(r.domain || "") + r.client_ip));
    }

    const canonCounts = {};
    const canonLastSeen = {};

    if (s.canonical_client_counts && typeof s.canonical_client_counts === "object") {
      for (const [ckey, cnt] of Object.entries(s.canonical_client_counts)) {
        const normKey = String(ckey || "").trim().toLowerCase();
        if (normKey) canonCounts[normKey] = (canonCounts[normKey] || 0) + Number(cnt || 0);
      }
    } else if (s.client_counts && typeof s.client_counts === "object") {
      for (const [rawIp, cnt] of Object.entries(s.client_counts)) {
        const {key} = getCanonicalClientInfo(rawIp);
        if (key) canonCounts[key] = (canonCounts[key] || 0) + Number(cnt || 0);
      }
    }

    if (s.canonical_last_seen && typeof s.canonical_last_seen === "object") {
      for (const [ckey, ts] of Object.entries(s.canonical_last_seen)) {
        const normKey = String(ckey || "").trim().toLowerCase();
        const numTs = Number(ts);
        if (normKey && !isNaN(numTs)) {
          canonLastSeen[normKey] = Math.max(canonLastSeen[normKey] || 0, numTs);
          clientLastActiveSec[normKey] = Math.max(clientLastActiveSec[normKey] || 0, numTs);
        }
      }
    } else if (s.client_last_seen && typeof s.client_last_seen === "object") {
      for (const [rawIp, ts] of Object.entries(s.client_last_seen)) {
        const {key} = getCanonicalClientInfo(rawIp);
        const numTs = Number(ts);
        if (key && !isNaN(numTs)) {
          canonLastSeen[key] = Math.max(canonLastSeen[key] || 0, numTs);
          clientLastActiveSec[key] = Math.max(clientLastActiveSec[key] || 0, numTs);
        }
      }
    }

    rows.forEach(r => {
      if (r.client_ip && r.timestamp) {
        const {key} = getCanonicalClientInfo(r.client_ip);
        const tsSec = Number(r.timestamp) > 1e12 ? Number(r.timestamp) / 1000 : Number(r.timestamp);
        if (key && !isNaN(tsSec)) {
          canonLastSeen[key] = Math.max(canonLastSeen[key] || 0, tsSec);
          clientLastActiveSec[key] = Math.max(clientLastActiveSec[key] || 0, tsSec);
        }
      }
    });

    let A = s.action_counts;
    if (!(A && typeof A === "object")) {
      A = null;
      rows.filter(r => r._n).forEach(r => {
        const foldedAct = r.action === "guard" ? "allow" : (r.action || "allow");
        acc.a[foldedAct] = (acc.a[foldedAct] || 0) + 1;
      });
      A = acc.a;
    }
    const rawActionCounts = A;
    A = {
      allow: Number(rawActionCounts.allow || 0) + Number(rawActionCounts.allowed || 0) + Number(rawActionCounts.guard || 0),
      block_static: Object.entries(rawActionCounts).reduce((sum, [action, amount]) =>
        sum + (String(action).toLowerCase().includes("block") ? Number(amount || 0) : 0), 0)
    };

    const dt = Math.max(0.25, (now - prevT) / 1000);
    if (!dashboardChartsHydrated || !prevA || dashboardChartResumePending || (prevT && now - prevT > POLL * 3)) {
      hydrateDashboardChartsFromHistory(s, now, serverNowSec);
      dashboardChartResumePending = false;
    } else if (prevA) {
      const ra = {}, rc = {};
      for (const [k] of ACT) ra[k] = Math.max(0, (A[k] || 0) - (prevA[k] || 0)) / dt;

      const candidateKeys = new Set([...Object.keys(canonCounts), ...Object.keys(clientLastActiveSec)]);
      for (const ckey of candidateKeys) {
        if (!ckey) continue;
        const deltaQueries = Math.max(0, (canonCounts[ckey] || 0) - ((prevC || {})[ckey] || 0));
        if (deltaQueries > 0) clientLastActiveSec[ckey] = serverNowSec;
        const lastSeen = clientLastActiveSec[ckey] || 0;
        if ((serverNowSec - lastSeen) > CLIENT_IDLE_TIMEOUT_SEC) continue;

        rc[ckey] = (rc[ckey] || 0) + deltaQueries / dt;
      }

      refreshClientSeries(Object.keys(rc));
      if (clientOtherKeys.length) {
        let otherRate = 0;
        for (const [k, val] of Object.entries(rc)) if (!clientShownKeys.has(k)) otherRate += val;
        rc.other = otherRate;
      }

      push(chA, ra, now);
      push(chC, rc, now);
    }

    prevA = {...A};
    prevC = {...canonCounts};
    prevT = now;
    window.BastionClientViews?.ingestStats(s, now);
    legend(chA, byId("lgA"));
    legend(chC, byId("lgC"));

    refreshOthersPopup();

    const tq = Number(s.total_queries || 0), tb = Number(s.total_blocked || 0), rate = tq ? tb / tq * 100 : 0;
    updateQueryActionStats(tq, tb, rate, s.total_rules, s.telemetry?.latency_ms, s.telemetry, s.cache_stats, s.uptime_seconds);

    await applyConnectedBackendStatus(s, pollStartedAt);
    if (history24Enabled) draw24HourCharts();
    const sh = s.shield || s.gravity;
    if (sh && typeof renderShieldState === "function") renderShieldState(sh);
    if (s.cache_stats && typeof renderCacheStats === "function") renderCacheStats(s.cache_stats);
    syncFilterOptions(s);
    renderRows();

  } catch (e) {
    console.error("Bastion dashboard stats refresh failed", e);
    if (!statsReceived) setBackendConnectionStatus(false);
  } finally {
    inFlightPoll = false;
  }
}
