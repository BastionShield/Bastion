/* ---- Bastion Login, First-Run Bootstrap, Profile & RBAC UI (`auth.js`) ---- */

let currentUser = null;
let authNeedsBootstrap = false;
let authModalForcedPassword = false;
let authSessionReadyPromise = null;
let authSessionChecked = false;
let authRenderedMode = "";
let usersAdminList = [];
let adminPasswordResetModal = null;
let adminPasswordResetTarget = null;
let adminPasswordResetReturnFocus = null;

function isAdminUser() {
  return Boolean(currentUser && String(currentUser.role).toLowerCase() === "admin");
}

function isRegularUser() {
  return Boolean(currentUser && String(currentUser.role).toLowerCase() !== "admin");
}

function getScopedDevicesForCurrentUser() {
  if (!isRegularUser()) return [];
  const devs = Array.isArray(currentUser.assigned_devices) ? currentUser.assigned_devices : [];
  return devs.map(d => String(d || "").trim().toLowerCase()).filter(Boolean);
}

function isDeviceAllowedForCurrentUser(ip = "", mac = "", label = "") {
  if (!currentUser) return false;
  if (isAdminUser()) return true;
  const scoped = getScopedDevicesForCurrentUser();
  if (!scoped.length) return true;
  const scopedSet = new Set(scoped);
  const nip = typeof normalizeIpJs === "function" ? normalizeIpJs(ip) : String(ip || "").trim().toLowerCase();
  const cands = new Set();
  if (nip) {
    cands.add(nip);
    cands.add(`ip:${nip}`);
  }
  if (mac) cands.add(String(mac).trim().toLowerCase());
  if (label) cands.add(String(label).trim().toLowerCase());
  for (const c of cands) {
    if (scopedSet.has(c)) return true;
  }
  return false;
}

function scopeClientRecordForCurrentUser(c) {
  if (!c || isAdminUser()) return c;
  const scoped = getScopedDevicesForCurrentUser();
  if (!scoped.length) return c;
  const ips = Array.isArray(c.ips) ? c.ips : [];
  const matchedAnyIp = ips.some(ip => isDeviceAllowedForCurrentUser(ip, c.mac_address, c.display_name));
  if (!matchedAnyIp && !isDeviceAllowedForCurrentUser(c.last_ip, c.mac_address, c.display_name)) {
    return null;
  }
  const filteredIps = ips.filter(ip => isDeviceAllowedForCurrentUser(ip, c.mac_address, c.display_name));
  return {
    ...c,
    ips: filteredIps.length ? filteredIps : ips,
    last_ip: filteredIps[0] || c.last_ip
  };
}

function ensureAuthGateOverlay() {
  let gate = byId("authGateOverlay");
  if (gate) return gate;
  gate = document.createElement("div");
  gate.id = "authGateOverlay";
  gate.className = "auth-gate";
  gate.hidden = true;
  document.body.appendChild(gate);
  return gate;
}

function renderAuthBrand() {
  return `
    <div class="auth-brand-lockup" aria-label="Bastion network protection">
      <img class="auth-owl-mark" src="/static/bastion-owl.svg" alt="Bastion owl guardian" width="78" height="78">
      <span class="auth-brand-name">BASTION<span>NETWORK DEFENSE</span></span>
    </div>`;
}

function applyBastionBranding() {
  const owlSrc = "/static/bastion-owl.svg?v=1";
  ["brandNav", "brandMob"].forEach(id => {
    const brand = document.getElementById(id);
    if (!brand) return;
    const oldMark = brand.querySelector("svg, img");
    const mark = document.createElement("img");
    mark.className = "brand-owl-icon";
    mark.src = owlSrc;
    mark.alt = "";
    mark.width = id === "brandMob" ? 24 : 26;
    mark.height = id === "brandMob" ? 24 : 26;
    mark.setAttribute("aria-hidden", "true");
    if (oldMark) oldMark.replaceWith(mark);
    else brand.prepend(mark);
  });

  const favicon = document.head.querySelector('link[rel~="icon"]') || document.createElement("link");
  favicon.rel = "icon";
  favicon.type = "image/svg+xml";
  favicon.href = owlSrc;
  if (!favicon.isConnected) document.head.appendChild(favicon);

  const touchIcon = document.head.querySelector('link[rel="apple-touch-icon"]') || document.createElement("link");
  touchIcon.rel = "apple-touch-icon";
  touchIcon.sizes = "180x180";
  touchIcon.href = "/static/apple-touch-icon.png?v=1";
  if (!touchIcon.isConnected) document.head.appendChild(touchIcon);

  const upsertMeta = (name, content) => {
    let meta = document.head.querySelector(`meta[name="${name}"]`);
    if (!meta) {
      meta = document.createElement("meta");
      meta.name = name;
      document.head.appendChild(meta);
    }
    meta.content = content;
  };
  upsertMeta("apple-mobile-web-app-title", "Bastion");
  upsertMeta("apple-mobile-web-app-capable", "yes");
  upsertMeta("apple-mobile-web-app-status-bar-style", "black-translucent");
}

applyBastionBranding();

function renderAuthGate() {
  const gate = ensureAuthGateOverlay();
  if (!gate) return;

  if (currentUser && !currentUser.must_change_password && !authModalForcedPassword) {
    authRenderedMode = "";
    gate.hidden = true;
    gate.classList.remove("show");
    document.body.classList.remove("auth-locked");
    return;
  }

  const nextMode = (currentUser && currentUser.must_change_password)
    ? "force_pw"
    : (authNeedsBootstrap ? "bootstrap" : "login");

  const activeEl = document.activeElement;
  const isEditingInput = Boolean(
    activeEl &&
    gate.contains(activeEl) &&
    (activeEl.tagName === "INPUT" || activeEl.tagName === "TEXTAREA" || activeEl.tagName === "SELECT")
  );
  if (isEditingInput && authRenderedMode === nextMode) {
    return;
  }

  document.body.classList.add("auth-locked");
  gate.hidden = false;
  gate.classList.add("show");

  if (authRenderedMode === nextMode && gate.childElementCount > 0) {
    return;
  }
  authRenderedMode = nextMode;

  if (nextMode === "force_pw") {
    gate.innerHTML = `
      <div class="auth-card">
        ${renderAuthBrand()}
        <div class="auth-head">
          <span class="auth-badge warn">PASSWORD UPDATE REQUIRED</span>
          <h2>Set Your New Password</h2>
          <p>Signed in as <b class="mono">${esc(currentUser.username)}</b>. Please set a new password before continuing.</p>
        </div>
        <form id="authForcePwForm" class="auth-form">
          <div class="set-row">
            <label class="lbl" for="authForceDispIn">Display Name</label>
            <input id="authForceDispIn" value="${esc(currentUser.display_name || currentUser.username)}" required>
          </div>
          <div class="set-row">
            <label class="lbl" for="authForceNewPwIn">New Password (min 6 chars)</label>
            <input id="authForceNewPwIn" type="password" autocomplete="new-password" required minlength="6" placeholder="Enter new password">
          </div>
          <div class="set-row">
            <label class="lbl" for="authForceConfirmPwIn">Confirm New Password</label>
            <input id="authForceConfirmPwIn" type="password" autocomplete="new-password" required minlength="6" placeholder="Re-enter new password">
          </div>
          <div id="authFormError" class="auth-err hidden" hidden></div>
          <div class="auth-actions">
            <button type="button" class="btn" id="authForceLogoutBtn">Sign Out</button>
            <button type="submit" class="btn pri" id="authForceSubmitBtn">Update Password</button>
          </div>
        </form>
      </div>
    `;
    bindAuthGateEvents();
    return;
  }

  if (nextMode === "bootstrap") {
    gate.innerHTML = `
      <div class="auth-card">
        ${renderAuthBrand()}
        <div class="auth-head">
          <span class="auth-badge">FIRST-RUN SETUP</span>
          <h2>Create Bastion Admin Account</h2>
          <p>No user accounts exist yet in <code>shield.db</code>. Create your administrator account to secure Bastion.</p>
        </div>
        <form id="authBootstrapForm" class="auth-form">
          <div class="set-row">
            <label class="lbl" for="authBootUserIn">Admin Username</label>
            <input id="authBootUserIn" class="mono" autocomplete="username" required minlength="2" placeholder="admin">
          </div>
          <div class="set-row">
            <label class="lbl" for="authBootDispIn">Display Name (Optional)</label>
            <input id="authBootDispIn" placeholder="Home Lab Admin">
          </div>
          <div class="set-row">
            <label class="lbl" for="authBootPwIn">Password (min 6 chars)</label>
            <input id="authBootPwIn" type="password" autocomplete="new-password" required minlength="6" placeholder="Choose a strong password">
          </div>
          <div class="set-row">
            <label class="lbl" for="authBootPw2In">Confirm Password</label>
            <input id="authBootPw2In" type="password" autocomplete="new-password" required minlength="6" placeholder="Repeat password">
          </div>
          <div id="authFormError" class="auth-err hidden" hidden></div>
          <div class="auth-actions">
            <button type="submit" class="btn pri" style="width:100%" id="authBootSubmitBtn">Create Admin &amp; Sign In</button>
          </div>
        </form>
      </div>
    `;
    bindAuthGateEvents();
    return;
  }

  gate.innerHTML = `
    <div class="auth-card">
      ${renderAuthBrand()}
      <div class="auth-head">
        <span class="auth-badge">BASTION ACCESS</span>
        <h2>Sign In to Bastion</h2>
        <p>Authenticate with your home-lab account to view telemetry and manage DNS policies.</p>
      </div>
      <form id="authLoginForm" class="auth-form">
        <div class="set-row">
          <label class="lbl" for="authLoginUserIn">Username</label>
          <input id="authLoginUserIn" class="mono" autocomplete="username" required placeholder="username">
        </div>
        <div class="set-row">
          <label class="lbl" for="authLoginPwIn">Password</label>
          <input id="authLoginPwIn" type="password" autocomplete="current-password" required placeholder="••••••••">
        </div>
        <div id="authFormError" class="auth-err hidden" hidden></div>
        <div class="auth-actions">
          <button type="submit" class="btn pri" style="width:100%" id="authLoginSubmitBtn">Sign In</button>
        </div>
      </form>
    </div>
  `;
  bindAuthGateEvents();
}

function showAuthGateError(msg) {
  const errEl = byId("authFormError");
  if (!errEl) return;
  errEl.textContent = msg || "Authentication failed";
  errEl.classList.remove("hidden");
  errEl.hidden = false;
}

function bindAuthGateEvents() {
  const bootForm = byId("authBootstrapForm");
  if (bootForm && bootForm.dataset.bound !== "1") {
    bootForm.dataset.bound = "1";
    bootForm.addEventListener("submit", async e => {
      e.preventDefault();
      const username = (byId("authBootUserIn")?.value || "").trim();
      const display_name = (byId("authBootDispIn")?.value || "").trim();
      const password = byId("authBootPwIn")?.value || "";
      const confirmPw = byId("authBootPw2In")?.value || "";
      if (password !== confirmPw) return showAuthGateError("Passwords do not match");
      const btn = byId("authBootSubmitBtn");
      if (btn) btn.disabled = true;
      try {
        const res = await api("/api/auth/bootstrap", {username, display_name, password});
        currentUser = res.user || null;
        authNeedsBootstrap = false;
        authRenderedMode = "";
        renderAuthGate();
        applyRbacUiState();
        mountUserProfilePanel();
        if (currentUser && !currentUser.must_change_password && typeof startDashboardPolling === "function") startDashboardPolling();
        toast(`Welcome, ${currentUser?.display_name || currentUser?.username}`);
      } catch (err) {
        showAuthGateError(err.message || "Bootstrap failed");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  const loginForm = byId("authLoginForm");
  if (loginForm && loginForm.dataset.bound !== "1") {
    loginForm.dataset.bound = "1";
    loginForm.addEventListener("submit", async e => {
      e.preventDefault();
      const username = (byId("authLoginUserIn")?.value || "").trim();
      const password = byId("authLoginPwIn")?.value || "";
      const btn = byId("authLoginSubmitBtn");
      if (btn) btn.disabled = true;
      try {
        const res = await api("/api/auth/login", {username, password});
        currentUser = res.user || null;
        authNeedsBootstrap = false;
        authRenderedMode = "";
        renderAuthGate();
        applyRbacUiState();
        mountUserProfilePanel();
        if (currentUser && !currentUser.must_change_password && typeof startDashboardPolling === "function") startDashboardPolling();
        toast(`Signed in as ${currentUser?.display_name || currentUser?.username}`);
      } catch (err) {
        showAuthGateError(err.message || "Invalid username or password");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  const forceForm = byId("authForcePwForm");
  if (forceForm && forceForm.dataset.bound !== "1") {
    forceForm.dataset.bound = "1";
    forceForm.addEventListener("submit", async e => {
      e.preventDefault();
      const display_name = (byId("authForceDispIn")?.value || "").trim();
      const new_password = byId("authForceNewPwIn")?.value || "";
      const confirmPw = byId("authForceConfirmPwIn")?.value || "";
      if (new_password !== confirmPw) return showAuthGateError("New passwords do not match");
      const btn = byId("authForceSubmitBtn");
      if (btn) btn.disabled = true;
      try {
        const res = await api("/api/auth/profile", {display_name, new_password});
        currentUser = res.user || null;
        authRenderedMode = "";
        renderAuthGate();
        applyRbacUiState();
        mountUserProfilePanel();
        if (currentUser && !currentUser.must_change_password && typeof startDashboardPolling === "function") startDashboardPolling();
        toast("Password updated");
      } catch (err) {
        showAuthGateError(err.message || "Failed to update password");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  const forceLogout = byId("authForceLogoutBtn");
  if (forceLogout && forceLogout.dataset.bound !== "1") {
    forceLogout.dataset.bound = "1";
    forceLogout.addEventListener("click", () => logoutCurrentUser());
  }
}

async function logoutCurrentUser() {
  try {
    await api("/api/auth/logout", {});
  } catch (_) {}
  currentUser = null;
  usersAdminList = [];
  settingsPanelDataLoaded = false;
  if (typeof defConfigLoaded !== "undefined") defConfigLoaded = false;
  if (typeof experimentalRulesLoaded !== "undefined") experimentalRulesLoaded = false;
  authRenderedMode = "";
  if (typeof stopDashboardPolling === "function") stopDashboardPolling();
  renderNavUserControls();
  renderAuthGate();
  toast("Signed out");
}

function renderNavUserControls() {
  const navEl = document.querySelector("nav");
  if (!navEl) return;
  if (!currentUser) {
    byId("navUserSection")?.remove();
    return;
  }

  let section = byId("navUserSection");
  if (!section) {
    section = document.createElement("div");
    section.id = "navUserSection";
    section.className = "nav-user-section";
    const settingsGroup = byId("navSettingsGroup");
    const spacer = navEl.querySelector(".sp");
    if (settingsGroup) settingsGroup.insertAdjacentElement("afterend", section);
    else if (spacer) spacer.insertAdjacentElement("beforebegin", section);
    else navEl.appendChild(section);
    section.addEventListener("click", event => {
      if (event.target.closest("#navLogoutBtn")) openLogoutConfirmModal();
      else if (event.target.closest("#navUserProfileBtn")) openUserProfileSettings();
    });
  }

  const roleTag = isAdminUser() ? "ADMIN" : "USER";
  const namePill = isAdminUser()
    ? `<button type="button" class="nav-user-chip nav-user-profile-link" id="navUserProfileBtn" title="Open Users & Access" aria-label="Open Users & Access">`
    : `<div class="nav-user-chip" title="${esc(currentUser.display_name || currentUser.username)}">`;
  const namePillClose = isAdminUser() ? "</button>" : "</div>";
  section.innerHTML = `
    <button type="button" class="nav-user-logout" id="navLogoutBtn" title="Log out of Bastion" aria-haspopup="dialog">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
        <circle cx="12" cy="8" r="4"/><path d="M4 21v-2a8 8 0 0 1 16 0v2"/>
      </svg>
      <span>Logout</span>
    </button>
    ${namePill}
      <b class="nu-name">${esc(currentUser.display_name || currentUser.username)}</b>
      <span class="nu-role ${isAdminUser() ? "admin" : "user"}">${roleTag}</span>
    ${namePillClose}
  `;
}

function openUserProfileSettings() {
  if (!isAdminUser()) return;
  if (typeof show === "function") show("settings");
  if (typeof selectSettingsTab === "function") selectSettingsTab("account");
  const profilePanel = document.querySelector('#unifiedSettingsShell [data-settings-panel="account"]');
  profilePanel?.scrollIntoView({behavior: "smooth", block: "start"});
  byId("profDispNameIn")?.focus({preventScroll: true});
}

function ensureLogoutConfirmModal() {
  let modal = byId("logoutConfirmModal");
  if (modal) return modal;
  modal = document.createElement("div");
  modal.id = "logoutConfirmModal";
  modal.className = "modal-backdrop logout-confirm-backdrop";
  modal.hidden = true;
  modal.setAttribute("role", "dialog");
  modal.setAttribute("aria-modal", "true");
  modal.setAttribute("aria-labelledby", "logoutConfirmTitle");
  modal.innerHTML = `
    <div class="logout-confirm-card">
      <div class="logout-owl-glow">
        <img src="/static/bastion-owl.svg?v=1" alt="Bastion owl mascot" width="92" height="92">
      </div>
      <div class="logout-confirm-brand">BASTION <span>NETWORK DEFENSE</span></div>
      <h2 id="logoutConfirmTitle">Log out?</h2>
      <p>Are you sure you want to log out of Bastion?</p>
      <div class="logout-confirm-actions">
        <button type="button" class="btn" id="logoutCancelBtn">Stay signed in</button>
        <button type="button" class="btn pri" id="logoutConfirmBtn">Log out</button>
      </div>
    </div>
  `;
  document.body.appendChild(modal);
  modal.addEventListener("click", event => {
    if (event.target === modal || event.target.closest("#logoutCancelBtn")) closeLogoutConfirmModal();
    if (event.target.closest("#logoutConfirmBtn")) {
      closeLogoutConfirmModal();
      logoutCurrentUser();
    }
  });
  return modal;
}

let logoutModalPreviousFocus = null;
function openLogoutConfirmModal() {
  const modal = ensureLogoutConfirmModal();
  logoutModalPreviousFocus = document.activeElement;
  modal.hidden = false;
  byId("logoutCancelBtn")?.focus();
  document.addEventListener("keydown", handleLogoutModalKeydown);
}

function closeLogoutConfirmModal() {
  const modal = byId("logoutConfirmModal");
  if (!modal) return;
  modal.hidden = true;
  document.removeEventListener("keydown", handleLogoutModalKeydown);
  if (logoutModalPreviousFocus?.isConnected) logoutModalPreviousFocus.focus();
}

function handleLogoutModalKeydown(event) {
  if (event.key === "Escape") {
    event.preventDefault();
    closeLogoutConfirmModal();
    return;
  }
  if (event.key === "Tab") {
    const modal = byId("logoutConfirmModal");
    const focusable = modal ? [...modal.querySelectorAll("button:not([disabled])")] : [];
    if (focusable.length < 2) return;
    const first = focusable[0], last = focusable[focusable.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }
}

function applyRbacUiState() {
  if (!currentUser) return;
  if (typeof restoreUserAppearance === "function") restoreUserAppearance(currentUser);
  const admin = isAdminUser();
  if (byId("defenseOperationalStatus")) byId("defenseOperationalStatus").hidden = !admin;
  const picker = byId("settingsSectionSelect");
  if (picker) [...picker.options].forEach(option => {
    option.hidden = !admin && option.value !== "appearance";
    option.disabled = option.hidden;
  });
  document.body.classList.toggle("rbac-readonly", !admin);
  if (typeof setup24HourChartToggle === "function") setup24HourChartToggle();

  const mutatingSelectors = [
    "#aiToggleBtn",
    "#dis",
    "#emergencyKillButton",
    "#emergencyLockDisableButton",
    "#clrh",
    "#historySettingsBtn",
    "#openCreateGrpBtn",
    "#scanArpBtn",
    "#bpApplyBtn",
    "#svcBlockViewBtn",
    "#svcUnblockAllBtn",
    "#nbAddAllowBtn",
    "#nbAddBlockBtn",
    "#nbPreviewRegex",
    "#forceRefreshShieldBtn",
    "#syncShieldBtn",
    "#blPendingSyncNowBtn",
    "#badd",
    "#purgeAiBtn",
    "#saveExpSettingsBtn",
    "#flushDnsCacheBtn",
    "#save"
  ];
  mutatingSelectors.forEach(sel => {
    const el = document.querySelector(sel);
    if (!el) return;
    el.disabled = !admin;
    el.setAttribute("aria-disabled", admin ? "false" : "true");
    if (!admin) el.classList.add("rbac-hidden-ctl");
    else el.classList.remove("rbac-hidden-ctl");
  });

  const navEl = document.querySelector("nav");
  renderNavUserControls();

  if (!admin) {
    if (typeof clearClientScopedDashboardCache === "function") clearClientScopedDashboardCache();
    const allowedViews = new Set(["overview", "settings"]);
    navEl?.querySelectorAll("[data-v]").forEach(button => {
      button.hidden = !allowedViews.has(button.dataset.v);
    });
    const settingsButton = byId("navSettingsToggle");
    if (settingsButton) {
      const label = settingsButton.querySelector("span");
      if (label) label.textContent = "Appearance";
      settingsButton.setAttribute("aria-label", "Open Appearance");
    }
    document.querySelectorAll("#unifiedSettingsShell [data-settings-tab]").forEach(tab => {
      const allowed = tab.dataset.settingsTab === "appearance";
      tab.hidden = !allowed;
      tab.setAttribute("aria-hidden", allowed ? "false" : "true");
    });
    document.querySelectorAll("#unifiedSettingsShell [data-settings-panel]").forEach(panel => {
      panel.hidden = panel.dataset.settingsPanel !== "appearance";
    });
    const settingsHeading = document.querySelector("#unifiedSettingsShell .unified-settings-heading h1");
    const settingsDescription = document.querySelector("#unifiedSettingsShell .unified-settings-heading p");
    if (settingsHeading) settingsHeading.textContent = "Appearance";
    if (settingsDescription) settingsDescription.textContent = "Customize Bastion’s appearance.";
    if (typeof selectSettingsTab === "function") selectSettingsTab("appearance");
    if (typeof show === "function") show("overview");
  } else {
    const settingsButton = byId("navSettingsToggle");
    const label = settingsButton?.querySelector("span");
    if (label) label.textContent = "Settings";
    navEl?.querySelectorAll("[data-v]").forEach(button => { button.hidden = false; });
    document.querySelectorAll("#unifiedSettingsShell [data-settings-tab]").forEach(tab => {
      tab.hidden = false;
      tab.removeAttribute("aria-hidden");
    });
    const settingsHeading = document.querySelector("#unifiedSettingsShell .unified-settings-heading h1");
    const settingsDescription = document.querySelector("#unifiedSettingsShell .unified-settings-heading p");
    if (settingsHeading) settingsHeading.textContent = "Settings";
    if (settingsDescription) settingsDescription.textContent = "Manage DNS, filtering, threat detection, event forwarding, and user access.";
  }
}

function mountUserProfilePanel() {
  if (!currentUser) return;
  const settingsShell = byId("unifiedSettingsShell");
  const targetParent = settingsShell?.querySelector('[data-settings-panel="account"]') || settingsShell || byId("v-settings");
  if (!targetParent) return;

  let card = byId("userProfileAccountCard");
  if (!card) {
    card = document.createElement("div");
    card.id = "userProfileAccountCard";
    card.className = "card";
    card.style.marginTop = "16px";
  }
  if (card.parentElement !== targetParent) targetParent.appendChild(card);

  const scopedDevs = Array.isArray(currentUser.assigned_devices) ? currentUser.assigned_devices : [];
  // Only IP entries grant access; MAC or name entries saved by earlier builds do not.
  const isIpEntry = value => {
    const entry = String(value).trim().toLowerCase().replace(/^ip:/, "");
    if (/^([0-9a-f]{1,2}[:-]){5}[0-9a-f]{1,2}$/.test(entry)) return false;
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(entry) || /^[0-9a-f.]*:[0-9a-f:.]*(%\S+)?$/.test(entry);
  };
  const scopeNote = scopedDevs.some(isIpEntry) ? "" : " (no IP address assigned: no device data is shown)";
  const devSummary = isAdminUser()
    ? "All network devices (Administrator)"
    : (scopedDevs.length ? scopedDevs.join(", ") + scopeNote : "All network devices (Read-Only)");

  card.innerHTML = `
    <h2>
      <span>User Profile &amp; Session</span>
      <span class="pill ${isAdminUser() ? "allow" : "type-pill"}">${esc(currentUser.role.toUpperCase())}</span>
    </h2>
    <div class="inspector-meta" style="margin-bottom:12px">
      <div class="inspector-box"><span>Username</span><b class="mono">${esc(currentUser.username)}</b></div>
      <div class="inspector-box"><span>Display Name</span><b>${esc(currentUser.display_name || currentUser.username)}</b></div>
      <div class="inspector-box"><span>Role</span><b>${esc(currentUser.role)}</b></div>
      <div class="inspector-box"><span>Device Scope</span><b class="mono" title="${esc(devSummary)}">${esc(devSummary)}</b></div>
    </div>
    <form id="selfProfileForm" class="row" style="gap:10px;align-items:flex-end;margin-bottom:14px">
      <div class="set-row" style="margin-bottom:0;flex:1;min-width:160px">
        <label class="lbl" for="profDispNameIn">Display Name</label>
        <input id="profDispNameIn" value="${esc(currentUser.display_name || currentUser.username)}">
      </div>
      <div class="set-row" style="margin-bottom:0;flex:1;min-width:150px">
        <label class="lbl" for="profCurPwIn">Current Password</label>
        <input id="profCurPwIn" type="password" autocomplete="current-password" placeholder="Required to change password">
      </div>
      <div class="set-row" style="margin-bottom:0;flex:1;min-width:150px">
        <label class="lbl" for="profNewPwIn">New Password</label>
        <input id="profNewPwIn" type="password" autocomplete="new-password" placeholder="Optional (min 6 chars)">
      </div>
      <button type="submit" class="btn pri" id="profSaveBtn">Save Profile</button>
      <button type="button" class="btn dan" id="profLogoutBtn">Logout</button>
    </form>
    <div id="adminUsersSection" class="${isAdminUser() ? "" : "hidden"}" ${isAdminUser() ? "" : "hidden"}>
      <div class="sec-title" style="margin-top:8px">
        <span>Role-Based User Accounts (Admin)</span>
        <span class="mono" id="adminUsersCount" style="font-weight:normal;color:var(--mut);font-size:12px">0 users</span>
      </div>
      <form id="adminCreateUserForm" class="row" style="gap:8px;margin-bottom:10px;flex-wrap:wrap">
        <input id="admNewUserIn" class="mono" placeholder="username" style="width:130px" required>
        <input id="admNewDispIn" placeholder="Display Name" style="width:150px">
        <input id="admNewPwIn" type="password" placeholder="Password (min 6)" style="width:150px" required>
        <select id="admNewRoleSel" aria-label="User Role">
          <option value="user">user (read-only)</option>
          <option value="admin">admin (full access)</option>
        </select>
        <input id="admNewDevsIn" class="mono" placeholder="Assigned IPs (blank = all devices)" title="Comma-separated IPv4 or IPv6 addresses. MAC addresses and device names are not supported." style="flex:1;min-width:190px">
        <button type="submit" class="btn sm pri" id="admCreateUserBtn">+ Add User</button>
      </form>
      <div class="tw" style="max-height:240px">
        <table id="tAdminUsers"></table>
      </div>
    </div>
  `;

  const pForm = byId("selfProfileForm");
  if (pForm && pForm.dataset.bound !== "1") {
    pForm.dataset.bound = "1";
    pForm.addEventListener("submit", async e => {
      e.preventDefault();
      const display_name = (byId("profDispNameIn")?.value || "").trim();
      const current_password = byId("profCurPwIn")?.value || "";
      const new_password = byId("profNewPwIn")?.value || "";
      const btn = byId("profSaveBtn");
      if (btn) btn.disabled = true;
      try {
        const res = await api("/api/auth/profile", {display_name, current_password, new_password});
        currentUser = res.user || currentUser;
        if (byId("profCurPwIn")) byId("profCurPwIn").value = "";
        if (byId("profNewPwIn")) byId("profNewPwIn").value = "";
        applyRbacUiState();
        mountUserProfilePanel();
        toast("Profile updated");
      } catch (err) {
        toast(err.message || "Failed to update profile");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  const pLogout = byId("profLogoutBtn");
  if (pLogout && pLogout.dataset.bound !== "1") {
    pLogout.dataset.bound = "1";
    pLogout.addEventListener("click", () => logoutCurrentUser());
  }

  const cForm = byId("adminCreateUserForm");
  if (cForm && cForm.dataset.bound !== "1") {
    cForm.dataset.bound = "1";
    cForm.addEventListener("submit", async e => {
      e.preventDefault();
      const username = (byId("admNewUserIn")?.value || "").trim();
      const display_name = (byId("admNewDispIn")?.value || "").trim();
      const password = byId("admNewPwIn")?.value || "";
      const role = byId("admNewRoleSel")?.value || "user";
      const assigned_devices = (byId("admNewDevsIn")?.value || "").split(",").map(s => s.trim()).filter(Boolean);
      const btn = byId("admCreateUserBtn");
      if (btn) btn.disabled = true;
      try {
        await api("/api/users", {username, display_name, password, role, assigned_devices});
        if (byId("admNewUserIn")) byId("admNewUserIn").value = "";
        if (byId("admNewDispIn")) byId("admNewDispIn").value = "";
        if (byId("admNewPwIn")) byId("admNewPwIn").value = "";
        if (byId("admNewDevsIn")) byId("admNewDevsIn").value = "";
        await loadAdminUsersList();
        toast(`Created user "${username}"`);
      } catch (err) {
        toast(err.message || "Failed to create user");
      } finally {
        if (btn) btn.disabled = false;
      }
    });
  }

  if (isAdminUser()) {
    loadAdminUsersList();
  }
}

async function loadAdminUsersList() {
  if (!isAdminUser()) return;
  try {
    const res = await api("/api/users");
    usersAdminList = Array.isArray(res.users) ? res.users : [];
    renderAdminUsersTable();
  } catch (_) {}
}

function closeAdminPasswordResetModal() {
  if (!adminPasswordResetModal) return;
  adminPasswordResetModal.hidden = true;
  const form = adminPasswordResetModal.querySelector("#adminPasswordResetForm");
  form?.reset();
  const error = adminPasswordResetModal.querySelector("#adminPasswordResetError");
  if (error) error.textContent = "";
  adminPasswordResetTarget = null;
  const returnFocus = adminPasswordResetReturnFocus;
  adminPasswordResetReturnFocus = null;
  returnFocus?.focus();
}

function ensureAdminPasswordResetModal() {
  if (adminPasswordResetModal) return adminPasswordResetModal;
  adminPasswordResetModal = document.createElement("div");
  adminPasswordResetModal.id = "adminPasswordResetModal";
  adminPasswordResetModal.className = "modal-backdrop admin-password-reset-backdrop";
  adminPasswordResetModal.hidden = true;
  adminPasswordResetModal.setAttribute("role", "dialog");
  adminPasswordResetModal.setAttribute("aria-modal", "true");
  adminPasswordResetModal.setAttribute("aria-labelledby", "adminPasswordResetTitle");
  adminPasswordResetModal.innerHTML = `
    <div class="modal-card med admin-password-reset-card">
      <div class="modal-header"><h3 id="adminPasswordResetTitle">Reset account password</h3><button type="button" class="btn sm modal-close-btn" data-admin-pw-reset-close aria-label="Close password reset">×</button></div>
      <form id="adminPasswordResetForm" class="modal-body">
        <p id="adminPasswordResetIntro"></p>
        <div class="set-row"><label class="lbl" for="adminPasswordResetNew">Temporary password</label><input id="adminPasswordResetNew" type="password" autocomplete="new-password" minlength="6" required></div>
        <div class="set-row"><label class="lbl" for="adminPasswordResetConfirm">Confirm temporary password</label><input id="adminPasswordResetConfirm" type="password" autocomplete="new-password" minlength="6" required></div>
        <p class="admin-password-reset-note">The user will be required to choose a new password at next login. Their existing sessions will be invalidated. Share the temporary password with them through a secure channel.</p>
        <p id="adminPasswordResetError" class="admin-password-reset-error" role="alert" aria-live="polite"></p>
        <div class="admin-password-reset-actions"><button type="button" class="btn" data-admin-pw-reset-close>Cancel</button><button type="submit" class="btn pri" id="adminPasswordResetSubmit">Reset password</button></div>
      </form>
    </div>`;
  document.body.appendChild(adminPasswordResetModal);
  adminPasswordResetModal.addEventListener("click", event => {
    if (event.target === adminPasswordResetModal || event.target.closest("[data-admin-pw-reset-close]")) closeAdminPasswordResetModal();
  });
  adminPasswordResetModal.addEventListener("keydown", event => {
    if (event.key === "Escape") closeAdminPasswordResetModal();
  });
  adminPasswordResetModal.querySelector("#adminPasswordResetForm")?.addEventListener("submit", async event => {
    event.preventDefault();
    if (!isAdminUser() || !adminPasswordResetTarget) return closeAdminPasswordResetModal();
    const password = adminPasswordResetModal.querySelector("#adminPasswordResetNew")?.value || "";
    const confirm = adminPasswordResetModal.querySelector("#adminPasswordResetConfirm")?.value || "";
    const error = adminPasswordResetModal.querySelector("#adminPasswordResetError");
    const submit = adminPasswordResetModal.querySelector("#adminPasswordResetSubmit");
    if (password.length < 6) {
      if (error) error.textContent = "Use at least 6 characters. Choose a strong temporary password.";
      return;
    }
    if (password !== confirm) {
      if (error) error.textContent = "The passwords do not match.";
      return;
    }
    if (submit) submit.disabled = true;
    try {
      await api(`/api/users/${adminPasswordResetTarget.id}`, {new_password: password, must_change_password: true}, "PUT");
      const username = adminPasswordResetTarget.username;
      closeAdminPasswordResetModal();
      toast(`Password reset for ${username}; change required at next login`);
    } catch (err) {
      if (error) error.textContent = err.message || "Could not reset the account password.";
    } finally {
      if (submit) submit.disabled = false;
    }
  });
  return adminPasswordResetModal;
}

function openAdminPasswordResetModal(user, trigger) {
  if (!isAdminUser() || !user || Number(user.id) === Number(currentUser?.id)) return;
  const modal = ensureAdminPasswordResetModal();
  adminPasswordResetTarget = {id: Number(user.id), username: String(user.username || "user")};
  adminPasswordResetReturnFocus = trigger || document.activeElement;
  modal.querySelector("#adminPasswordResetIntro").textContent = `Set a temporary password for ${adminPasswordResetTarget.username}.`;
  modal.querySelector("#adminPasswordResetError").textContent = "";
  modal.hidden = false;
  modal.querySelector("#adminPasswordResetNew")?.focus();
}

function renderAdminUsersTable() {
  const tblEl = byId("tAdminUsers");
  if (!tblEl) return;
  if (byId("adminUsersCount")) {
    byId("adminUsersCount").textContent = `${usersAdminList.length} user${usersAdminList.length === 1 ? "" : "s"}`;
  }
  const cols = [
    ["Username", u => `<b class="mono">${esc(u.username)}</b>`, "mono"],
    ["Display Name", u => esc(u.display_name || u.username)],
    ["Role", u => pill(u.role === "admin" ? "allow" : "type-pill", u.role)],
    ["Assigned Devices", u => `<input type="text" class="mono admin-assigned-devices-input" data-adm-assigned-input="${u.id}" aria-label="Assigned devices for ${esc(u.username)}" value="${esc((u.assigned_devices || []).join(", "))}" placeholder="All network devices" title="Comma-separated IPv4 or IPv6 addresses. MAC addresses and device names are not supported.">`, "mono"],
    ["Actions", u => {
      const nextRole = u.role === "admin" ? "user" : "admin";
      const isSelf = currentUser && Number(currentUser.id) === Number(u.id);
      return `<div class="row admin-user-actions" style="gap:6px;justify-content:flex-start;flex-wrap:nowrap">
        <button type="button" class="btn sm pri" data-adm-assigned-uid="${u.id}">Apply devices</button>
        <button type="button" class="btn sm" data-adm-reset-pw-uid="${u.id}" ${isSelf ? "disabled" : ""} title="Set a temporary password and require a change at next login">Reset password</button>
        <button type="button" class="btn sm" data-adm-role-uid="${u.id}" data-adm-next-role="${nextRole}" ${isSelf ? "disabled" : ""}>Make ${nextRole}</button>
        <button type="button" class="btn sm dan" data-adm-del-uid="${u.id}" ${isSelf ? "disabled" : ""}>Delete</button>
      </div>`;
    }]
  ];
  tbl(tblEl, usersAdminList, cols);

  if (tblEl.dataset.bound !== "1") {
    tblEl.dataset.bound = "1";
    tblEl.addEventListener("click", async e => {
      const resetBtn = e.target.closest("[data-adm-reset-pw-uid]");
      if (resetBtn && !resetBtn.disabled) {
        const uid = Number(resetBtn.dataset.admResetPwUid);
        const target = usersAdminList.find(user => Number(user.id) === uid);
        openAdminPasswordResetModal(target, resetBtn);
        return;
      }
      const assignmentBtn = e.target.closest("[data-adm-assigned-uid]");
      if (assignmentBtn && !assignmentBtn.disabled) {
        const uid = Number(assignmentBtn.dataset.admAssignedUid);
        const input = tblEl.querySelector(`[data-adm-assigned-input="${uid}"]`);
        const assigned_devices = (input?.value || "").split(/[,\n]/).map(value => value.trim()).filter(Boolean);
        assignmentBtn.disabled = true;
        try {
          await api(`/api/users/${uid}`, {assigned_devices}, "PUT");
          await loadAdminUsersList();
          toast("Updated assigned devices");
        } catch (err) {
          assignmentBtn.disabled = false;
          toast(err.message || "Failed to update assigned devices");
        }
        return;
      }
      const roleBtn = e.target.closest("[data-adm-role-uid]");
      if (roleBtn && !roleBtn.disabled) {
        const uid = Number(roleBtn.dataset.admRoleUid);
        const role = roleBtn.dataset.admNextRole;
        roleBtn.disabled = true;
        try {
          await api(`/api/users/${uid}`, {role}, "PUT");
          await loadAdminUsersList();
          toast("Updated user role");
        } catch (err) {
          roleBtn.disabled = false;
          toast(err.message || "Failed to update role");
        }
        return;
      }
      const delBtn = e.target.closest("[data-adm-del-uid]");
      if (delBtn && !delBtn.disabled) {
        const uid = Number(delBtn.dataset.admDelUid);
        delBtn.disabled = true;
        try {
          await api(`/api/users/${uid}`, null, "DELETE");
          await loadAdminUsersList();
          toast("Deleted user account");
        } catch (err) {
          delBtn.disabled = false;
          toast(err.message || "Failed to delete user");
        }
      }
    });
  }
}

async function checkAuthSession() {
  if (authSessionReadyPromise) return authSessionReadyPromise;
  authSessionReadyPromise = (async () => {
    try {
      const res = await fetch("/api/auth/session", {credentials: "same-origin"});
      if (res.ok) {
        const data = await res.json();
        authNeedsBootstrap = Boolean(data.needs_bootstrap);
        currentUser = data.authenticated ? (data.user || null) : null;
      } else {
        currentUser = null;
      }
    } catch (_) {
      currentUser = null;
    } finally {
      authSessionChecked = true;
      renderAuthGate();
      if (currentUser && !currentUser.must_change_password) {
        applyRbacUiState();
        mountUserProfilePanel();
        if (typeof startDashboardPolling === "function") startDashboardPolling();
      } else if (typeof stopDashboardPolling === "function") {
        stopDashboardPolling();
      }
    }
    return currentUser;
  })();
  return authSessionReadyPromise;
}
