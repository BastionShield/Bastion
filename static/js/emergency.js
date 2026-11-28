/* Emergency DNS Lock controls. */
let emergencyLockState = {active: false, expires_at: null, triggered_at: null};
let emergencyLockClockOffset = 0;

function emergencyLockRemainingSeconds() {
  if (!emergencyLockState.active || !emergencyLockState.expires_at) return 0;
  const serverNow = Date.now() / 1000 + emergencyLockClockOffset;
  return Math.max(0, Math.ceil(Number(emergencyLockState.expires_at) - serverNow));
}

function emergencyLockClockLabel(seconds) {
  const s = Math.max(0, Math.ceil(Number(seconds) || 0));
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`;
}

function renderEmergencyLockState() {
  const active = Boolean(emergencyLockState.active && emergencyLockRemainingSeconds() > 0);
  document.body.classList.toggle("emergency-active", active);
  document.body.classList.toggle("killswitch-active", active);
  const button = byId("emergencyKillButton");
  if (button) {
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", active ? "true" : "false");
    button.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 18v-6a5 5 0 0 1 10 0v6"/><path d="M5 18h14"/><path d="M3 22h18"/><path d="M12 2v2"/><path d="m4.93 4.93 1.42 1.42"/><path d="m19.07 4.93-1.42 1.42"/><path d="M2 13h2"/><path d="M20 13h2"/></svg><span class="emergency-button-copy"><span class="emergency-label">EMERGENCY</span><span class="emergency-button-title">DNS Lock</span></span>`;
  }
  const banner = byId("emergencyLockBanner");
  if (banner) {
    banner.hidden = !active;
    const timer = byId("emergencyLockBannerTimer");
    if (timer) timer.textContent = emergencyLockClockLabel(emergencyLockRemainingSeconds());
  }
}

async function refreshEmergencyLockState() {
  try {
    const state = await api("/api/emergency/status");
    emergencyLockState = {
      active: Boolean(state.active),
      expires_at: state.expires_at == null ? null : Number(state.expires_at),
      triggered_at: state.triggered_at == null ? null : Number(state.triggered_at)
    };
    emergencyLockClockOffset = Number(state.server_time || Date.now() / 1000) - Date.now() / 1000;
    renderEmergencyLockState();
  } catch (_) {
    // Keep the latest server-confirmed lock state visible during a brief API outage.
  }
}

function mountEmergencyLockControls() {
  const collapseButton = byId("collapse");
  if (!collapseButton || byId("emergencyKillButton")) return;

  const control = document.createElement("div");
  control.className = "emergency-control-wrap";
  control.innerHTML = `<button type="button" id="emergencyKillButton" class="btn-emergency-kill" aria-label="Emergency DNS Lock" title="Emergency DNS Lock" aria-pressed="false"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7 18v-6a5 5 0 0 1 10 0v6"/><path d="M5 18h14"/><path d="M3 22h18"/><path d="M12 2v2"/><path d="m4.93 4.93 1.42 1.42"/><path d="m19.07 4.93-1.42 1.42"/><path d="M2 13h2"/><path d="M20 13h2"/></svg><span class="emergency-button-copy"><span class="emergency-label">EMERGENCY</span><span class="emergency-button-title">DNS Lock</span></span></button>`;
  collapseButton.insertAdjacentElement("afterend", control);

  const banner = document.createElement("div");
  banner.id = "emergencyLockBanner";
  banner.className = "emergency-lock-banner";
  banner.setAttribute("role", "status");
  banner.setAttribute("aria-live", "polite");
  banner.hidden = true;
  banner.innerHTML = `<span class="emergency-banner-icon" aria-hidden="true">🔴</span><strong>EMERGENCY DNS LOCK ACTIVE</strong><span class="emergency-banner-timer-wrap">(Auto-expires in <b class="mono" id="emergencyLockBannerTimer" aria-live="off">15:00</b>)</span><span class="emergency-banner-note">• Note: Secondary DNS fallback may bypass this</span><span class="emergency-banner-separator" aria-hidden="true">•</span><button type="button" class="emergency-disable-button" id="emergencyLockDisableButton">Disable Now</button>`;
  document.body.appendChild(banner);

  const modal = document.createElement("div");
  modal.id = "emergencyLockModal";
  modal.className = "emergency-lock-modal";
  modal.hidden = true;
  modal.innerHTML = `<div class="emergency-lock-dialog" role="dialog" aria-modal="true" aria-labelledby="emergencyLockTitle" aria-describedby="emergencyLockDescription">
    <h2 id="emergencyLockTitle"><span aria-hidden="true">⚠️</span> Emergency DNS Lock</h2>
    <div class="emergency-lock-dialog-copy" id="emergencyLockDescription">
      <p>This will immediately block external DNS resolution across <strong>all devices connected to Bastion</strong>. Local management access to the Bastion dashboard will remain active.</p>
      <p>This Emergency DNS Lock will automatically expire and lift in <strong>15 minutes</strong>, or you can manually disable it at any time.</p>
      <p class="emergency-network-notice"><span aria-hidden="true">ℹ️</span> <strong>Network Notice:</strong> If your router or devices have a secondary/fallback DNS configured, some operating systems may attempt to bypass this block. For full enforcement, ensure your router points exclusively to Bastion or uses gateway port-53 interception.</p>
    </div>
    <div class="emergency-lock-actions"><button type="button" class="btn" id="emergencyLockCancel">Cancel</button><button type="button" class="btn-emergency-confirm" id="emergencyLockConfirm">Activate DNS Lock (15m)</button></div>
  </div>`;
  document.body.appendChild(modal);

  byId("emergencyKillButton").addEventListener("click", () => {
    if (!emergencyLockState.active && byId("emergencyLockModal")) byId("emergencyLockModal").hidden = false;
  });
  byId("emergencyLockCancel").addEventListener("click", () => { byId("emergencyLockModal").hidden = true; });
  modal.addEventListener("click", event => {
    if (event.target === modal) modal.hidden = true;
  });
  byId("emergencyLockConfirm").addEventListener("click", async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const state = await api("/api/emergency/enable", {});
      emergencyLockState = {active: true, expires_at: Number(state.expires_at), triggered_at: Number(state.triggered_at)};
      emergencyLockClockOffset = Number(state.server_time || Date.now() / 1000) - Date.now() / 1000;
      byId("emergencyLockModal").hidden = true;
      renderEmergencyLockState();
      if (typeof toast === "function") toast("Emergency DNS Lock active for 15 minutes");
    } catch (error) {
      if (typeof toast === "function") toast(error.message || "Could not activate Emergency DNS Lock");
    } finally {
      button.disabled = false;
    }
  });
  byId("emergencyLockDisableButton").addEventListener("click", async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      const state = await api("/api/emergency/disable", {});
      emergencyLockState = {active: false, expires_at: null, triggered_at: null};
      emergencyLockClockOffset = Number(state.server_time || Date.now() / 1000) - Date.now() / 1000;
      renderEmergencyLockState();
      if (typeof toast === "function") toast("Emergency DNS Lock disabled");
    } catch (error) {
      if (typeof toast === "function") toast(error.message || "Could not disable Emergency DNS Lock");
    } finally {
      button.disabled = false;
    }
  });
  addEventListener("keydown", event => {
    if (event.key === "Escape" && byId("emergencyLockModal")) byId("emergencyLockModal").hidden = true;
  });

  refreshEmergencyLockState();
  setInterval(refreshEmergencyLockState, 5000);
  setInterval(renderEmergencyLockState, 1000);
}

mountEmergencyLockControls();
