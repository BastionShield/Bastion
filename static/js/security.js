/* ---- Phase 6: Perimeter Security, Country Geofencing & Encrypted Upstreams (DoT / DoH) ---- */

let secBindMode = "lan_only";
let secGeoLockEnabled = false;
let secAllowedCountry = "US";
let secGeoStrictMode = true;
let secUpstreamProtocol = "udp";
let secCountriesLoaded = false;
let secFormDirty = false;

const DEFAULT_COUNTRIES_LIST = [
  {code: "US", name: "United States (Default)"},
  {code: "CA", name: "Canada"},
  {code: "GB", name: "United Kingdom"},
  {code: "DE", name: "Germany"},
  {code: "AU", name: "Australia"},
  {code: "JP", name: "Japan"},
  {code: "FR", name: "France"},
  {code: "NL", name: "Netherlands"},
  {code: "CH", name: "Switzerland"},
  {code: "SE", name: "Sweden"},
  {code: "NO", name: "Norway"},
  {code: "DK", name: "Denmark"},
  {code: "FI", name: "Finland"},
  {code: "IE", name: "Ireland"},
  {code: "IT", name: "Italy"},
  {code: "ES", name: "Spain"},
  {code: "PT", name: "Portugal"},
  {code: "AT", name: "Austria"},
  {code: "BE", name: "Belgium"},
  {code: "PL", name: "Poland"},
  {code: "CZ", name: "Czechia"},
  {code: "NZ", name: "New Zealand"},
  {code: "SG", name: "Singapore"},
  {code: "KR", name: "South Korea"},
  {code: "TW", name: "Taiwan"},
  {code: "IN", name: "India"},
  {code: "BR", name: "Brazil"},
  {code: "MX", name: "Mexico"},
  {code: "AR", name: "Argentina"},
  {code: "CL", name: "Chile"},
  {code: "ZA", name: "South Africa"},
  {code: "IL", name: "Israel"},
  {code: "AE", name: "United Arab Emirates"}
];

function populateCountrySelect(catalog) {
  const sel = byId("secCountrySelect");
  if (!sel) return;
  const list = (Array.isArray(catalog) && catalog.length) ? catalog : DEFAULT_COUNTRIES_LIST;
  const curVal = secAllowedCountry || sel.value || "US";
  sel.innerHTML = list.map(c => {
    const code = String(c.code || "US").toUpperCase();
    const label = `${code} — ${c.name || code}`;
    return `<option value="${esc(code)}"${code === curVal ? " selected" : ""}>${esc(label)}</option>`;
  }).join("");
  sel.value = curVal;
  secCountriesLoaded = true;
}

function renderSecBindModePills() {
  $$("#secBindModeGroup [data-bmode]").forEach(btn => {
    const m = btn.dataset.bmode;
    const isOn = (m === secBindMode);
    btn.classList.toggle("active", isOn);
    btn.classList.toggle("on", isOn);
  });

  const warnEl = byId("secAllInterfacesWarn");
  if (warnEl) {
    const showWarn = (secBindMode === "all_interfaces");
    warnEl.classList.toggle("hidden", !showWarn);
    warnEl.hidden = !showWarn;
    warnEl.style.display = showWarn ? "flex" : "none";
  }

  const cidrInput = byId("secCustomCidrsInput");
  if (cidrInput) {
    cidrInput.disabled = (secBindMode !== "custom_subnets");
    cidrInput.style.opacity = (secBindMode === "custom_subnets") ? "1" : "0.65";
  }

  const pBadge = byId("secPerimeterBadge");
  if (pBadge) {
    if (secBindMode === "lan_only") {
      pBadge.className = "sec-pill-badge ok";
      pBadge.textContent = "RFC 1918 LAN Lock";
    } else if (secBindMode === "custom_subnets") {
      pBadge.className = "sec-pill-badge ok";
      pBadge.textContent = "Custom CIDR Lock";
    } else {
      pBadge.className = "sec-pill-badge danger";
      pBadge.textContent = "Open Interface Warning";
    }
  }
}

function renderSecGeoControls() {
  const tg = byId("secGeoLockBtn");
  if (tg) tg.setAttribute("aria-checked", secGeoLockEnabled ? "true" : "false");

  $$("#secGeoStrictGroup [data-gstrict]").forEach(btn => {
    const isStrict = btn.dataset.gstrict === "1";
    const isOn = (isStrict === Boolean(secGeoStrictMode));
    btn.classList.toggle("active", isOn);
    btn.classList.toggle("on", isOn);
  });

  const gBadge = byId("secGeoBadge");
  if (gBadge) {
    if (secGeoLockEnabled) {
      gBadge.className = "sec-pill-badge ok";
      gBadge.textContent = `Locked to ${secAllowedCountry}`;
    } else {
      gBadge.className = "sec-pill-badge";
      gBadge.textContent = "Monitor Mode";
    }
  }
}

function renderSecProtoControls() {
  $$("#secProtoGroup [data-uproto]").forEach(btn => {
    const p = btn.dataset.uproto;
    const isOn = (p === secUpstreamProtocol);
    btn.classList.toggle("active", isOn);
    btn.classList.toggle("on", isOn);
  });

  const hintEl = byId("secActiveProtoHint");
  if (hintEl) {
    if (secUpstreamProtocol === "dot") {
      hintEl.textContent = "TLS 1.3 Encrypted (Port 853)";
      hintEl.style.color = "var(--ok)";
    } else if (secUpstreamProtocol === "doh") {
      hintEl.textContent = "HTTPS RFC 8484 Encrypted (Port 443)";
      hintEl.style.color = "var(--ok)";
    } else {
      hintEl.textContent = "Plaintext UDP/TCP (Port 53)";
      hintEl.style.color = "var(--accent)";
    }
  }
}

function renderSecurityLiveStatus(sec) {
  if (!sec || typeof sec !== "object") return;

  // 1. Top Summary Strip
  const bindModeNow = sec.bind_mode || secBindMode || "lan_only";
  const dropsTotal = Number(sec.perimeter_drops_total || 0);
  if (byId("secSumBindMode")) {
    if (bindModeNow === "lan_only") {
      byId("secSumBindMode").textContent = "LAN Only (RFC 1918)";
      byId("secSumBindMode").style.color = "var(--ok)";
    } else if (bindModeNow === "custom_subnets") {
      byId("secSumBindMode").textContent = "Custom CIDR Subnets";
      byId("secSumBindMode").style.color = "var(--accent)";
    } else {
      byId("secSumBindMode").textContent = "All Interfaces (Unrestricted)";
      byId("secSumBindMode").style.color = "var(--blk)";
    }
  }
  if (byId("secSumDropsCount")) byId("secSumDropsCount").textContent = fmt(dropsTotal);

  const geoOn = Boolean(sec.geo_lock_enabled);
  const ccCode = String(sec.allowed_country_code || secAllowedCountry || "US").toUpperCase();
  const ccName = sec.allowed_country_name || ccCode;
  if (byId("secSumGeoState")) {
    byId("secSumGeoState").textContent = geoOn ? `Active (${ccCode} Lock)` : `Disabled (${ccCode} Ready)`;
    byId("secSumGeoState").style.color = geoOn ? "var(--ok)" : "var(--tx)";
  }
  if (byId("secSumCountry")) byId("secSumCountry").textContent = `${ccCode} (${ccName})`;

  const protoNow = String(sec.upstream_protocol || secUpstreamProtocol || "udp").toLowerCase();
  const tls = sec.tls_status || {};
  if (byId("secSumProto")) {
    if (protoNow === "dot") {
      byId("secSumProto").textContent = "DNS-over-TLS (DoT :853)";
      byId("secSumProto").style.color = "var(--ok)";
    } else if (protoNow === "doh") {
      byId("secSumProto").textContent = "DNS-over-HTTPS (DoH :443)";
      byId("secSumProto").style.color = "var(--ok)";
    } else {
      byId("secSumProto").textContent = "Plaintext UDP/TCP (:53)";
      byId("secSumProto").style.color = "var(--tx)";
    }
  }
  if (byId("secSumLatency")) {
    const lat = Number(tls.latency_ms || 0);
    byId("secSumLatency").textContent = lat > 0 ? `${lat.toFixed(1)} ms` : "Ready";
  }

  if (byId("secHeaderBadge")) {
    const pTxt = bindModeNow === "lan_only" ? "LAN-Only" : (bindModeNow === "custom_subnets" ? "Custom-CIDR" : "All-Interfaces");
    const gTxt = geoOn ? `${ccCode} Geofence ON` : `${ccCode} Geofence Ready`;
    const eTxt = protoNow === "dot" ? "DoT :853" : (protoNow === "doh" ? "DoH :443" : "UDP :53");
    byId("secHeaderBadge").textContent = `${pTxt} • ${gTxt} • ${eTxt}`;
  }

  // 2. Perimeter Drops Counter & Recent Drops List
  if (byId("secPerimeterDropsCount")) {
    byId("secPerimeterDropsCount").textContent = `${fmt(dropsTotal)} dropped`;
  }
  if (byId("secActiveCidrCount") && Array.isArray(sec.active_perimeter_cidrs)) {
    byId("secActiveCidrCount").textContent = `${sec.active_perimeter_cidrs.length} active subnet rules`;
  }
  const dropsListEl = byId("secRecentDropsList");
  if (dropsListEl) {
    const recentDrops = Array.isArray(sec.recent_perimeter_drops) ? sec.recent_perimeter_drops : [];
    if (!recentDrops.length) {
      dropsListEl.innerHTML = `<div class="sec-empty-note">No unauthorized external WAN probes detected on port 53.</div>`;
    } else {
      dropsListEl.innerHTML = recentDrops.slice(0, 8).map(d => `<div class="sec-drop-item">
        <span class="mono" style="color:var(--blk);font-weight:700">${esc(d.client_ip)}</span>
        <span class="mono" style="color:var(--mut)">${esc(d.proto || "UDP")} • ${esc(d.domain || "(probe)")}</span>
        <span class="mono" style="color:var(--mut)">${clock(d.timestamp)}</span>
      </div>`).join("");
    }
  }

  // 3. Upstream GeoIP Verification Badges
  const geoListEl = byId("secGeoUpstreamBadges");
  if (geoListEl) {
    const geoItems = Array.isArray(sec.upstream_geo_status) ? sec.upstream_geo_status : [];
    if (!geoItems.length) {
      geoListEl.innerHTML = `<div class="sec-empty-note">No upstream resolvers configured.</div>`;
    } else {
      geoListEl.innerHTML = geoItems.map(g => {
        const isAllowed = g.allowed !== false;
        const cc = String(g.country_code || "US").toUpperCase();
        const itemCls = isAllowed ? "sec-geo-item allowed" : "sec-geo-item blocked";
        const tagCls = isAllowed ? "sec-cc-tag" : "sec-cc-tag blocked";
        const statusPill = isAllowed
          ? `<span class="sec-pill-badge ok">Verified ${esc(cc)}</span>`
          : `<span class="sec-pill-badge danger">Blocked (${esc(cc)})</span>`;
        return `<div class="${itemCls}">
          <div class="sec-geo-meta">
            <span class="${tagCls}">${esc(cc)}</span>
            <b class="mono">${esc(g.label || g.host)}</b>
            <span style="color:var(--mut);font-size:11px">${esc(g.country_name || cc)}${g.org ? ` • ${esc(g.org)}` : ""}</span>
          </div>
          <div class="sec-geo-meta">
            <span style="font-size:11px;color:var(--mut)">${esc(g.status_reason || "")}</span>
            ${statusPill}
          </div>
        </div>`;
      }).join("");
    }
  }

  // 4. Upstream Encryption / TLS Handshake Status Box
  if (byId("secTlsProtoVal")) {
    byId("secTlsProtoVal").textContent = protoNow === "dot"
      ? "DNS-over-TLS (DoT :853)"
      : protoNow === "doh"
        ? "DNS-over-HTTPS (DoH :443)"
        : "Plaintext DNS (UDP/TCP :53)";
    byId("secTlsProtoVal").style.color = (protoNow === "dot" || protoNow === "doh") ? "var(--ok)" : "var(--tx)";
  }
  if (byId("secTlsEndpointVal")) {
    const ep = tls.endpoint || (Array.isArray(sec.active_upstreams) && sec.active_upstreams[0]) || "1.1.1.1:53";
    byId("secTlsEndpointVal").textContent = ep;
  }
  if (byId("secTlsCipherVal")) {
    if (tls.last_error) {
      byId("secTlsCipherVal").textContent = `Error: ${tls.last_error}`;
      byId("secTlsCipherVal").style.color = "var(--blk)";
    } else if (protoNow === "dot" || protoNow === "doh") {
      const sniPart = tls.sni ? `SNI: ${tls.sni}` : "Strict TLS Verified";
      const cPart = tls.cipher || tls.tls_version || "TLSv1.3";
      byId("secTlsCipherVal").textContent = `${sniPart} • ${cPart}`;
      byId("secTlsCipherVal").style.color = "var(--ok)";
    } else {
      byId("secTlsCipherVal").textContent = "Plaintext (Unencrypted Port 53)";
      byId("secTlsCipherVal").style.color = "var(--mut)";
    }
  }
  if (byId("secTlsLatencyVal")) {
    const lat = Number(tls.latency_ms || 0);
    byId("secTlsLatencyVal").textContent = lat > 0 ? `${lat.toFixed(1)} ms` : "Ready";
  }

  const tlsBadge = byId("secTlsHandshakeBadge");
  if (tlsBadge) {
    if (protoNow === "dot" || protoNow === "doh") {
      tlsBadge.className = "sec-pill-badge ok";
      tlsBadge.textContent = protoNow === "dot" ? "DoT 853 Encrypted" : "DoH 443 Encrypted";
    } else {
      tlsBadge.className = "sec-pill-badge";
      tlsBadge.textContent = "Plaintext Port 53";
    }
  }
}

function applySecuritySettingsToUi(s) {
  if (!s || typeof s !== "object") return;
  const sec = s.security && typeof s.security === "object" ? {...s, ...s.security} : s;

  if (Array.isArray(sec.countries_catalog) && sec.countries_catalog.length) {
    populateCountrySelect(sec.countries_catalog);
  } else if (!secCountriesLoaded) {
    populateCountrySelect(DEFAULT_COUNTRIES_LIST);
  }

  if (sec.bind_mode) secBindMode = String(sec.bind_mode).toLowerCase();
  if (byId("secCustomCidrsInput") && sec.custom_subnet_cidrs != null) {
    byId("secCustomCidrsInput").value = sec.custom_subnet_cidrs;
  }
  renderSecBindModePills();

  if (sec.geo_lock_enabled != null) secGeoLockEnabled = Boolean(sec.geo_lock_enabled);
  if (sec.allowed_country_code) {
    secAllowedCountry = String(sec.allowed_country_code).toUpperCase();
    if (byId("secCountrySelect")) byId("secCountrySelect").value = secAllowedCountry;
  }
  if (sec.geo_strict_mode != null) secGeoStrictMode = Boolean(sec.geo_strict_mode);
  renderSecGeoControls();

  if (sec.upstream_protocol) secUpstreamProtocol = String(sec.upstream_protocol).toLowerCase();
  if (byId("secDotSniInput") && sec.custom_dot_sni != null) {
    byId("secDotSniInput").value = sec.custom_dot_sni;
  }
  if (byId("secDohUrlInput") && sec.custom_doh_url != null) {
    byId("secDohUrlInput").value = sec.custom_doh_url;
  }
  renderSecProtoControls();

  renderSecurityLiveStatus(sec);
  secFormDirty = false;
}

function ingestSecurityStatusFromStats(sec) {
  if (!sec || typeof sec !== "object") return;
  if (!secCountriesLoaded) {
    populateCountrySelect(sec.countries_catalog || DEFAULT_COUNTRIES_LIST);
  }
  if (!secFormDirty && view !== "security") {
    applySecuritySettingsToUi(sec);
  } else {
    renderSecurityLiveStatus(sec);
  }
}

async function loadSecurityTab() {
  try {
    const res = await api("/api/security");
    applySecuritySettingsToUi(res);
  } catch (e) {
    toast("Could not load Security settings");
  }
}

function buildSecurityPayload() {
  return {
    bind_mode: secBindMode,
    custom_subnet_cidrs: (byId("secCustomCidrsInput")?.value || "").trim(),
    geo_lock_enabled: Boolean(secGeoLockEnabled),
    allowed_country_code: (byId("secCountrySelect")?.value || secAllowedCountry || "US").trim().toUpperCase(),
    geo_strict_mode: Boolean(secGeoStrictMode),
    upstream_protocol: secUpstreamProtocol,
    custom_dot_sni: (byId("secDotSniInput")?.value || "").trim(),
    custom_doh_url: (byId("secDohUrlInput")?.value || "").trim()
  };
}

on(byId("secBindModeGroup"), "click", e => {
  const btn = e.target.closest("[data-bmode]");
  if (!btn) return;
  secBindMode = btn.dataset.bmode || "lan_only";
  secFormDirty = true;
  renderSecBindModePills();
});

on(byId("secGeoLockBtn"), "click", () => {
  secGeoLockEnabled = !secGeoLockEnabled;
  secFormDirty = true;
  renderSecGeoControls();
});

on(byId("secCountrySelect"), "change", e => {
  secAllowedCountry = (e.target.value || "US").toUpperCase();
  secFormDirty = true;
  renderSecGeoControls();
});

on(byId("secGeoStrictGroup"), "click", e => {
  const btn = e.target.closest("[data-gstrict]");
  if (!btn) return;
  secGeoStrictMode = (btn.dataset.gstrict === "1");
  secFormDirty = true;
  renderSecGeoControls();
});

on(byId("secProtoGroup"), "click", e => {
  const btn = e.target.closest("[data-uproto]");
  if (!btn) return;
  secUpstreamProtocol = btn.dataset.uproto || "udp";
  secFormDirty = true;
  renderSecProtoControls();
});

["secCustomCidrsInput", "secDotSniInput", "secDohUrlInput"].forEach(id => {
  on(byId(id), "input", () => { secFormDirty = true; });
});

on(byId("secVerifyUpstreamsBtn"), "click", async () => {
  const btn = byId("secVerifyUpstreamsBtn");
  if (!btn) return;
  btn.disabled = true;
  const origTxt = btn.textContent;
  btn.textContent = "Verifying…";
  try {
    const payload = {...buildSecurityPayload(), action: "verify_upstreams"};
    const res = await api("/api/security/verify", payload);
    applySecuritySettingsToUi(res);
    if (typeof applySettingsToForm === "function") applySettingsToForm(res);
    toast("Upstream geolocation & transport verified");
  } catch (e) {
    toast("Verification error: " + (e.message || "Failed"));
  } finally {
    btn.disabled = false;
    btn.textContent = origTxt;
  }
});

on(byId("secReloadBtn"), "click", () => {
  secFormDirty = false;
  loadSecurityTab();
  toast("Reloaded saved security configuration");
});

on(byId("secSaveBtn"), "click", async () => {
  const btn = byId("secSaveBtn");
  if (!btn) return;
  btn.disabled = true;
  try {
    const payload = buildSecurityPayload();
    const res = await api("/api/security", payload);
    applySecuritySettingsToUi(res);
    if (typeof applySettingsToForm === "function") applySettingsToForm(res);
    toast("Security & Upstream Policy saved & applied live");
  } catch (e) {
    toast("Save failed: " + (e.message || ""));
  } finally {
    btn.disabled = false;
  }
});
