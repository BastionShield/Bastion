/* History settings: the age and record limits for saved query history (administrators only). */
(function () {
  "use strict";

  const PENDING_REFRESH_MS = 5 * 60 * 1000;
  const PURGE_REFRESH_MS = 2000;
  let modal = null, status = null, preview = null;
  let previewSeq = 0, purgeTimer = null, returnFocus = null, busy = false;

  const number = value => Number(value || 0).toLocaleString("en-US");
  const records = count => `${number(count)} record${Number(count) === 1 ? "" : "s"}`;
  const part = name => modal.querySelector(`[data-hs="${name}"]`);
  const admin = () => typeof isAdminUser === "function" && isAdminUser();

  function sizeText(bytes) {
    const value = Number(bytes || 0);
    if (value >= 1e9) return `${(value / 1e9).toFixed(2)} GB`;
    if (value >= 1e6) return `${(value / 1e6).toFixed(1)} MB`;
    return `${Math.max(0, Math.round(value / 1e3))} KB`;
  }

  function dateText(seconds) {
    if (!seconds) return "No saved history";
    return new Date(seconds * 1000).toLocaleString([], {dateStyle: "medium", timeStyle: "short"});
  }

  function ensureModal() {
    if (modal) return modal;
    modal = document.createElement("div");
    modal.id = "historySettingsModal";
    modal.className = "modal-backdrop history-settings-modal";
    modal.hidden = true;
    modal.setAttribute("role", "dialog");
    modal.setAttribute("aria-modal", "true");
    modal.setAttribute("aria-labelledby", "historySettingsTitle");
    modal.innerHTML = [
      '<div class="modal-card med history-settings-card">',
      '<div class="modal-header"><h3 id="historySettingsTitle">History settings</h3><button type="button" class="btn sm modal-close-btn" data-hs-close aria-label="Close history settings">×</button></div>',
      '<div class="history-settings-body">',
      '<p class="history-settings-help">Saved query history is always kept within both limits. Whichever limit is reached first removes the oldest records automatically.</p>',
      '<dl class="history-settings-usage">',
      '<div><dt>Saved records</dt><dd data-hs="count">…</dd></div>',
      '<div><dt>Oldest entry</dt><dd data-hs="oldest">…</dd></div>',
      '<div><dt>Database size</dt><dd data-hs="size">…</dd></div>',
      '</dl>',
      '<div class="history-settings-fields">',
      '<label><span>Keep history for</span><select data-hs="age"></select></label>',
      '<label><span>Keep at most</span><select data-hs="records"></select></label>',
      '</div>',
      '<p class="history-settings-note">Dashboard totals, rankings, Client Inspector and Domain Review count saved history only, so they change when old records are removed. The database file does not shrink; Bastion reuses the freed space.</p>',
      '<p class="history-settings-warning" data-hs="warning" role="status" hidden></p>',
      '<p class="history-settings-error" data-hs="error" role="alert" hidden></p>',
      '</div>',
      '<div class="history-settings-footer" data-hs="footer"><button type="button" class="btn sm" data-hs-cancel>Cancel</button><button type="button" class="btn sm pri" data-hs="apply">Apply</button></div>',
      '<div class="history-settings-footer is-confirm" data-hs="confirm" hidden><p data-hs="confirmText" role="alert"></p><button type="button" class="btn sm" data-hs-back>Go back</button><button type="button" class="btn sm dan-solid" data-hs="confirmApply">Delete and apply</button></div>',
      '</div>'
    ].join("");
    modal.addEventListener("click", event => {
      if (event.target === modal || event.target.closest("[data-hs-close], [data-hs-cancel]")) return close();
      if (event.target.closest("[data-hs-back]")) { showConfirm(false); part("apply").focus(); }
    });
    modal.addEventListener("keydown", event => { if (event.key === "Escape") close(); });
    modal.addEventListener("change", event => {
      if (event.target.matches("select")) { showConfirm(false); updatePreview(); }
    });
    part("apply").addEventListener("click", onApply);
    part("confirmApply").addEventListener("click", () => save(true));
    document.body.appendChild(modal);
    return modal;
  }

  const selected = () => ({max_age_days: Number(part("age").value), max_records: Number(part("records").value)});

  function setError(message) {
    const el = part("error");
    el.textContent = message || "";
    el.hidden = !message;
  }

  function setBusy(value) {
    busy = value;
    ["apply", "confirmApply", "age", "records"].forEach(name => { part(name).disabled = value || !status; });
  }

  function showConfirm(show, count) {
    part("footer").hidden = show;
    part("confirm").hidden = !show;
    if (show) part("confirmText").textContent = `Permanently delete about ${records(count)}? This cannot be undone.`;
  }

  function renderUsage() {
    part("count").textContent = number(status.record_count);
    part("oldest").textContent = dateText(status.oldest_timestamp);
    part("size").textContent = sizeText(status.database_bytes);
  }

  function renderWarning() {
    const el = part("warning");
    const lines = [];
    const count = preview ? preview.would_delete : 0;
    if (status.pending_approval) {
      lines.push("Automatic removal is waiting for your approval. Nothing has been deleted.");
      lines.push(count ? `Applying these limits would permanently delete about ${records(count)}.`
        : "Applying these limits would not delete anything now.");
    } else if (preview && preview.needs_confirmation) {
      lines.push(`These limits would permanently delete about ${records(count)}.`);
    } else if (status.purging) {
      lines.push("Old records are being removed now. This continues if you close this window.");
    }
    el.textContent = lines.join(" ");
    el.hidden = !lines.length;
  }

  async function updatePreview() {
    const seq = ++previewSeq;
    preview = null;
    setError("");
    try {
      const result = await api("/api/history-settings", {action: "preview", ...selected()});
      if (seq !== previewSeq) return null;
      preview = result;
      renderWarning();
      return result;
    } catch (error) {
      if (seq === previewSeq) setError(error.message || "Could not check these limits.");
      return null;
    }
  }

  function fill(select, values, current, label) {
    select.replaceChildren(...values.map(value => new Option(label(value), String(value))));
    select.value = String(current);
  }

  function schedulePurgeRefresh() {
    clearTimeout(purgeTimer);
    if (!modal || modal.hidden || !status?.purging) return;
    purgeTimer = setTimeout(async () => {
      try {
        status = await api("/api/history-settings");
        if (modal.hidden) return;
        renderUsage();
        renderWarning();
        renderBanner(status);
      } catch (_) {}
      schedulePurgeRefresh();
    }, PURGE_REFRESH_MS);
  }

  async function open(trigger) {
    if (!admin()) return;
    ensureModal();
    returnFocus = trigger || null;
    status = null;
    preview = null;
    showConfirm(false);
    setError("");
    ["count", "oldest", "size"].forEach(name => { part(name).textContent = "…"; });
    part("warning").hidden = true;
    setBusy(false);
    modal.hidden = false;
    modal.querySelector("[data-hs-close]").focus();
    try {
      status = await api("/api/history-settings");
    } catch (error) {
      setError(error.message || "Could not load history settings.");
      return;
    }
    if (modal.hidden) return;
    fill(part("age"), status.age_choices, status.max_age_days, days => `${days} day${days === 1 ? "" : "s"}`);
    fill(part("records"), status.record_choices, status.max_records, count => `${number(count)} records`);
    setBusy(false);
    renderUsage();
    renderWarning();
    renderBanner(status);
    await updatePreview();
    schedulePurgeRefresh();
  }

  function close() {
    if (!modal || modal.hidden || busy) return;
    previewSeq++;
    clearTimeout(purgeTimer);
    modal.hidden = true;
    returnFocus?.focus?.();
  }

  async function onApply() {
    if (busy || !status) return;
    setBusy(true);
    const check = await updatePreview();
    setBusy(false);
    if (!check) return;
    if (check.needs_confirmation) {
      showConfirm(true, check.would_delete);
      part("confirm").querySelector("[data-hs-back]").focus();
    } else {
      save(false);
    }
  }

  async function save(confirmed) {
    if (busy || !status) return;
    setBusy(true);
    setError("");
    try {
      const result = await api("/api/history-settings", {action: "apply", confirm_delete: confirmed, ...selected()});
      setBusy(false);
      close();
      renderBanner({...result, pending_approval: false});
      toast(result.would_delete ? "History limits saved. Old records are being removed." : "History limits saved");
      if (typeof poll === "function") poll();
      if (typeof history24Enabled !== "undefined" && history24Enabled) setTimeout(refresh24HourCharts, 3000);
    } catch (error) {
      setBusy(false);
      showConfirm(false);
      await updatePreview();
      setError(error.message || "Could not save history settings.");
    }
  }

  /* A warning at the top of the Dashboard while existing history waits for the first removal to be approved. */
  function renderBanner(data) {
    const banner = document.getElementById("historyApprovalBanner");
    if (banner) banner.hidden = !(admin() && data?.pending_approval);
  }

  async function checkPending() {
    if (!admin() || document.hidden) {
      if (!admin()) renderBanner(null);
      return;
    }
    try { renderBanner(await api("/api/history-settings")); } catch (_) {}
  }

  /* Tell the viewer when the record limit has removed part of today from the 24h bars. */
  function ingestDay(payload) {
    const cut = Number(payload?.history_cut_ts || 0);
    ["chartA24h", "chartC24h"].forEach(id => {
      const canvas = document.getElementById(id);
      if (!canvas) return;
      let note = document.getElementById(`${id}CutNote`);
      if (!note) {
        if (!cut) return;
        note = document.createElement("p");
        note.id = `${id}CutNote`;
        note.className = "history-cut-note";
        canvas.after(note);
      }
      note.hidden = !cut;
      if (cut) {
        const time = new Date(cut * 1000).toLocaleTimeString([], {hour: "2-digit", minute: "2-digit"});
        note.textContent = `Today is incomplete: the record limit has removed history up to ${time}.`;
      }
    });
  }

  document.addEventListener("click", event => {
    const trigger = event.target.closest("[data-history-settings-open]");
    if (trigger) open(trigger);
  });

  /* Check once the signed-in user is known, then now and then. */
  let checkedFor = null;
  setInterval(() => {
    const user = typeof currentUser !== "undefined" ? currentUser : null;
    const key = user ? `${user.id || user.username}:${user.role}` : null;
    if (key === checkedFor) return;
    checkedFor = key;
    if (!key && modal) modal.hidden = true;
    checkPending();
  }, 1000);
  setInterval(checkPending, PENDING_REFRESH_MS);

  window.BastionHistorySettings = {open, ingestDay, checkPending};
})();
