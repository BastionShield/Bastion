/* Chart trial: a Lines / Flow switch on Client Activity, and popups on the 24h bar charts.
 *
 * TRIAL FEATURE.
 *  - Client Activity, live "Lines" is the original chart, unchanged (drawn by dashboard.js).
 *  - Client Activity, live "Flow" is drawn here and takes the original chart's place while selected.
 *  - 24h on Client Activity and Query Actions is the original bar chart plus a hover popup.
 * To remove it: delete this file and static/css/client-activity-views.css, then
 * remove their two tags in web/index.html. The two `BastionClientViews?.` lines
 * in dashboard.js do nothing once this file is gone.
 */
(() => {
  "use strict";

  const MAX_DOTS_PER_SECOND = 40;
  const MAX_DOTS = 260;
  const OWL_SRC = "/static/bastion-owl.svg?v=1";
  // The shield pulses when a blocked dot reaches it. While blocking continues it beats at a steady pace.
  const PULSE_SECONDS = 0.55, PULSE_EVERY = 0.9, PULSE_GROW = 0.08;
  const reducedMotion = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  // Plot edges used by draw24HourCanvas() in dashboard.js.
  const BAR_PLOT = {left: 40, right: 12, top: 10, bottom: 30};

  /* ---- data collected from the dashboard's existing requests ---- */
  const live = {
    prev: null, prevT: 0, startedT: 0,
    ema: new Map(),     // seriesKey -> {total, blocked} smoothed like push()
    share: [],          // [{t, v:{seriesKey: blockedShare}}]
    counts: [],         // [{t, v:{seriesKey: [total, blocked]}}] exact per-poll deltas
  };
  let day = null;       // {n, now, blocked:{seriesKey: [per 10-minute bucket]}}

  const seriesKeyFor = canonKey => chC.series.some(s => s.k === canonKey) ? canonKey : "other";

  function ingestStats(stats, nowPerf) {
    const source = stats && stats.canonical_client_action_counts;
    if (!source) return;
    const current = {};
    for (const [rawKey, c] of Object.entries(source)) {
      const key = String(rawKey || "").trim().toLowerCase();
      if (key) current[key] = {total: Number(c.total || 0), blocked: Number(c.blocked || 0)};
    }
    const gap = nowPerf - live.prevT;
    if (live.prev && gap > 0 && gap <= POLL * 3) {
      const delta = {};
      for (const [key, c] of Object.entries(current)) {
        const before = live.prev[key] || {total: 0, blocked: 0};
        const total = Math.max(0, c.total - before.total);
        if (!total) continue;
        const target = seriesKeyFor(key);
        const d = delta[target] || (delta[target] = [0, 0]);
        d[0] += total;
        d[1] += Math.min(total, Math.max(0, c.blocked - before.blocked));
      }
      const seconds = Math.max(0.25, gap / 1000), share = {};
      for (const s of chC.series) {
        const [total, blocked] = delta[s.k] || [0, 0];
        const e = live.ema.get(s.k) || {total: 0, blocked: 0};
        e.total += 0.3 * (total / seconds - e.total);
        e.blocked += 0.3 * (blocked / seconds - e.blocked);
        live.ema.set(s.k, e);
        share[s.k] = e.total > 1e-4 ? Math.min(1, e.blocked / e.total) : 0;
      }
      live.share.push({t: nowPerf, v: share});
      live.counts.push({t: nowPerf, v: delta});
      if (!live.startedT) live.startedT = nowPerf;
    } else if (live.prev) {
      live.ema.clear();   // the tab was asleep; do not smear one big delta across the gap
    }
    live.prev = current;
    live.prevT = nowPerf;
    while (live.share.length && live.share[0].t < nowPerf - WIN - 10000) live.share.shift();
    while (live.counts.length && live.counts[0].t < nowPerf - WIN) live.counts.shift();
  }

  // dashboard.js has just built history24Data from this payload. Its bars do not keep
  // blocked counts per client, so count them here with the same client grouping.
  function ingestDay(payload) {
    const n = history24Data?.buckets?.length || 144;
    // (history24ClientSeries is assigned just after this call, so read the new list from history24Data.)
    const shown = new Set((history24Data?.clientSeries || []).map(s => s.k));
    const blocked = {};
    for (const row of (Array.isArray(payload?.rows) ? payload.rows : [])) {
      const i = Number(row.bucket_index);
      const ip = normalizeIpJs(row.client_ip);
      if (!Number.isInteger(i) || i < 0 || i >= n || !ip) continue;
      if (!String(row.action_key || "").includes("block")) continue;
      const key = getCanonicalClientInfo(ip).key || ip;
      const target = shown.has(key) ? key : "other";
      (blocked[target] || (blocked[target] = new Array(n).fill(0)))[i] += Math.max(0, Number(row.qty) || 0);
    }
    const elapsed = Number(payload?.server_time) - Number(payload?.window_start);
    const now = Number.isFinite(elapsed) ? Math.max(0, Math.min(n - 1, Math.floor(elapsed / 600))) : n - 1;
    day = {n, now, blocked};
    syncVisibility();   // the bars are drawn right after this, so they must be visible already
  }

  /* ---- UI state ---- */
  let view = "flow", viewOwner = "";
  const viewKey = () => history24PreferenceKey("clients-view");   // per signed-in user
  function loadViewChoice() {
    if (viewOwner === viewKey()) return;
    viewOwner = viewKey();
    view = "flow";
    try { if (localStorage.getItem(viewOwner) === "lines") view = "lines"; } catch (_) {}
  }
  let ui = null, hover = null, labelSig = "", lastFrame = 0, lastMode = "";
  let particles = [], pulseAge = PULSE_EVERY, pulses = 0;
  const debt = new Map();

  // A popup and column highlight that sit on top of an original chart without changing how it is drawn.
  function popupLayer(card) {
    card.classList.add("cav-anchor");
    const layer = cls => { const el = document.createElement("div"); el.className = cls; el.hidden = true; card.appendChild(el); return el; };
    return {marker: layer("cav-marker"), tip: layer("cav-tip")};
  }

  function watchPointer(canvas) {
    const point = e => { hover = {canvas, clientX: e.clientX, clientY: e.clientY}; };
    canvas.addEventListener("pointermove", point);
    canvas.addEventListener("pointerdown", point);
    canvas.addEventListener("pointerleave", e => { if (e.pointerType === "mouse") hover = null; });
    canvas.addEventListener("pointercancel", () => { hover = null; });
  }

  // Query Actions gets the 24h popup and nothing else.
  let actions = null;
  function attachActionsPopup() {
    const bars = byId("chartA24h"), card = bars?.closest(".card");
    if (!card) return;
    actions = {card, bars, ...popupLayer(card)};
    watchPointer(bars);
  }
  document.addEventListener("pointerdown", e => { if (hover && e.target !== hover.canvas) hover = null; }, true);

  function build() {
    const lines = byId("chartC"), bars = byId("chartC24h");
    const card = lines?.closest(".card");
    const controls = byId("history24ClientControls");
    const heading = card?.querySelector(".dashboard-card-heading");
    if (!card || !heading || !controls || !bars) return null;
    card.classList.add("cav-host");
    for (const id of ["chartC", "lgC", "history24ClientHideLabels"]) byId(id)?.classList.add("cav-swappable");

    const root = document.createElement("div");
    root.className = "cav";
    root.innerHTML = `
      <div class="cav-stage">
        <canvas class="cav-canvas" role="img" aria-label="Live DNS flow from each client through Bastion to the upstream DNS"></canvas>
        <div class="cav-labels"></div>
        <div class="cav-empty" hidden></div>
      </div>
      <div class="cav-note"></div>`;
    card.insertBefore(root, lines);

    const {marker, tip} = popupLayer(card);
    const grouped = document.createElement("div");   // its own line under the chart and its controls
    grouped.className = "cav-grouped";
    grouped.hidden = true;
    card.appendChild(grouped);

    const switcher = document.createElement("div");
    switcher.className = "cav-switch";
    switcher.setAttribute("role", "group");
    switcher.setAttribute("aria-label", "Client Activity live view");
    switcher.innerHTML = '<button type="button" data-cav="lines">Lines</button><button type="button" data-cav="flow">Flow</button>';
    heading.appendChild(switcher);   // in the title row, so the legend keeps its full width

    const q = s => root.querySelector(s);
    const u = {card, root, switcher, lines, bars, marker, tip, grouped, stage: q(".cav-stage"), canvas: q(".cav-canvas"),
      labels: q(".cav-labels"), empty: q(".cav-empty"), note: q(".cav-note")};

    switcher.addEventListener("click", e => {
      const b = e.target.closest("[data-cav]");
      if (!b) return;
      view = b.dataset.cav;
      try { localStorage.setItem(viewKey(), view); } catch (_) {}
      syncVisibility(u);
    });

    u.labels.addEventListener("click", handleLegendClientClick);
    u.labels.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") handleLegendClientClick(e); });

    watchPointer(bars);

    // The Flow note sits in the footer row, level with the Live Stream / 24h switch.
    const footer = controls.closest(".history-24-chart-footer");
    if (footer) footer.insertBefore(u.note, footer.firstChild);

    syncVisibility(u);
    return u;
  }

  // Flow replaces the live line chart only. In 24h the original bar chart is always shown.
  function syncVisibility(u = ui) {
    if (!u) return;
    loadViewChoice();
    const is24 = Boolean(history24Modes.clients);
    const mode = `${view}|${is24}`;
    for (const b of u.switcher.children) b.setAttribute("aria-pressed", String(b.dataset.cav === view));
    if (mode === lastMode && u.synced) return;
    u.synced = true;
    lastMode = mode;
    const flow = view === "flow" && !is24;
    u.switcher.hidden = is24;
    u.root.hidden = !flow;
    u.note.hidden = !flow;
    u.card.classList.toggle("cav-flow", flow);
    particles = []; debt.clear(); labelSig = ""; hover = null; pulseAge = PULSE_EVERY;
    u.tip.hidden = true; u.marker.hidden = true;
  }

  /* ---- labels: same icon, blocked-service badges and click-to-inspect as the legend ---- */
  function describe(s) {
    if (s.k === "other") return {label: s.lab || "Others", dev: null, services: [], target: "", tip: OTHERS_HINT};
    const meta = canonicalClientsMap[s.k];
    const label = (meta && meta.display_name) || s.lab || s.k;
    const target = resolveClientActivityTarget(s);
    const dev = (meta && (meta.selected_device_type || meta.device_type))
      ? getDeviceTypeIcon(meta.selected_device_type || meta.device_type, meta.device_type_label || meta.device_label || "")
      : clientDeviceTypeMeta(target);
    return {label, dev, services: getActiveBlockedServiceIds(target, meta), target, tip: canonicalSeriesTooltip(s)};
  }

  function nameHtml(s, d) {
    if (s.k === "other") {
      return `<span class="cav-name cav-click cav-others" role="button" tabindex="0" aria-haspopup="dialog" aria-expanded="false" data-others-trigger title="${esc(OTHERS_HINT)}"><b class="cav-swatch" style="background:${esc(s.col)}"></b><span class="mono cav-name-text">${esc(d.label)}</span></span>`;
    }
    const marker = d.dev
      ? `<span class="lg-device-icon" style="color:${esc(s.col)}" title="${esc(d.dev.label)}">${d.dev.svg}</span>`
      : `<b class="cav-swatch" style="background:${esc(s.col)}"></b>`;
    const canInspect = s.k !== "other" && !(typeof isRegularUser === "function" && isRegularUser());
    const tip = canInspect ? (d.tip ? `${d.tip} • Click to inspect client` : `Click to inspect ${d.label}`) : (d.tip || d.label);
    const attrs = canInspect ? `role="button" tabindex="0" data-inspect-client="${esc(d.target)}" data-canon-key="${esc(s.k)}"` : "";
    return `<span class="cav-name ${canInspect ? "cav-click" : ""}" ${attrs} title="${esc(tip)}">${marker}<span class="mono cav-name-text">${esc(d.label)}</span>${renderBlockedServiceIcons(d.services)}</span>`;
  }

  /* ---- shared helpers ---- */
  // Theme colors and label details change rarely, so they are re-read twice a second, not on every frame.
  const REFRESH_MS = 500;
  let colors = null, colorsAt = -Infinity;
  const details = new Map();
  function describeCached(s) {
    const now = performance.now(), id = `${s.k}|${s.lab}|${s.col}`;
    let hit = details.get(id);
    if (!hit || now - hit.at > REFRESH_MS) details.set(id, hit = {at: now, value: describe(s)});
    return hit.value;
  }
  function palette() {
    const now = performance.now();
    if (colors && now - colorsAt <= REFRESH_MS) return colors;
    colorsAt = now;
    return colors = {text: css("--text-primary"), muted: css("--text-muted"), line: css("--border-color"), card: css("--bg-card"),
      raised: css("--bg-elevated"), allow: css("--c-allow"), block: css("--c-static"), accent: css("--accent-primary"),
      mono: css("--mono") || "monospace", sans: css("--sans") || "sans-serif"};
  }
  function sizeCanvas(height) {
    const c = ui.canvas, width = ui.stage.clientWidth, dpr = Math.min(2, window.devicePixelRatio || 1);
    if (ui.stage.style.height !== `${height}px`) { ui.stage.style.height = `${height}px`; }
    if (c.width !== Math.round(width * dpr) || c.height !== Math.round(height * dpr)) {
      c.width = Math.round(width * dpr);
      c.height = Math.round(height * dpr);
    }
    const g = c.getContext("2d");
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, width, height);
    return {g, width};
  }
  const bucketTime = i => `${String(Math.floor(i / 6) % 24).padStart(2, "0")}:${String((i % 6) * 10).padStart(2, "0")}`;
  const count = n => Math.round(n).toLocaleString();

  function shareAt(key, t) {
    const H = live.share;
    for (let i = H.length - 1; i >= 0; i--) {
      if (H[i].t <= t) {
        const a = H[i], b = H[i + 1];
        if (!b) return a.v[key] || 0;
        const f = (t - a.t) / (b.t - a.t);
        return (a.v[key] || 0) * (1 - f) + (b.v[key] || 0) * f;
      }
    }
    return 0;
  }
  function liveCounts(key) {
    let total = 0, blocked = 0;
    for (const p of live.counts) { const v = p.v[key]; if (v) { total += v[0]; blocked += v[1]; } }
    return [total, blocked];
  }

  /* ---- hover popups on the original 24h bar charts ---- */
  const popupRow = (marker, label, value) =>
    `<div class="cav-tip-row"><span class="cav-tip-mark">${marker}</span><span>${esc(label)}</span> <strong>${value}</strong></div>`;
  const swatch = color => `<b class="cav-swatch" style="background:${esc(color)}"></b>`;

  function clientRows(i) {
    return history24ClientSeries.filter(s => s.counts[i] > 0).map(s => {
      const d = describeCached(s);
      const marker = d.dev ? `<span class="lg-device-icon" style="color:${esc(s.col)}">${d.dev.svg}</span>` : swatch(s.col);
      return popupRow(marker, d.label, `${count(s.counts[i])} <em>(${count(day.blocked[s.k]?.[i] || 0)} blocked)</em>`);
    }).join("");
  }

  function actionRows(i) {
    const values = history24Data.actions[i] || {};
    const series = visibleActionSeries();
    if (!series.some(s => values[s.k] > 0)) return "";
    return series.map(s => popupRow(swatch(colr(s)), s.lab, count(values[s.k] || 0))).join("");
  }

  function hidePopup(view_) {
    if (!view_.tip.hidden) view_.tip.hidden = true;
    if (!view_.marker.hidden) view_.marker.hidden = true;
  }

  // target: {card, bars, marker, tip}; rowsFor(i) lists one 10-minute bucket.
  function drawPopup(target, rowsFor) {
    const canvas = target.bars;
    if (!hover || hover.canvas !== canvas || !canvas.offsetWidth || !day || !history24Data) return hidePopup(target);
    const rect = canvas.getBoundingClientRect();
    const x = hover.clientX - rect.left, y = hover.clientY - rect.top;
    const X0 = BAR_PLOT.left, X1 = rect.width - BAR_PLOT.right, bottom = rect.height - BAR_PLOT.bottom;
    if (x < X0 || x > X1 || y < 0 || y > rect.height) return hidePopup(target);
    const buckets = history24Data.buckets.length;
    const step = (X1 - X0) / buckets;
    const i = Math.max(0, Math.min(buckets - 1, Math.floor((x - X0) / step)));
    if (i > day.now) return hidePopup(target);   // later today: nothing to show yet

    const width = Math.max(2, step);
    Object.assign(target.marker.style, {left: `${canvas.offsetLeft + X0 + step * (i + 0.5) - width / 2}px`,
      top: `${canvas.offsetTop + BAR_PLOT.top}px`, width: `${width}px`, height: `${Math.max(0, bottom - BAR_PLOT.top)}px`});
    target.marker.hidden = false;

    const tip = target.tip;
    const html = `<em>${bucketTime(i)}–${bucketTime(i + 1)}</em>${rowsFor(i) || "<div><em>No queries</em></div>"}`;
    if (tip._html !== html) { tip.innerHTML = html; tip._html = html; }
    tip.hidden = false;
    // Beside the pointer, kept inside the card and the window.
    const box = target.card.getBoundingClientRect(), w = tip.offsetWidth, h = tip.offsetHeight;
    const px = hover.clientX - box.left, py = hover.clientY - box.top;
    const left = px + 14 + w > target.card.clientWidth ? px - w - 14 : px + 14;
    const lowest = Math.min(target.card.clientHeight, window.innerHeight - box.top) - h - 4;
    tip.style.left = `${Math.max(4, Math.min(left, target.card.clientWidth - w - 4))}px`;
    tip.style.top = `${Math.max(Math.max(4, 4 - box.top), Math.min(py + 12, lowest))}px`;
  }

  /* ---- view 4: flow ---- */
  function spawn(key, color, blockedShare, rate, dt) {
    const owed = (debt.get(key) ?? Math.random()) + rate * dt;
    let left = owed;
    while (left >= 1) {
      left -= 1;
      if (particles.length < MAX_DOTS) {
        particles.push({k: key, color, p: 0, blocked: Math.random() < blockedShare, speed: 0.72 + Math.random() * 0.3, drift: (Math.random() - 0.5) * 14});
      }
    }
    debt.set(key, left);
  }

  // The owl is the app's own logo file, drawn without its dark square so the paths lead into its shield.
  const owl = {image: null, bitmap: null, size: 0};
  const OWL = {box: 120, centerX: 60, centerY: 59.5, halfWidth: 44, halfHeight: 54.5,
    outline: new Path2D("M60 5 104 21v35c0 27-18 45-44 58C34 101 16 83 16 56V21L60 5Z")};
  fetch(OWL_SRC).then(r => (r.ok ? r.text() : Promise.reject(new Error(r.status)))).then(svg => {
    const art = svg
      .replace(/<rect width="120" height="120"[^>]*\/>/, "")      // the dark square
      .replace("<svg ", '<svg width="480" height="480" ');
    const image = new Image();
    image.onload = () => { owl.image = image; };
    image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(art)}`;
  }).catch(error => console.warn("Bastion logo could not be loaded", error));

  // Rasterized once per size; each frame then copies the finished picture.
  function owlBitmap(cssSize) {
    const pixels = Math.round(cssSize * Math.min(2, window.devicePixelRatio || 1));
    if (owl.image && owl.size !== pixels) {
      owl.bitmap = document.createElement("canvas");
      owl.bitmap.width = owl.bitmap.height = pixels;
      owl.bitmap.getContext("2d").drawImage(owl.image, 0, 0, pixels, pixels);
      owl.size = pixels;
    }
    return owl.bitmap;
  }

  // A stylized Earth drawn here, so no image file or download is needed.
  // Simplified coastlines as [longitude, latitude], traced by hand.
  const LAND = [
    [[-168,66],[-156,71],[-125,70],[-95,69],[-82,73],[-78,62],[-94,59],[-82,55],[-79,52],[-77,62],[-70,61],[-56,52],[-66,48],[-60,46],[-70,43],[-76,35],[-81,31],[-80,25],[-84,30],[-90,29],[-97,26],[-97,21],[-90,19],[-87,21],[-88,16],[-83,15],[-83,9],[-78,9],[-86,12],[-96,16],[-105,20],[-110,23],[-115,28],[-118,34],[-124,40],[-124,48],[-135,57],[-147,61],[-158,57],[-165,55],[-158,59],[-166,61]],
    [[-78,9],[-72,12],[-60,10],[-50,0],[-35,-6],[-39,-14],[-48,-26],[-57,-35],[-62,-40],[-65,-47],[-69,-54],[-74,-52],[-73,-42],[-71,-30],[-70,-18],[-76,-14],[-81,-5],[-77,2]],
    [[-54,60],[-42,60],[-22,70],[-20,81],[-35,83],[-60,81],[-72,78],[-56,70]],
    [[-17,15],[-17,21],[-9,32],[-6,36],[10,37],[20,31],[32,31],[35,24],[43,12],[51,12],[40,-3],[40,-15],[35,-24],[27,-34],[18,-35],[12,-18],[9,-1],[8,4],[-8,4],[-13,9]],
    [[-9,37],[-9,43],[-2,44],[-5,48],[4,52],[8,57],[5,60],[14,68],[26,71],[40,66],[44,68],[60,69],[75,73],[105,77],[130,73],[170,70],[178,65],[163,60],[156,51],[142,54],[135,44],[129,35],[122,31],[121,24],[108,21],[109,12],[105,9],[99,13],[104,1],[98,8],[95,16],[88,22],[80,15],[77,8],[72,21],[62,25],[57,25],[56,26],[48,30],[56,24],[60,22],[52,16],[43,13],[39,21],[35,28],[36,36],[27,37],[26,40],[23,37],[19,42],[13,45],[18,40],[16,38],[10,44],[3,43],[-2,37]],
    [[-5,50],[1,51],[-2,56],[-5,59],[-6,55],[-3,53]],
    [[114,-22],[122,-18],[130,-12],[136,-12],[142,-11],[146,-19],[153,-26],[150,-37],[141,-38],[131,-32],[116,-35]],
    [[44,-13],[50,-16],[47,-25],[44,-23]]
  ];
  const VIEW_LON = -80, VIEW_LAT = 22;
  const globe = {bitmap: null, key: ""};

  // Painted once per size; each frame then copies the finished picture.
  function globeBitmap(r) {
    const dpr = Math.min(2, window.devicePixelRatio || 1), key = `${r}|${dpr}`;
    if (globe.key === key) return globe.bitmap;
    const side = 2 * r + 2, canvas = document.createElement("canvas");
    canvas.width = canvas.height = Math.round(side * dpr);
    const x = canvas.getContext("2d");
    x.setTransform(dpr, 0, 0, dpr, 0, 0);
    const c = r + 1, rad = Math.PI / 180, lat0 = VIEW_LAT * rad;
    const circle = () => { x.beginPath(); x.arc(c, c, r, 0, Math.PI * 2); };
    const paint = stops => {
      const shade = x.createRadialGradient(c - r * 0.35, c - r * 0.4, r * 0.05, c, c, r * 1.05);
      for (const [at, color] of stops) shade.addColorStop(at, color);
      x.fillStyle = shade;
      x.fillRect(0, 0, side, side);
    };
    x.save();
    circle();
    x.clip();
    paint([[0, "#5cc8ff"], [0.55, "#1668b8"], [1, "#082a55"]]);   // ocean
    x.fillStyle = "#4fae62";                                      // land
    for (const shape of LAND) {
      let facing = false;
      x.beginPath();
      shape.forEach((from, n) => {
        const to = shape[(n + 1) % shape.length];
        for (let step = 0; step < 10; step++) {
          const lon = (from[0] + (to[0] - from[0]) * step / 10 - VIEW_LON) * rad;
          const lat = (from[1] + (to[1] - from[1]) * step / 10) * rad;
          let px = Math.cos(lat) * Math.sin(lon);
          let py = Math.cos(lat0) * Math.sin(lat) - Math.sin(lat0) * Math.cos(lat) * Math.cos(lon);
          const depth = Math.sin(lat0) * Math.sin(lat) + Math.cos(lat0) * Math.cos(lat) * Math.cos(lon);
          if (depth > 0) facing = true;
          else { const length = Math.hypot(px, py) || 1; px /= length; py /= length; }   // hold hidden points on the rim
          x.lineTo(c + px * r, c - py * r);
        }
      });
      x.closePath();
      if (facing) x.fill();
    }
    paint([[0, "rgba(255,255,255,.28)"], [0.45, "rgba(255,255,255,0)"], [0.7, "rgba(0,10,30,0)"], [1, "rgba(0,10,30,.55)"]]);
    x.restore();
    circle();
    x.strokeStyle = "#8fd4ff";
    x.lineWidth = 1;
    x.stroke();
    globe.bitmap = canvas;
    globe.key = key;
    return canvas;
  }

  /* ---- the sinkhole: blocked queries drop from the shield, roll into it and are gone ---- */
  const SINK_SECONDS = 1.15;                 // one dot's whole trip, at normal speed
  const SINK_FALL = 0.46, SINK_ROLL = 0.80;  // share of the trip spent falling, then rolling; then it sinks

  // Below and to the left of the shield, clear of the client lines and always inside the chart.
  function sinkholeAt(narrow, startX, exit, cy, height) {
    const rx = narrow ? 14 : 31, ry = narrow ? 5 : 8.5;
    const away = narrow ? 31 : Math.min(82, Math.max(rx + 30, (exit - startX) * 0.35));
    return {x: exit - away, y: Math.min(cy + (narrow ? 120 : 104), height - ry - 1), rx, ry,
      land: exit - (narrow ? 3 : Math.min(26, away * 0.32)), exit, narrow};
  }

  function drawSinkhole(g, h, c) {
    const oval = (y, rx, ry) => { g.beginPath(); g.ellipse(h.x, y, rx, ry, 0, 0, Math.PI * 2); };
    oval(h.y, h.rx, h.ry);
    g.fillStyle = c.line;                    // the inside wall, in the theme's border color
    g.fill();
    g.save();
    g.clip();
    oval(h.y + h.ry * 0.55, h.rx * 0.9, h.ry * 0.95);
    g.fillStyle = "rgba(0,0,0,.82)";         // the drop
    g.fill();
    g.restore();
    oval(h.y, h.rx, h.ry);
    g.globalAlpha = 0.75;
    g.strokeStyle = c.muted;                 // a thin rim, no glow
    g.lineWidth = 1.3;
    g.stroke();
    g.globalAlpha = 1;
  }

  // t runs from 0 (leaving the shield) to 1 (gone).
  function drawSinking(g, p, h, cy, color) {
    const R = 3.4, t = p.t, floor = h.y - R + 1, rim = h.x + h.rx * 0.72;
    const jitter = p.drift * (h.narrow ? 0.3 : 0.75);   // so a burst does not look like a chain
    let x, y, r = R, alpha = 1, spin = 0, sinking = false;
    if (t < SINK_FALL) {
      const f = t / SINK_FALL;
      x = h.exit + (h.land - h.exit) * f + jitter * f - Math.sin(f * Math.PI) * (h.narrow ? 7 : 0);
      y = cy + (floor - cy) * f * f;
    } else if (t < SINK_ROLL) {
      const f = (t - SINK_FALL) / (SINK_ROLL - SINK_FALL), from = h.land + jitter;
      x = from + (rim - from) * f * (1.35 - 0.35 * f);
      y = floor - (f < 0.38 ? Math.sin(f / 0.38 * Math.PI) * 5 : 0);   // one small bounce
      spin = (h.land - x) / R;
    } else {
      const f = (t - SINK_ROLL) / (1 - SINK_ROLL);
      x = rim + (h.x + h.rx * 0.1 - rim) * f;
      y = floor + f * f * (R + h.ry + 2);
      r = R * (1 - 0.55 * f);
      alpha = 1 - f * f * f;
      spin = (h.land - rim) / R + f * 3;
      sinking = true;
    }
    g.save();
    if (sinking) {                           // below the front edge the dot is out of sight
      g.beginPath();
      g.rect(h.x - h.rx - 12, 0, 2 * h.rx + 24, h.y);
      g.ellipse(h.x, h.y, h.rx - 0.8, h.ry - 0.8, 0, 0, Math.PI * 2);
      g.clip();
    }
    g.globalAlpha = Math.max(0, alpha);
    g.fillStyle = color;
    g.beginPath();
    g.arc(x, y, r, 0, Math.PI * 2);
    g.fill();
    if (spin) {                              // a small highlight that turns, so the roll can be seen
      g.fillStyle = "rgba(255,255,255,.75)";
      g.beginPath();
      g.arc(x + Math.cos(-spin) * r * 0.5, y + Math.sin(-spin) * r * 0.5, r * 0.27, 0, Math.PI * 2);
      g.fill();
    }
    g.restore();
  }

  function drawFlow(series, narrow, dt) {
    const ROW = 36, height = Math.max(250, series.length * ROW + 24);
    const nameW = narrow ? 128 : 224;
    const scale = narrow ? 0.52 : 0.95;                       // logo units to screen pixels
    const edge = OWL.halfWidth * scale, tall = OWL.halfHeight * scale;
    const globeR = narrow ? 13 : 30, endGap = globeR + 5;
    const described = series.map(describeCached);
    const top = (height - series.length * ROW) / 2;
    const ys = series.map((_, i) => top + i * ROW + ROW / 2);
    const sig = `${narrow}|` + series.map((s, i) => `${s.k},${s.col},${described[i].label},${described[i].target},${described[i].dev?.type || ""},${described[i].services.join("+")}`).join(";");
    if (sig !== labelSig) {
      labelSig = sig;
      ui.labels.innerHTML = series.map((s, i) => `<div class="cav-node" style="top:${ys[i] - ROW / 2}px;height:${ROW}px;width:${nameW}px">${nameHtml(s, described[i])}</div>`).join("");
    }
    const {g, width} = sizeCanvas(height);
    const c = palette(), cy = height / 2;
    const startX = nameW + 10, shieldX = startX + (width - startX) * (narrow ? 0.48 : 0.52), endX = width - (narrow ? 30 : 90);

    // Rates are interpolated every frame, so dots flow evenly between polls.
    const te = performance.now() - POLL * 1.2;
    const raw = series.map(s => Math.max(0, valueAt(chC, s.k, te)));
    const sum = raw.reduce((a, b) => a + b, 0);
    const perDot = Math.max(1, sum / MAX_DOTS_PER_SECOND);
    const rates = raw.map(v => v < 0.04 ? 0 : v / perDot);
    const shares = series.map(s => shareAt(s.k, te));
    let total = 0, blockedTotal = 0;
    for (const s of series) { const [t, b] = liveCounts(s.k); total += t; blockedTotal += b; }
    const allowedTotal = total - blockedTotal;
    const period = live.startedT && performance.now() - live.startedT >= WIN ? "last 60 s" : "since page opened";
    series.forEach((s, i) => spawn(s.k, s.col, shares[i], rates[i], dt));

    const mid = (startX + shieldX) / 2;
    series.forEach((s, i) => {
      g.beginPath();
      g.moveTo(startX, ys[i]);
      g.bezierCurveTo(mid, ys[i], mid, cy, shieldX - edge, cy);
      g.strokeStyle = s.col;
      g.globalAlpha = 0.25;
      g.lineWidth = 1.5;
      g.stroke();
      g.globalAlpha = 1;
      g.beginPath();
      g.arc(startX, ys[i], 3.5, 0, Math.PI * 2);
      g.fillStyle = s.col;
      g.fill();
    });
    g.beginPath();
    g.moveTo(shieldX + edge, cy);
    g.lineTo(endX - endGap, cy);
    g.strokeStyle = c.allow;
    g.globalAlpha = 0.2;
    g.lineWidth = 10;
    g.lineCap = "round";
    g.stroke();
    g.globalAlpha = 1;
    g.lineCap = "butt";

    const hole = sinkholeAt(narrow, startX, shieldX - edge, cy, height);
    drawSinkhole(g, hole, c);

    const yFor = new Map(series.map((s, i) => [s.k, ys[i]]));
    pulseAge += dt;
    for (const p of particles) {
      const y0 = yFor.get(p.k);
      if (y0 === undefined) { p.p = 9; continue; }
      const arriving = p.p < 1;
      if (arriving || !p.blocked) p.p += dt * p.speed;
      if (arriving && p.p >= 1 && p.blocked && pulseAge >= PULSE_EVERY) { pulseAge = 0; pulses += 1; }
      if (p.blocked && p.p >= 1) {           // into the sinkhole
        p.t = (p.t || 0) + dt / (SINK_SECONDS * (0.84 + 0.9 * (p.speed - 0.72)));
        if (p.t >= 1) p.p = 9;
        else drawSinking(g, p, hole, cy, c.block);
        continue;
      }
      let x, y, color = p.color, alpha = 1;
      if (p.p < 1) {
        const u = p.p, v = 1 - u;
        const bez = (a, b, d, e) => v * v * v * a + 3 * v * v * u * b + 3 * v * u * u * d + u * u * u * e;
        x = bez(startX, mid, mid, shieldX - edge);
        y = bez(y0, y0, cy, cy) + p.drift * Math.sin(u * Math.PI) * 0.35;
        alpha = Math.min(1, u * 6);
      } else {
        const u = (p.p - 1) / 0.7;
        if (u >= 1) continue;
        x = shieldX + edge + (endX - endGap - shieldX - edge) * u;
        y = cy + p.drift * 0.2;
        color = c.allow;
        alpha = Math.min(1, (1 - u) * 5);
      }
      g.globalAlpha = Math.max(0, alpha);
      g.fillStyle = color;
      g.beginPath();
      g.arc(x, y, 2.9, 0, Math.PI * 2);
      g.fill();
    }
    g.globalAlpha = 1;
    particles = particles.filter(p => p.p < 1.7);

    const beat = pulseAge < PULSE_SECONDS ? Math.sin(Math.PI * pulseAge / PULSE_SECONDS) : 0;
    const grow = reducedMotion ? 1 : 1 + PULSE_GROW * beat;
    // Rasterized at the largest pulse size, so it stays sharp while it grows.
    const size = OWL.box * scale, art = owlBitmap(size * (1 + PULSE_GROW));
    g.save();
    g.translate(shieldX, cy);
    g.scale(scale * grow, scale * grow);
    g.translate(-OWL.centerX, -OWL.centerY);   // now in the logo's own coordinates
    if (art) g.drawImage(art, 0, 0, OWL.box, OWL.box);
    if (beat > 0) {                            // a red edge in time with the beat (no glow)
      g.globalAlpha = beat;
      g.strokeStyle = c.block;
      g.lineWidth = 3 / scale;
      g.lineJoin = "round";
      g.stroke(OWL.outline);
    }
    g.restore();

    g.textAlign = "center";
    g.textBaseline = "middle";
    g.fillStyle = c.text;
    g.font = "700 12px " + c.sans;
    g.fillText("Bastion", shieldX, cy + tall + 15);
    g.drawImage(globeBitmap(globeR), endX - globeR - 1, cy - globeR - 1, 2 * globeR + 2, 2 * globeR + 2);
    g.fillStyle = c.text;
    if (narrow) {                       // two short lines so the name fits beside the card edge
      g.font = "700 10px " + c.sans;
      g.fillText("Upstream", endX, cy + globeR + 13);
      g.fillText("DNS", endX, cy + globeR + 25);
    } else {
      g.font = "700 12px " + c.sans;
      g.fillText("Upstream DNS", endX, cy + globeR + 14);   // just under the globe
    }

    g.textAlign = "right";
    const right = width - 4;
    g.font = "700 14px " + c.sans;
    g.fillStyle = c.allow;
    g.fillText(`${count(allowedTotal)} allowed`, right, 18);
    g.fillStyle = c.block;
    g.fillText(`${count(blockedTotal)} blocked`, right, 38);
    g.font = "11px " + c.sans;
    g.fillStyle = c.muted;
    g.fillText(period, right, 56);
    setNote("Busy periods use one dot for several queries.");
  }

  function setNote(text) { if (ui.note.textContent !== text) ui.note.textContent = text; }

  // Shown while more than 8 clients are active and the busiest 7 are drawn by name.
  function updateGroupingNote(is24) {
    const series = is24 ? history24ClientSeries : chC.series;
    const combined = series.some(s => s.k === "other");
    const shown = series.filter(s => s.k !== "other").length;
    const noun = shown === 1 ? "client" : "clients";
    const text = !combined || !shown ? "" : is24
      ? `Top ${shown} ${noun} shown individually. The rest are combined in Other clients.`
      : `The ${shown} busiest active ${noun} are shown by name. Others combines the rest.`;
    if (ui.grouped.textContent !== text) ui.grouped.textContent = text;
    if (ui.grouped.hidden !== !text) ui.grouped.hidden = !text;
  }

  function frame(nowPerf) {
    requestAnimationFrame(frame);
    const dt = Math.min(0.05, Math.max(0, (nowPerf - (lastFrame || nowPerf)) / 1000));
    lastFrame = nowPerf;
    if (typeof currentUser === "undefined" || !currentUser) return;
    if (!ui || !ui.root.isConnected) { ui = build(); labelSig = ""; if (!ui) return; }
    const wasSynced = lastMode;
    syncVisibility();
    const is24 = Boolean(history24Modes.clients);
    if (is24 && wasSynced !== lastMode) draw24HourCharts();
    updateGroupingNote(is24);

    if (!actions || !actions.bars.isConnected) attachActionsPopup();
    drawPopup(ui, clientRows);
    if (actions) drawPopup(actions, actionRows);
    if (view !== "flow" || is24) return;
    if (!ui.stage.clientWidth) return;   // not on the dashboard
    if (!chC.series.length) {
      const message = "Waiting for active clients…";
      if (ui.empty.textContent !== message) ui.empty.textContent = message;
      ui.empty.hidden = false;
      ui.labels.innerHTML = ""; labelSig = "";
      sizeCanvas(250);
      setNote("");
      return;
    }
    ui.empty.hidden = true;
    drawFlow(chC.series, ui.stage.clientWidth < 620, dt);
  }

  window.BastionClientViews = {ingestStats, ingestDay, pulseCount: () => pulses};
  requestAnimationFrame(frame);
})();
