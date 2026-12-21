// Ghostline dashboard. Plain JavaScript, no build step, no external requests.
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const SVGNS = "http://www.w3.org/2000/svg";

const state = {
  token: localStorage.getItem("gl_token") || "",
  tab: "overview",
  live: true,
  map: null,
  hints: {},
  selected: null,         // {type:'node'|'edge'|'item', key, obj}
  view: null,             // svg viewBox {x,y,w,h}
  snapTimes: [],
  marks: [],
  inboxFilter: "open",
  alertSel: null,
  alerts: [],
  tlRange: "24h",
  tlSelected: new Set(),
  runbook: null,
  collapsed: new Set(),
  status: null,
};

// ---------- icons (24x24 stroke paths) ----------
const ICON = {
  grid: "M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z",
  nodes: "M4 5h5v5H4zM15 5h5v5h-5zM9.5 15h5v5h-5zM9 7.5h6M7 10l4 5M17 10l-4 5",
  inbox: "M3 13l3-8h12l3 8v6H3zM3 13h5l1.5 2.5h5L16 13h5",
  list: "M9 6h12M9 12h12M9 18h12M4 6h.01M4 12h.01M4 18h.01",
  book: "M5 4.5A1.5 1.5 0 0 1 6.5 3H19v15H6.5A1.5 1.5 0 0 0 5 19.5zM5 19.5A1.5 1.5 0 0 0 6.5 21H19M9 7h6",
  pulse: "M3 12h4l2.5-6 4 12 2.5-6H21",
  moon: "M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z",
  sun: "M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8M12 2v2M12 20v2M2 12h2M20 12h2M5 5l1.4 1.4M17.6 17.6L19 19M5 19l1.4-1.4M17.6 6.4L19 5",
  web: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M3.5 9h17M3.5 15h17M12 3c-2.6 2.5-3.8 5.5-3.8 9s1.2 6.5 3.8 9M12 3c2.6 2.5 3.8 5.5 3.8 9s-1.2 6.5-3.8 9",
  database: "M5 6c0-1.7 3.1-3 7-3s7 1.3 7 3-3.1 3-7 3-7-1.3-7-3zM5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3",
  container: "M3.5 7.5L12 3.5l8.5 4v9L12 20.5l-8.5-4zM3.5 7.5L12 11.5l8.5-4M12 11.5v9",
  remote: "M6 11h12v10H6zM8.5 11V7.5a3.5 3.5 0 0 1 7 0V11M12 15v2",
  scheduler: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M12 7v5l3.5 2",
  logging: "M6 3h9l3 3v15H6zM9 9h6M9 13h6M9 17h4",
  network: "M4.5 10a11 11 0 0 1 15 0M7.5 13.5a6.5 6.5 0 0 1 9 0M12 17.5h.01",
  packages: "M4 7.5L12 3.5l8 4v9l-8 4-8-4zM4 7.5l8 4 8-4M12 11.5v9M8 5.5l8 4",
  runtime: "M8 8l-4 4 4 4M16 8l4 4-4 4M14 5l-4 14",
  monitoring: "M4 20V11M10 20V5M16 20v-6M2 20h20",
  mail: "M3 6h18v12H3zM3 6.5l9 6.5 9-6.5",
  security: "M12 3l8 3v6c0 4.7-3.4 8-8 9-4.6-1-8-4.3-8-9V6z",
  shell: "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M12.5 15h4",
  devtool: "M14.5 6.5a3.5 3.5 0 0 0 4.6 4.6l-8.4 8.4a2.1 2.1 0 0 1-3-3l8.4-8.4a3.5 3.5 0 0 0-1.6-1.6z",
  kernel: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  queue: "M12 3.5l8.5 4.5-8.5 4.5L3.5 8zM3.5 12.5l8.5 4.5 8.5-4.5M3.5 16.5l8.5 4.5 8.5-4.5",
  system: "M12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6M12 2.5v3M12 18.5v3M2.5 12h3M18.5 12h3M5.3 5.3l2.1 2.1M16.6 16.6l2.1 2.1M5.3 18.7l2.1-2.1M16.6 7.4l2.1-2.1",
  unknown: "M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18M9.5 9.3a2.6 2.6 0 1 1 3.7 2.4c-.7.3-1.2 1-1.2 1.8v.5M12 17h.01",
  warning: "M12 3.5l9.5 17h-19zM12 10v4.5M12 17.5h.01",
  ghost: "M12 3C8.1 3 5 6.1 5 10v11l2.3-1.6L9.6 21 12 19.4l2.4 1.6 2.3-1.6L19 21V10c0-3.9-3.1-7-7-7zM9.5 10h.01M14.5 10h.01",
  user: "M12 4a4 4 0 1 0 0 8a4 4 0 1 0 0-8M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5",
  users: "M9 11a3.5 3.5 0 1 0 0-7a3.5 3.5 0 1 0 0 7M2.5 20.5c0-3.6 2.9-5.5 6.5-5.5s6.5 1.9 6.5 5.5M16 4.3a3.5 3.5 0 0 1 0 6.4M18 15.3c2.1.6 3.5 2.3 3.5 5.2",
  check: "M5 12.5l4.5 4.5L19 7.5",
  file: "M6 3h9l3 3v15H6zM14 3v4h4",
  terminal: "M4 5h16v14H4zM7.5 9.5l3 2.5-3 2.5M12.5 15h4",
  stack: "M12 3.5l8.5 4.5-8.5 4.5L3.5 8zM3.5 12.5l8.5 4.5 8.5-4.5",
};
const CAT_ICON = { web: "web", database: "database", container: "container", remote: "remote", scheduler: "scheduler", logging: "logging",
  network: "network", packages: "packages", runtime: "runtime", monitoring: "monitoring", mail: "mail", security: "security", shell: "shell",
  devtool: "devtool", kernel: "kernel", queue: "queue", system: "system", unknown: "unknown" };
function iconSVG(name) {
  const svg = document.createElementNS(SVGNS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.8");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  const p = document.createElementNS(SVGNS, "path");
  p.setAttribute("d", ICON[name] || ICON.unknown);
  svg.append(p);
  return svg;
}
function icon(name) { const i = document.createElement("i"); i.dataset.icon = name; i.append(iconSVG(name)); return i; }
function hydrateIcons(root = document) { $$("i[data-icon]", root).forEach(i => { if (!i.firstChild) i.append(iconSVG(i.dataset.icon)); }); }

// ---------- utilities ----------
function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v);
  }
  for (const kid of kids.flat()) {
    if (kid == null) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}
function fmtTime(t) { return new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
function fmtDateTime(t) { return new Date(t).toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", second: "2-digit" }); }
function ago(t) {
  const sec = Math.round((Date.now() - new Date(t)) / 1000);
  if (sec < 60) return `${Math.max(sec, 0)}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`;
  return `${Math.round(sec / 86400)}d ago`;
}
function cap(t) { return t ? t[0].toUpperCase() + t.slice(1) : t; }
function plural(n, one, many) { return `${n} ${n === 1 ? one : (many || one + "s")}`; }
function toast(msg) {
  const t = $("#toast");
  t.textContent = msg;
  t.classList.remove("hidden");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => t.classList.add("hidden"), 2800);
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast("Copied to clipboard"); }
  catch { toast("Copy failed: select the text and copy it manually"); }
}
const appName = key => String(key || "").replace(/^(app:(docker\/)?|ext:)/, "");

async function api(path, opts = {}) {
  const headers = { "X-Ghostline": "1", ...(opts.headers || {}) };
  if (state.token) headers["Authorization"] = "Bearer " + state.token;
  if (opts.body && typeof opts.body !== "string") { opts.body = JSON.stringify(opts.body); headers["Content-Type"] = "application/json"; }
  const res = await fetch(path, { ...opts, headers });
  if (res.status === 401) { showLogin(); throw new Error("unauthorized"); }
  const ct = res.headers.get("Content-Type") || "";
  const data = ct.includes("json") ? await res.json() : await res.text();
  if (!res.ok) throw new Error(data.error || res.statusText);
  return data;
}

function showLogin() { $("#login").classList.remove("hidden"); }
$("#token-save").addEventListener("click", () => {
  state.token = $("#token-input").value.trim();
  localStorage.setItem("gl_token", state.token);
  $("#login").classList.add("hidden");
  refreshAll();
});

// Token from the link printed by `ghostline web`: http://host:7717/#token=...
(function readTokenFromHash() {
  const m = location.hash.match(/token=([^&]+)/);
  if (m) {
    state.token = decodeURIComponent(m[1]);
    localStorage.setItem("gl_token", state.token);
    history.replaceState(null, "", location.pathname);
  }
})();

// ---------- theme ----------
function setTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem("gl_theme", t);
  const b = $("#theme-btn");
  b.replaceChildren(icon(t === "dark" ? "sun" : "moon"), h("span", {}, t === "dark" ? "Light theme" : "Dark theme"));
}
$("#theme-btn").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
setTheme(localStorage.getItem("gl_theme") || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark"));
hydrateIcons();

// ---------- tabs ----------
$$("#tabs button").forEach(b => b.addEventListener("click", () => setTab(b.dataset.tab)));
document.addEventListener("click", e => { const g = e.target.closest("[data-go]"); if (g) setTab(g.dataset.go); });
function setTab(tab) {
  state.tab = tab;
  $$("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === tab));
  $$(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-" + tab));
  if (tab === "overview") loadOverview();
  if (tab === "inbox") loadAlerts();
  if (tab === "timeline") loadTimeline();
  if (tab === "runbooks") loadRunbooks();
  if (tab === "doctor") loadDoctor();
  if (tab === "map") { state.view = state.view?.auto ? null : state.view; renderMap(); }
}

// ---------- status ----------
async function loadStatus() {
  const st = await api("/api/status");
  state.status = st;
  const e = st.engine;
  $("#host").textContent = st.host || "";
  const learn = $("#learning");
  if (e.learning) {
    const left = Math.max(0, new Date(e.learn_until) - Date.now());
    const hrs = Math.floor(left / 3600000), mins = Math.ceil((left % 3600000) / 60000);
    learn.replaceChildren(h("b", {}, "Learning what's normal"), `${hrs ? hrs + "h " : ""}${mins}m left. Built-in risk signals still alert.`);
    learn.classList.remove("hidden");
  } else learn.classList.add("hidden");
  const open = e.alerts.open || 0;
  $("#inbox-count").textContent = open ? String(open) : "";
  const fresh = e.last_scan && !e.last_scan.startsWith("0001");
  $("#scan-text").textContent = fresh ? `Watching · scanned ${ago(e.last_scan)}` : "Starting…";
  $("#scan").classList.toggle("stale", fresh && Date.now() - new Date(e.last_scan) > 30000);
}

// ---------- overview ----------
async function loadOverview() {
  const [alerts, tl] = await Promise.all([api("/api/alerts?status=open"), api("/api/timeline?since=24h")]);
  if (!state.map) await loadMap();
  const st = state.status?.engine || { alerts: {} };
  const crit = alerts.filter(a => a.severity === "critical");
  const ghostly = alerts.filter(a => a.attribution?.kind === "none");
  const events = tl.filter(i => i.type === "event" && (i.event.type === "added" || i.event.type === "changed"));
  const byPeople = events.filter(i => ["command", "session"].includes(i.event.attribution?.kind));
  const byNobody = events.filter(i => i.event.attribution?.kind === "none");
  const cmds = tl.filter(i => i.type === "command");
  const apps = (state.map?.nodes || []).filter(n => n.kind === "app" || n.kind === "container");
  const publicPorts = apps.flatMap(n => n.ports || []).filter(p => p.scope === "all" || p.public).length;

  // hero
  const hero = $("#hero");
  let cls, ic, title, text, btn;
  if (crit.length) {
    cls = "bad"; ic = "warning";
    title = `${plural(crit.length, "critical change")} ${crit.length === 1 ? "needs" : "need"} you`;
    text = ghostly.length ? `${ghostly.length} of the ${plural(alerts.length, "open alert")} have no person behind them. That is how malware and forgotten automation look.` : "Open the inbox to see who made each change and what to do.";
    btn = h("button", { class: "btn primary", onclick: () => setTab("inbox") }, "Review now");
  } else if (alerts.length) {
    cls = "warn"; ic = "inbox";
    title = `${plural(alerts.length, "change")} to review`;
    text = "Approve what you expected, reject what you did not.";
    btn = h("button", { class: "btn primary", onclick: () => setTab("inbox") }, "Open inbox");
  } else if (st.learning) {
    cls = "learn"; ic = "ghost";
    title = "Learning what normal looks like";
    text = "Everything running now becomes the baseline. After that, anything new is flagged with who caused it.";
  } else {
    cls = "ok"; ic = "check";
    title = "All quiet";
    text = "Nothing has changed that was not approved.";
  }
  hero.className = "hero " + cls;
  hero.replaceChildren(h("div", { class: "icon" }, icon(ic)), h("div", {}, h("h2", {}, title), h("p", {}, text)), btn || null);

  // tiles
  const tile = (n, l, sub, cls, go) => h("div", { class: "tile " + (cls || ""), "data-go": go || null }, h("div", { class: "n" }, n), h("div", { class: "l" }, l), sub ? h("div", { class: "s muted" }, sub) : null);
  $("#tiles").replaceChildren(
    tile(alerts.length, "Open alerts", crit.length ? `${crit.length} critical` : "none critical", crit.length ? "bad" : alerts.length ? "warn" : "good", "inbox"),
    tile(apps.length, "Apps running", `${plural(publicPorts, "port")} open to the network`, "", "map"),
    tile(byPeople.length, "Changes by people", "last 24 hours", "", "timeline"),
    tile(byNobody.length, "Changes nobody made", byNobody.length ? "no human session behind them" : "every change has an owner", byNobody.length ? "bad" : "good", "timeline"),
    tile(cmds.length, "Commands captured", "last 24 hours, secrets masked", "", "timeline"));

  // alerts
  const box = $("#ov-alerts");
  if (!alerts.length) box.replaceChildren(h("div", { class: "empty" }, "Nothing to review."));
  else box.replaceChildren(...alerts.slice(0, 6).map(a => h("div", { class: "row", onclick: () => openAlert(a.id) },
    h("div", { class: "badge-icon " + a.severity }, icon(a.attribution?.kind === "none" ? "ghost" : a.severity === "critical" ? "warning" : "inbox")),
    h("div", { class: "main" }, h("div", { class: "t1" }, a.title), whoShort(a.attribution)),
    h("div", { class: "when" }, ago(a.last_seen)))));

  // programs worth a look
  const order = { suspicious: 0, check: 1, unknown: 2 };
  const odd = apps.filter(n => state.hints[n.id] && state.hints[n.id].verdict in order)
    .sort((a, b) => order[state.hints[a.id].verdict] - order[state.hints[b.id].verdict] || a.label.localeCompare(b.label));
  const pbox = $("#ov-programs");
  if (!odd.length) pbox.replaceChildren(h("div", { class: "empty" }, apps.length ? "Every running app is a well-known program in its usual place." : "No apps seen yet."));
  else pbox.replaceChildren(...odd.slice(0, 6).map(n => {
    const hi = state.hints[n.id];
    const say = hi.verdict === "suspicious" ? "Looks disguised or out of place" : hi.verdict === "check" ? "Something about it is unusual" : "Not a program Ghostline recognises";
    return h("div", { class: "row", onclick: () => { setTab("map"); select("node", n.id, n); } },
      h("div", { class: "badge-icon " + hi.verdict }, icon(hi.verdict === "suspicious" ? "warning" : CAT_ICON[hi.category] || "unknown")),
      h("div", { class: "main" }, h("div", { class: "t1" }, n.label), h("div", { class: "t2" + (hi.verdict === "suspicious" ? " bad" : "") }, say)),
      h("span", { class: "tag " + hi.verdict }, verdictLabel(hi.verdict)));
  }));

  // recent changes
  const cbox = $("#ov-changes");
  if (!events.length) cbox.replaceChildren(h("div", { class: "empty" }, "No changes in the last 24 hours."));
  else cbox.replaceChildren(...events.slice(0, 8).map(i => {
    const e = i.event, at = e.attribution;
    const none = at?.kind === "none";
    return h("div", { class: "row", onclick: () => setTab("timeline") },
      h("div", { class: "badge-icon " + (none ? "bad" : e.type === "added" ? "info" : "warn") }, icon(none ? "ghost" : kindIcon(e.kind))),
      h("div", { class: "main" }, h("div", { class: "t1" }, `${e.type === "added" ? "New" : "Changed"} ${kindWord(e.kind)}: ${e.label}`),
        whoShort(at)),
      h("div", { class: "when" }, ago(e.time)));
  }));
}
function verdictLabel(v) { return { suspicious: "Suspicious", check: "Worth a look", unknown: "Unknown", normal: "Normal" }[v] || v; }
function kindIcon(k) { return { app: "system", listener: "network", outbound: "web", edge: "nodes", cron: "scheduler", user: "user", sshkey: "remote", service: "system", container: "container", file: "file" }[k] || "system"; }
function kindWord(k) { return { app: "app", listener: "port", outbound: "connection", edge: "connection", cron: "cron job", user: "user", sshkey: "SSH key", service: "service", container: "container", file: "file" }[k] || k; }
function whoShort(at) {
  if (!at) return h("div", { class: "t2" }, "cause unknown");
  if (at.kind === "none") return h("div", { class: "t2 bad" }, "No human session: " + (at.summary || "").replace(/^no human session:?\s*/i, ""));
  return h("div", { class: "t2" }, at.summary);
}

// ---------- map ----------
async function loadMap(at) {
  const q = at ? `?at=${at}` : "";
  const data = await api("/api/map" + q);
  state.map = data.map;
  state.hints = data.hints || {};
  $("#slider-time").textContent = (data.live ? "Live · " : "") + fmtDateTime(data.map.time || Date.now());
  if (state.tab === "map") renderMap();
}

async function loadSnapshots() {
  const d = await api("/api/snapshots");
  state.snapTimes = d.times || [];
  state.marks = d.marks || [];
  renderMarks();
}

function sliderRange() {
  const t0 = state.snapTimes.length ? state.snapTimes[0] : Date.now() - 3600000;
  return [t0, Date.now()];
}
function renderMarks() {
  const [t0, t1] = sliderRange();
  const wrap = $("#slider-marks");
  wrap.innerHTML = "";
  for (const m of state.marks.slice(0, 500)) {
    if (m.t < t0) continue;
    const x = ((m.t - t0) / Math.max(1, t1 - t0)) * 100;
    wrap.append(h("i", { class: m.type, style: `left:${x}%`, title: `${fmtDateTime(m.t)}: ${m.label}` }));
  }
}
let sliderTimer;
$("#slider").addEventListener("input", e => {
  const v = +e.target.value;
  if (v >= 1000) { goLive(); return; }
  state.live = false;
  $("#live-btn").classList.remove("on");
  const [t0, t1] = sliderRange();
  const at = Math.round(t0 + (t1 - t0) * v / 1000);
  $("#slider-time").textContent = fmtDateTime(at);
  clearTimeout(sliderTimer);
  sliderTimer = setTimeout(() => loadMap(at), 120);
});
function goLive() {
  state.live = true;
  stopReplay();
  $("#slider").value = 1000;
  $("#live-btn").classList.add("on");
  loadMap();
}
$("#live-btn").addEventListener("click", goLive);
let replayTimer = null;
function stopReplay() { if (replayTimer) { clearInterval(replayTimer); replayTimer = null; $("#replay-btn").textContent = "▶ Replay"; } }
$("#replay-btn").addEventListener("click", async () => {
  if (replayTimer) { stopReplay(); return; }
  await loadSnapshots();
  const times = state.snapTimes;
  if (!times.length) { toast("No history yet"); return; }
  state.live = false;
  $("#live-btn").classList.remove("on");
  let i = 0;
  const [t0, t1] = sliderRange();
  $("#replay-btn").textContent = "■ Stop";
  replayTimer = setInterval(() => {
    if (i >= times.length) { stopReplay(); goLive(); return; }
    const t = times[i++];
    $("#slider").value = Math.round(((t - t0) / Math.max(1, t1 - t0)) * 1000);
    loadMap(t);
  }, 700);
});

const STATUS_VAR = { known: "var(--good)", ghost: "var(--bad)", changed: "var(--warn)", missing: "var(--gone)", rejected: "var(--bad)", risk: "var(--bad)", learning: "var(--info)" };
const EDGE_VAR = { ...STATUS_VAR, known: "var(--faint)" };
const STATUS_WORD = { ghost: "NEW", risk: "RISK", changed: "CHANGED", missing: "GONE", rejected: "REJECTED", learning: "LEARNING" };
const HEAD = 50, ROW = 18;

function nodeHeight(n) { return HEAD + (n.ports?.length || 0) * ROW + (n.risks?.length ? ROW : 0) + (n.ports?.length || n.risks?.length ? 6 : 0); }

// Layout: inbound clients | apps by dependency depth (stacks as bands) | outside world.
function layout(m) {
  const showBg = $("#show-bg").checked;
  const showKnownExt = $("#show-known-ext").checked;
  const nodes = new Map(m.nodes.map(n => [n.id, n]));
  const edges = (m.edges || []).filter(e => nodes.has(e.from) && nodes.has(e.to));
  const connected = new Set();
  edges.forEach(e => { connected.add(e.from); connected.add(e.to); });
  const isApp = n => n.kind === "app" || n.kind === "container";
  const visible = n => {
    if (n.kind === "external") return showKnownExt || n.status !== "known" || state.selected?.key === n.id;
    if (n.kind === "clients") return true;
    if (!isApp(n)) return false;
    if (n.ports?.length || connected.has(n.id)) return true;
    if (n.status !== "known" && n.status !== "learning") return true; // new things always show
    const v = state.hints[n.id]?.verdict;
    if (v === "suspicious" || v === "check") return true;
    return showBg;
  };
  const vis = [...nodes.values()].filter(visible);
  const visIds = new Set(vis.map(n => n.id));
  const vEdges = edges.filter(e => visIds.has(e.from) && visIds.has(e.to));

  const depth = new Map();
  const internal = vEdges.filter(e => e.kind === "edge");
  const apps = vis.filter(isApp);
  apps.forEach(a => depth.set(a.id, 0));
  for (let iter = 0; iter < apps.length; iter++) {
    let changed = false;
    for (const e of internal) {
      const d = (depth.get(e.from) ?? 0) + 1;
      if (d > (depth.get(e.to) ?? 0) && d < 6) { depth.set(e.to, d); changed = true; }
    }
    if (!changed) break;
  }
  const groups = new Map();
  for (const a of apps) if (a.group) {
    if (!groups.has(a.group)) groups.set(a.group, []);
    groups.get(a.group).push(a);
  }
  const W = 236, GAP_X = 110, GAP_Y = 16;
  const hasClients = vis.some(n => n.kind === "clients");
  const x0 = hasClients ? 40 + 160 + GAP_X : 40;
  const pos = new Map();
  const groupBoxes = [];
  const rank = n => ({ risk: 0, rejected: 0, ghost: 1, changed: 2 }[n.status] ?? 3);
  const loose = apps.filter(a => !a.group);
  const maxLoose = Math.max(0, ...loose.map(a => depth.get(a.id)));
  let bottom = 56;
  for (let d = 0; d <= maxLoose; d++) {
    let y = 56;
    const col = loose.filter(a => depth.get(a.id) === d).sort((a, b) => rank(a) - rank(b) || a.label.localeCompare(b.label));
    for (const n of col) {
      pos.set(n.id, { x: x0 + d * (W + GAP_X), y, w: W, h: nodeHeight(n) });
      y += nodeHeight(n) + GAP_Y;
    }
    bottom = Math.max(bottom, y);
  }
  let gy = bottom + 20;
  let widest = maxLoose + 1;
  const SUB_W = W - 16, SUB_GAP = 64;
  for (const [name, members] of [...groups.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const collapsed = state.collapsed.has(name);
    const top = gy;
    let y = gy + 32;
    let wBox = W;
    if (collapsed) {
      const ports = members.flatMap(m => (m.ports || []).filter(p => p.public).map(p => ({ ...p, port: p.public, member: m.label })));
      const fake = { id: "group:" + name, label: name, kind: "stack", ports, status: worstStatus(members) };
      const hh = nodeHeight(fake);
      members.forEach(m => pos.set(m.id, { x: x0 + 8, y, w: SUB_W, h: hh, hidden: true }));
      pos.set(fake.id, { x: x0 + 8, y, w: SUB_W, h: hh, fake });
      y += hh + 10;
    } else {
      const minD = Math.min(...members.map(m => depth.get(m.id)));
      const cols = new Map();
      for (const m of members) {
        const d = depth.get(m.id) - minD;
        if (!cols.has(d)) cols.set(d, []);
        cols.get(d).push(m);
      }
      let maxY = y;
      for (const [d, ms] of cols) {
        let cy = y;
        ms.sort((a, b) => a.label.localeCompare(b.label));
        for (const m of ms) {
          pos.set(m.id, { x: x0 + 12 + d * (SUB_W + SUB_GAP), y: cy, w: SUB_W, h: nodeHeight(m) });
          cy += nodeHeight(m) + 12;
        }
        maxY = Math.max(maxY, cy);
      }
      const nCols = Math.max(...cols.keys()) + 1;
      wBox = 24 + nCols * SUB_W + (nCols - 1) * SUB_GAP;
      y = maxY;
      widest = Math.max(widest, Math.ceil((wBox + GAP_X - 40) / (W + GAP_X)));
    }
    groupBoxes.push({ name, x: x0, y: top, w: wBox, h: y - top, collapsed, members });
    gy = y + GAP_Y + 10;
  }
  const extX = x0 + widest * (W + GAP_X);
  let ey = 56;
  const exts = vis.filter(n => n.kind === "external").sort((a, b) => (a.status === "known") - (b.status === "known") || a.label.localeCompare(b.label));
  for (const n of exts) { pos.set(n.id, { x: extX, y: ey, w: 190, h: 34 }); ey += 34 + 10; }
  const clients = vis.find(n => n.kind === "clients");
  if (clients) pos.set(clients.id, { x: 40, y: 56, w: 160, h: 40 });
  return { pos, edges: vEdges, groupBoxes, vis, cols: { clients: clients ? 40 : null, apps: x0, ext: exts.length ? extX : null } };
}

function worstStatus(ns) {
  const order = ["risk", "rejected", "ghost", "changed", "missing", "learning", "known"];
  let best = "known";
  for (const n of ns) if (order.indexOf(n.status) < order.indexOf(best)) best = n.status;
  return best;
}

function svgIcon(name, x, y, size) {
  const g = s("g", { transform: `translate(${x},${y}) scale(${size / 24})`, fill: "none", stroke: "currentColor", "stroke-width": 1.9, "stroke-linecap": "round", "stroke-linejoin": "round" });
  g.append(s("path", { d: ICON[name] || ICON.unknown }));
  return g;
}

function nodeSubtitle(n) {
  const hi = state.hints[n.id];
  if (n.kind === "stack") return `stack · ${plural(n.ports?.length || 0, "public port")}`;
  if (hi?.verdict === "suspicious") return ["⚠ Looks disguised", "var(--bad)"];
  if (hi?.verdict === "check") return ["Unusual · worth a look", "var(--warn)"];
  if (hi && (hi.category !== "unknown" || hi.source === "team")) return hi.group + (n.image ? ` · ${n.image}` : "");
  if (n.image) return n.image;
  if (n.unit) return n.unit;
  return hi ? "Not recognised" : n.kind;
}

function renderMap() {
  const svg = $("#map");
  const m = state.map;
  if (!m) return;
  $("#map-empty").classList.toggle("hidden", (m.nodes || []).length > 0);
  svg.innerHTML = "";
  const defs = s("defs");
  for (const [k, c] of Object.entries(EDGE_VAR)) {
    defs.append(s("marker", { id: "arr-" + k, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" },
      s("path", { d: "M0,0 L10,5 L0,10 z", style: `fill:${c}` })));
  }
  svg.append(defs);
  const L = layout(m);
  const root = s("g", { id: "root" });
  svg.append(root);

  const heads = [];
  if (L.cols.clients != null) heads.push([L.cols.clients, "Inbound"]);
  heads.push([L.cols.apps, "Apps and containers"]);
  if (L.cols.ext != null) heads.push([L.cols.ext, "Outside world"]);
  for (const [x, t] of heads) root.append(s("text", { x, y: 34, class: "colhead" }, t));

  for (const g of L.groupBoxes) {
    const gEl = s("g", { class: "group" });
    gEl.append(s("rect", { x: g.x, y: g.y, width: g.w, height: g.h, rx: 14 }));
    gEl.append(s("text", { x: g.x + 12, y: g.y + 20 }, `${g.collapsed ? "▸" : "▾"} STACK · ${g.name.toUpperCase()} (${g.members.length})`));
    gEl.style.cursor = "pointer";
    gEl.addEventListener("click", ev => { ev.stopPropagation(); state.collapsed.has(g.name) ? state.collapsed.delete(g.name) : state.collapsed.add(g.name); renderMap(); });
    root.append(gEl);
  }

  const drawn = new Set();
  for (const e of L.edges) {
    let a = L.pos.get(e.from), b = L.pos.get(e.to);
    if (!a || !b) continue;
    let from = e.from, to = e.to;
    if (a.hidden) { const g = m.nodes.find(n => n.id === e.from).group; a = L.pos.get("group:" + g); from = "group:" + g; }
    if (b.hidden) { const g = m.nodes.find(n => n.id === e.to).group; b = L.pos.get("group:" + g); to = "group:" + g; }
    if (from === to) continue;
    const id = `${from}>${to}:${e.port}`;
    if (drawn.has(id)) continue;
    drawn.add(id);
    const st = e.status || "known";
    const color = EDGE_VAR[st] || EDGE_VAR.known;
    let x1 = a.x + a.w, y1 = a.y + Math.min(a.h / 2, 25), x2 = b.x, y2 = b.y + Math.min(b.h / 2, 18);
    const tn = m.nodes.find(n => n.id === e.to);
    if (tn && tn.ports && !b.fake) {
      const i = tn.ports.findIndex(p => p.port === e.port || p.public === e.port);
      if (i >= 0) y2 = b.y + HEAD + 8 + i * ROW;
    }
    let d;
    if (x2 > x1 + 10) {
      const mx = (x1 + x2) / 2;
      d = `M${x1},${y1} C${mx},${y1} ${mx},${y2} ${x2 - 2},${y2}`;
    } else {
      x1 = a.x + a.w; x2 = b.x + b.w;
      const off = 60;
      d = `M${x1},${y1} C${x1 + off},${y1} ${x2 + off},${y2} ${x2 + 2},${y2}`;
    }
    const sel = state.selected?.type === "edge" && state.selected.key === e.key;
    const g = s("g", { class: `edge ${st}${sel ? " sel" : ""}` });
    g.append(s("path", { d, style: `stroke:${color}`, "marker-end": `url(#arr-${st in EDGE_VAR ? st : "known"})`, "stroke-width": Math.min(1.4 + Math.log2(e.count || 1), 4) }));
    const lx = x2 > x1 + 10 ? (x1 + x2) / 2 : Math.max(x1, x2) + 48;
    g.append(s("text", { x: lx, y: (y1 + y2) / 2 - 4, style: `fill:${color}`, "text-anchor": "middle" }, `:${e.port}`));
    g.addEventListener("click", ev => { ev.stopPropagation(); select("edge", e.key, e); });
    g.append(s("title", {}, edgeTitle(e)));
    root.append(g);
  }

  const all = [...L.vis];
  for (const [, p] of L.pos) if (p.fake) all.push(p.fake);
  for (const n of all) {
    const p = L.pos.get(n.id);
    if (!p || p.hidden) continue;
    const st = n.status || "known";
    const color = STATUS_VAR[st] || STATUS_VAR.known;
    const sel = state.selected?.type === "node" && state.selected.key === n.id;
    const g = s("g", { class: `node ${st}${n.kind === "external" || n.kind === "clients" ? " ext" : ""}${sel ? " sel" : ""}`, transform: `translate(${p.x},${p.y})` });
    if (st === "ghost" || st === "risk") g.append(s("rect", { class: "halo", x: -3, y: -3, width: p.w + 6, height: p.h + 6, rx: 13, style: `fill:none;stroke:${color};stroke-opacity:.45;stroke-width:2` }));
    g.append(s("rect", { class: "box", width: p.w, height: p.h, rx: 10 }));
    if (n.kind === "external" || n.kind === "clients") {
      const ic = s("g", { class: "ic" }, svgIcon(n.kind === "clients" ? "users" : "web", 10, p.h / 2 - 8, 16));
      g.append(ic);
      const label = n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label;
      g.append(s("text", { x: 34, y: p.h / 2 + 4, class: n.kind === "clients" ? "title" : "port" }, label));
      if (st !== "known") g.append(s("circle", { cx: p.w - 12, cy: p.h / 2, r: 4, style: `fill:${color}` }));
    } else {
      g.append(s("rect", { class: "bar", x: 0, y: 10, width: 3, height: p.h - 20, rx: 1.5, style: `fill:${color}` }));
      const hi = state.hints[n.id];
      const iconName = n.kind === "stack" ? "stack" : hi?.verdict === "suspicious" ? "warning" : CAT_ICON[hi?.category] || (n.kind === "container" ? "container" : "system");
      g.append(s("rect", { x: 12, y: 11, width: 28, height: 28, rx: 7, style: "fill:var(--panel2)" }));
      g.append(s("g", { class: "ic" }, svgIcon(iconName, 17, 16, 18)));
      const word = STATUS_WORD[st];
      const maxLen = word ? 17 : 24;
      const label = n.label.length > maxLen ? n.label.slice(0, maxLen - 1) + "…" : n.label;
      g.append(s("text", { x: 50, y: 23, class: "title" }, label));
      let sub = nodeSubtitle(n), subColor = null;
      if (Array.isArray(sub)) [sub, subColor] = sub;
      if (sub.length > 30) sub = sub.slice(0, 29) + "…";
      g.append(s("text", { x: 50, y: 39, class: "sub", style: subColor ? `fill:${subColor};font-weight:600` : null }, sub));
      if (word) {
        const bw = word.length * 6.6 + 12;
        g.append(s("rect", { x: p.w - bw - 8, y: 11, width: bw, height: 17, rx: 8.5, style: `fill:${color};fill-opacity:.16` }));
        g.append(s("text", { x: p.w - bw / 2 - 8, y: 23, class: "badge", "text-anchor": "middle", style: `fill:${color}` }, word));
      }
      (n.ports || []).forEach((pt, i) => {
        const pc = STATUS_VAR[pt.status || "known"] || STATUS_VAR.known;
        const y = HEAD + 12 + i * ROW;
        g.append(s("circle", { cx: 18, cy: y - 4, r: 3.5, style: `fill:${pc}` }));
        const scope = pt.scope === "all" ? "all interfaces" : pt.scope === "local" ? "localhost" : (pt.scope || "");
        const pub = pt.public ? ` → host:${pt.public}` : "";
        const member = pt.member ? ` (${pt.member})` : "";
        g.append(s("text", { x: 28, y, class: "port" }, `:${pt.port}/${pt.proto} ${scope}${pub}${member}`));
      });
      if (n.risks?.length) {
        const y = HEAD + 12 + (n.ports?.length || 0) * ROW;
        g.append(s("text", { x: 14, y, class: "sub", style: "fill:var(--bad);font-weight:600" }, `⚠ ${plural(n.risks.length, "risk signal")}`));
      }
    }
    g.append(s("title", {}, nodeTitle(n)));
    g.addEventListener("click", ev => {
      ev.stopPropagation();
      if (n.kind === "stack") { state.collapsed.delete(n.label); renderMap(); return; }
      select("node", n.id, n);
    });
    root.append(g);
  }

  const bb = root.getBBox();
  if (!state.view || state.view.auto) fitView(bb);
  applyView();
  renderItems();
}

function edgeTitle(e) { return `${appName(e.from)} → ${appName(e.to)} :${e.port}`; }
function nodeTitle(n) {
  const lines = [n.label, `status: ${n.status || "known"}`];
  if (n.unit) lines.push(`unit: ${n.unit}`);
  if (n.image) lines.push(`image: ${n.image}`);
  if (n.exe?.length) lines.push(`program: ${n.exe.join(", ")}`);
  (n.risks || []).forEach(r => lines.push("⚠ " + r));
  return lines.join("\n");
}

function fitView(bb) {
  const svg = $("#map");
  const W = svg.clientWidth || 800, H = svg.clientHeight || 600;
  const pad = 30;
  const w = Math.max(bb.width + pad * 2, 400), hgt = Math.max(bb.height + pad * 2, 300);
  const scale = Math.max(w / W, hgt / H, 0.9);
  state.view = { x: bb.x - pad, y: bb.y - pad, w: W * scale, h: H * scale, auto: true };
}
function applyView() { const v = state.view; $("#map").setAttribute("viewBox", `${v.x} ${v.y} ${v.w} ${v.h}`); }
$("#fit-btn").addEventListener("click", () => { state.view = null; renderMap(); });
$("#show-bg").addEventListener("change", () => { state.view = null; renderMap(); });
$("#show-known-ext").addEventListener("change", () => { state.view = null; renderMap(); });

(function panZoom() {
  const svg = $("#map");
  let drag = null, moved = false;
  svg.addEventListener("mousedown", e => { drag = { x: e.clientX, y: e.clientY, v: { ...state.view } }; moved = false; svg.classList.add("dragging"); });
  window.addEventListener("mouseup", () => { drag = null; svg.classList.remove("dragging"); });
  window.addEventListener("mousemove", e => {
    if (!drag || !state.view) return;
    if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 3) moved = true;
    const k = state.view.w / svg.clientWidth;
    state.view = { ...drag.v, x: drag.v.x - (e.clientX - drag.x) * k, y: drag.v.y - (e.clientY - drag.y) * k, auto: false };
    applyView();
  });
  svg.addEventListener("wheel", e => {
    e.preventDefault();
    if (!state.view) return;
    const f = e.deltaY > 0 ? 1.12 : 1 / 1.12;
    const r = svg.getBoundingClientRect();
    const px = state.view.x + (e.clientX - r.left) / r.width * state.view.w;
    const py = state.view.y + (e.clientY - r.top) / r.height * state.view.h;
    state.view = { x: px - (px - state.view.x) * f, y: py - (py - state.view.y) * f, w: state.view.w * f, h: state.view.h * f, auto: false };
    applyView();
  }, { passive: false });
  svg.addEventListener("click", () => { if (!moved && state.selected) closeDetail(); });
})();

function renderItems() {
  const m = state.map;
  const all = $("#items-all").checked;
  const wrap = $("#items");
  wrap.innerHTML = "";
  const items = (m.items || []).filter(i => all || (i.status && i.status !== "known"));
  const kinds = { cron: "cron", user: "user", sshkey: "ssh key", service: "service" };
  if (!items.length) {
    const total = (m.items || []).length;
    wrap.append(h("div", { class: "muted small" }, all ? "Nothing here." : `All ${total} cron jobs, users, SSH keys and enabled services are known.`));
    return;
  }
  for (const it of items) {
    const label = it.kind === "cron" ? `${it.attrs.user}: ${it.attrs.schedule} ${it.attrs.command}` :
      it.kind === "sshkey" ? `${it.attrs.user}: ${it.attrs.type} ${it.attrs.comment || it.attrs.fingerprint}` :
      it.kind === "user" ? `${it.attrs.name} (uid ${it.attrs.uid}, ${it.attrs.shell})` : it.attrs.unit;
    wrap.append(h("div", { class: "item", title: label, onclick: () => select("item", it.key, it) },
      h("span", { class: `dot ${it.status || "known"}` }),
      h("span", { class: "k" }, kinds[it.kind] || it.kind),
      h("span", { class: "l" }, label),
      it.status && it.status !== "known" ? h("span", { class: `tag ${it.status}` }, STATUS_WORD[it.status] || it.status) : null));
  }
}
$("#items-all").addEventListener("change", renderItems);

function select(type, key, obj) {
  state.selected = { type, key, obj };
  $("#detail").classList.remove("hidden");
  if (state.view?.auto) state.view = null;
  renderMap();
  renderDetail();
}
function closeDetail() {
  state.selected = null;
  $("#detail").classList.add("hidden");
  if (state.view?.auto) state.view = null;
  renderMap();
}

// explainView renders the "What is this?" card. key ("app:<name>") lets a
// person write the description for everyone else.
function explainView(x, key, onSaved) {
  const mark = { good: "✓", info: "•", warn: "!", bad: "✕" };
  const box = h("div", { class: "explain " + x.verdict });
  const src = { team: "Described by your team", ghostline: "Ghostline's description", package: "From the package's own description", none: "No description yet" }[x.source] || "";
  box.append(h("div", { class: "ex-head" },
    h("div", { class: "badge-icon " + x.verdict }, icon(x.verdict === "suspicious" ? "warning" : CAT_ICON[x.category] || "unknown")),
    h("div", {}, h("div", { class: "h" }, x.headline), h("div", { class: "g" }, `${x.group}${x.package ? " · package " + x.package : ""}`))));
  const body = h("div", { class: "ex-body" }, h("p", { class: "what" }, x.what),
    h("div", { class: "src" }, src, x.note ? ` · ${x.note.by || "someone"}${x.note.at && !String(x.note.at).startsWith("0001") ? ", " + fmtDateTime(x.note.at) : ""}` : ""));
  if (x.signals?.length) body.append(h("ul", { class: "signals" }, x.signals.map(sg => h("li", { class: sg.level }, h("span", { class: "m" }, mark[sg.level] || "•"), h("span", {}, sg.text)))));
  if (key) {
    const edit = h("div", { class: "describe hidden" });
    const ta = h("textarea", { rows: 2, placeholder: "What is this program, who owns it, why does it run here?", style: "font-family:inherit" });
    ta.value = x.note?.text || "";
    const save = async text => {
      try {
        await api("/api/describe", { method: "POST", body: { key, text } });
        toast(text ? "Saved. Everyone will see this description." : "Description removed");
        onSaved && onSaved();
      } catch (e) { toast(e.message); }
    };
    edit.append(ta, h("div", { class: "actions", style: "margin-top:6px" },
      h("button", { class: "btn small primary", onclick: () => save(ta.value) }, "Save description"),
      x.note ? h("button", { class: "btn small", onclick: () => save("") }, "Remove") : null,
      h("button", { class: "btn small", onclick: () => { edit.classList.add("hidden"); btn.classList.remove("hidden"); } }, "Cancel")));
    const btn = h("button", { class: "link", onclick: () => { edit.classList.remove("hidden"); btn.classList.add("hidden"); ta.focus(); } },
      x.note ? "✎ Edit your team's description" : "✎ Describe this program for your team");
    body.append(btn, edit);
  }
  if (x.checks?.length || x.sha256) {
    const det = h("details", {}, h("summary", {}, "How to check it yourself (read-only commands)"));
    const chk = h("div", { class: "chk" });
    if (x.sha256) chk.append(h("div", { class: "why" }, "Fingerprint (SHA-256): compare it with the release you expected"), h("pre", { title: "Click to copy", onclick: () => copy(x.sha256) }, x.sha256));
    for (const c of x.checks || []) chk.append(h("div", { class: "why" }, c.why), h("pre", { title: "Click to copy", onclick: () => copy(c.cmd) }, c.cmd));
    det.append(chk);
    body.append(det);
  }
  box.append(body);
  return box;
}

async function renderDetail() {
  const box = $("#detail");
  const sel = state.selected;
  if (!sel) { box.classList.add("hidden"); return; }
  const o = sel.obj;
  const head = h("div", { class: "drawer-head" });
  const body = h("div", { class: "drawer-body" });
  const close = h("button", { class: "x", title: "Close", onclick: closeDetail }, "×");
  const section = (title, ...kids) => h("div", { class: "section" }, h("h3", {}, title), ...kids);
  if (sel.type === "node") {
    const hi = state.hints[o.id];
    head.append(h("div", { class: "badge-icon " + (hi?.verdict || "") }, icon(o.kind === "external" ? "web" : hi?.verdict === "suspicious" ? "warning" : CAT_ICON[hi?.category] || "system")),
      h("div", {}, h("h2", {}, o.label), h("div", { class: "actions", style: "margin-top:4px" },
        h("span", { class: `tag ${o.status || "known"}` }, STATUS_WORD[o.status] || "KNOWN"), hi ? h("span", { class: "tag " + hi.verdict }, verdictLabel(hi.verdict)) : null)), close);
    if (o.kind === "app" || o.kind === "container") {
      const slot = section("What is this?", h("div", { class: "muted small" }, "Looking it up…"));
      body.append(slot);
      const loadEx = () => api("/api/explain?key=" + encodeURIComponent(o.id)).then(x => { if (state.selected === sel) slot.replaceChildren(h("h3", {}, "What is this?"), explainView(x, o.id, () => { loadEx(); loadMap(); })); });
      loadEx()
        .catch(() => slot.replaceChildren(h("h3", {}, "What is this?"), h("div", { class: "muted small" }, "It is not running now, so there is nothing to inspect.")));
    }
    const kv = h("div", { class: "kv" });
    const add = (k, v) => { if (v) kv.append(h("div", {}, k), h("div", {}, v)); };
    add("service", o.unit); add("image", o.image); add("stack", o.group); add("user", o.user);
    add("program", (o.exe || []).join("\n")); add("pids", (o.pids || []).join(", "));
    if (kv.childElementCount) body.append(section("Facts", kv));
    if (o.risks?.length) body.append(section("Risk signals", h("ul", { class: "plain" }, o.risks.map(r => h("li", { class: "bad" }, "⚠ " + r)))));
    if (o.ports?.length) body.append(section("Ports", h("ul", { class: "plain" }, o.ports.map(p => h("li", {},
      h("span", { class: `dot ${p.status || "known"}` }), h("code", {}, `:${p.port}/${p.proto}`),
      h("span", { class: "muted" }, p.scope === "all" ? "open to the network" : p.scope === "local" ? "this machine only" : p.scope || ""),
      p.public ? h("span", { class: "muted" }, `· published on host :${p.public}`) : null)))));
    const conns = (state.map.edges || []).filter(e => e.from === o.id || e.to === o.id);
    if (conns.length) body.append(section("Connections", h("ul", { class: "plain" }, conns.map(e => h("li", { class: "click", onclick: () => select("edge", e.key, e) },
      h("span", { class: `dot ${e.status || "known"}` }), edgeTitle(e))))));
  } else if (sel.type === "edge") {
    head.append(h("div", { class: "badge-icon" }, icon("nodes")), h("div", {}, h("h2", {}, edgeTitle(o)),
      h("div", { class: "actions", style: "margin-top:4px" }, h("span", { class: `tag ${o.status || "known"}` }, STATUS_WORD[o.status] || "KNOWN"),
        h("span", { class: "muted small" }, `${o.kind === "outbound" ? "to the internet" : o.kind === "inbound" ? "from outside" : "between apps"} · ${plural(o.count, "connection")}`))), close);
  } else {
    head.append(h("div", { class: "badge-icon" }, icon(kindIcon(o.kind))), h("div", {}, h("h2", {}, o.kind === "sshkey" ? "SSH key" : kindWord(o.kind)),
      h("div", { class: "actions", style: "margin-top:4px" }, h("span", { class: `tag ${o.status || "known"}` }, STATUS_WORD[o.status] || "KNOWN"))), close);
    const kv = h("div", { class: "kv" });
    for (const [k, v] of Object.entries(o.attrs || {})) if (k !== "line") kv.append(h("div", {}, k), h("div", {}, v));
    body.append(section("Details", kv));
  }
  const hist = h("div", { class: "muted small section" }, "Loading history…");
  body.append(hist);
  box.replaceChildren(head, body);
  let info;
  try { info = await api("/api/node?key=" + encodeURIComponent(sel.key)); } catch { return; }
  if (state.selected !== sel) return;
  hist.remove();
  const bl = Object.entries(info.baseline || {});
  if (bl.length) body.append(section("Why it is allowed", h("ul", { class: "plain" }, bl.map(([k, b]) => h("li", {},
    h("span", { class: `tag ${b.status === "rejected" ? "rejected" : b.status === "approved" ? "approved" : "known"}` }, b.status),
    h("code", { class: "small" }, k),
    h("div", { class: "muted small", style: "width:100%" }, b.status === "learned" ? `learned ${ago(b.created)}` : `${b.status} by ${b.by || "?"} ${ago(b.created)}${b.expires ? ", expires " + fmtDateTime(b.expires) : ""}`),
    b.note ? h("div", { class: "small", style: "width:100%" }, "“" + b.note + "”") : null)))));
  if (info.alerts?.length) body.append(section("Alerts", h("ul", { class: "plain" }, info.alerts.map(a => h("li", { class: "click", onclick: () => openAlert(a.id) },
    h("span", { class: `tag ${a.severity}` }, a.severity), a.title, h("span", { class: `tag ${a.status}` }, a.status))))));
  body.append(section("History", !info.events?.length ? h("div", { class: "muted small" }, "No changes recorded yet.") :
    h("ul", { class: "plain" }, info.events.slice(0, 40).map(e => h("li", {},
      h("span", { class: "mono small muted" }, fmtDateTime(e.time)), h("b", {}, e.type), e.label,
      e.attribution?.summary ? h("div", { class: "small " + (e.attribution.kind === "none" ? "bad" : "muted"), style: "width:100%" }, "↳ " + e.attribution.summary) : null)))));
}

// ---------- inbox ----------
$$("#inbox-filter button").forEach(b => b.addEventListener("click", () => {
  state.inboxFilter = b.dataset.s;
  $$("#inbox-filter button").forEach(x => x.classList.toggle("active", x === b));
  loadAlerts();
}));
$("#alert-test-btn").addEventListener("click", async () => {
  try {
    const r = await api("/api/alert-test", { method: "POST" });
    const parts = Object.entries(r).map(([k, v]) => `${k}: ${v}`);
    toast(parts.length ? parts.join(" · ") : "No email or webhook is configured yet");
  } catch (e) { toast(e.message); }
});

async function loadAlerts(focusId) {
  const list = await api("/api/alerts" + (state.inboxFilter ? "?status=" + state.inboxFilter : ""));
  state.alerts = list;
  const wrap = $("#alerts");
  wrap.innerHTML = "";
  if (!list.length) {
    wrap.append(h("div", { class: "card empty" }, state.inboxFilter === "open" ? "Nothing to review. Ghostline will tell you when something changes." : "No alerts here."));
    $("#alert-view").replaceChildren(h("div", { class: "empty" }, "Nothing selected."));
    state.alertSel = null;
    return;
  }
  if (focusId) state.alertSel = focusId;
  if (!list.some(a => a.id === state.alertSel)) state.alertSel = list[0].id;
  for (const a of list) {
    const at = a.attribution;
    wrap.append(h("div", { class: `a-row ${a.severity}${a.id === state.alertSel ? " sel" : ""}`, id: "alert-" + a.id, onclick: () => { state.alertSel = a.id; $$(".a-row").forEach(r => r.classList.toggle("sel", r === document.getElementById("alert-" + a.id))); showAlert(a.id); } },
      h("div", { class: "sevbar" }),
      h("div", { class: "main" },
        h("div", { class: "t1" }, a.title),
        h("div", { class: "t2" + (at?.kind === "none" ? " none" : "") }, at ? (at.kind === "none" ? "👻 No human session" : at.summary) : "cause unknown"),
        h("div", { class: "meta" }, h("span", { class: "tag " + a.severity }, a.severity), a.status !== "open" ? h("span", { class: "tag " + a.status }, a.status) : null,
          a.count > 1 ? `×${a.count}` : null, h("span", { class: "spacer" }), ago(a.last_seen)))));
  }
  const sel = document.getElementById("alert-" + state.alertSel);
  if (focusId && sel) { sel.scrollIntoView({ block: "nearest" }); sel.classList.add("flash"); }
  if (!showAlert._busy || focusId) showAlert(state.alertSel);
}

function whoCard(at) {
  if (!at) return h("div", { class: "who-card" }, h("div", { class: "avatar" }, "?"), h("div", {}, h("div", { class: "lead" }, "Cause unknown")));
  if (at.kind === "none") {
    return h("div", { class: "who-card none" }, h("div", { class: "avatar" }, icon("ghost")),
      h("div", {}, h("div", { class: "lead" }, "No person did this"),
        h("div", { class: "rest" }, cap((at.summary || "").replace(/^no human session:?\s*/i, "")) + ". Nobody was logged in and no service or package update explains it. Treat it as suspicious until you know what started it."),
        at.process ? h("div", { class: "cmd" }, `${at.process}${at.pid ? " (pid " + at.pid + ")" : ""}`) : null));
  }
  const who = at.login_user && at.user && at.login_user !== at.user ? `${at.login_user} (as ${at.user})` : at.login_user || at.user;
  const lead = at.kind === "command" || at.kind === "session" ? `${who || "someone"}${at.ssh_from ? " over SSH from " + at.ssh_from : " on this machine"}` :
    at.kind === "service" ? "A system service" : at.kind === "cron" ? "A scheduled cron job" : at.kind === "container" ? "A container" : at.kind === "package" ? "A package install or update" : "Something on this machine";
  const av = at.kind === "command" || at.kind === "session" ? (who || "?").slice(0, 1).toUpperCase() : icon(at.kind === "service" ? "system" : at.kind === "cron" ? "scheduler" : at.kind === "container" ? "container" : at.kind === "package" ? "packages" : "unknown");
  return h("div", { class: "who-card" }, h("div", { class: "avatar" }, av),
    h("div", { style: "min-width:0;flex:1" }, h("div", { class: "lead" }, lead),
      h("div", { class: "rest" }, [at.time && !String(at.time).startsWith("0001") ? fmtDateTime(at.time) : null, at.confidence ? `${at.confidence} match` : null].filter(Boolean).join(" · ") || at.summary),
      at.command ? h("div", { class: "cmd" }, "$ " + at.command) : at.kind !== "command" ? h("div", { class: "rest" }, at.summary) : null));
}

async function showAlert(id) {
  const view = $("#alert-view");
  if (!id) return;
  showAlert._busy = true;
  let d;
  try { d = await api("/api/alerts/" + id); } catch (e) { view.replaceChildren(h("div", { class: "empty" }, e.message)); return; }
  finally { showAlert._busy = false; }
  if (state.alertSel !== id) return;
  const al = d.alert;
  const section = (title, ...kids) => h("div", { class: "section" }, h("h3", {}, title), ...kids);
  const head = h("div", { class: "v-head" },
    h("div", { class: "tags" }, h("span", { class: "tag " + al.severity }, al.severity), h("span", { class: "tag " + al.status }, al.status),
      h("span", { class: "muted small" }, `${al.rule === "new" ? "new " + kindWord(al.entity.kind) : al.rule === "changed" ? "changed " + kindWord(al.entity.kind) : "risk signal: " + al.rule} · first seen ${fmtDateTime(al.first_seen)}${al.count > 1 ? ` · seen ${al.count} times` : ""}`)),
    h("h2", {}, al.title));
  const body = h("div", { class: "v-body" });
  body.append(section("Who did it", whoCard(al.attribution)));
  if (al.detail) body.append(section("What happened", h("p", { class: "why" }, al.detail)));
  const appKey = al.entity.app || (al.entity.key.startsWith("app:") ? al.entity.key : "");
  if (d.explain) body.append(section("What is this program?", explainView(d.explain, appKey, () => showAlert(al.id))));
  if (d.diffs?.length) body.append(section("File change", diffView(d.diffs[0].diff)));
  if (d.session?.length) {
    const sess = h("div", { class: "session" });
    for (const c of d.session) sess.append(h("div", { class: "cmd" + (d.command && c.id === d.command.id ? " hit" : "") },
      h("span", { class: "t" }, fmtTime(c.start)), h("span", { class: "t" }, c.user), h("span", { class: "c" }, c.cmd)));
    sess.append(h("div", { class: "actions" }, h("button", { class: "btn small", onclick: () => newRunbookFrom(d.session.map(c => c.id), `Incident: ${al.title}`, `Commands from the session that caused alert #${al.id}.`) }, "Turn this session into a runbook")));
    body.append(section("The terminal session around it", sess));
  }
  if (al.fix) {
    const cmds = al.fix.commands.join("\n");
    body.append(section("Suggested fix", h("div", { class: "fix" },
      h("div", {}, h("b", {}, al.fix.summary), h("span", { class: "muted small" }, "  ·  never run automatically")),
      h("pre", {}, cmds),
      al.fix.warning ? h("div", { class: "warn" }, "⚠ " + al.fix.warning) : null,
      h("div", { class: "actions", style: "margin-top:10px" }, h("button", { class: "btn small", onclick: () => copy(cmds) }, "Copy commands")))));
  }
  const kv = h("div", { class: "kv" });
  const add = (k, v) => { if (v) kv.append(h("div", {}, k), h("div", {}, v)); };
  add("what", al.entity.label); add("key", al.entity.key); add("rule", al.rule);
  add("last seen", fmtDateTime(al.last_seen));
  if (al.attribution) { const at = al.attribution; add("process", at.process && `${at.process} (pid ${at.pid})`); add("summary", at.summary); }
  if (al.note) add("note", `${al.note} (${al.decided_by || ""})`);
  body.append(h("details", { class: "section" }, h("summary", { class: "muted small" }, "Technical details"), h("div", { style: "margin-top:8px" }, kv)));

  // decisions
  const scopes = scopeOptions(al);
  const scopeSel = h("select", {}, scopes.map(([v, t]) => h("option", { value: v }, t)));
  const forSel = h("select", {}, [["", "forever"], ["1h", "for 1 hour"], ["1d", "for 1 day"], ["7d", "for 7 days"], ["30d", "for 30 days"]].map(([v, t]) => h("option", { value: v }, t)));
  const note = h("input", { type: "text", placeholder: "Note: why? (shown to everyone later)", style: "flex:1;min-width:180px" });
  const snoozeSel = h("select", {}, [["1h", "1 hour"], ["4h", "4 hours"], ["1d", "1 day"], ["7d", "7 days"]].map(([v, t]) => h("option", { value: v }, t)));
  const act = async (action, extra) => {
    try {
      await api(`/api/alerts/${al.id}/${action}`, { method: "POST", body: { note: note.value, ...extra } });
      toast(`${{ approve: "Approved", reject: "Rejected", snooze: "Snoozed", reopen: "Reopened" }[action]}: ${al.title}`);
      loadAlerts(); loadStatus(); setTimeout(() => loadMap(), 400);
    } catch (e) { toast(e.message); }
  };
  const foot = h("div", { class: "v-foot" },
    h("div", { class: "actions" }, note),
    h("div", { class: "actions" },
      h("button", { class: "btn approve", onclick: () => act("approve", { scope: scopeSel.value, for: forSel.value }) }, "✓ Approve"),
      scopes.length > 1 ? scopeSel : null, forSel,
      h("button", { class: "btn reject", title: "Stays red, and alerts louder if it happens again", onclick: () => act("reject", {}) }, "✕ Reject"),
      h("span", { class: "spacer" }),
      h("button", { class: "btn", onclick: () => act("snooze", { for: snoozeSel.value }) }, "Snooze"), snoozeSel,
      al.status !== "open" ? h("button", { class: "btn", onclick: () => act("reopen", {}) }, "Reopen") : null));
  view.replaceChildren(head, body, foot);
  view.scrollTop = 0;
}

function scopeOptions(a) {
  const k = a.entity.kind;
  const app = appName(a.entity.app);
  if (a.rule !== "new" && a.rule !== "changed") return [["exact", "just this"]];
  if (k === "listener") return [["exact", "just this port"], ["app", `any port for ${app}`]];
  if (k === "outbound") return [["exact", "just this destination and port"], ["dest", `${a.entity.attrs.ip} on any port for ${app}`], ["port", `any host on :${a.entity.attrs.port} for ${app}`], ["app", `any destination for ${app}`]];
  if (k === "edge") return [["exact", "just this connection"], ["app", `any internal connection from ${app}`]];
  return [["exact", "just this"]];
}

function diffView(text) {
  const pre = h("pre", { class: "diff" });
  for (const line of (text || "").split("\n")) {
    const cls = line.startsWith("+++") || line.startsWith("---") ? "muted" : line.startsWith("+") ? "add" : line.startsWith("-") ? "del" : line.startsWith("@@") ? "hunk" : "";
    pre.append(h("span", { class: cls }, line || " "));
  }
  return pre;
}

async function openAlert(id) {
  state.inboxFilter = "";
  $$("#inbox-filter button").forEach(x => x.classList.toggle("active", x.dataset.s === ""));
  state.tab = "inbox";
  $$("#tabs button").forEach(b => b.classList.toggle("active", b.dataset.tab === "inbox"));
  $$(".tab").forEach(t => t.classList.toggle("active", t.id === "tab-inbox"));
  await loadAlerts(id);
}

// ---------- timeline ----------
$$("#tl-range button").forEach(b => b.addEventListener("click", () => {
  state.tlRange = b.dataset.r;
  $$("#tl-range button").forEach(x => x.classList.toggle("active", x === b));
  loadTimeline();
}));
$("#tl-noise").addEventListener("change", loadTimeline);
let tlSearchTimer;
$("#tl-search").addEventListener("input", () => { clearTimeout(tlSearchTimer); tlSearchTimer = setTimeout(loadTimeline, 250); });
$("#tl-runbook").addEventListener("click", () => newRunbookFrom([...state.tlSelected], "Runbook " + new Date().toLocaleDateString(), ""));

async function loadTimeline() {
  const q = new URLSearchParams({ since: state.tlRange });
  if ($("#tl-noise").checked) q.set("noise", "1");
  if ($("#tl-search").value) q.set("q", $("#tl-search").value);
  const items = await api("/api/timeline?" + q);
  const wrap = $("#timeline");
  wrap.innerHTML = "";
  if (!items.length) { wrap.append(h("div", { class: "card empty" }, "Nothing happened in this period. Commands appear here once the shell hook is active (open a new shell after install).")); updateSel(); return; }
  let day = "";
  for (const it of items) {
    const d = new Date(it.time).toLocaleDateString([], { weekday: "long", month: "short", day: "numeric" });
    if (d !== day) { day = d; wrap.append(h("div", { class: "tl-day" }, d)); }
    wrap.append(tlRow(it));
  }
  updateSel();
}

function tlRow(it) {
  const t = h("span", { class: "t" }, fmtTime(it.time));
  if (it.type === "command") {
    const c = it.command;
    const cb = h("input", { type: "checkbox", title: "Add to runbook", checked: state.tlSelected.has(c.id) || null, onchange: e => { e.target.checked ? state.tlSelected.add(c.id) : state.tlSelected.delete(c.id); updateSel(); } });
    const who = c.login_user && c.login_user !== c.user ? `${c.login_user} as ${c.user}` : c.user;
    return h("div", { class: "tl" }, cb, h("span", { class: "pin command" }, icon("terminal")), t,
      h("div", { class: "body" }, h("code", {}, c.cmd),
        h("div", { class: "meta" }, `${who}${c.ssh_from ? " over SSH from " + c.ssh_from : ""} · in ${c.cwd}`,
          c.exit != null ? h("span", { class: c.exit ? "exit-bad" : "" }, ` · exit ${c.exit}`) : " · running",
          c.masked ? " · secrets masked" : "", c.noise ? " · routine" : "")));
  }
  if (it.type === "diff") {
    const d = it.diff;
    const box = h("div", { class: "body" }, h("span", { class: "lbl" }, "File edited"), h("code", {}, d.path), d.attribution ? h("div", { class: "meta" + (d.attribution.kind === "none" ? " bad" : "") }, "↳ " + d.attribution.summary) : null);
    const btn = h("button", { class: "btn small", style: "margin-top:6px", onclick: () => btn.replaceWith(diffView(d.diff)) }, "Show diff");
    box.append(h("div", {}, btn));
    return h("div", { class: "tl" }, h("span"), h("span", { class: "pin diff" }, icon("file")), t, box);
  }
  const e = it.event;
  const none = e.attribution?.kind === "none";
  return h("div", { class: "tl" }, h("span"), h("span", { class: "pin " + (none ? "added" : e.type) }, icon(none ? "ghost" : kindIcon(e.kind))), t,
    h("div", { class: "body" }, h("span", { class: "lbl" }, `${{ added: "New", removed: "Gone", changed: "Changed" }[e.type] || e.type} ${kindWord(e.kind)}`), e.label,
      e.attribution?.summary ? h("div", { class: "meta " + (none ? "bad" : "") }, "↳ " + e.attribution.summary) : null));
}

function updateSel() {
  const n = state.tlSelected.size;
  $("#tl-selected").textContent = n ? `${n} selected` : "";
  $("#tl-runbook").disabled = n === 0;
}

// ---------- runbooks ----------
async function newRunbookFrom(ids, title, summary) {
  if (!ids.length) { toast("Select at least one command"); return; }
  try {
    const rb = await api("/api/runbooks", { method: "POST", body: { title, summary, command_ids: ids } });
    state.tlSelected.clear();
    setTab("runbooks");
    await loadRunbooks(rb.id);
    toast("Runbook created: add titles and notes, then export");
  } catch (e) { toast(e.message); }
}

async function loadRunbooks(openId) {
  const list = await api("/api/runbooks");
  const wrap = $("#rb-list");
  wrap.innerHTML = "";
  wrap.append(h("h2", {}, "Your runbooks"));
  if (!list.length) wrap.append(h("div", { class: "muted small" }, "None yet."));
  for (const rb of list) {
    wrap.append(h("div", { class: "rb" + (state.runbook?.id === rb.id ? " active" : ""), onclick: () => editRunbook(rb) },
      h("div", { style: "font-weight:600" }, rb.title), h("div", { class: "muted small" }, `${plural(rb.steps.length, "step")} · ${fmtDateTime(rb.created)}`)));
  }
  const pick = list.find(r => r.id === openId) || (state.runbook && list.find(r => r.id === state.runbook.id));
  if (pick) editRunbook(pick);
}

function editRunbook(rb) {
  state.runbook = JSON.parse(JSON.stringify(rb));
  const ed = $("#rb-editor");
  const r = state.runbook;
  const title = h("input", { type: "text", value: r.title, style: "width:100%;font-size:17px;font-weight:650", oninput: e => r.title = e.target.value });
  const summary = h("textarea", { rows: 2, placeholder: "What is this runbook for?", style: "font-family:inherit;margin-top:8px", oninput: e => r.summary = e.target.value });
  summary.value = r.summary || "";
  const steps = h("div");
  const drawSteps = () => {
    steps.innerHTML = "";
    r.steps.forEach((st, i) => {
      const cmd = h("textarea", { rows: Math.min(6, st.cmd.split("\n").length + 1), oninput: e => st.cmd = e.target.value });
      cmd.value = st.cmd;
      const note = h("textarea", { rows: 1, placeholder: "Note: why this step, what to check", style: "font-family:inherit", oninput: e => st.note = e.target.value });
      note.value = st.note || "";
      steps.append(h("div", { class: "step" },
        h("div", { class: "step-head" }, h("span", { class: "num" }, i + 1),
          h("input", { type: "text", value: st.title, oninput: e => st.title = e.target.value }),
          h("button", { class: "btn small", title: "Move up", disabled: i === 0 || null, onclick: () => { [r.steps[i - 1], r.steps[i]] = [r.steps[i], r.steps[i - 1]]; drawSteps(); } }, "↑"),
          h("button", { class: "btn small", title: "Move down", disabled: i === r.steps.length - 1 || null, onclick: () => { [r.steps[i + 1], r.steps[i]] = [r.steps[i], r.steps[i + 1]]; drawSteps(); } }, "↓"),
          h("button", { class: "btn small reject", title: "Remove step", onclick: () => { r.steps.splice(i, 1); drawSteps(); } }, "✕")),
        note, cmd,
        h("div", { class: "muted small" }, `${st.user ? "as " + st.user : ""} ${st.cwd ? "in " + st.cwd : ""}`)));
    });
  };
  drawSteps();
  const save = async () => {
    const out = await api(`/api/runbooks/${r.id}`, { method: "PUT", body: { title: r.title, summary: r.summary, steps: r.steps } });
    state.runbook = out;
    toast("Saved");
    loadRunbooks();
  };
  const download = async fmt => {
    await save();
    const res = await fetch(`/api/runbooks/${r.id}/export?format=${fmt}`, { headers: { Authorization: "Bearer " + state.token } });
    const blob = await res.blob();
    const a = h("a", { href: URL.createObjectURL(blob), download: (r.title || "runbook").replace(/[^a-z0-9]+/gi, "-").toLowerCase() + (fmt === "sh" ? ".sh" : ".md") });
    document.body.append(a); a.click(); a.remove();
  };
  ed.replaceChildren(title, summary, steps,
    h("div", { class: "actions" },
      h("button", { class: "btn", onclick: () => { r.steps.push({ title: "New step", cmd: "", note: "" }); drawSteps(); } }, "+ Add step"),
      h("span", { class: "spacer" }),
      h("button", { class: "btn primary", onclick: save }, "Save"),
      h("button", { class: "btn", onclick: () => download("md") }, "Export Markdown"),
      h("button", { class: "btn", onclick: () => download("sh") }, "Export script"),
      h("button", { class: "btn reject", onclick: async () => { await api(`/api/runbooks/${r.id}`, { method: "DELETE" }); state.runbook = null; ed.replaceChildren(h("div", { class: "empty" }, "Deleted.")); loadRunbooks(); } }, "Delete")));
  $$("#rb-list .rb").forEach(el => el.classList.toggle("active", el.firstChild.textContent === r.title));
}

// ---------- doctor ----------
async function loadDoctor() {
  const checks = await api("/api/doctor");
  const t = h("table", { class: "doc" });
  for (const c of checks) {
    const cls = c.status === "ok" ? "ok" : c.status === "warn" ? "warnc" : "bad";
    t.append(h("tr", {}, h("td", { style: "width:36px" }, h("div", { class: "st-icon " + cls }, c.status === "ok" ? "✓" : c.status === "warn" ? "!" : "✕")),
      h("td", { style: "width:230px" }, h("b", {}, c.name)), h("td", {}, c.detail, c.fix ? h("div", { class: "muted small", style: "margin-top:4px" }, "Fix: ", h("code", {}, c.fix)) : null)));
  }
  $("#doctor").replaceChildren(t);
}

// ---------- refresh loop ----------
async function refreshAll() {
  try {
    await loadStatus();
    await loadMap();
    await loadSnapshots();
    if (state.tab === "overview") await loadOverview();
    if (state.tab === "inbox") await loadAlerts();
  } catch (e) { if (e.message !== "unauthorized") console.warn(e); }
}
let ticks = 0;
setInterval(async () => {
  ticks++;
  try {
    await loadStatus();
    if (state.live && (state.tab === "map" || state.tab === "overview")) await loadMap();
    if (ticks % 5 === 0) await loadSnapshots();
    if (state.tab === "overview" && ticks % 2 === 0) await loadOverview();
    if (state.tab === "inbox" && ticks % 3 === 0 && !document.activeElement?.closest("#alert-view")) {
      const before = state.alertSel;
      const list = await api("/api/alerts" + (state.inboxFilter ? "?status=" + state.inboxFilter : ""));
      if (list.length !== state.alerts.length || list.some((a, i) => a.id !== state.alerts[i]?.id || a.status !== state.alerts[i]?.status)) { await loadAlerts(); state.alertSel = before; }
    }
  } catch { }
}, 3000);
window.addEventListener("resize", () => { if (state.view?.auto) { state.view = null; renderMap(); } });
const hashAlert = location.hash.match(/alert-(\d+)/);
const hashTab = location.hash.match(/tab=(\w+)/);
$("#live-btn").classList.add("on");
refreshAll().then(() => { if (hashAlert) openAlert(+hashAlert[1]); else if (hashTab) setTab(hashTab[1]); });
