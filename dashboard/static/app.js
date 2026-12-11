// Footprint dashboard.
// All strings that come from measured traffic (URLs, hosts, orgs) are
// untrusted: they are only ever inserted with textContent, never innerHTML.
"use strict";

const LABELS = {
  "ext-background": { color: "#8b6cff", name: "Extension · background" },
  "ext-content-script": { color: "#22d3ee", name: "Extension · content script" },
  "ext-injected": { color: "#fb923c", name: "Extension · injected" },
  "diff-only": { color: "#f472b6", name: "Only with extension" },
  page: { color: "var(--page-label)", name: "Page" },
  browser: { color: "var(--browser-label)", name: "Chrome" },
  unmatched: { color: "#facc15", name: "Unmatched" },
};
const LABEL_ORDER = ["ext-background", "ext-content-script", "ext-injected", "diff-only", "page", "browser", "unmatched"];
const RISKY_PERMS = new Set(["tabs", "cookies", "history", "webRequest", "webRequestBlocking", "scripting", "debugger",
  "proxy", "management", "nativeMessaging", "clipboardRead", "downloads", "<all_urls>", "*://*/*", "http://*/*", "https://*/*", "declarativeNetRequestWithHostAccess"]);
const AVATAR_GRADS = [
  ["#7c5cff", "#22d3ee"], ["#f472b6", "#8b5cf6"], ["#f97316", "#facc15"], ["#10b981", "#22d3ee"],
  ["#3b82f6", "#8b5cf6"], ["#ef4444", "#f97316"], ["#14b8a6", "#84cc16"], ["#6366f1", "#ec4899"],
];

const state = { list: [], selected: null, detail: null, charts: {}, source: null, sourceJob: null, refreshTimer: null, tab: "overview" };

// ---------------------------------------------------------------- helpers
const $ = (id) => document.getElementById(id);
function el(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === null || v === undefined || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "text") node.textContent = v;
    else if (k === "style") node.setAttribute("style", v);
    else if (k.startsWith("on")) node.addEventListener(k.slice(2), v);
    else node.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    node.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return node;
}
function svgIcon(paths) {
  const NS = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("aria-hidden", "true");
  for (const d of paths) { const p = document.createElementNS(NS, "path"); p.setAttribute("d", d); s.append(p); }
  return s;
}
const ICONS = {
  pulse: ["M3 12h4l3-8 4 16 3-8h4"],
  globe: ["M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18Z", "M3 12h18", "M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3Z"],
  building: ["M4 21V5a2 2 0 0 1 2-2h8a2 2 0 0 1 2 2v16", "M16 9h3a1 1 0 0 1 1 1v11", "M8 7h4M8 11h4M8 15h4", "M3 21h18"],
  eye: ["M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z", "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6Z"],
  unlock: ["M7 11V7a5 5 0 0 1 9.6-2", "M5 11h14v10H5z"],
  lock: ["M7 11V7a5 5 0 0 1 10 0v4", "M5 11h14v10H5z"],
  drop: ["M12 3s6 6.4 6 11a6 6 0 0 1-12 0c0-4.6 6-11 6-11Z"],
  upload: ["M12 16V4M7 9l5-5 5 5", "M4 20h16"],
  check: ["M20 6 9 17l-5-5"],
  alert: ["M12 9v4M12 17h.01", "M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"],
  code: ["m8 6-6 6 6 6M16 6l6 6-6 6"],
  layers: ["m12 2 10 5-10 5L2 7l10-5Z", "m2 17 10 5 10-5", "m2 12 10 5 10-5"],
  shield: ["M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3Z"],
};
const GRADE_KIND = { A: "good", "A-": "good", B: "warn", C: "bad", F: "bad" };
const SEV_KIND = { critical: "bad", high: "bad", medium: "warn", low: "", info: "" };
const gradeBadge = (g, big = false) => el("span", { class: `grade ${GRADE_KIND[g] || ""}${big ? " big" : ""}`, text: g || "?", title: g ? `TLS/CA grade ${g}` : "not graded yet" });
function clear(node) { while (node.firstChild) node.removeChild(node.firstChild); return node; }
const fmt = (n, d = 0) => (n === null || n === undefined || Number.isNaN(n) ? "–" : Number(n).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }));
const pct = (n) => (n === null || n === undefined ? "–" : `${fmt(n, 1)}%`);
function bytes(n) {
  if (n === null || n === undefined) return "–";
  const u = ["B", "KB", "MB", "GB"];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return `${fmt(n, i ? 1 : 0)} ${u[i]}`;
}
function ago(ts) {
  if (!ts) return "";
  const s = Math.round(Date.now() / 1000 - ts);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  return new Date(ts * 1000).toLocaleDateString();
}
const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
const labelColor = (l) => { const c = (LABELS[l] || {}).color || "#94a3b8"; return c.startsWith("var(") ? cssVar(c.slice(4, -1)) : c; };
function lbl(label) {
  const c = labelColor(label);
  return el("span", { class: "lbl", text: label, style: `background:${c}26;color:${c};box-shadow:inset 0 0 0 1px ${c}55` });
}
const st = (text, kind) => el("span", { class: `st ${kind}`, text });

function hash(s) { let h = 0; for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return h; }
function avatar(name, id, cls = "avatar", running = false) {
  const words = (name || id).replace(/[^\p{L}\p{N} ]/gu, " ").trim().split(/\s+/);
  const initials = ((words[0] || "?")[0] + (words[1] ? words[1][0] : (words[0] || "")[1] || "")).toUpperCase();
  const [a, b] = AVATAR_GRADS[hash(id) % AVATAR_GRADS.length];
  const node = el("div", { class: cls, style: `background:linear-gradient(135deg,${a},${b})`, "aria-hidden": "true" }, initials);
  if (running) node.append(el("span", { class: "pulse" }));
  return node;
}

async function api(path, opts = {}) {
  const res = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.detail || `HTTP ${res.status}`);
  return body;
}

// ---------------------------------------------------------------- theme
function applyChartTheme() {
  if (!window.Chart) return;
  Chart.defaults.color = cssVar("--muted");
  Chart.defaults.borderColor = cssVar("--grid");
  Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
  Chart.defaults.font.size = 12;
  Chart.defaults.plugins.tooltip.backgroundColor = "rgba(10,12,20,0.92)";
  Chart.defaults.plugins.tooltip.borderColor = "rgba(255,255,255,0.12)";
  Chart.defaults.plugins.tooltip.borderWidth = 1;
  Chart.defaults.plugins.tooltip.padding = 10;
  Chart.defaults.plugins.tooltip.cornerRadius = 8;
  Chart.defaults.plugins.legend.labels.usePointStyle = true;
  Chart.defaults.plugins.legend.labels.boxWidth = 8;
}
function setTheme(t) {
  document.documentElement.setAttribute("data-theme", t);
  localStorage.setItem("fp-theme", t);
  $("theme-toggle").setAttribute("aria-label", t === "dark" ? "Switch to light theme" : "Switch to dark theme");
  applyChartTheme();
  if (state.detail) renderDetail(state.detail);
}

// ---------------------------------------------------------------- tables
function renderTable(table, columns, rows, { empty = "Nothing found." } = {}) {
  clear(table);
  const thead = el("thead", {}, el("tr", {}, columns.map((c) => el("th", { scope: "col", class: c.num ? "num" : null, text: c.title }))));
  const tbody = el("tbody");
  if (!rows.length) tbody.append(el("tr", {}, el("td", { colspan: columns.length, class: "empty-cell", text: empty })));
  for (const r of rows) {
    tbody.append(el("tr", {}, columns.map((c) => {
      const v = c.render ? c.render(r) : r[c.key];
      const td = el("td", { class: [c.num ? "num" : "", c.cls || ""].join(" ").trim() || null });
      if (v instanceof Node) td.append(v); else td.textContent = v === null || v === undefined || v === "" ? "–" : String(v);
      return td;
    })));
  }
  table.append(thead, tbody);
}
const yesNo = (v, badWhen = true) => (v === null || v === undefined ? el("span", { class: "no", text: "–" })
  : v === badWhen ? el("span", { class: "yes", text: v ? "yes" : "no" }) : el("span", { class: "no", text: v ? "yes" : "no" }));

// ---------------------------------------------------------------- sidebar
async function loadList() {
  try { state.list = await api("/api/extensions"); } catch { return; }
  renderList();
}

function renderList() {
  const q = $("filter").value.trim().toLowerCase();
  const ul = clear($("ext-list"));
  $("ext-count").textContent = String(state.list.length);
  const items = state.list.filter((x) => !q || `${x.name} ${x.ext_id} ${x.category || ""}`.toLowerCase().includes(q));
  if (!items.length) ul.append(el("li", { class: "empty-list", text: q ? "No matches." : "Nothing here yet. Paste a link above." }));
  for (const x of items) {
    const s = x.summary || {};
    const running = !!x.job;
    let sub, tail;
    if (running) { sub = x.job.status === "queued" ? "Queued" : "Measuring…"; tail = st("live", "run"); }
    else if (x.analyzed_at) {
      sub = `${fmt(s.unique_etld1)} site${s.unique_etld1 === 1 ? "" : "s"} · ${pct(s.pct_tracker_requests)} trackers`;
      if (s.tls_grade) sub += ` · TLS ${s.tls_grade}`;
      tail = s.leak_hits ? st(`${fmt(s.leak_hits)} leaks`, "bad")
        : s.proxy_changed ? st("changes proxy", "bad")
          : (s.ca_watchlist || []).length || GRADE_KIND[s.tls_grade] === "bad" ? st("weak TLS/CA", "bad") : st("clean", "ok");
    } else if (x.complete_runs) { sub = `${x.complete_runs} runs on disk`; tail = el("span", { class: "muted", text: "" }); }
    else { sub = x.category || "not measured"; tail = el("span", { class: "muted", style: "font-size:.75rem", text: "new" }); }
    ul.append(el("li", {}, el("button", {
      type: "button", class: "ext-item", "aria-current": state.selected === x.ext_id ? "true" : "false",
      onclick: () => select(x.ext_id),
    }, avatar(x.name, x.ext_id, "avatar", running),
    el("span", { class: "txt" }, el("div", { class: "name", text: x.name }), el("div", { class: "sub", text: sub })),
    el("span", { class: "tail" }, tail))));
  }
}

// ---------------------------------------------------------------- select / detail
async function select(extId, { push = true } = {}) {
  state.selected = extId;
  if (push) history.replaceState(null, "", `#${extId}`);
  renderList();
  $("empty").hidden = true;
  $("prior").hidden = true;
  $("prior-link").removeAttribute("aria-current");
  $("detail").hidden = false;
  await refreshDetail();
  $("main").focus({ preventScroll: true });
}

async function refreshDetail() {
  const extId = state.selected;
  if (!extId) return;
  let d;
  try { d = await api(`/api/extensions/${extId}`); } catch (e) { showFormError(e.message); return; }
  if (state.selected !== extId) return;
  state.detail = d;
  renderDetail(d);
  if (d.job && (d.job.status === "queued" || d.job.status === "running")) attachJob(d.job.id);
  else if (!state.source) $("job-panel").hidden = true;
}

// ---------------------------------------------------------------- prior work (RQ6)
async function showPrior({ push = true } = {}) {
  if (push) history.replaceState(null, "", "#prior-work");
  state.selected = null;
  state.detail = null;
  renderList();
  $("empty").hidden = true;
  $("detail").hidden = true;
  $("prior").hidden = false;
  $("prior-link").setAttribute("aria-current", "page");
  const err = $("prior-error");
  let d;
  try { d = await api("/api/prior-work"); err.hidden = true; } catch (e) { err.textContent = e.message; err.hidden = false; return; }
  renderPrior(d);
  $("main").focus({ preventScroll: true });
}

function renderPrior(d) {
  const ours = d.studies[d.studies.length - 1];
  const table = clear($("prior-table"));
  const short = (s) => s.split(",")[0].replace(" (Weissbacher et al.)", "").replace(" (Xie et al.)", "");
  table.append(el("thead", {}, el("tr", {}, el("th", { scope: "col", text: "" }),
    d.studies.map((s) => el("th", { scope: "col", class: s === ours ? "ours" : null },
      el("div", { text: short(s) }), el("div", { class: "muted small", text: s.split(", ").slice(1).join(", ") }))))));
  const body = el("tbody");
  for (const m of d.metrics) {
    body.append(el("tr", {}, el("th", { scope: "row", text: m.label }), d.studies.map((s) => {
      const v = m.values[s];
      const note = m.notes[s];
      const td = el("td", { class: s === ours ? "ours" : null, title: note || null });
      if (!v || v === "n/r") td.append(el("span", { class: "no", text: v === "n/r" ? "not reported" : "–" }));
      else td.append(el("span", { text: v }));
      if (s === ours && note) td.append(el("div", { class: `muted small${/yet leaked/.test(note) ? " flag" : ""}`, text: note }));
      return td;
    })));
  }
  table.append(body);

  $("overlap-sub").textContent = `${d.previously_flagged} extensions in our set were flagged by an earlier study; ${d.still_leaking} still leak data from the pages we seeded.`;
  renderTable($("overlap-table"), [
    { title: "Extension", render: (r) => el("button", { type: "button", class: "link-btn", onclick: () => select(r.ext_id), text: r.name }) },
    { title: "Flagged by", render: (r) => short(r.study) },
    { title: "What they found", key: "prior_finding" },
    { title: "Footprint 2026", render: (r) => el("div", {}, r.still_leaks ? st("still leaks", "bad") : st("no leak seen", "warn"),
      el("div", { class: "muted small", text: r.footprint_2026 })) },
  ], d.overlap);

  const ul = clear($("prior-caveats"));
  for (const c of d.caveats) ul.append(el("li", { text: c }));
}

function scheduleRefresh() {
  clearTimeout(state.refreshTimer);
  state.refreshTimer = setTimeout(() => { refreshDetail(); loadList(); }, 400);
}

function renderHeader(d) {
  $("ext-name").textContent = d.name || d.ext_id;
  const av = $("hero-avatar");
  const fresh = avatar(d.name, d.ext_id, "avatar xl");
  av.replaceWith(fresh);
  fresh.id = "hero-avatar";
  const meta = clear($("ext-meta"));
  meta.append(el("span", { class: "tag mono", text: d.ext_id }));
  if (d.version) meta.append(el("span", { class: "tag", text: `v${d.version}` }));
  if (d.manifest_version) meta.append(el("span", { class: "tag", text: `MV${d.manifest_version}` }));
  if (d.store && d.store.users) meta.append(el("span", { class: "tag", text: `${fmt(d.store.users)} users` }));
  if (d.store && d.store.rating) meta.append(el("span", { class: "tag", text: `★ ${d.store.rating}` }));
  if (d.category) meta.append(el("span", { class: "tag", text: d.category }));
  if (d.analyzed_at && d.status === "ok") meta.append(el("span", { class: "tag", text: `analyzed ${ago(d.analyzed_at)}` }));
  $("store-link").href = d.store_url || `https://chromewebstore.google.com/detail/${d.ext_id}`;
  $("store-link").hidden = d.category === "groundtruth";
  renderSignals(d);
}

function renderSignals(d) {
  const ul = clear($("signals"));
  const add = (text, kind) => ul.append(el("li", { class: `signal ${kind}`, text }));
  const hostPerms = [...(d.host_permissions || []), ...(d.content_script_matches || [])];
  if (hostPerms.some((p) => RISKY_PERMS.has(p))) add("Runs on every site", "warn");
  if (d.status !== "ok") { ul.hidden = !ul.children.length; return; }
  const s = d.summary;
  add(s.leak_hits ? `Leaks seeded data (${fmt(s.leak_hits)} hits)` : "No seeded data leaked", s.leak_hits ? "bad" : "good");
  add(s.tracker_etld1s.length ? `Contacts ${s.tracker_etld1s.length} tracker site${s.tracker_etld1s.length > 1 ? "s" : ""}` : "No tracker sites", s.tracker_etld1s.length ? "bad" : "good");
  add(s.pct_plaintext > 0 ? `${pct(s.pct_plaintext)} over plain HTTP` : "All traffic encrypted", s.pct_plaintext > 0 ? "bad" : "good");
  const legacy = (d.tls.scan || []).filter((r) => r.supports_tls_1_0 || r.supports_tls_1_1).length;
  if (legacy) add(`${legacy} host${legacy > 1 ? "s accept" : " accepts"} TLS 1.0/1.1`, "warn");
  if (s.proxy_changed) add(`Changes Chrome's proxy${s.proxy_bypass_requests ? ` (${fmt(s.proxy_bypass_requests)} requests rerouted)` : ""}`, "bad");
  if (s.disclosure_mismatch) add("Store disclosure doesn't match behavior", "bad");
  if (s.third_party_etld1s && s.third_party_etld1s.length) add(`${s.third_party_etld1s.length} third-party site${s.third_party_etld1s.length > 1 ? "s" : ""}`, "warn");
  const sec = d.tls.security || {};
  if (sec.watchlist_hits && sec.watchlist_hits.length) add(`CA on watchlist: ${sec.watchlist_hits.join(", ")}`, "bad");
  if (sec.critical_hosts && sec.critical_hosts.length) add(`${sec.critical_hosts.length} host${sec.critical_hosts.length > 1 ? "s" : ""} with critical TLS/CA issues`, "bad");
  else if (sec.overall_grade) add(`TLS/CA grade ${sec.overall_grade}`, GRADE_KIND[sec.overall_grade] || "warn");
  add(s.all_healthy ? "All runs healthy" : "Some runs degraded", s.all_healthy ? "good" : "warn");
  ul.hidden = false;
}

function renderDetail(d) {
  renderHeader(d);
  const ok = d.status === "ok";
  $("results").hidden = !ok;
  $("no-data").hidden = ok || !!d.job;
  if (!ok) return;
  const setCount = (id, n, bad = false) => { const c = $(id); c.textContent = n ? String(n) : ""; c.classList.toggle("bad", bad && n > 0); };
  setCount("count-destinations", d.domains.length);
  setCount("count-leaks", d.leaks.length, true);
  const secHosts = (d.tls.security || {}).hosts || [];
  setCount("count-tls", secHosts.filter((h) => h.n_critical || h.n_high).length || secHosts.length,
    secHosts.some((h) => h.n_critical || h.n_high));
  setCount("count-requests", d.requests_total);
  setCount("count-runs", d.runs.length);

  renderKpis(d);
  renderDomainsChart(d);
  renderLabelsChart(d);
  renderTimelineSelect(d);
  renderTimeline(d);
  renderFindings(d);
  renderLeaks(d);
  renderDomainsTable(d);
  renderTls(d);
  renderPermissions(d);
  renderApi(d);
  renderRequests(d);
  renderRuns(d);
}

function renderKpis(d) {
  const s = d.summary;
  const box = clear($("kpis"));
  const kpi = (icon, k, v, h, kind = "") => el("div", { class: `kpi ${kind}` },
    el("div", { class: "k" }, svgIcon(ICONS[icon]), k), el("div", { class: "v", text: v }), el("div", { class: "h", text: h }));
  box.append(
    kpi("pulse", "Extension requests", fmt(s.requests_per_run, 1), `per run · ${fmt(s.browser_log_attributed_per_run, 1)} from browser logs`),
    kpi("globe", "Sites contacted", fmt(s.unique_etld1), `${fmt(s.unique_fqdn)} hostnames`, "cyan"),
    kpi("eye", "To trackers", pct(s.pct_tracker_requests), `${s.tracker_etld1s.length} tracker sites`, s.pct_tracker_requests > 0 ? "bad" : "good"),
    kpi("drop", "Canary leaks", fmt(s.leak_hits), s.leak_fields.length ? s.leak_fields.join(", ") : "nothing seeded left the browser", s.leak_hits ? "bad" : "good"),
    kpi("building", "Organizations", fmt(s.unique_orgs), "owners of contacted domains"),
    kpi(s.pct_plaintext > 0 ? "unlock" : "lock", "Plain HTTP", pct(s.pct_plaintext), s.plaintext_hosts.length ? s.plaintext_hosts.slice(0, 2).join(", ") : "everything used TLS", s.pct_plaintext > 0 ? "bad" : "good"),
    kpi("upload", "Uploaded", bytes(s.req_bytes), `${bytes(s.resp_bytes)} downloaded`, "cyan"),
    kpi("shield", "TLS / CA grade", s.tls_grade || "–",
      (s.ca_watchlist || []).length ? `CA watchlist: ${s.ca_watchlist.join(", ")}`
        : (s.tls_critical_hosts || []).length ? `${s.tls_critical_hosts.length} host(s) critical` : s.tls_grade ? "worst host shown" : "scan pending",
      s.tls_grade ? GRADE_KIND[s.tls_grade] || "warn" : ""),
    kpi("layers", "Runs", `${s.runs}`, s.all_healthy ? "all healthy" : "some degraded", s.all_healthy ? "good" : "warn"),
  );
}

// ---------------------------------------------------------------- charts
function makeChart(id, config, summaryText) {
  if (state.charts[id]) state.charts[id].destroy();
  const canvas = $(id);
  canvas.setAttribute("aria-label", summaryText);
  state.charts[id] = new Chart(canvas, config);
}

function renderDomainsChart(d) {
  const rows = [...d.domains].sort((a, b) => b.requests - a.requests).slice(0, 12);
  const bad = cssVar("--bad");
  const ctx = $("chart-domains").getContext("2d");
  const grad = ctx.createLinearGradient(0, 0, ctx.canvas.clientWidth || 600, 0);
  grad.addColorStop(0, "#7c5cff");
  grad.addColorStop(1, "#22d3ee");
  makeChart("chart-domains", {
    type: "bar",
    data: { labels: rows.map((r) => r.etld1), datasets: [{
      label: "requests per run", data: rows.map((r) => r.requests_per_run),
      backgroundColor: rows.map((r) => (r.is_tracker ? bad : grad)), borderRadius: 6, borderSkipped: false, barThickness: 16,
    }] },
    options: {
      indexAxis: "y", maintainAspectRatio: false, animation: { duration: 500 },
      plugins: { legend: { display: false }, tooltip: { callbacks: { afterLabel: (c) => {
        const r = rows[c.dataIndex];
        return [r.org ? `org: ${r.org}` : null, r.is_tracker ? `tracker list: ${r.tracker_lists}` : null, `phases: ${r.phases}`].filter(Boolean);
      } } } },
      scales: { x: { grid: { color: cssVar("--grid") }, border: { display: false } }, y: { grid: { display: false }, border: { display: false }, ticks: { color: cssVar("--text-2") } } },
    },
  }, `Bar chart of the ${rows.length} most-contacted sites: ${rows.slice(0, 5).map((r) => `${r.etld1} ${fmt(r.requests_per_run, 1)} per run`).join(", ")}.`);
}

const centerText = {
  id: "centerText",
  afterDraw(chart, _a, opts) {
    const { ctx, chartArea: { left, right, top, bottom } } = chart;
    const x = (left + right) / 2, y = (top + bottom) / 2;
    ctx.save();
    ctx.textAlign = "center";
    ctx.fillStyle = cssVar("--text");
    ctx.font = `700 22px ${Chart.defaults.font.family}`;
    ctx.fillText(opts.value || "", x, y + 2);
    ctx.fillStyle = cssVar("--muted");
    ctx.font = `500 11px ${Chart.defaults.font.family}`;
    ctx.fillText(opts.label || "", x, y + 20);
    ctx.restore();
  },
};

function renderLabelsChart(d) {
  const modes = new Set(d.labels.map((x) => x.mode)).size || 1;
  const byLabel = {};
  for (const r of d.labels) byLabel[r.label_final] = (byLabel[r.label_final] || 0) + r.per_run / modes;
  const order = LABEL_ORDER.filter((k) => byLabel[k]);
  const extShare = order.filter((k) => k.startsWith("ext-") || k === "diff-only").reduce((a, k) => a + byLabel[k], 0);
  const total = order.reduce((a, k) => a + byLabel[k], 0);
  makeChart("chart-labels", {
    type: "doughnut",
    data: { labels: order.map((k) => LABELS[k].name), datasets: [{ data: order.map((k) => byLabel[k]), backgroundColor: order.map(labelColor), borderColor: cssVar("--surface-solid"), borderWidth: 2, hoverOffset: 6 }] },
    options: {
      maintainAspectRatio: false, cutout: "70%", animation: { duration: 500 },
      plugins: {
        legend: { position: "bottom", labels: { padding: 12, color: cssVar("--text-2") } },
        tooltip: { callbacks: { label: (c) => `${c.label}: ${fmt(c.raw, 1)} per run` } },
        centerText: { value: pct(total ? (100 * extShare) / total : 0), label: "from the extension" },
      },
    },
    plugins: [centerText],
  }, `Doughnut chart: ${pct(total ? (100 * extShare) / total : 0)} of requests come from the extension. ${order.map((k) => `${k} ${fmt(byLabel[k], 1)} per run`).join(", ")}.`);
}

function renderTimelineSelect(d) {
  const sel = $("timeline-run");
  const prev = sel.value;
  clear(sel);
  const runs = d.runs.filter((r) => r.status === "complete");
  for (const r of runs) sel.append(el("option", { value: r.run_id, text: `${r.mode} #${r.rep}` }));
  if (runs.some((r) => r.run_id === prev)) sel.value = prev;
}

const phaseBands = {
  id: "phaseBands",
  beforeDatasetsDraw(chart, _args, opts) {
    const { ctx, chartArea, scales } = chart;
    ctx.save();
    (opts.bands || []).forEach((b, i) => {
      const x0 = Math.max(scales.x.getPixelForValue(b.start), chartArea.left);
      const x1 = Math.min(scales.x.getPixelForValue(b.end), chartArea.right);
      if (x1 <= x0) return;
      ctx.fillStyle = b.phase === "install_idle" ? "rgba(139,108,255,0.10)" : b.phase === "post_idle" ? "rgba(244,114,182,0.08)"
        : i % 2 ? "rgba(34,211,238,0.07)" : "rgba(34,211,238,0.025)";
      ctx.fillRect(x0, chartArea.top, x1 - x0, chartArea.bottom - chartArea.top);
      // Label the band only if the text fits inside it.
      ctx.font = `500 10px ${Chart.defaults.font.family}`;
      let text = b.phase === "browse" ? (b.page || "").replace(/_/g, " ") : b.phase.replace("_", " ");
      const room = x1 - x0 - 8;
      while (text.length > 3 && ctx.measureText(text).width > room) text = text.slice(0, -2) + "…";
      if (ctx.measureText(text).width <= room) {
        ctx.fillStyle = cssVar("--muted");
        ctx.fillText(text, x0 + 4, chartArea.top + 11);
      }
    });
    ctx.restore();
  },
};

function renderTimeline(d) {
  const runId = $("timeline-run").value;
  const reqs = d.requests.filter((r) => r.run_id === runId && r.t !== null);
  const phases = d.phases.filter((p) => p.run_id === runId).sort((a, b) => a.t - b.t);
  const maxT = Math.max(...reqs.map((r) => r.t), ...phases.map((p) => p.t), 10);
  const bands = phases.map((p, i) => ({ phase: p.phase, page: p.page, start: p.t, end: i + 1 < phases.length ? phases[i + 1].t : maxT + 5 }));
  const domains = [...new Set(reqs.map((r) => r.etld1 || r.fqdn))];
  const labels = LABEL_ORDER.filter((l) => reqs.some((r) => r.label_final === l));
  makeChart("chart-timeline", {
    type: "scatter",
    data: { datasets: labels.map((l) => ({
      label: LABELS[l].name,
      data: reqs.filter((r) => r.label_final === l).map((r) => ({ x: r.t, y: r.etld1 || r.fqdn, r })),
      backgroundColor: labelColor(l), borderColor: cssVar("--surface-solid"), borderWidth: 1, pointRadius: 5, pointHoverRadius: 7,
    })) },
    options: {
      maintainAspectRatio: false, animation: false,
      scales: {
        x: { type: "linear", min: 0, max: maxT + 5, title: { display: true, text: "seconds since launch" }, grid: { color: cssVar("--grid") }, border: { display: false } },
        y: { type: "category", labels: domains, grid: { color: cssVar("--grid") }, border: { display: false }, ticks: { color: cssVar("--text-2") } },
      },
      plugins: {
        legend: { position: "top", align: "end", labels: { color: cssVar("--text-2") } },
        phaseBands: { bands },
        tooltip: { callbacks: { label: (c) => { const r = c.raw.r; return [`${r.method} ${r.url}`, `${r.label_final} · ${r.phase}${r.page ? ` (${r.page})` : ""} · t=${fmt(r.t, 1)}s`]; } } },
      },
    },
    plugins: [phaseBands],
  }, `Timeline of ${reqs.length} extension requests over ${fmt(maxT)} seconds to ${domains.length} sites.`);
}

function findingList(fs, limit = 3) {
  const shown = fs.filter((f) => f.severity !== "info");
  if (!shown.length) return el("span", { class: "no", text: fs.length ? fs[0].detail : "no issues found" });
  const item = (f) => el("li", { class: `sev ${SEV_KIND[f.severity] || ""}` },
    el("b", { text: f.severity }), " ", f.detail, f.source === "chrome" ? el("span", { class: "src", text: " (seen by Chrome)" }) : null,
    f.source && /^https:/.test(f.source) ? el("a", { href: f.source, target: "_blank", rel: "noopener noreferrer", class: "src", text: " source" }) : null);
  const ul = el("ul", { class: "sev-list" }, shown.slice(0, limit).map(item));
  if (shown.length <= limit) return ul;
  return el("div", {}, ul, el("details", {}, el("summary", { text: `${shown.length - limit} more` }),
    el("ul", { class: "sev-list" }, shown.slice(limit).map(item))));
}

function renderSecurity(d) {
  const sec = d.tls.security || { hosts: [] };
  const big = clear($("tls-grade"));
  if (sec.overall_grade) big.append(el("span", { class: "k", text: "Worst host" }), gradeBadge(sec.overall_grade, true));

  const alerts = clear($("tls-alerts"));
  for (const h of sec.hosts.filter((x) => x.n_critical)) {
    const top = h.findings.find((f) => f.severity === "critical");
    alerts.append(el("div", { class: "alert bad" }, svgIcon(ICONS.alert),
      el("div", {}, el("strong", { text: h.host }), " ", top ? top.detail : "critical TLS/CA issue")));
  }

  const strip = clear($("ca-strip"));
  if (sec.ca_hosts && sec.ca_hosts.length) {
    strip.append(el("span", { class: "k", text: "Issuing CAs" }));
    const bad = new Set(sec.watchlist_hits || []);
    for (const c of sec.ca_hosts) {
      const flagged = [...bad].some((w) => c.ca.toLowerCase().includes(w.split(/[ /]/)[0].toLowerCase()));
      strip.append(el("span", { class: `tag${flagged ? " bad" : ""}`, text: `${c.ca} · ${c.hosts}` }));
    }
  }

  renderTable($("security-table"), [
    { title: "Grade", render: (r) => gradeBadge(r.grade) },
    { title: "Host", render: (r) => (r.port && r.port !== 443 ? `${r.host}:${r.port}` : r.host), cls: "url" },
    { title: "CA", render: (r) => el("div", {}, el("div", { text: r.ca || "–" }),
      r.root_ca && r.root_ca !== r.ca ? el("div", { class: "muted small", text: `root: ${r.root_ca}` }) : null) },
    { title: "Chain", render: (r) => (r.chain ? el("span", { class: "muted small", text: r.chain }) : null) },
    { title: "Negotiated", render: (r) => r.negotiated || null },
    { title: "Findings", render: (r) => findingList(r.findings) },
  ], sec.hosts, { empty: "No hosts graded yet. The TLS scan runs at the end of a measurement." });
}

function renderTls(d) {
  renderSecurity(d);
  const rows = d.tls.chrome_negotiated || [];
  const byProto = {};
  for (const r of rows) byProto[r.sec_protocol || "unknown"] = (byProto[r.sec_protocol || "unknown"] || 0) + r.requests;
  const protos = Object.keys(byProto).sort();
  makeChart("chart-tls", {
    type: "doughnut",
    data: { labels: protos, datasets: [{ data: protos.map((p) => byProto[p]),
      backgroundColor: protos.map((p) => (/1\.[01]|SSL/.test(p) ? cssVar("--bad") : p === "unknown" ? cssVar("--browser-label") : p.includes("1.3") ? "#34d399" : "#22d3ee")),
      borderColor: cssVar("--surface-solid"), borderWidth: 2 }] },
    options: { maintainAspectRatio: false, cutout: "68%", plugins: { legend: { position: "bottom", labels: { color: cssVar("--text-2") } },
      centerText: { value: fmt(rows.reduce((a, r) => a + r.requests, 0)), label: "TLS requests" } } },
    plugins: [centerText],
  }, `TLS versions negotiated by Chrome: ${protos.map((p) => `${p} ${byProto[p]} requests`).join(", ") || "no native-mode data"}.`);
  renderTable($("tls-table"), [
    { title: "Protocol", key: "sec_protocol", cls: "strong" }, { title: "Cipher", key: "sec_cipher" },
    { title: "Key exchange", key: "sec_key_exchange" }, { title: "Issuer", key: "sec_issuer" },
    { title: "Requests", key: "requests", num: true }, { title: "Hosts", key: "hosts", num: true },
  ], rows, { empty: "No native-mode TLS data yet." });
  renderTable($("scan-table"), [
    { title: "Host", key: "host", cls: "url" },
    { title: "TLS 1.0", render: (r) => yesNo(r.supports_tls_1_0) }, { title: "TLS 1.1", render: (r) => yesNo(r.supports_tls_1_1) },
    { title: "TLS 1.3", render: (r) => yesNo(r.supports_tls_1_3, false) },
    { title: "CA", render: (r) => r.cert_issuer_org || r.cert_issuer_cn || r.scan_status },
    { title: "Key", render: (r) => (r.cert_key_type ? `${r.cert_key_type} ${r.cert_key_bits || ""}` : null) },
    { title: "Cert days", key: "cert_lifetime_days", num: true },
    { title: "HSTS", render: (r) => (r.hsts_max_age ? `${fmt(r.hsts_max_age / 86400)} d` : el("span", { class: "no", text: "none" })) },
  ], d.tls.scan || [], { empty: "Not scanned yet. The scan runs at the end of a measurement." });
}

// ---------------------------------------------------------------- findings & tables
function renderFindings(d) {
  const s = d.summary;
  const box = clear($("findings"));
  const ul = el("ul", { class: "findings" });
  const add = (kind, icon, strong, rest, extra) => ul.append(el("li", { class: `finding ${kind}` },
    el("span", { class: "ic" }, svgIcon(ICONS[icon])), el("div", {}, el("strong", { text: strong }), " ", rest, extra || null)));
  add("", "code", `${fmt(s.browser_log_attributed_per_run, 1)} requests per run`, "were tied to the extension by Chrome's own logs (NetLog, DevTools, activity log).");
  if (s.diff_only_per_run) add("warn", "layers", `${fmt(s.diff_only_per_run, 1)} more per run`, "only appear with the extension installed, typically its welcome tab or pages it opens.");
  add(s.pct_plaintext > 0 ? "bad" : "good", s.pct_plaintext > 0 ? "unlock" : "lock", s.pct_plaintext > 0 ? `${pct(s.pct_plaintext)} unencrypted` : "Everything encrypted",
    s.pct_plaintext > 0 ? "and readable by anyone on the network path." : "No extension request used plain HTTP.",
    s.plaintext_hosts.length ? el("div", { class: "taglist" }, s.plaintext_hosts.map((t) => el("code", { text: t }))) : null);
  add(s.tracker_etld1s.length ? "bad" : "good", "eye", s.tracker_etld1s.length ? `${s.tracker_etld1s.length} tracker sites` : "No trackers",
    s.tracker_etld1s.length ? "on EasyList / EasyPrivacy / Disconnect / DuckDuckGo lists were contacted." : "matched any tracker list.",
    s.tracker_etld1s.length ? el("div", { class: "taglist" }, s.tracker_etld1s.map((t) => el("code", { text: t }))) : null);
  add(s.leak_hits ? "bad" : "good", s.leak_hits ? "alert" : "check", s.leak_hits ? `${fmt(s.leak_hits)} leak hits` : "No leaks",
    s.leak_hits ? `of seeded values (${s.leak_fields.join(", ")}) left the browser in extension traffic.` : "of seeded IDs, typed form values, or visited URLs in extension traffic.");
  const sec = d.tls.security || {};
  if (sec.overall_grade) {
    const crit = sec.critical_hosts || [];
    const wl = sec.watchlist_hits || [];
    const kind = GRADE_KIND[sec.overall_grade] || "warn";
    add(kind, kind === "good" ? "shield" : "alert", `TLS/CA grade ${sec.overall_grade}`,
      crit.length ? `${crit.length} host(s) have critical issues (compromised or untrusted certificate, weak key, broken protocol).`
        : wl.length ? `a contacted host's certificate comes from a CA on the watchlist (${wl.join(", ")}).`
          : kind === "good" ? "for the worst contacted host: modern TLS, trusted CAs, no known weak keys." : "for the worst contacted host; see the TLS tab for details.",
      crit.length ? el("div", { class: "taglist" }, crit.map((t) => el("code", { text: t }))) : null);
  }
  if (s.third_party_etld1s) add(s.third_party_etld1s.length ? "warn" : "good", "building",
    `${pct(s.pct_first_party)} first party`, s.third_party_etld1s.length
      ? `of requests went to the developer's own domains; ${s.third_party_etld1s.length} third-party site(s) received the rest.`
      : "of requests: everything went to the developer's own domains.");
  if (s.proxy_changed) add("bad", "alert", "Changes Chrome's proxy",
    `so ${s.proxy_bypass_requests ? `${fmt(s.proxy_bypass_requests)} requests went` : "traffic may go"} through ${(s.proxy_targets || []).join(", ") || "another proxy"} instead of the measurement proxy. Their content can't be checked for leaks; Chrome's NetLog still records them.`);
  if (s.disclosure_mismatch) add("bad", "alert", "Store disclosure mismatch",
    "the listing says no data is collected, but seeded data from our test pages left the browser in its traffic (see Behavior).");
  add("", "code", `${fmt(s.content_script_injections)} content-script injections`, "recorded by Chrome's extension activity log.");
  box.append(ul);
}

function renderLeaks(d) {
  renderTable($("leaks-table"), [
    { title: "Destination", key: "dest_fqdn", cls: "url" },
    { title: "What leaked", key: "field", cls: "strong" },
    { title: "Encoding", render: (r) => `${r.transport_encoding}${r.value_encoding !== "raw" ? ` / ${r.value_encoding}` : ""}` },
    { title: "Where", key: "location" },
    { title: "Scheme", render: (r) => (r.scheme === "http" ? el("span", { class: "yes", text: "http" }) : r.scheme) },
    { title: "Label", render: (r) => lbl(r.label_final) },
    { title: "Hits", key: "hits", num: true },
    { title: "Runs", key: "runs", num: true },
  ], d.leaks, { empty: "No seeded values found in extension traffic." });
}

function renderDomainsTable(d) {
  const q = $("domain-filter").value.trim().toLowerCase();
  const rows = d.domains.filter((r) => !q || `${r.etld1} ${r.fqdns} ${r.org || ""} ${r.tracker_lists || ""}`.toLowerCase().includes(q));
  const max = Math.max(...d.domains.map((r) => r.requests_per_run || 0), 1);
  renderTable($("domains-table"), [
    { title: "Site", key: "etld1", cls: "strong" },
    { title: "Party", render: (r) => (r.party === "first" ? st("first", "ok") : r.party === "third" ? st("third", "warn") : null) },
    { title: "Hosts", render: (r) => (r.fqdns || "").split(",").join(", "), cls: "url" },
    { title: "Org", key: "org" },
    { title: "Tracker", render: (r) => (r.is_tracker ? el("span", { class: "yes", text: r.tracker_lists }) : el("span", { class: "no", text: "no" })) },
    { title: "Req / run", num: true, render: (r) => el("span", { class: "bar-cell" }, el("i", { style: `width:${Math.round(60 * (r.requests_per_run || 0) / max)}px` }), fmt(r.requests_per_run, 1)) },
    { title: "Runs", key: "runs_seen", num: true },
    { title: "Up", render: (r) => bytes(r.req_bytes), num: true },
    { title: "Down", render: (r) => bytes(r.resp_bytes), num: true },
    { title: "HTTP", render: (r) => (r.pct_plaintext > 0 ? el("span", { class: "yes", text: pct(r.pct_plaintext) }) : "0%"), num: true },
    { title: "Phases", key: "phases" },
    { title: "Periodic", render: (r) => (r.gap_cv !== null && r.gap_cv < 0.3 ? st("likely", "warn") : el("span", { class: "no", text: "–" })) },
    { title: "Attribution", key: "labels" },
  ], rows);
}

function renderPermissions(d) {
  const box = clear($("permissions"));
  const group = (title, items) => box.append(el("div", { class: "perm-group" }, el("h4", { text: title }),
    items && items.length ? el("div", { class: "taglist" }, items.map((p) => el("code", { class: RISKY_PERMS.has(p) ? "risky" : null, text: p })))
      : el("p", { class: "sub", text: "none" })));
  renderDisclosure(d);
  group("API permissions", d.permissions);
  group("Host permissions", d.host_permissions);
  group("Content scripts run on", d.content_script_matches);
  box.append(el("div", { class: "perm-group" }, el("h4", { text: "Background" }), el("p", { class: "sub", text: d.background_service_worker || "no service worker" })));
}

function renderDisclosure(d) {
  const st = d.store;
  const s = d.summary || {};
  const box = clear($("disclosure"));
  if (!st) { box.append(el("p", { class: "sub", text: "No store listing details (run `make store`, or not a Web Store extension)." })); }
  else {
    const facts = [];
    if (st.users) facts.push(`${fmt(st.users)} users`);
    if (st.rating) facts.push(`★ ${st.rating} (${fmt(st.rating_count)} ratings)`);
    if (st.updated) facts.push(`updated ${st.updated}`);
    box.append(el("p", { class: "sub", text: facts.join(" · ") }));
    if (st.developer) box.append(el("p", {}, "Developer: ", el("strong", { text: st.developer }),
      st.developer_website ? el("a", { href: st.developer_website, target: "_blank", rel: "noopener noreferrer", text: " website" }) : null,
      st.privacy_policy ? el("a", { href: st.privacy_policy, target: "_blank", rel: "noopener noreferrer", text: " · privacy policy" }) : null));
    const handled = st.data_handled || [];
    box.append(el("div", { class: "perm-group" }, el("h4", { text: "Data the developer says it handles" }),
      handled.length ? el("div", { class: "taglist" }, handled.map((x) => el("code", { text: x })))
        : el("p", { class: "sub", text: st.declares_no_collection ? "None: the developer declares it does not collect or use your data." : "Not disclosed." })));
    if ((st.declarations || []).length) box.append(el("div", { class: "perm-group" }, el("h4", { text: "Declarations" }),
      el("ul", { class: "sev-list" }, st.declarations.map((x) => el("li", { text: x })))));
    if (s.disclosure_mismatch) box.append(el("div", { class: "alert bad" }, svgIcon(ICONS.alert), el("div", {},
      el("strong", { text: "Doesn't match the measurement. " }),
      `The listing says no data is collected, but seeded data from our test pages left the browser in this extension's traffic (${fmt(s.leak_hits)} hits, see Data leaks).`)));
    if (st.declares_no_collection && (s.idle_trackers || []).length) box.append(el("p", { class: "sub" },
      "While no page was open it contacted tracker site(s) ", el("span", { class: "taglist" }, s.idle_trackers.map((x) => el("code", { text: x }))),
      " (usually the extension's own usage analytics)."));
  }

  const fp = clear($("first-party"));
  const info = d.first_party || { domains: [], orgs: [] };
  fp.append(el("div", { class: "perm-group" }, el("h4", { text: "Developer's domains" }),
    info.domains.length ? el("div", { class: "taglist" }, info.domains.map((x) => el("code", { text: x })))
      : el("p", { class: "sub", text: "None found in the listing or manifest, so all traffic counts as third party." })));
  if (info.orgs.length) fp.append(el("p", { class: "sub", text: `Also first party: anything owned by ${info.orgs.join(", ")}.` }));
  if (d.status === "ok") {
    fp.append(el("p", {}, el("strong", { text: pct(s.pct_first_party) }), " of extension requests went to the developer."));
    fp.append(el("div", { class: "perm-group" }, el("h4", { text: `Third-party sites (${s.third_party_etld1s.length})` }),
      s.third_party_etld1s.length ? el("div", { class: "taglist" }, s.third_party_etld1s.map((x) => el("code", { class: s.tracker_etld1s.includes(x) ? "risky" : null, text: x })))
        : el("p", { class: "sub", text: "none" })));
  }
}

function renderApi(d) {
  const max = Math.max(...d.api_calls.map((r) => r.count), 1);
  renderTable($("api-table"), [
    { title: "API", key: "api", cls: "url" }, { title: "Kind", render: (r) => r.action.replace("api_", "") },
    { title: "Calls", num: true, render: (r) => el("span", { class: "bar-cell" }, el("i", { style: `width:${Math.round(70 * r.count / max)}px` }), fmt(r.count)) },
  ], d.api_calls, { empty: "No API calls recorded." });
}

function renderRequests(d) {
  const q = $("req-filter").value.trim().toLowerCase();
  const rows = d.requests.filter((r) => !q || `${r.url} ${r.label_final} ${r.phase} ${r.page || ""} ${r.mode} ${r.org || ""}`.toLowerCase().includes(q));
  const shown = rows.slice(0, 400);
  $("req-count").textContent = `Showing ${shown.length} of ${rows.length} matching${d.requests_total > d.requests.length ? ` (payload capped at ${d.requests.length} of ${d.requests_total})` : ""}.`;
  renderTable($("requests-table"), [
    { title: "Run", key: "mode" },
    { title: "t (s)", render: (r) => fmt(r.t, 1), num: true },
    { title: "Phase", render: (r) => (r.page ? `${r.phase} · ${r.page}` : r.phase) },
    { title: "Label", render: (r) => lbl(r.label_final) },
    { title: "Method", key: "method" },
    { title: "URL", key: "url", cls: "url" },
    { title: "Tracker", render: (r) => yesNo(r.is_tracker) },
    { title: "Evidence", render: (r) => ["netlog", "cdp", "activity", "diff"].filter((k) => r[`layer_${k}`]).join(", ") || "–" },
  ], shown);
}

function renderRuns(d) {
  renderTable($("runs-table"), [
    { title: "Mode", key: "mode", cls: "strong" }, { title: "#", key: "rep", num: true },
    { title: "Status", render: (r) => st(r.status, r.status === "complete" ? "ok" : r.status === "degraded" ? "warn" : "bad") },
    { title: "Health", render: (r) => (r.health_reasons && r.health_reasons.length ? r.health_reasons.join("; ") : r.health_ok === false ? "failed" : "ok") },
    { title: "Started", render: (r) => (r.started ? new Date(r.started * 1000).toLocaleString() : null) },
    { title: "Duration", render: (r) => (r.finished && r.started ? `${fmt((r.finished - r.started) / 60, 1)} min` : null), num: true },
    { title: "Run ID", key: "run_id", cls: "url" },
  ], d.runs);
}

// ---------------------------------------------------------------- tabs
function selectTab(name, focus = false) {
  state.tab = name;
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const on = tab.id === `tab-${name}`;
    tab.setAttribute("aria-selected", String(on));
    tab.tabIndex = on ? 0 : -1;
    $(tab.getAttribute("aria-controls")).hidden = !on;
    if (on && focus) tab.focus();
  }
  // Charts inside a hidden panel have zero size; resize once visible.
  for (const c of Object.values(state.charts)) c.resize();
}
function initTabs() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  tabs.forEach((t, i) => {
    t.addEventListener("click", () => selectTab(t.id.slice(4)));
    t.addEventListener("keydown", (e) => {
      const k = e.key;
      let j = null;
      if (k === "ArrowRight") j = (i + 1) % tabs.length;
      else if (k === "ArrowLeft") j = (i - 1 + tabs.length) % tabs.length;
      else if (k === "Home") j = 0;
      else if (k === "End") j = tabs.length - 1;
      if (j !== null) { e.preventDefault(); selectTab(tabs[j].id.slice(4), true); }
    });
  });
}

// ---------------------------------------------------------------- live job
function attachJob(jobId) {
  if (state.sourceJob === jobId && state.source) return;
  if (state.source) state.source.close();
  state.sourceJob = jobId;
  clear($("live-feed")).append(el("li", { class: "hint", text: "Waiting for the browser…" }));
  clear($("job-log"));
  $("progress-bar").style.width = "2%";
  $("job-title").lastChild.textContent = "Measuring";
  $("job-panel").hidden = false;
  $("no-data").hidden = true;
  const src = new EventSource(`/api/jobs/${jobId}/events`);
  state.source = src;
  const on = (type, fn) => src.addEventListener(type, (e) => fn(JSON.parse(e.data)));
  on("queued", (e) => setJobStatus(e.position ? `queued #${e.position}` : "queued", "run"));
  on("plan", (e) => renderStages(e.plan));
  on("stage", (e) => { renderStages(e.plan); setJobStatus("running", "run"); if (e.status === "running") setProgress(stageLabel(e.plan, e.key), null); });
  on("extension", (e) => { if (e.name) $("ext-name").textContent = e.name; });
  on("run_started", (e) => {
    for (const id of ["live-total", "live-hosts", "live-ext"]) $(id).textContent = "0";
    const feed = clear($("live-feed"));
    feed.append(el("li", { class: "hint", text: e.run.startsWith("baseline")
      ? "$ baseline run: no extension loaded, nothing to attribute" : `$ tracing ${e.run_id}` }));
    logLine(`${e.run}: started ${e.run_id}`);
  });
  on("progress", onProgress);
  on("live", onLive);
  on("run_finished", (e) => logLine(`${e.run}: ${e.status}${e.health && e.health.reasons && e.health.reasons.length ? ` (${e.health.reasons.join("; ")})` : ""}`));
  on("result", () => scheduleRefresh());
  on("log", (e) => logLine(e.message));
  on("done", () => { setJobStatus("done", "ok"); setProgress("Measurement complete.", 1); finishJob(); });
  on("error", (e) => { setJobStatus("error", "bad"); setProgress(`Failed: ${e.message}`, null); logLine(e.message); finishJob(); });
  src.addEventListener("end", () => finishJob());
}

function finishJob() {
  if (state.source) state.source.close();
  state.source = null;
  state.sourceJob = null;
  $("job-title").lastChild.textContent = "Measurement finished";
  scheduleRefresh();
}

function setJobStatus(text, kind) { const c = $("job-status"); c.textContent = text; c.className = `badge ${kind}`; }
function stageLabel(plan, key) { const s = plan.find((x) => x.key === key); return s ? `${s.label}…` : key; }

function renderStages(plan) {
  const ol = clear($("job-stages"));
  for (const s of plan) {
    ol.append(el("li", { class: s.status }, el("span", { class: "dot", "aria-hidden": "true" }), s.label,
      s.detail ? el("span", { class: "detail", text: s.detail }) : null, el("span", { class: "sr-only", text: ` (${s.status})` })));
  }
  const done = plan.filter((s) => s.status === "done" || s.status === "warning").length;
  if (plan.length) $("progress-bar").style.width = `${Math.max(2, Math.round((100 * done) / plan.length))}%`;
}

function onProgress(e) {
  const run = e.run.replace(/^run_/, "").replace(/_r(\d+)$/, " #$1").replace(/^baseline_/, "baseline ");
  let text;
  if (e.phase === "install_idle") text = `${run} · idling after install (install pings, onboarding tabs)`;
  else if (e.phase === "browse" && e.page) text = `${run} · page ${e.page_idx + 1}/${e.pages_total} · ${e.page.replace(/_/g, " ")}`;
  else if (e.phase === "browse") text = `${run} · starting the page workload`;
  else if (e.phase === "post_idle") text = `${run} · post-browse idle (periodic beacons)`;
  else text = `${run} · ${e.phase}`;
  setProgress(text, null);
}

function setProgress(text) { $("progress-label").textContent = text; }

function onLive(e) {
  $("live-total").textContent = fmt(e.total_requests);
  $("live-hosts").textContent = fmt(e.distinct_hosts);
  $("live-ext").textContent = fmt(e.ext_requests);
  const ul = $("live-feed");
  for (const it of e.items) {
    ul.prepend(el("li", {}, lbl(it.label), el("span", { class: "m", text: it.method || "" }), el("span", { class: "url", title: it.url, text: it.url })));
  }
  while (ul.children.length > 150) ul.removeChild(ul.lastChild);
}

function logLine(msg) {
  const ul = $("job-log");
  ul.append(el("li", { text: `${new Date().toLocaleTimeString()}  ${msg}` }));
  ul.scrollTop = ul.scrollHeight;
}

// ---------------------------------------------------------------- form
function showFormError(msg) { const p = $("form-error"); p.textContent = msg; p.hidden = !msg; }
const selectedProfile = () => (document.querySelector('input[name="profile"]:checked') || {}).value || "quick";

async function submitAnalyze(urlText, { forceNew } = {}) {
  showFormError("");
  const btn = $("analyze-btn");
  btn.disabled = true;
  try {
    const job = await api("/api/analyze", { method: "POST", body: JSON.stringify({
      url: urlText, profile: selectedProfile(), category: $("category").value || null,
      force_new: forceNew ?? $("force-new").checked,
    }) });
    await loadList();
    await select(job.ext_id);
    attachJob(job.id);
  } catch (e) {
    showFormError(e.message);
  } finally {
    btn.disabled = false;
  }
}

async function init() {
  applyChartTheme();
  $("theme-toggle").setAttribute("aria-label", document.documentElement.dataset.theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
  $("theme-toggle").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
  try {
    const cfg = await api("/api/config");
    const group = $("profile-group");
    Object.entries(cfg.profiles).forEach(([k, label], i) => {
      group.append(el("label", {}, el("input", { type: "radio", name: "profile", value: k, checked: i === 0 }), el("span", { text: label })));
    });
    for (const c of cfg.categories) $("category").append(el("option", { value: c, text: c }));
  } catch (e) {
    showFormError(`Server not reachable: ${e.message}`);
  }
  $("analyze-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    const v = $("ext-url").value.trim();
    if (!v) { showFormError("Paste a Chrome Web Store link or extension ID."); $("ext-url").focus(); return; }
    submitAnalyze(v);
  });
  $("reanalyze-btn").addEventListener("click", () => state.selected && submitAnalyze(state.selected, { forceNew: true }));
  $("filter").addEventListener("input", renderList);
  $("domain-filter").addEventListener("input", () => state.detail && renderDomainsTable(state.detail));
  $("req-filter").addEventListener("input", () => state.detail && renderRequests(state.detail));
  $("timeline-run").addEventListener("change", () => state.detail && renderTimeline(state.detail));
  initTabs();
  await loadList();
  setInterval(loadList, 15000);
  $("prior-link").addEventListener("click", (ev) => { ev.preventDefault(); showPrior(); });
  const fromHash = location.hash.slice(1);
  if (/^[a-p]{32}$/.test(fromHash)) select(fromHash, { push: false });
  else if (fromHash === "prior-work") showPrior({ push: false });
}

document.addEventListener("DOMContentLoaded", init);
