"use strict";

// =====================================================================
// helpers
// =====================================================================
const $ = (sel, root = document) => root.querySelector(sel);
const el = (tag, cls, txt) => {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (txt != null) e.textContent = txt;
  return e;
};
const enc = (s) => encodeURIComponent(s);
const cssEscape = (s) => String(s).replace(/"/g, '\\"');
function escapeHtml(s) { return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }

let toastTimer = null;
function toast(msg, kind = "") {
  const t = $("#toast");
  t.textContent = msg;
  t.className = "toast show " + kind;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.className = "toast"), 3500);
}

const SHARED_GROUPS = new Set([
  "Generic Options", "Output Options", "DNS",
  "Kerberos Authentication", "Certificate Authentication", "Modules",
]);
const STICKY_DESTS = ["target", "username", "password", "hash", "domain", "cred_id"];

// =====================================================================
// global state
// =====================================================================
let SPEC = null;
let MODULES = null;
let WORKSPACE = null;
let WORKSPACES = [];
let LAST_DB = "smb";

const tasks = new Map();       // id -> task object
let taskSeq = 0;
let activeTab = null;          // "dashboard" | "targets" | "playbook" | "loot" | "task:<id>"

const jobs = new Map();        // jobId -> {id,label,lines:[{t,c}],status,rc,evt}
let activeJob = null;

function protoList() { return SPEC ? Object.keys(SPEC.protocols) : []; }
function firstProto() { return protoList()[0] || "smb"; }

// =====================================================================
// loaders
// =====================================================================
async function loadSpec(refresh = false) {
  try {
    const j = await (await fetch("/api/spec" + (refresh ? "?refresh=1" : ""))).json();
    if (!j.ok) throw new Error(j.error || "failed to load spec");
    SPEC = j.spec;
    $("#version").textContent = "nxc " + (SPEC.version || "?");
    $("#led-nxc").classList.add("on");
    await loadModules(refresh);
    if (refresh) {
      tasks.forEach((t) => renderTaskForm(t));
      toast("Options reloaded from installed nxc", "ok");
    }
    return true;
  } catch (e) {
    $("#led-nxc").classList.add("err");
    toast(e.message, "err");
    return false;
  }
}

async function loadModules(refresh = false) {
  try {
    const j = await (await fetch("/api/modules" + (refresh ? "?refresh=1" : ""))).json();
    MODULES = j.ok ? { modules: j.modules, by_protocol: j.by_protocol } : null;
  } catch (e) { MODULES = null; }
}

async function loadWorkspaces() {
  try {
    const j = await (await fetch("/api/db/workspaces")).json();
    if (j.ok && j.workspaces.length) {
      WORKSPACES = j.workspaces;
      WORKSPACE = (WORKSPACE && j.workspaces.includes(WORKSPACE)) ? WORKSPACE : (j.default || j.workspaces[0]);
      LAST_DB = j.last_used_db || "smb";
    }
  } catch (e) { /* db may be absent */ }
  renderWsOptions();
  $("#sb-ws").textContent = WORKSPACE || "—";
}

// =====================================================================
// top-level tab shell
// =====================================================================
function selectTab(tab) {
  activeTab = tab;
  document.querySelectorAll(".vtab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  // static panels
  document.querySelectorAll("#stage > .panel").forEach((p) => { p.hidden = (p.dataset.panel !== tab); });
  // task panels — the #task-panels layer is absolute/full-size, so it must be
  // hidden on non-task tabs or it overlays (and eats clicks on) the static panels.
  const onTask = tab.startsWith("task:");
  $("#task-panels").hidden = !onTask;
  tasks.forEach((t) => { t.panel.hidden = (tab !== "task:" + t.id); });
  if (tab === "dashboard") renderDashboard();
  else if (tab === "targets") renderTargets();
  else if (tab === "sessions") renderSessions();
  else if (tab === "playbook") renderPlaybook();
  else if (tab === "loot") renderLoot();
}

function addTaskTab(task) {
  const b = el("button", "vtab task-tab");
  b.dataset.tab = "task:" + task.id;
  b.appendChild(el("span", null, task.title));
  const x = el("span", "tab-close", "✕");
  x.onclick = (e) => { e.stopPropagation(); closeTask(task.id); };
  b.appendChild(x);
  b.onclick = () => selectTab("task:" + task.id);
  $("#task-tabs").appendChild(b);
  task.tabBtn = b;
}

function closeTask(id) {
  const t = tasks.get(id);
  if (!t) return;
  t.panel.remove();
  t.tabBtn.remove();
  tasks.delete(id);
  if (activeTab === "task:" + id) {
    const next = [...tasks.keys()].pop();
    selectTab(next ? "task:" + next : "dashboard");
  }
}

// =====================================================================
// TASK composer  (one independent nxc command builder per tab)
// =====================================================================
function newTask(opts = {}) {
  const id = "t" + (++taskSeq);
  const task = {
    id,
    proto: (opts.proto && SPEC.protocols[opts.proto]) ? opts.proto : firstProto(),
    authMode: opts.authMode || "normal",
    title: opts.title || ("Task " + taskSeq),
  };

  const panel = el("div", "panel task-panel");
  panel.dataset.panel = "task:" + id;

  // toolbar: protocol selector + filter + run controls
  const toolbar = el("div", "task-toolbar");
  const protoWrap = el("div", "proto-pills");
  protoList().forEach((p) => {
    const pb = el("button", "proto-pill", p);
    pb.dataset.proto = p;
    pb.onclick = () => selectProtocol(task, p);
    protoWrap.appendChild(pb);
  });
  toolbar.appendChild(protoWrap);
  const filter = el("input", "task-filter"); filter.type = "search"; filter.placeholder = "Filter options…";
  filter.oninput = () => applyFilter(task);
  toolbar.appendChild(filter);
  task.filterEl = filter;
  panel.appendChild(toolbar);

  // form body (scrolls)
  const formRoot = el("div", "task-form");
  panel.appendChild(formRoot);
  task.formRoot = formRoot;

  // run bar (sticky bottom of panel)
  const runbar = el("div", "runbar");
  const cmd = el("pre", "cmd", "nxc …"); task.cmdEl = cmd;
  const btns = el("div", "runbar-btns");
  const prev = el("button", "btn", "Preview"); prev.onclick = () => doPreview(task);
  const run = el("button", "btn primary", "▶ Run"); run.onclick = () => doRun(task); task.runBtn = run;
  const clear = el("button", "btn ghost", "Clear"); clear.onclick = () => { task.authMode = "normal"; renderTaskForm(task); doPreview(task); };
  btns.appendChild(prev); btns.appendChild(run); btns.appendChild(clear);
  const status = el("span", "run-status"); task.statusEl = status;
  btns.appendChild(status);
  runbar.appendChild(btns);
  runbar.appendChild(cmd);
  panel.appendChild(runbar);

  task.panel = panel;
  $("#task-panels").appendChild(panel);
  tasks.set(id, task);
  addTaskTab(task);
  renderTaskForm(task);
  return task;
}

function activeTask() {
  if (activeTab && activeTab.startsWith("task:")) return tasks.get(activeTab.slice(5));
  return null;
}

function selectProtocol(task, proto) {
  const sticky = captureSticky(task);
  task.proto = proto;
  renderTaskForm(task);
  restoreSticky(task, sticky);
  doPreview(task);
}

function renderTaskForm(task) {
  const root = task.formRoot;
  root.innerHTML = "";
  task.panel.querySelectorAll(".proto-pill").forEach((p) => p.classList.toggle("active", p.dataset.proto === task.proto));
  if (!SPEC) { root.appendChild(el("p", "placeholder", "Loading options…")); return; }

  root.appendChild(renderAuthBar(task));
  SPEC.protocols[task.proto].forEach((g) => {
    if (!g.options.length || g.title === "Modules") return;
    const isShared = SHARED_GROUPS.has(g.title);
    const det = el("details", "group" + (isShared ? "" : " primary"));
    if (!isShared) det.open = true;
    const sum = el("summary");
    sum.appendChild(el("span", null, g.title));
    sum.appendChild(el("span", "count", "(" + g.options.length + ")"));
    det.appendChild(sum);
    const grid = el("div", "grid");
    g.options.forEach((o) => grid.appendChild(renderOption(o)));
    det.appendChild(grid);
    root.appendChild(det);
  });
  root.appendChild(renderModulesPanel(task));
  syncAuthMode(task);
  applyFilter(task);
}

// ----- auth mode (per task) -----
function renderAuthBar(task) {
  const bar = el("div", "authbar");
  bar.appendChild(el("span", "authbar-label", "Auth mode"));
  [["normal", "Normal", "use the fields below"],
   ["null", "Null session", "-u '' -p ''"],
   ["guest", "Guest", "-u guest -p ''"]].forEach(([v, label, hint]) => {
    const l = el("label", "authbar-opt");
    const r = el("input"); r.type = "radio"; r.name = "authmode-" + task.id; r.value = v; r.checked = (v === task.authMode);
    r.onchange = () => { task.authMode = v; syncAuthMode(task); doPreview(task); };
    l.appendChild(r);
    l.appendChild(el("span", "authbar-name", label));
    l.appendChild(el("code", "authbar-hint", hint));
    bar.appendChild(l);
  });
  return bar;
}

function syncAuthMode(task) {
  const dis = task.authMode !== "normal";
  ["username", "password"].forEach((d) => {
    const ta = task.panel.querySelector('.opt[data-dest="' + d + '"] textarea');
    if (ta) { ta.disabled = dis; const opt = ta.closest(".opt"); if (opt) opt.classList.toggle("disabled", dis); }
  });
}

function setAuthMode(task, mode) {
  task.authMode = mode || "normal";
  task.panel.querySelectorAll('input[name="authmode-' + task.id + '"]').forEach((r) => { r.checked = (r.value === task.authMode); });
  syncAuthMode(task);
}

// ----- modules panel (per task) -----
function renderModulesPanel(task) {
  const det = el("details", "group modules-group primary");
  const names = (MODULES && MODULES.by_protocol[task.proto]) || [];
  const sum = el("summary");
  sum.appendChild(el("span", null, "Modules  (-M)"));
  sum.appendChild(el("span", "count", "(" + names.length + ")"));
  det.appendChild(sum);
  const body = el("div", "mod-body");
  if (!MODULES) { body.appendChild(el("p", "help", "Module list unavailable.")); det.appendChild(body); return det; }
  if (!names.length) { body.appendChild(el("p", "help", "No modules for the " + task.proto + " protocol.")); det.appendChild(body); return det; }

  const optWrap = el("div", "mod-options");
  const ol = el("label", "lbl"); ol.appendChild(el("span", "flagstr", "-o  module options"));
  optWrap.appendChild(ol);
  const ota = el("textarea", "mod-options-ta"); ota.rows = 2;
  ota.placeholder = "KEY=value  (one per line; applied to the selected module(s))";
  ota.oninput = () => doPreview(task);
  optWrap.appendChild(ota);
  optWrap.appendChild(el("div", "multi-hint", "e.g. ACTION=enable   LISTENER=10.0.0.1"));
  body.appendChild(optWrap);

  const list = el("div", "mod-list");
  names.forEach((name) => list.appendChild(renderModuleRow(task, name)));
  body.appendChild(list);
  det.appendChild(body);
  return det;
}

function renderModuleRow(task, name) {
  const m = MODULES.modules[name];
  const row = el("details", "mod-row");
  row.dataset.search = (name + " " + (m.description || "") + " " + (m.category || "")).toLowerCase();
  const sum = el("summary", "mod-sum");
  const cb = el("input"); cb.type = "checkbox"; cb.className = "mod-check"; cb.value = name;
  cb.onclick = (e) => e.stopPropagation();
  cb.onchange = () => doPreview(task);
  sum.appendChild(cb);
  sum.appendChild(el("span", "mod-name", name));
  if (m.category) sum.appendChild(el("span", "badge cat", m.category));
  if (m.requires_admin) sum.appendChild(el("span", "badge admin", "admin"));
  sum.appendChild(el("span", "mod-desc", m.description || ""));
  row.appendChild(sum);
  const detail = el("div", "mod-detail");
  if (m.options_doc && m.options_doc.toUpperCase() !== "NO OPTIONS") detail.appendChild(el("pre", "mod-optdoc", m.options_doc));
  else detail.appendChild(el("p", "help", "This module takes no options."));
  const protos = (m.supported_protocols && m.supported_protocols.length) ? m.supported_protocols.join(", ") : "all";
  detail.appendChild(el("div", "help", "protocols: " + protos));
  row.appendChild(detail);
  return row;
}

// ----- option widgets (pure; handlers call doPreview on the owning task later) -----
function optLabel(o) {
  if (!o.option_strings.length) return o.metavar || o.dest;
  const longs = o.option_strings.filter((s) => s.startsWith("--"));
  const shorts = o.option_strings.filter((s) => !s.startsWith("--"));
  return (longs[0] || shorts[0]) + (shorts.length && longs.length ? "  (" + shorts.join(", ") + ")" : "");
}
function widgetOf(o) {
  if (o.kind === "flag") return "flag";
  if (o.nargs === "?") return "optval";
  if (o.nargs === "*") return "multiopt";
  if (o.nargs === "+") return "multi";
  if (typeof o.nargs === "number") return "nargsN";
  if (o.kind === "choice") return "choice";
  return "value";
}
// A single debounced preview driven by the active task (only the visible task is edited).
let previewTimer = null;
function schedulePreview() { clearTimeout(previewTimer); previewTimer = setTimeout(() => { const t = activeTask(); if (t) doPreview(t); }, 250); }

function renderOption(o) {
  const widget = widgetOf(o);
  const wrap = el("div", "opt " + (widget === "flag" ? "flag " : "") + (o.mutex ? "mutex" : ""));
  wrap.dataset.dest = o.dest;
  wrap.dataset.widget = widget;
  wrap.dataset.search = (o.option_strings.join(" ") + " " + o.dest + " " + (o.help || "")).toLowerCase();
  const labelText = optLabel(o);
  const help = o.help || "";

  if (widget === "flag") {
    const cb = el("input"); cb.type = "checkbox"; cb.dataset.role = "flag";
    const txt = el("div", "txt");
    const lbl = el("label", "lbl"); lbl.appendChild(el("span", "flagstr", labelText));
    txt.appendChild(lbl);
    if (help) txt.appendChild(el("div", "help", help));
    wrap.appendChild(cb); wrap.appendChild(txt);
    lbl.style.cursor = "pointer";
    lbl.onclick = () => { cb.checked = !cb.checked; schedulePreview(); };
    cb.onchange = schedulePreview;
    return wrap;
  }

  const lbl = el("label", "lbl"); lbl.appendChild(el("span", "flagstr", labelText));
  wrap.appendChild(lbl);

  if (widget === "optval") {
    const row = el("div", "optval-toggle");
    const cb = el("input"); cb.type = "checkbox"; cb.dataset.role = "enabled"; row.appendChild(cb);
    let vf;
    if (o.choices) {
      vf = el("select"); vf.dataset.role = "value";
      vf.appendChild(el("option", null, ""));
      o.choices.forEach((c) => { const op = el("option", null, c); op.value = c; vf.appendChild(op); });
    } else { vf = el("input"); vf.type = "text"; vf.dataset.role = "value"; vf.placeholder = o.metavar || "optional value"; }
    row.appendChild(vf); wrap.appendChild(row);
    cb.onchange = schedulePreview; vf.onchange = schedulePreview; vf.oninput = schedulePreview;
  } else if (widget === "multi") {
    const ta = el("textarea"); ta.dataset.role = "multi"; ta.rows = o.dest === "target" ? 3 : 2;
    ta.placeholder = o.metavar || o.dest;
    wrap.appendChild(ta); wrap.appendChild(el("div", "multi-hint", "one value per line"));
    ta.oninput = schedulePreview;
  } else if (widget === "multiopt") {
    const row = el("div", "optval-toggle");
    const cb = el("input"); cb.type = "checkbox"; cb.dataset.role = "enabled"; row.appendChild(cb);
    row.appendChild(el("span", "multi-hint", "enable (bare flag = all)"));
    wrap.appendChild(row);
    const ta = el("textarea"); ta.dataset.role = "multi"; ta.rows = 2;
    ta.placeholder = o.choices ? ("optional: " + o.choices.join(" / ")) : "optional values, one per line";
    wrap.appendChild(ta);
    cb.onchange = schedulePreview; ta.oninput = schedulePreview;
  } else if (widget === "nargsN") {
    const row = el("div", "nargs-n");
    for (let i = 0; i < o.nargs; i++) {
      const inp = el("input"); inp.type = "text"; inp.dataset.role = "n"; inp.dataset.idx = i;
      inp.placeholder = Array.isArray(o.metavar) ? (o.metavar[i] || "") : (o.metavar || "");
      inp.oninput = schedulePreview; row.appendChild(inp);
    }
    wrap.appendChild(row);
  } else if (widget === "choice") {
    const sel = el("select"); sel.dataset.role = "value";
    const empty = el("option", null, o.default != null ? "— default: " + o.default + " —" : "—"); empty.value = ""; sel.appendChild(empty);
    o.choices.forEach((c) => { const op = el("option", null, c); op.value = c; sel.appendChild(op); });
    wrap.appendChild(sel); sel.onchange = schedulePreview;
  } else {
    const inp = el("input"); inp.type = (o.type === "int") ? "number" : "text"; inp.dataset.role = "value";
    inp.placeholder = o.metavar || "";
    if (o.default != null && o.default !== "" && o.dest !== "target") inp.placeholder = (o.metavar ? o.metavar + "  " : "") + "default: " + o.default;
    wrap.appendChild(inp); inp.oninput = schedulePreview;
  }
  if (help) wrap.appendChild(el("div", "help", help));
  return wrap;
}

// ----- collect / apply values (scoped to a task) -----
function collectValues(task) {
  const values = {};
  task.formRoot.querySelectorAll(".opt").forEach((wrap) => {
    const dest = wrap.dataset.dest;
    switch (wrap.dataset.widget) {
      case "flag": values[dest] = $("input[data-role=flag]", wrap).checked; break;
      case "optval": values[dest] = { enabled: $("input[data-role=enabled]", wrap).checked, value: $("[data-role=value]", wrap).value }; break;
      case "multi": values[dest] = $("textarea[data-role=multi]", wrap).value.split("\n").map((s) => s.trim()).filter((s) => s.length); break;
      case "multiopt": values[dest] = { enabled: $("input[data-role=enabled]", wrap).checked, values: $("textarea[data-role=multi]", wrap).value.split("\n").map((s) => s.trim()).filter((s) => s.length) }; break;
      case "nargsN": { const arr = Array.from(wrap.querySelectorAll("input[data-role=n]")).map((i) => i.value.trim()); values[dest] = arr.some((x) => x.length) ? arr : []; break; }
      default: { const f = $("[data-role=value]", wrap); values[dest] = f ? f.value : ""; }
    }
  });
  const mods = Array.from(task.panel.querySelectorAll(".mod-check:checked")).map((c) => c.value);
  if (mods.length) values["module"] = mods;
  const optsEl = task.panel.querySelector(".mod-options-ta");
  if (optsEl) { const lines = optsEl.value.split("\n").map((s) => s.trim()).filter((s) => s.length); if (lines.length) values["module_options"] = lines; }
  if (task.authMode === "null") { values["username"] = [""]; values["password"] = [""]; }
  else if (task.authMode === "guest") { values["username"] = ["guest"]; values["password"] = [""]; }
  return values;
}

function setOptionValue(task, dest, value) {
  const wrap = task.formRoot.querySelector('.opt[data-dest="' + cssEscape(dest) + '"]');
  if (!wrap) return false;
  switch (wrap.dataset.widget) {
    case "flag": $("input[data-role=flag]", wrap).checked = !!value; break;
    case "optval": { const v = (typeof value === "object" && value) ? value : { enabled: !!value, value: "" }; $("input[data-role=enabled]", wrap).checked = !!v.enabled; const f = $("[data-role=value]", wrap); if (f) f.value = v.value != null ? v.value : ""; break; }
    case "multi": $("textarea[data-role=multi]", wrap).value = (Array.isArray(value) ? value : [value]).join("\n"); break;
    case "multiopt": { const v = (typeof value === "object" && value) ? value : { enabled: !!value, values: [] }; $("input[data-role=enabled]", wrap).checked = !!v.enabled; $("textarea[data-role=multi]", wrap).value = (v.values || []).join("\n"); break; }
    case "nargsN": { const arr = Array.isArray(value) ? value : []; wrap.querySelectorAll("input[data-role=n]").forEach((i, idx) => { i.value = arr[idx] || ""; }); break; }
    default: { const f = $("[data-role=value]", wrap); if (f) f.value = value != null ? value : ""; }
  }
  return true;
}

function setModules(task, names, optionLines) {
  (names || []).forEach((n) => { const cb = task.panel.querySelector('.mod-check[value="' + cssEscape(n) + '"]'); if (cb) cb.checked = true; });
  if (optionLines && optionLines.length) { const o = task.panel.querySelector(".mod-options-ta"); if (o) o.value = optionLines.join("\n"); }
}

function captureSticky(task) {
  const all = collectValues(task);
  const keep = {};
  STICKY_DESTS.forEach((d) => {
    const v = all[d];
    const ok = Array.isArray(v) ? v.length > 0 : (v != null && v !== "" && typeof v !== "object");
    if (ok) keep[d] = v;
  });
  return keep;
}
function restoreSticky(task, sticky) { Object.entries(sticky).forEach(([d, v]) => setOptionValue(task, d, v)); }

function applyFilter(task) {
  const q = (task.filterEl.value || "").trim().toLowerCase();
  task.formRoot.querySelectorAll(".group").forEach((g) => {
    let any = false;
    g.querySelectorAll(".opt, .mod-row").forEach((o) => { const hit = !q || o.dataset.search.includes(q); o.classList.toggle("hidden", !hit); if (hit) any = true; });
    g.style.display = any ? "" : "none";
    if (q && any) g.open = true;
  });
}

// ----- preview / run (per task) -----
function payload(task) { return { protocol: task.proto, values: collectValues(task) }; }

async function doPreview(task) {
  try {
    const j = await (await fetch("/api/preview", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload(task)) })).json();
    task.cmdEl.textContent = j.ok ? j.display : "⚠ " + (j.error || "invalid");
    task.cmdEl.style.color = j.ok ? "" : "var(--warn)";
  } catch (e) { /* transient */ }
}

async function doRun(task) {
  const j = await (await fetch("/api/run", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload(task)) })).json();
  if (!j.ok) { toast(j.error || "run failed", "err"); return; }
  task.cmdEl.textContent = j.display;
  task.statusEl.textContent = "running…"; task.statusEl.className = "run-status running";
  const vals = collectValues(task);
  const tgt = (vals.target && vals.target[0]) || "";
  const label = task.proto + (tgt ? " " + tgt : "") + " #" + j.job_id.slice(0, 4);
  startJob(j.job_id, label, j.display, task);
  // expand dock if collapsed
  $("#dock").classList.remove("collapsed");
  $("#btn-dock-toggle").textContent = "▾";
}

// =====================================================================
// console dock + jobs
// =====================================================================
function startJob(jobId, label, display, task) {
  const job = { id: jobId, label, lines: [{ t: "$ " + display, c: "ansi-dim" }], status: "running", rc: null, evt: null, task };
  jobs.set(jobId, job);
  renderJobTabs();
  selectJob(jobId);
  updateStatusbar();

  const evt = new EventSource("/api/stream/" + jobId);
  job.evt = evt;
  evt.addEventListener("line", (e) => jobLine(job, JSON.parse(e.data).text));
  evt.addEventListener("done", (e) => {
    const rc = JSON.parse(e.data).returncode;
    job.rc = rc; job.status = rc === 0 ? "ok" : "err";
    jobLine(job, "[nxcui] process exited with code " + rc, "ansi-dim");
    if (task) { task.statusEl.textContent = rc === 0 ? "done ✓" : "exit " + rc; task.statusEl.className = "run-status " + (rc === 0 ? "ok" : "err"); }
    evt.close(); job.evt = null;
    renderJobTabs(); updateStatusbar();
  });
  evt.onerror = () => {
    if (job.status === "running") { job.status = "err"; jobLine(job, "[nxcui] stream closed", "ansi-dim"); }
    if (job.evt) { job.evt.close(); job.evt = null; }
    renderJobTabs(); updateStatusbar();
  };
}

function jobLine(job, text, cls) {
  job.lines.push({ t: text, c: cls || null });
  if (activeJob === job.id) {
    const out = $("#console-out");
    const atBottom = out.scrollHeight - out.scrollTop - out.clientHeight < 60;
    appendLineEl(out, text, cls);
    if (atBottom) out.scrollTop = out.scrollHeight;
  }
}
function appendLineEl(out, text, cls) {
  if (cls) out.appendChild(el("span", cls, text + "\n"));
  else out.appendChild(document.createTextNode(text + "\n"));
}

function renderJobTabs() {
  const strip = $("#job-tabs");
  strip.innerHTML = "";
  jobs.forEach((job) => {
    const b = el("button", "job-tab" + (job.id === activeJob ? " active" : ""));
    const dot = el("span", "job-dot " + job.status); b.appendChild(dot);
    b.appendChild(el("span", "job-label", job.label));
    if (job.status === "running") {
      const s = el("span", "job-stop", "■"); s.title = "stop";
      s.onclick = (e) => { e.stopPropagation(); stopJob(job.id); };
      b.appendChild(s);
    } else {
      const x = el("span", "job-stop", "✕"); x.title = "close";
      x.onclick = (e) => { e.stopPropagation(); closeJob(job.id); };
      b.appendChild(x);
    }
    b.onclick = () => selectJob(job.id);
    strip.appendChild(b);
  });
}

function selectJob(jobId) {
  activeJob = jobId;
  const job = jobs.get(jobId);
  const out = $("#console-out");
  out.innerHTML = "";
  if (job) job.lines.forEach((l) => appendLineEl(out, l.t, l.c));
  out.scrollTop = out.scrollHeight;
  renderJobTabs();
}

async function stopJob(jobId) {
  await fetch("/api/stop/" + jobId, { method: "POST" });
  toast("stop signal sent");
}
function closeJob(jobId) {
  const job = jobs.get(jobId);
  if (job && job.evt) job.evt.close();
  jobs.delete(jobId);
  if (activeJob === jobId) { const next = [...jobs.keys()].pop(); if (next) selectJob(next); else { activeJob = null; $("#console-out").innerHTML = '<span class="ansi-dim">No active job.</span>'; } }
  renderJobTabs(); updateStatusbar();
}
function clearFinishedJobs() {
  [...jobs.values()].filter((j) => j.status !== "running").forEach((j) => jobs.delete(j.id));
  if (!jobs.has(activeJob)) { const next = [...jobs.keys()].pop(); if (next) selectJob(next); else { activeJob = null; $("#console-out").innerHTML = '<span class="ansi-dim">No active job.</span>'; } }
  renderJobTabs(); updateStatusbar();
}

// =====================================================================
// DASHBOARD
// =====================================================================
async function renderDashboard() {
  const root = $('#stage > .panel[data-panel="dashboard"]');
  root.innerHTML = "";
  root.appendChild(el("h2", "panel-h", "Dashboard"));
  if (!WORKSPACE) { root.appendChild(el("p", "placeholder", "No nxc workspace found. Run some nxc commands first (results populate ~/.nxc).")); return; }

  const cardRow = el("div", "kpi-row"); root.appendChild(cardRow);
  cardRow.appendChild(el("p", "help", "Loading…"));
  try {
    const j = await (await fetch("/api/db/overview?workspace=" + enc(WORKSPACE))).json();
    cardRow.innerHTML = "";
    const t = j.ok ? j.overview.totals : { hosts: 0, credentials: 0, shares: 0, sessions: 0, pwned: 0 };
    [["Hosts", t.hosts, ""], ["Credentials", t.credentials, ""], ["Shares", t.shares, ""],
     ["Sessions", t.sessions, ""], ["Pwn3d!", t.pwned, "hot"]].forEach(([k, v, cls]) => {
      const c = el("div", "kpi " + cls);
      c.appendChild(el("div", "kpi-n", String(v)));
      c.appendChild(el("div", "kpi-k", k));
      cardRow.appendChild(c);
    });
    // pwned feed
    if (j.ok && j.overview.pwned.length) {
      const sec = el("div", "dash-sec");
      sec.appendChild(el("h3", null, "Admin access (Pwn3d!)"));
      const tbl = el("table", "grid-table");
      const hr = el("tr"); ["proto", "host", "hostname", "domain", "as user"].forEach((h) => hr.appendChild(el("th", null, h))); tbl.appendChild(hr);
      j.overview.pwned.slice(0, 50).forEach((p) => {
        const tr = el("tr");
        [p.protocol, p.host, p.hostname, p.domain, p.username].forEach((v) => tr.appendChild(el("td", "mono", v == null ? "" : String(v))));
        tbl.appendChild(tr);
      });
      sec.appendChild(tbl); root.appendChild(sec);
    }
  } catch (e) { cardRow.innerHTML = '<p class="placeholder">Could not load engagement data.</p>'; }

  // quick launch
  const ql = el("div", "dash-sec");
  ql.appendChild(el("h3", null, "Quick launch"));
  const grid = el("div", "ql-grid");
  ["Host & SMB sweep", "Null session enum", "Password spray (lockout-aware)", "BloodHound collection", "Find local admin (Pwn3d!)", "Dump NTDS (DC)"].forEach((title) => {
    const step = findStep(title);
    if (!step) return;
    const c = el("button", "ql-tile");
    c.appendChild(el("span", "ql-title", step.title));
    c.appendChild(el("span", "badge proto", step.protocol));
    c.onclick = () => { applyStep(step, true); };
    grid.appendChild(c);
  });
  ql.appendChild(grid);
  root.appendChild(ql);
}

// =====================================================================
// TARGETS grid (hosts, with context actions)
// =====================================================================
const TARGETS = { proto: null };
const HOST_ACTIONS = [
  { label: "Enumerate shares", proto: "smb", values: { shares: { enabled: true, value: "" } } },
  { label: "Users (RID brute)", proto: "smb", authMode: "null", values: { rid_brute: { enabled: true, value: "" } } },
  { label: "Sessions & logged-on", proto: "smb", values: { smb_sessions: true, loggedon_users: { enabled: true, value: "" } } },
  { label: "Dump SAM", proto: "smb", values: { sam: { enabled: true, value: "" } } },
  { label: "Run command", proto: "smb", values: { execute: "whoami /all" } },
  { label: "New task here", proto: "smb", values: {} },
];

async function renderTargets() {
  const root = $('#stage > .panel[data-panel="targets"]');
  root.innerHTML = "";
  const head = el("div", "panel-head");
  head.appendChild(el("h2", "panel-h", "Targets"));
  if (!TARGETS.proto) TARGETS.proto = (SPEC && SPEC.protocols[LAST_DB]) ? LAST_DB : firstProto();
  const sel = el("select", "mini-select");
  protoList().forEach((p) => { const o = el("option", null, p); o.value = p; if (p === TARGETS.proto) o.selected = true; sel.appendChild(o); });
  sel.onchange = () => { TARGETS.proto = sel.value; renderTargets(); };
  head.appendChild(sel);
  const rfr = el("button", "btn ghost tiny", "↻"); rfr.onclick = renderTargets; head.appendChild(rfr);
  root.appendChild(head);

  if (!WORKSPACE) { root.appendChild(el("p", "placeholder", "No workspace / hosts yet.")); return; }
  const body = el("div"); body.appendChild(el("p", "help", "Loading hosts…")); root.appendChild(body);
  try {
    const j = await (await fetch(`/api/db/table?workspace=${enc(WORKSPACE)}&protocol=${enc(TARGETS.proto)}&table=hosts&limit=1000`)).json();
    body.innerHTML = "";
    if (!j.ok || !j.rows.length) { body.appendChild(el("p", "placeholder", "No hosts recorded for " + TARGETS.proto + ".")); return; }
    body.appendChild(el("p", "help", j.total + " host(s)"));
    const scroll = el("div", "grid-scroll");
    const tbl = el("table", "grid-table targets");
    const ipCol = j.columns.includes("ip") ? "ip" : (j.columns.includes("host") ? "host" : j.columns[1]);
    const hr = el("tr");
    ["", ipCol, "hostname", "domain", "os", "flags"].forEach((h) => hr.appendChild(el("th", null, h)));
    tbl.appendChild(hr);
    j.rows.forEach((r) => {
      const tr = el("tr");
      // action cell
      const act = el("td", "act-cell");
      const ab = el("button", "act-btn", "▸");
      const host = r[ipCol];
      ab.onclick = (e) => { e.stopPropagation(); openActionMenu(ab, host); };
      act.appendChild(ab); tr.appendChild(act);
      tr.appendChild(el("td", "mono ip", host == null ? "" : String(host)));
      tr.appendChild(el("td", "mono", r.hostname || ""));
      tr.appendChild(el("td", null, r.domain || ""));
      tr.appendChild(el("td", "os", r.os || ""));
      // flag chips
      const fl = el("td", "chips");
      if (truthy(r.signing)) fl.appendChild(el("span", "chip ok", "signing"));
      else if ("signing" in r) fl.appendChild(el("span", "chip warn", "no-signing"));
      if (truthy(r.smbv1)) fl.appendChild(el("span", "chip warn", "SMBv1"));
      if (truthy(r.dc)) fl.appendChild(el("span", "chip dc", "DC"));
      ["zerologon", "petitpotam", "spooler"].forEach((k) => { if (truthy(r[k])) fl.appendChild(el("span", "chip hot", k)); });
      tr.appendChild(fl);
      tbl.appendChild(tr);
    });
    scroll.appendChild(tbl); body.appendChild(scroll);
  } catch (e) { body.innerHTML = '<p class="placeholder">Error loading hosts.</p>'; }
}
function truthy(v) { return v === 1 || v === true || v === "1" || (typeof v === "string" && v.toLowerCase() === "true"); }

let openMenuEl = null;
function openActionMenu(anchor, host) {
  closeActionMenu();
  const menu = el("div", "ctx-menu");
  menu.appendChild(el("div", "ctx-host", host));
  HOST_ACTIONS.forEach((a) => {
    const item = el("button", "ctx-item", a.label);
    item.onclick = () => { closeActionMenu(); launchHostAction(host, a); };
    menu.appendChild(item);
  });
  // session shortcut
  const sep = el("div", "ctx-sep");
  menu.appendChild(sep);
  const sessItem = el("button", "ctx-item ctx-sess", "⚡ New Session");
  sessItem.onclick = () => { closeActionMenu(); openSessionFromTarget(host); };
  menu.appendChild(sessItem);
  document.body.appendChild(menu);
  const r = anchor.getBoundingClientRect();
  menu.style.left = Math.min(r.left, window.innerWidth - 230) + "px";
  menu.style.top = (r.bottom + 4) + "px";
  openMenuEl = menu;
  setTimeout(() => document.addEventListener("click", closeActionMenu, { once: true }), 0);
}
function closeActionMenu() { if (openMenuEl) { openMenuEl.remove(); openMenuEl = null; } }

function launchHostAction(host, action) {
  const task = newTask({ proto: action.proto, title: action.label + " · " + host });
  setOptionValue(task, "target", [host]);
  if (action.authMode) setAuthMode(task, action.authMode);
  Object.entries(action.values || {}).forEach(([d, v]) => setOptionValue(task, d, v));
  selectTab("task:" + task.id);
  doPreview(task);
  toast('New task: ' + action.label + ' → ' + host, "ok");
}

// =====================================================================
// PLAYBOOK  (loads a step into the active task, or a new one)
// =====================================================================
const PLAYBOOK = [
  {
    phase: "1 · Discovery", blurb: "Map the network. No credentials required — target a CIDR/range.",
    steps: [
      { title: "Host & SMB sweep", protocol: "smb", values: {},
        desc: "Identify live hosts, OS, hostname, domain and SMB signing. Set the target to a range/CIDR." },
      { title: "Flag SMB relay targets", protocol: "smb", values: { gen_relay_list: "relay_targets.txt" },
        desc: "Write out hosts with SMB signing NOT required — candidates for NTLM relay." },
      { title: "Export hosts file", protocol: "smb", values: { generate_hosts_file: "hosts.txt" },
        desc: "Generate an /etc/hosts-style file (IP → hostname) for the rest of the engagement." },
    ],
  },
  {
    phase: "2 · Unauthenticated enum", blurb: "Pull what you can with no / anonymous credentials.",
    steps: [
      { title: "Null session enum", protocol: "smb", authMode: "null",
        values: { shares: { enabled: true, value: "" }, pass_pol: true, rid_brute: { enabled: true, value: "" } },
        desc: "Anonymous bind (-u '' -p ''): shares, password policy, and RID-brute to enumerate domain users." },
      { title: "Guest session enum", protocol: "smb", authMode: "guest",
        values: { shares: { enabled: true, value: "" } },
        desc: "Try the guest account (-u guest -p '') for share access when null sessions are blocked." },
      { title: "Anonymous LDAP", protocol: "ldap", authMode: "null",
        values: { users: { enabled: true, values: [] } },
        desc: "Attempt an anonymous LDAP bind (-u '' -p '') and dump the user list." },
    ],
  },
  {
    phase: "3 · Vulnerability & coercion", blurb: "Module-backed checks. MS17-010 / SMBGhost / Zerologon need no credentials; the rest need a session.",
    safety: "These modules only CHECK by default. Do not run an exploit path (e.g. Zerologon reset, coercion to a live listener) outside agreed scope — Zerologon exploitation can break the domain.",
    steps: [
      { title: "EternalBlue (MS17-010)", protocol: "smb", values: {}, modules: ["ms17-010"],
        desc: "Check for the MS17-010 SMBv1 RCE. No credentials required." },
      { title: "SMBGhost (CVE-2020-0796)", protocol: "smb", values: {}, modules: ["smbghost"],
        desc: "Check for the SMBv3 compression RCE on Windows 10/Server 1903–1909. No credentials required." },
      { title: "Zerologon", protocol: "smb", values: {}, modules: ["zerologon"],
        desc: "Check a DC for CVE-2020-1472 (Netlogon). Check-only; point at a Domain Controller.",
        safety: "Exploitation resets the DC machine-account password and can break the domain — check only unless scoped." },
      { title: "OS-based CVE heuristics", protocol: "smb", values: {}, modules: ["enum_cve"],
        desc: "Flag likely-missing patches from the reported OS build/UBR (needs a session; heuristic, verify before claiming)." },
      { title: "Coercion surface (coerce_plus)", protocol: "smb", values: {}, modules: ["coerce_plus"],
        moduleOptions: ["LISTENER=<your-ip>"],
        desc: "Test PetitPotam / DFSCoerce / ShadowCoerce / PrinterBug / etc. in one module. Set LISTENER to your relay/capture host.",
        safety: "Only coerce auth to a listener you control and that is in scope." },
    ],
  },
  {
    phase: "4 · Credential attack", blurb: "Spray carefully — lockouts end engagements.",
    safety: "Check the password policy FIRST, then set fail-limits and jitter. One spray round per policy window.",
    steps: [
      { title: "Check password policy", protocol: "smb", authMode: "null",
        values: { pass_pol: true },
        desc: "Read the lockout threshold/window before you spray. Switch Auth mode to Normal + a credential if null is blocked." },
      { title: "Password spray (lockout-aware)", protocol: "smb",
        values: { username: ["users.txt"], password: ["Season2025!"], continue_on_success: true, ufail_limit: "3", jitter: "3" },
        desc: "One password across many users. Edit users.txt / the password; --continue-on-success keeps going past a hit.",
        safety: "ufail-limit=3 and jitter=3 are conservative defaults — tune to the real policy." },
      { title: "Pass-the-hash spray", protocol: "smb",
        values: { username: ["administrator"], hash: ["<LMHASH:NTHASH>"], local_auth: true, continue_on_success: true },
        desc: "Spray a local admin NT hash across hosts to find reuse. Replace the hash; --local-auth for local accounts." },
    ],
  },
  {
    phase: "5 · Authenticated enum", blurb: "Add a valid credential (or load one with -id from the Loot tab).",
    steps: [
      { title: "Domain users & groups", protocol: "ldap",
        values: { users: { enabled: true, values: [] }, groups: { enabled: true, value: "" } },
        desc: "Enumerate all domain users and groups over LDAP." },
      { title: "Shares, sessions & logged-on", protocol: "smb",
        values: { shares: { enabled: true, value: "" }, smb_sessions: true, loggedon_users: { enabled: true, value: "" } },
        desc: "Map readable/writable shares, active sessions and who is logged on where." },
      { title: "BloodHound collection", protocol: "ldap", values: { bloodhound: true },
        desc: "Collect the AD graph via LDAP for BloodHound (needs the neo4j settings in nxc.conf)." },
      { title: "Kerberoast & ASREPRoast", protocol: "ldap",
        values: { kerberoasting: "kerberoast.txt", asreproast: "asreproast.txt" },
        desc: "Request SPN tickets and AS-REP hashes for offline cracking." },
      { title: "User descriptions (creds in AD)", protocol: "ldap", values: {}, modules: ["user-desc"],
        desc: "Hunt passwords and hints left in user description fields." },
      { title: "GPP passwords (cpassword)", protocol: "smb", values: {}, modules: ["gpp_password", "gpp_autologin"],
        desc: "Recover the decryptable cpassword from Group Policy Preferences in SYSVOL, and any GPP autologon creds." },
      { title: "ADCS / certificate templates", protocol: "ldap", values: {}, modules: ["adcs", "certipy-find"],
        desc: "Enumerate AD CS enrollment services and vulnerable certificate templates (ESC1–ESC* surface)." },
      { title: "LDAP signing / channel binding", protocol: "ldap", values: {}, modules: ["ldap-checker"],
        desc: "Check whether LDAP signing and channel binding are enforced — the relay surface for this domain." },
      { title: "Domain trusts", protocol: "ldap", values: {}, modules: ["enum_trusts"],
        desc: "Map inbound/outbound domain and forest trusts for cross-domain paths." },
      { title: "Pre-2000 computer accounts", protocol: "ldap", values: {}, modules: ["pre2k"],
        desc: "Find pre-Windows 2000 computer accounts whose password defaults to the lowercase hostname." },
      { title: "MachineAccountQuota & PSOs", protocol: "ldap", values: {}, modules: ["maq", "pso"],
        desc: "Read ms-DS-MachineAccountQuota (RBCD/shadow-cred potential) and any fine-grained password policies." },
    ],
  },
  {
    phase: "6 · Loot & escalate", blurb: "Where you're admin, dump secrets. Add a credential first.",
    safety: "SAM/LSA/NTDS require local admin (NTDS: Domain Admin / DC). These are noisy and heavy — confirm scope.",
    steps: [
      { title: "Find local admin (Pwn3d!)", protocol: "smb", values: {},
        desc: "Run a credential across hosts; nxc flags 'Pwn3d!' where it's local admin. Results land in the Loot tab." },
      { title: "Dump SAM", protocol: "smb", values: { sam: { enabled: true, value: "" } },
        desc: "Dump local SAM hashes (requires local admin).", admin: true },
      { title: "Dump LSA secrets", protocol: "smb", values: { lsa: { enabled: true, value: "" } },
        desc: "Dump LSA secrets / cached creds (requires local admin).", admin: true },
      { title: "Dump NTDS (DC)", protocol: "smb", values: { ntds: { enabled: true, value: "" } },
        desc: "Dump the domain hash database from a DC (requires DA/DC).", admin: true,
        safety: "Run against a Domain Controller only, with Domain Admin — this pulls every domain hash." },
      { title: "LAPS passwords", protocol: "smb", values: { laps: { enabled: true, value: "" } },
        desc: "Retrieve LAPS-managed local admin passwords you're authorized to read." },
      { title: "DPAPI secrets", protocol: "smb", values: { dpapi: { enabled: true, values: [] } },
        desc: "Decrypt DPAPI-protected secrets (browser creds, saved logins) where admin.", admin: true },
      { title: "Spider shares (spider_plus)", protocol: "smb", values: {}, modules: ["spider_plus"],
        desc: "Recursively index (and optionally download) interesting files across readable shares; writes JSON metadata." },
      { title: "Dump LSASS (lsassy)", protocol: "smb", values: {}, modules: ["lsassy"],
        desc: "Remotely dump credentials from lsass.exe (requires local admin).", admin: true,
        safety: "Touches LSASS — likely to trip EDR. Confirm this is in scope." },
      { title: "DPAPI machine hashes", protocol: "smb", values: {}, modules: ["dpapi_hash"],
        moduleOptions: ["OUTPUTFILE=dpapi_hashes.txt"],
        desc: "Extract DPAPI masterkey hashes for offline cracking (requires local admin).", admin: true },
      { title: "KeePass discovery", protocol: "smb", values: {}, modules: ["keepass_discover"],
        desc: "Locate running KeePass processes and database/config files to target (requires local admin).", admin: true },
      { title: "Timeroast", protocol: "smb", values: {}, modules: ["timeroast"],
        desc: "Abuse NTP MS-SNTP to retrieve computer-account hashes for offline cracking." },
      { title: "noPac (CVE-2021-42278/42287)", protocol: "smb", values: {}, modules: ["nopac"],
        desc: "Check the sAMAccountName spoofing path to domain compromise (needs a domain credential)." },
      { title: "Shadow Credentials", protocol: "ldap", values: {}, modules: ["shadow-creds"],
        moduleOptions: ["ACTION=list", "TARGET=<samaccountname-or-computer$>"],
        desc: "Read/add msDS-KeyCredentialLink (Key Trust) on a target you can write to. Start with ACTION=list.",
        safety: "add/remove modify the target object — use list/info first and stay within scope." },
    ],
  },
  {
    phase: "7 · Execution & lateral", blurb: "Command execution on hosts you own / have admin.",
    steps: [
      { title: "Run a command", protocol: "smb", values: { execute: "whoami /all" },
        desc: "Execute a command via the chosen method. Edit the command.", admin: true },
      { title: "Run PowerShell", protocol: "smb", values: { ps_execute: "Get-Process", exec_method: "wmiexec" },
        desc: "Execute a PowerShell command; pick the exec method (wmiexec/atexec/smbexec/mmcexec).", admin: true },
      { title: "Enumerate AV / EDR", protocol: "smb", values: {}, modules: ["enum_av"],
        desc: "Use the enum_av module to list endpoint protection on the host (no admin needed)." },
    ],
  },
];

function findStep(title) {
  for (const ph of PLAYBOOK) for (const s of ph.steps) if (s.title === title) return s;
  return null;
}

function renderPlaybook() {
  const root = $('#stage > .panel[data-panel="playbook"]');
  root.innerHTML = "";
  root.appendChild(el("h2", "panel-h", "Playbook"));
  root.appendChild(el("p", "help", "Internal-AD methodology, nxc-only. Each step loads into a Task tab — review scope & credentials, then Run. Authorized testing only."));
  PLAYBOOK.forEach((phase) => {
    const det = el("details", "group primary"); det.open = true;
    const sum = el("summary");
    sum.appendChild(el("span", null, phase.phase));
    sum.appendChild(el("span", "count", "(" + phase.steps.length + ")"));
    det.appendChild(sum);
    const body = el("div", "pb-body");
    if (phase.blurb) body.appendChild(el("p", "pb-blurb", phase.blurb));
    if (phase.safety) { const s = el("p", "pb-safety"); s.textContent = "⚠ " + phase.safety; body.appendChild(s); }
    phase.steps.forEach((step) => {
      const card = el("div", "pb-step");
      const h = el("div", "pb-step-head");
      h.appendChild(el("span", "pb-step-title", step.title));
      h.appendChild(el("span", "badge proto", step.protocol));
      if (step.admin) h.appendChild(el("span", "badge admin", "admin"));
      if (step.modules) h.appendChild(el("span", "badge cat", "-M " + step.modules.join(",")));
      const b = el("button", "btn tiny primary", "Load →"); b.onclick = () => applyStep(step);
      h.appendChild(b);
      card.appendChild(h);
      card.appendChild(el("div", "pb-step-desc", step.desc || ""));
      if (step.safety) { const s = el("div", "pb-step-safety"); s.textContent = "⚠ " + step.safety; card.appendChild(s); }
      body.appendChild(card);
    });
    det.appendChild(body);
    root.appendChild(det);
  });
}

function applyStep(step, forceNew) {
  let task = (!forceNew && activeTask()) ? activeTask() : newTask({ proto: step.protocol, title: step.title });
  if (task.proto !== step.protocol) selectProtocol(task, step.protocol);
  setAuthMode(task, step.authMode || "normal");
  Object.entries(step.values || {}).forEach(([d, v]) => setOptionValue(task, d, v));
  if (step.modules) { const mg = task.panel.querySelector(".modules-group"); if (mg) mg.open = true; setModules(task, step.modules, step.moduleOptions); }
  selectTab("task:" + task.id);
  task.formRoot.scrollTop = 0;
  doPreview(task);
  toast('Loaded "' + step.title + '" — review scope & credentials, then Run', "ok");
}

// =====================================================================
// LOOT  (credentials + pwned + generic table browser)
// =====================================================================
const LOOT = { proto: null, reveal: false };
function mask(v) { return (v == null || v === "") ? "" : (LOOT.reveal ? String(v) : "•".repeat(Math.min(10, String(v).length || 6))); }

async function renderLoot() {
  const root = $('#stage > .panel[data-panel="loot"]');
  root.innerHTML = "";
  const head = el("div", "panel-head");
  head.appendChild(el("h2", "panel-h", "Loot"));
  if (!LOOT.proto) LOOT.proto = (SPEC && SPEC.protocols[LAST_DB]) ? LAST_DB : firstProto();
  const sel = el("select", "mini-select");
  protoList().forEach((p) => { const o = el("option", null, p); o.value = p; if (p === LOOT.proto) o.selected = true; sel.appendChild(o); });
  sel.onchange = () => { LOOT.proto = sel.value; renderLoot(); };
  head.appendChild(sel);
  const rev = el("label", "db-reveal");
  const rcb = el("input"); rcb.type = "checkbox"; rcb.checked = LOOT.reveal;
  rcb.onchange = () => { LOOT.reveal = rcb.checked; renderLoot(); };
  rev.appendChild(rcb); rev.appendChild(document.createTextNode(" reveal secrets"));
  head.appendChild(rev);
  const rfr = el("button", "btn ghost tiny", "↻"); rfr.onclick = renderLoot; head.appendChild(rfr);
  root.appendChild(head);

  if (!WORKSPACE) { root.appendChild(el("p", "placeholder", "No workspace yet.")); return; }
  const body = el("div"); body.appendChild(el("p", "help", "Loading…")); root.appendChild(body);
  try {
    const [credR, sumR, tabR] = await Promise.all([
      fetch(`/api/db/credentials?workspace=${enc(WORKSPACE)}&protocol=${enc(LOOT.proto)}`).then((r) => r.json()),
      fetch(`/api/db/summary?workspace=${enc(WORKSPACE)}&protocol=${enc(LOOT.proto)}`).then((r) => r.json()),
      fetch(`/api/db/tables?workspace=${enc(WORKSPACE)}&protocol=${enc(LOOT.proto)}`).then((r) => r.json()),
    ]);
    body.innerHTML = "";
    body.appendChild(renderCreds(credR, LOOT.proto));
    if (sumR.ok && sumR.summary.pwned && sumR.summary.pwned.length) body.appendChild(renderPwned(sumR.summary.pwned));
    body.appendChild(renderTableBrowser(tabR.tables || []));
  } catch (e) { body.innerHTML = '<p class="placeholder">Error loading loot.</p>'; }
}

function renderCreds(cr, proto) {
  const sec = el("div", "dash-sec");
  sec.appendChild(el("h3", null, "Credentials"));
  if (!cr.ok || !cr.rows || !cr.rows.length) { sec.appendChild(el("p", "help", "No stored credentials for " + proto + ".")); return sec; }
  sec.appendChild(el("p", "help", "“use” loads a credential into a new Task via -id (no retype)."));
  const tbl = el("table", "grid-table");
  const hr = el("tr"); ["id", "domain", "username", "password / hash", "type", ""].forEach((h) => hr.appendChild(el("th", null, h))); tbl.appendChild(hr);
  cr.rows.forEach((r) => {
    const tr = el("tr");
    tr.appendChild(el("td", "mono", String(r.id)));
    tr.appendChild(el("td", null, r.domain || ""));
    tr.appendChild(el("td", "mono", r.username || ""));
    tr.appendChild(el("td", "mono", mask(r.password)));
    tr.appendChild(el("td", null, r.credtype || ""));
    const td = el("td"); const b = el("button", "btn tiny", "use");
    b.onclick = () => applyCred(proto, r.id, r.username);
    td.appendChild(b); tr.appendChild(td);
    tbl.appendChild(tr);
  });
  sec.appendChild(tbl);
  return sec;
}
function applyCred(proto, id, username) {
  const task = newTask({ proto, title: "cred #" + id + (username ? " " + username : "") });
  setOptionValue(task, "cred_id", [String(id)]);
  selectTab("task:" + task.id);
  doPreview(task);
  toast("New task with -id " + id + " — add a target and run", "ok");
}
function renderPwned(rows) {
  const sec = el("div", "dash-sec");
  sec.appendChild(el("h3", null, "Admin access (Pwn3d!)"));
  const tbl = el("table", "grid-table");
  const hr = el("tr"); ["host", "hostname", "domain", "as user"].forEach((h) => hr.appendChild(el("th", null, h))); tbl.appendChild(hr);
  rows.forEach((r) => { const tr = el("tr"); [r.host, r.hostname, r.domain, r.username].forEach((v) => tr.appendChild(el("td", "mono", v == null ? "" : String(v)))); tbl.appendChild(tr); });
  sec.appendChild(tbl);
  return sec;
}
function renderTableBrowser(tables) {
  const sec = el("div", "dash-sec");
  sec.appendChild(el("h3", null, "Tables"));
  const ne = tables.filter((t) => t.rows > 0);
  if (!ne.length) { sec.appendChild(el("p", "help", "All tables empty.")); return sec; }
  const sel = el("select", "mini-select");
  ne.forEach((t) => { const o = el("option", null, `${t.name}  (${t.rows})`); o.value = t.name; sel.appendChild(o); });
  const out = el("div", "db-table-out");
  const load = () => loadTable(sel.value, out);
  sel.onchange = load;
  sec.appendChild(sel); sec.appendChild(out); load();
  return sec;
}
async function loadTable(table, out) {
  out.innerHTML = '<p class="help">Loading…</p>';
  try {
    const j = await (await fetch(`/api/db/table?workspace=${enc(WORKSPACE)}&protocol=${enc(LOOT.proto)}&table=${enc(table)}&limit=300`)).json();
    if (!j.ok) { out.innerHTML = '<p class="help">' + escapeHtml(j.error || "error") + "</p>"; return; }
    out.innerHTML = "";
    out.appendChild(el("p", "help", `${j.rows.length} of ${j.total} row(s)` + (j.total > j.rows.length ? " (first " + j.limit + ")" : "")));
    const scroll = el("div", "grid-scroll");
    const tbl = el("table", "grid-table");
    const hr = el("tr"); j.columns.forEach((c) => hr.appendChild(el("th", null, c))); tbl.appendChild(hr);
    const secret = new Set(["password", "pvk", "data"]);
    j.rows.forEach((r) => { const tr = el("tr"); j.columns.forEach((c) => { let v = r[c]; if (secret.has(c)) v = mask(v); tr.appendChild(el("td", "mono", v == null ? "" : String(v))); }); tbl.appendChild(tr); });
    scroll.appendChild(tbl); out.appendChild(scroll);
  } catch (e) { out.innerHTML = '<p class="help">Error loading table.</p>'; }
}

// =====================================================================
// status bar + misc
// =====================================================================
async function updateStatusbar() {
  const running = [...jobs.values()].filter((j) => j.status === "running").length;
  $("#sb-jobs").textContent = running;
  $("#sb-jobs").parentElement.classList.toggle("live", running > 0);
}
async function refreshCounts() {
  if (!WORKSPACE) return;
  try {
    const j = await (await fetch("/api/db/overview?workspace=" + enc(WORKSPACE))).json();
    if (j.ok) { $("#sb-targets").textContent = j.overview.totals.hosts; $("#sb-creds").textContent = j.overview.totals.credentials; $("#sb-pwned").textContent = j.overview.totals.pwned; }
  } catch (e) { /* ignore */ }
}
function tickClock() { const d = new Date(); $("#sb-clock").textContent = d.toTimeString().slice(0, 8); }

async function doUpdate() {
  if (!confirm("Run `pipx upgrade netexec` to update nxc?")) return;
  toast("Updating nxc… this may take a minute");
  $("#btn-update").disabled = true;
  try {
    const j = await (await fetch("/api/update", { method: "POST" })).json();
    toast(j.ok ? ("Updated — now nxc " + (j.version || "?")) : "Update finished with errors", j.ok ? "ok" : "err");
    await loadSpec(true);
  } finally { $("#btn-update").disabled = false; }
}

// ----- sessions -----
const EXEC_PROTOS = new Set(["smb", "wmi", "winrm", "mssql", "ssh", "rdp"]);
const FILE_PUT = new Set(["smb", "winrm", "mssql", "ssh", "nfs"]);
const FILE_GET = new Set(["smb", "wmi", "winrm", "mssql", "ssh", "nfs", "ftp"]);

const SESS = { list: [], active: null, seq: 0, pwned: [] };

function renderSessions() {
  const panel = $('[data-panel="sessions"]');
  panel.innerHTML = "";
  // sidebar + main
  const wrap = el("div", "sess-wrap");
  const side = el("div", "sess-side");
  const main = el("div", "sess-main");

  // sidebar: open sessions
  const hdr = el("h4", null, "Sessions");
  side.appendChild(hdr);
  const ul = el("ul", "sess-list");
  SESS.list.forEach((s) => {
    const li = el("li", "sess-item" + (SESS.active === s ? " active" : ""));
    li.textContent = `${s.proto}://${s.host}`;
    li.onclick = () => focusSession(s);
    const x = el("span", "sess-close", "✕");
    x.onclick = (e) => { e.stopPropagation(); closeSession(s); };
    li.appendChild(x);
    ul.appendChild(li);
  });
  side.appendChild(ul);
  const btnNew = el("button", "btn btn-sm", "+ New Session");
  btnNew.onclick = () => openSessionForm(main);
  side.appendChild(btnNew);

  // sidebar: pwned hosts (from DB)
  const hdr2 = el("h4", null, "Pwn3d Hosts");
  side.appendChild(hdr2);
  const pul = el("ul", "sess-list pwned-list");
  SESS.pwned.forEach((h) => {
    const li = el("li", "sess-item pwned");
    li.textContent = h;
    li.onclick = () => { openSessionForm(main, h); };
    pul.appendChild(li);
  });
  if (!SESS.pwned.length) { const li = el("li", "sess-item dim"); li.textContent = "(none yet)"; pul.appendChild(li); }
  side.appendChild(pul);

  wrap.appendChild(side);
  wrap.appendChild(main);
  panel.appendChild(wrap);

  if (SESS.active) renderSessionConsole(main, SESS.active);
  else if (!SESS.list.length) openSessionForm(main);

  loadPwnedHosts();
}

async function loadPwnedHosts() {
  try {
    const j = await (await fetch("/api/db/summary?proto=smb")).json();
    if (j.ok) SESS.pwned = (j.rows || []).filter((r) => r.admin_count > 0).map((r) => r.host || r.ip);
  } catch (e) { /* silent */ }
}

function openSessionFromTarget(host) {
  selectTab("sessions");
  setTimeout(() => {
    const main = $(".sess-main");
    if (main) openSessionForm(main, host);
  }, 50);
}

function openSessionForm(main, prefillHost) {
  main.innerHTML = "";
  const form = el("div", "sess-form");
  form.innerHTML = `
    <h3>New Session</h3>
    <label>Protocol</label>
    <select id="sess-proto">${[...EXEC_PROTOS].map((p) => `<option value="${p}">${p}</option>`).join("")}</select>
    <label>Target Host / IP</label>
    <input id="sess-host" placeholder="10.10.10.1" value="${escapeHtml(prefillHost || "")}">
    <label>Auth</label>
    <select id="sess-auth"><option value="manual">Manual</option><option value="stored">Stored credential</option></select>
    <div id="sess-cred-manual">
      <input id="sess-user" placeholder="username">
      <input id="sess-pass" type="password" placeholder="password">
      <input id="sess-hash" placeholder="NTLM hash (optional)">
      <input id="sess-domain" placeholder="domain (optional)">
    </div>
    <div id="sess-cred-stored" hidden>
      <select id="sess-cred-id"><option value="">Loading…</option></select>
    </div>
    <button class="btn" id="sess-go">Connect</button>
  `;
  main.appendChild(form);
  const authSel = form.querySelector("#sess-auth");
  authSel.onchange = () => {
    form.querySelector("#sess-cred-manual").hidden = (authSel.value === "stored");
    form.querySelector("#sess-cred-stored").hidden = (authSel.value !== "stored");
    if (authSel.value === "stored") loadStoredCreds(form);
  };
  form.querySelector("#sess-go").onclick = () => createSession(form);
}

async function loadStoredCreds(form) {
  const proto = form.querySelector("#sess-proto").value;
  try {
    const j = await (await fetch(`/api/db/credentials?proto=${proto}`)).json();
    const sel = form.querySelector("#sess-cred-id");
    sel.innerHTML = "";
    if (j.ok && j.rows && j.rows.length) {
      j.rows.forEach((r) => {
        const o = el("option", null, `${r.username}${r.domain ? "@" + r.domain : ""} (id:${r.id})`);
        o.value = JSON.stringify(r);
        sel.appendChild(o);
      });
    } else {
      sel.appendChild(el("option", null, "(no stored creds)"));
    }
  } catch (e) { /* silent */ }
}

function createSession(form) {
  const proto = form.querySelector("#sess-proto").value;
  const host = form.querySelector("#sess-host").value.trim();
  if (!host) { toast("Host is required", "err"); return; }
  const auth = form.querySelector("#sess-auth").value;
  let user = "", pass = "", hash = "", domain = "";
  if (auth === "stored") {
    try {
      const r = JSON.parse(form.querySelector("#sess-cred-id").value);
      user = r.username || ""; pass = r.password || ""; hash = r.hash || ""; domain = r.domain || "";
    } catch (e) { toast("Select a credential", "err"); return; }
  } else {
    user = form.querySelector("#sess-user").value;
    pass = form.querySelector("#sess-pass").value;
    hash = form.querySelector("#sess-hash").value;
    domain = form.querySelector("#sess-domain").value;
  }
  SESS.seq++;
  const s = { id: SESS.seq, proto, host, user, pass, hash, domain, lines: [], history: [], histIdx: -1, ps: "cmd" };
  SESS.list.push(s);
  focusSession(s);
}

function focusSession(s) {
  SESS.active = s;
  renderSessions();
}

function closeSession(s) {
  SESS.list = SESS.list.filter((x) => x !== s);
  if (SESS.active === s) SESS.active = SESS.list[0] || null;
  renderSessions();
}

function renderSessionConsole(main, s) {
  main.innerHTML = "";
  const hdr = el("div", "sess-hdr");
  hdr.innerHTML = `<strong>${escapeHtml(s.proto)}://${escapeHtml(s.host)}</strong> as <em>${escapeHtml(s.user || "(anon)")}</em>`;
  main.appendChild(hdr);

  // quick commands
  const qbar = el("div", "sess-quick");
  const isWin = ["smb", "wmi", "winrm", "rdp", "mssql"].includes(s.proto);
  const cmds = isWin
    ? ["whoami", "hostname", "ipconfig", "net user", "net localgroup administrators", "tasklist", "systeminfo"]
    : ["id", "uname -a", "ifconfig", "cat /etc/passwd", "ps aux", "df -h"];
  cmds.forEach((c) => {
    const b = el("button", "qc", c);
    b.onclick = () => runInSession(s, c);
    qbar.appendChild(b);
  });
  main.appendChild(qbar);

  // PS toggle for Windows
  if (isWin) {
    const tog = el("div", "sess-ps-toggle");
    tog.innerHTML = `Shell: <button class="btn btn-xs${s.ps === "cmd" ? " active" : ""}" data-ps="cmd">cmd</button> <button class="btn btn-xs${s.ps === "ps" ? " active" : ""}" data-ps="ps">PowerShell</button>`;
    tog.querySelectorAll("button").forEach((b) => {
      b.onclick = () => { s.ps = b.dataset.ps; renderSessionConsole(main, s); };
    });
    main.appendChild(tog);
  }

  // terminal output
  const term = el("div", "sess-term");
  term.id = "sess-term-" + s.id;
  s.lines.forEach((l) => {
    const ln = el("div", "sess-line " + (l.cls || ""));
    ln.textContent = l.text;
    term.appendChild(ln);
  });
  main.appendChild(term);
  setTimeout(() => { term.scrollTop = term.scrollHeight; }, 10);

  // input row
  const inrow = el("div", "sess-inrow");
  const prompt = el("span", "sess-prompt", `${s.proto}> `);
  const inp = el("input", "sess-input");
  inp.placeholder = "command…";
  inp.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { const cmd = inp.value.trim(); if (cmd) { s.history.push(cmd); s.histIdx = s.history.length; runInSession(s, cmd); inp.value = ""; } }
    else if (e.key === "ArrowUp") { if (s.histIdx > 0) { s.histIdx--; inp.value = s.history[s.histIdx]; } e.preventDefault(); }
    else if (e.key === "ArrowDown") { if (s.histIdx < s.history.length - 1) { s.histIdx++; inp.value = s.history[s.histIdx]; } else { s.histIdx = s.history.length; inp.value = ""; } e.preventDefault(); }
  });
  inrow.appendChild(prompt);
  inrow.appendChild(inp);
  main.appendChild(inrow);

  // file ops
  if (FILE_PUT.has(s.proto) || FILE_GET.has(s.proto)) {
    const fops = el("div", "sess-files");
    if (FILE_PUT.has(s.proto)) {
      const upDiv = el("div", "sess-fileop");
      upDiv.innerHTML = `<strong>Upload</strong> <input type="file" id="sess-upload-${s.id}"> → <input id="sess-put-remote-${s.id}" placeholder="C:\\Windows\\Temp\\file.exe" class="sess-path"> <button class="btn btn-xs" id="sess-put-btn-${s.id}">Put</button>`;
      fops.appendChild(upDiv);
      setTimeout(() => {
        const btn = $(`#sess-put-btn-${s.id}`);
        if (btn) btn.onclick = () => uploadToSession(s);
      }, 0);
    }
    if (FILE_GET.has(s.proto)) {
      const dnDiv = el("div", "sess-fileop");
      dnDiv.innerHTML = `<strong>Download</strong> <input id="sess-get-remote-${s.id}" placeholder="C:\\secrets.txt" class="sess-path"> <button class="btn btn-xs" id="sess-get-btn-${s.id}">Get</button>`;
      fops.appendChild(dnDiv);
      setTimeout(() => {
        const btn = $(`#sess-get-btn-${s.id}`);
        if (btn) btn.onclick = () => downloadFromSession(s);
      }, 0);
    }
    main.appendChild(fops);
  }

  setTimeout(() => inp.focus(), 50);
}

function sessionValues(s, extraArgs) {
  const vals = { target: s.host };
  if (s.user) vals.username = s.user;
  if (s.pass) vals.password = s.pass;
  if (s.hash) vals.hash = s.hash;
  if (s.domain) vals.domain = s.domain;
  if (extraArgs) Object.assign(vals, extraArgs);
  return vals;
}

async function runInSession(s, cmd) {
  appendSess(s, `${s.proto}> ${cmd}`, "cmd");
  const execFlag = (s.ps === "ps") ? "X" : "x";
  const vals = sessionValues(s, { [execFlag]: cmd });
  try {
    const j = await (await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ protocol: s.proto, values: vals }),
    })).json();
    if (!j.ok) { appendSess(s, "ERROR: " + (j.error || "failed"), "err"); return; }
    streamIntoSession(s, j.id);
  } catch (e) { appendSess(s, "ERROR: " + e.message, "err"); }
}

async function uploadToSession(s) {
  const fileInput = $(`#sess-upload-${s.id}`);
  const remotePath = $(`#sess-put-remote-${s.id}`).value.trim();
  if (!fileInput || !fileInput.files.length) { toast("Pick a file first", "err"); return; }
  if (!remotePath) { toast("Enter remote path", "err"); return; }
  appendSess(s, `[upload] ${fileInput.files[0].name} → ${remotePath}`, "cmd");
  const fd = new FormData();
  fd.append("file", fileInput.files[0]);
  try {
    const uj = await (await fetch("/api/upload", { method: "POST", body: fd })).json();
    if (!uj.ok) { appendSess(s, "Upload failed: " + (uj.error || "?"), "err"); return; }
    const vals = sessionValues(s, { put_file: `${uj.path} ${remotePath}` });
    const j = await (await fetch("/api/run", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ protocol: s.proto, values: vals }),
    })).json();
    if (!j.ok) { appendSess(s, "ERROR: " + (j.error || "failed"), "err"); return; }
    streamIntoSession(s, j.id);
  } catch (e) { appendSess(s, "ERROR: " + e.message, "err"); }
}

async function downloadFromSession(s) {
  const remotePath = $(`#sess-get-remote-${s.id}`).value.trim();
  if (!remotePath) { toast("Enter remote path", "err"); return; }
  appendSess(s, `[download] ${remotePath}`, "cmd");
  try {
    const j = await (await fetch("/api/session/download", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ protocol: s.proto, host: s.host, username: s.user, password: s.pass, hash: s.hash, domain: s.domain, remote: remotePath }),
    })).json();
    if (!j.ok) { appendSess(s, "ERROR: " + (j.error || "failed"), "err"); return; }
    streamIntoSession(s, j.id, j.local_name);
  } catch (e) { appendSess(s, "ERROR: " + e.message, "err"); }
}

function appendSess(s, text, cls) {
  s.lines.push({ text, cls: cls || "" });
  const term = $(`#sess-term-${s.id}`);
  if (term) {
    const ln = el("div", "sess-line " + (cls || ""));
    ln.textContent = text;
    term.appendChild(ln);
    term.scrollTop = term.scrollHeight;
  }
}

function streamIntoSession(s, jobId, downloadName) {
  const src = new EventSource(`/api/stream/${enc(jobId)}`);
  src.onmessage = (e) => {
    const d = JSON.parse(e.data);
    if (d.line != null) appendSess(s, d.line, "out");
    if (d.status === "done" || d.status === "error") {
      src.close();
      if (d.rc != null) appendSess(s, `[exit ${d.rc}]`, d.rc === 0 ? "ok" : "err");
      if (downloadName && d.rc === 0) {
        appendSess(s, `[✓ saved — click to download]`, "dl");
        const term = $(`#sess-term-${s.id}`);
        if (term) {
          const last = term.lastElementChild;
          if (last) { last.style.cursor = "pointer"; last.style.textDecoration = "underline"; last.onclick = () => { window.open(`/api/download?name=${enc(downloadName)}`); }; }
        }
      }
    }
  };
  src.onerror = () => { src.close(); appendSess(s, "[stream closed]", "err"); };
}

// ----- workspaces -----
function renderWsOptions() {
  const sel = $("#ws-select");
  sel.innerHTML = ""; sel.disabled = !WORKSPACES.length;
  if (!WORKSPACES.length) { sel.appendChild(el("option", null, "— none —")); }
  WORKSPACES.forEach((w) => { const o = el("option", null, w); o.value = w; if (w === WORKSPACE) o.selected = true; sel.appendChild(o); });
  $("#btn-del-ws").disabled = (WORKSPACE === "default" || !WORKSPACE);
}

function refreshWorkspaceViews() {
  $("#sb-ws").textContent = WORKSPACE || "—";
  const sel = $("#ws-select");
  if (sel.value !== WORKSPACE) [...sel.options].forEach((o) => { o.selected = (o.value === WORKSPACE); });
  $("#btn-del-ws").disabled = (WORKSPACE === "default" || !WORKSPACE);
  refreshCounts();
  if (activeTab === "dashboard") renderDashboard();
  else if (activeTab === "targets") renderTargets();
  else if (activeTab === "loot") renderLoot();
}

async function deleteWorkspace() {
  if (!WORKSPACE || WORKSPACE === "default") { toast("The default workspace can't be deleted", "err"); return; }
  const name = WORKSPACE;
  if (!confirm(`Delete workspace "${name}"?\n\nThis permanently removes all of its nxc databases (hosts, credentials, shares, loot). This cannot be undone.`)) return;
  try {
    const j = await (await fetch("/api/db/workspace/delete", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) })).json();
    if (!j.ok) { toast(j.error || "delete failed", "err"); return; }
    WORKSPACES = j.workspaces; WORKSPACE = j.active || "default";
    renderWsOptions();
    refreshWorkspaceViews();
    toast(`Deleted "${name}" — now on ${WORKSPACE}`, "ok");
  } catch (e) { toast("delete failed", "err"); }
}

async function useWorkspace(name) {
  // switch the ACTIVE nxc workspace so runs read & write here (not just the UI view)
  try {
    const j = await (await fetch("/api/db/workspace/use", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) })).json();
    if (!j.ok) { toast(j.error || "could not switch workspace", "err"); return false; }
    WORKSPACE = name;
    refreshWorkspaceViews();
    toast("Active workspace → " + name, "ok");
    return true;
  } catch (e) { toast("workspace switch failed", "err"); return false; }
}

async function createWorkspace() {
  const name = (prompt("New workspace name (letters, digits, - or _):", "") || "").trim();
  if (!name) return;
  toast("Creating workspace " + name + "…");
  try {
    const j = await (await fetch("/api/db/workspace/create", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) })).json();
    if (!j.ok) { toast(j.error || "create failed", "err"); return; }
    WORKSPACES = j.workspaces; WORKSPACE = j.active || name;
    renderWsOptions();
    refreshWorkspaceViews();
    toast("Created & switched to workspace " + WORKSPACE, "ok");
  } catch (e) { toast("create failed", "err"); }
}

// ----- global search: jump to Targets filtered-ish (simple) -----
function globalSearch(q) {
  q = q.trim();
  if (!q) return;
  selectTab("targets");
}

// =====================================================================
// init
// =====================================================================
window.addEventListener("DOMContentLoaded", async () => {
  document.querySelectorAll(".vtab[data-tab]").forEach((b) => { b.onclick = () => selectTab(b.dataset.tab); });
  $("#btn-new-task").onclick = () => { const t = newTask({}); selectTab("task:" + t.id); };
  $("#btn-refresh").onclick = () => loadSpec(true).then(refreshCounts);
  $("#btn-update").onclick = doUpdate;
  $("#btn-dock-clear").onclick = clearFinishedJobs;
  $("#btn-dock-toggle").onclick = () => { const d = $("#dock"); d.classList.toggle("collapsed"); $("#btn-dock-toggle").textContent = d.classList.contains("collapsed") ? "▴" : "▾"; };
  $("#ws-select").onchange = (e) => useWorkspace(e.target.value);
  $("#btn-new-ws").onclick = createWorkspace;
  $("#btn-del-ws").onclick = deleteWorkspace;
  $("#global-search").addEventListener("keydown", (e) => { if (e.key === "Enter") globalSearch(e.target.value); });

  tickClock(); setInterval(tickClock, 1000);

  const ok = await loadSpec(false);
  await loadWorkspaces();
  refreshCounts();
  if (ok) newTask({ title: "Task 1" });   // start with one task composer
  selectTab("dashboard");
});
