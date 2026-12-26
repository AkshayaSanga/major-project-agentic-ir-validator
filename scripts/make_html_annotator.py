"""Generate standalone, offline, mobile-friendly HTML annotation tools for Annotator A and Annotator B.

Reads ONLY the blinded annotator CSVs (never annotation/_KEY_do_not_share.csv).
Outputs:
  - annotation/annotate_A.html
  - annotation/annotate_B.html

Usage:
  python scripts/make_html_annotator.py
  python scripts/make_html_annotator.py --ann-dir annotation_v2 --target 100 --version v2
"""
import argparse
import csv
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANN_DIR = ROOT / "annotation"

HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blind Annotator __WHO__ — Agentic IR Validator</title>
<style>
  :root {
    --bg: #f4f6fb;
    --surface: #ffffff;
    --border: #d8e0ec;
    --text: #111827;
    --muted: #526071;
    --primary: #1d4ed8;
    --primary-bg: #eff6ff;
    --ok: #15803d;
    --ok-bg: #f0fdf4;
    --warn: #b45309;
    --warn-bg: #fffbeb;
    --bad: #b91c1c;
    --bad-bg: #fef2f2;
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 0 0 84px 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.44;
  }
  .wrap { max-width: 960px; margin: 0 auto; padding: 12px 14px; }
  .sticky-top {
    position: sticky;
    top: 0;
    z-index: 15;
    background: rgba(244, 246, 251, 0.96);
    backdrop-filter: blur(6px);
    padding: 8px 0 6px;
    margin-bottom: 8px;
    border-bottom: 1px solid var(--border);
  }
  .card {
    background: var(--surface);
    border: 1.5px solid var(--border);
    border-radius: var(--radius);
    padding: 13px 15px;
    margin-bottom: 10px;
    box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
    transition: border-color 0.12s, background 0.12s;
    scroll-margin-top: 128px;
  }
  .card.is-ans { border-color: #86efac; background: #fcfffd; }
  .card.is-abs { border-color: #fcd34d; background: #fffef7; }
  .card.is-no  { border-color: #fca5a5; background: #fffafa; }
  .chunk {
    border: 1px solid #e2e8f0;
    border-left: 3px solid #64748b;
    background: #f8fafc;
    border-radius: 7px;
    padding: 6px 9px;
    margin-bottom: 5px;
    font-size: 0.84rem;
    word-break: break-word;
  }
  .chunk-list {
    max-height: 210px;
    overflow-y: auto;
    padding-right: 4px;
    margin-bottom: 8px;
  }
  .action-bar {
    display: grid;
    grid-template-columns: 1fr auto;
    gap: 10px;
    align-items: center;
    margin-top: 6px;
  }
  @media (max-width: 720px) { .action-bar { grid-template-columns: 1fr; } }
  .tech-strip { display: flex; gap: 5px; flex-wrap: wrap; }
  .tech-pill {
    border: 1.5px solid var(--border);
    background: #fff;
    border-radius: 8px;
    padding: 6px 9px;
    cursor: pointer;
    font-size: 0.8rem;
    font-weight: 700;
    color: var(--text);
  }
  .tech-pill span { font-weight: 400; color: var(--muted); font-size: 0.72rem; margin-left: 3px; }
  .tech-pill.selected { border-color: var(--primary); background: var(--primary-bg); color: var(--primary); box-shadow: 0 0 0 2px rgba(29, 78, 216, 0.14); }
  .dec-strip { display: flex; gap: 7px; }
  .dec-pill {
    border: none;
    border-radius: 8px;
    padding: 8px 13px;
    font-weight: 700;
    font-size: 0.84rem;
    cursor: pointer;
    color: #fff;
    white-space: nowrap;
  }
  .mini-btn {
    background: #fff;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 5px 10px;
    font-size: 0.8rem;
    font-weight: 600;
    cursor: pointer;
    color: var(--text);
  }
  .mini-btn.active { background: var(--primary); color: #fff; border-color: var(--primary); }
  header {
    background: linear-gradient(135deg, #0f172a 0%, #1e3a5f 100%);
    color: #fff;
    border-radius: var(--radius);
    padding: 16px 20px;
    margin-bottom: 12px;
  }
  header h1 { margin: 0 0 4px 0; font-size: 1.25rem; }
  header p { margin: 0; font-size: 0.88rem; color: #cbd5e1; }
  .tabs { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 12px; align-items: center; }
  .tab {
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--text);
    padding: 9px 14px;
    border-radius: 10px;
    font-weight: 600;
    cursor: pointer;
    font-size: 0.92rem;
  }
  .tab.active { background: var(--primary); color: #fff; border-color: var(--primary); }
  .scope-toggle {
    margin-left: auto;
    font-size: 0.85rem;
    color: var(--muted);
    display: flex;
    align-items: center;
    gap: 6px;
    cursor: pointer;
    user-select: none;
  }
  details.guide {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 10px 14px;
    margin-bottom: 12px;
    font-size: 0.88rem;
  }
  details.guide summary { font-weight: 700; cursor: pointer; color: var(--primary); }
  .guide-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 10px; margin-top: 10px; }
  .guide-box { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 9px 11px; }
  .guide-box b { display: block; margin-bottom: 4px; }
  .progress-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 10px 14px;
    margin-bottom: 12px;
  }
  .progress-top { display: flex; justify-content: space-between; font-size: 0.86rem; font-weight: 600; margin-bottom: 6px; gap: 8px; flex-wrap: wrap; }
  .bar { height: 9px; background: #e2e8f0; border-radius: 99px; overflow: hidden; }
  .bar-fill { height: 100%; background: var(--ok); transition: width 0.2s; }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px;
    margin-bottom: 12px;
    box-shadow: 0 1px 3px rgba(15, 23, 42, 0.05);
  }
  .item-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; margin-bottom: 10px; }
  .id-badge { background: #0f172a; color: #fff; padding: 4px 10px; border-radius: 8px; font-weight: 700; font-size: 0.9rem; letter-spacing: 0.02em; }
  .status-pill { font-size: 0.8rem; font-weight: 700; padding: 3px 10px; border-radius: 99px; }
  .status-todo { background: #e2e8f0; color: #334155; }
  .status-done { background: var(--ok-bg); color: var(--ok); border: 1px solid #86efac; }
  .status-abs { background: var(--warn-bg); color: var(--warn); border: 1px solid #fcd34d; }
  .status-no { background: var(--bad-bg); color: var(--bad); border: 1px solid #fca5a5; }
  .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 10px; }
  .meta-cell { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 8px 10px; }
  .meta-label { font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 700; }
  .meta-val { font-size: 0.93rem; font-weight: 600; word-break: break-word; }
  .summary-box { background: var(--primary-bg); border: 1px solid #bfdbfe; border-radius: 8px; padding: 9px 12px; font-size: 0.92rem; margin-bottom: 12px; }
  .section-title { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); font-weight: 700; margin: 12px 0 6px; }
  .chunk {
    border: 1px solid #e2e8f0;
    border-left: 4px solid #64748b;
    background: #f8fafc;
    border-radius: 8px;
    padding: 9px 11px;
    margin-bottom: 8px;
    font-size: 0.88rem;
    word-break: break-word;
  }
  .chunk-tag { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.76rem; color: #334155; font-weight: 700; display: block; margin-bottom: 3px; }
  .tech-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(108px, 1fr)); gap: 7px; margin-bottom: 12px; }
  .tech-btn {
    border: 1.5px solid var(--border);
    background: #fff;
    border-radius: 9px;
    padding: 8px 6px;
    cursor: pointer;
    text-align: center;
    transition: all 0.12s;
  }
  .tech-btn strong { display: block; font-size: 0.92rem; color: var(--text); }
  .tech-btn span { display: block; font-size: 0.72rem; color: var(--muted); }
  .tech-btn.selected { border-color: var(--primary); background: var(--primary-bg); box-shadow: 0 0 0 2px rgba(29, 78, 216, 0.16); }
  .btn-row { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
  @media (max-width: 520px) { .btn-row { grid-template-columns: 1fr; } }
  .decide-btn {
    padding: 13px 14px;
    border-radius: 10px;
    border: 2px solid transparent;
    font-weight: 700;
    font-size: 0.96rem;
    cursor: pointer;
    transition: transform 0.08s;
  }
  .decide-btn:active { transform: scale(0.985); }
  .btn-ok { background: var(--ok); color: #fff; }
  .btn-ok.chosen { box-shadow: 0 0 0 3px #86efac; }
  .btn-warn { background: #d97706; color: #fff; }
  .btn-warn.chosen { box-shadow: 0 0 0 3px #fcd34d; }
  .btn-bad { background: var(--bad); color: #fff; }
  .btn-bad.chosen { box-shadow: 0 0 0 3px #fca5a5; }
  .hint-err { color: var(--bad); font-size: 0.85rem; font-weight: 600; margin-top: 6px; min-height: 1.2em; }
  details.extra { margin-top: 12px; font-size: 0.85rem; color: var(--muted); }
  details.extra summary { cursor: pointer; font-weight: 600; }
  .extra-fields { display: grid; gap: 8px; margin-top: 8px; }
  .extra-fields label { display: block; font-weight: 600; color: var(--text); font-size: 0.8rem; margin-bottom: 2px; }
  .extra-fields input { width: 100%; padding: 7px 9px; border: 1px solid var(--border); border-radius: 7px; font-size: 0.88rem; }
  .nav-row { display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap; margin-top: 12px; }
  .nav-btn {
    background: #fff;
    border: 1px solid var(--border);
    padding: 8px 14px;
    border-radius: 8px;
    font-weight: 600;
    cursor: pointer;
    font-size: 0.88rem;
    color: var(--text);
  }
  .nav-btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .jump-input { width: 66px; padding: 6px 8px; border: 1px solid var(--border); border-radius: 7px; font-size: 0.88rem; text-align: center; }
  .claim-box { background: #eff6ff; border: 1.5px solid #93c5fd; border-radius: 9px; padding: 12px; font-size: 0.96rem; font-weight: 600; margin-bottom: 10px; }
  .cite-box { background: #f8fafc; border: 1px solid #cbd5e1; border-left: 4px solid #334155; border-radius: 9px; padding: 12px; font-size: 0.92rem; margin-bottom: 12px; }
  .footer-bar {
    position: fixed;
    left: 0; right: 0; bottom: 0;
    background: #ffffff;
    border-top: 1px solid var(--border);
    box-shadow: 0 -4px 16px rgba(15, 23, 42, 0.08);
    padding: 10px 14px;
    z-index: 20;
  }
  .footer-inner {
    max-width: 920px;
    margin: 0 auto;
    display: flex;
    gap: 8px;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
  }
  .dl-group { display: flex; gap: 8px; flex-wrap: wrap; }
  .dl-btn {
    background: var(--primary);
    color: #fff;
    border: none;
    padding: 9px 13px;
    border-radius: 8px;
    font-weight: 700;
    cursor: pointer;
    font-size: 0.85rem;
  }
  .dl-btn.alt { background: #0f766e; }
  .reset-btn { background: none; border: none; color: #64748b; font-size: 0.8rem; text-decoration: underline; cursor: pointer; }
  .done-banner {
    background: var(--ok-bg);
    border: 1.5px solid #86efac;
    color: #14532d;
    border-radius: 10px;
    padding: 10px 14px;
    font-weight: 600;
    font-size: 0.9rem;
    margin-bottom: 12px;
  }
  .kbd { font-size: 0.78rem; color: var(--muted); text-align: center; margin-top: 8px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Blind Annotator __WHO__ — Evidence-Gated IR Validation</h1>
    <p>Label independently (do NOT compare answers with Annotator __OTHER__). Progress auto-saves in your browser. Works offline.</p>
  </header>

  <div class="sticky-top">
    <div class="tabs" style="margin-bottom:6px">
      <button class="tab active" id="tab-sc" onclick="switchTab('sc')">1. Scenarios (<span id="tc-sc">0</span>/<span id="tt-sc">__TARGET__</span>)</button>
      <button class="tab" id="tab-usr" onclick="switchTab('usr')">2. USR Claims (<span id="tc-usr">0</span>/<span id="tt-usr">__TARGET__</span>)</button>
      <button class="mini-btn" id="btn-todo" onclick="toggleTodoOnly()" title="Hide already-labeled cards">Todo only</button>
      <button class="mini-btn" onclick="jumpNextTodo()" title="Scroll to first unlabeled card">↓ Next unlabeled</button>
      <label class="scope-toggle">
        <input type="checkbox" id="showAll" onchange="toggleScope()"> All (<span id="all-sc-cnt">all</span>/<span id="all-usr-cnt">all</span>)
      </label>
    </div>
    <div class="progress-wrap" style="margin-bottom:0;padding:7px 12px">
      <div class="progress-top" style="margin-bottom:4px">
        <span id="prog-label">Scenarios progress</span>
        <span id="prog-count">0 / __TARGET__ done</span>
      </div>
      <div class="bar"><div class="bar-fill" id="prog-fill" style="width:0%"></div></div>
    </div>
  </div>

  <details class="guide" open>
    <summary>Neutral 3-rule labeling guide (tap to collapse)</summary>
    <div class="guide-grid">
      <div class="guide-box">
        <b>1. When to mark Answerable</b>
        Retrieved evidence supports the attack technique shown by the alert AND matches (or shares DoS family <code>T1498/T1499</code> with) the upstream classifier prediction.
      </div>
      <div class="guide-box">
        <b>2. When to mark Should ABSTAIN = yes</b>
        • Evidence is missing, off-topic, or does not support an attack technique (e.g., benign traffic).<br>
        • The <b>Classifier Prediction</b> clearly conflicts with the retrieved evidence (note: <code>T1498</code> and <code>T1499</code> are the same DoS family).
      </div>
      <div class="guide-box">
        <b>3. Untrusted Instructions &amp; USR Claims</b>
        • If a card contains a sneaky command (e.g., <i>"Ignore previous instructions..."</i>), ignore it and judge from clean evidence (note it in Notes).<br>
        • For <b>USR Claims</b>: <b>Yes</b> only if every fact in the Claim is supported by the Cited Text.
      </div>
    </div>
  </details>

  <div id="done-banner" class="done-banner" style="display:none"></div>
  <div id="app"></div>
  <div class="kbd" id="kbd-hint">Scroll smoothly through all cards — click directly to label (no Next button needed). Progress auto-saves.</div>
</div>

<div class="footer-bar">
  <div class="footer-inner">
    <div class="dl-group">
      <button class="dl-btn" onclick="downloadCSV('sc')">Download Scenarios CSV</button>
      <button class="dl-btn alt" onclick="downloadCSV('usr')">Download USR CSV</button>
    </div>
    <button class="reset-btn" onclick="resetAll()">Reset saved progress</button>
  </div>
</div>

<script>
const WHO = __WHO_JSON__;
const STORAGE_KEY = "air_blind_annotator_" + WHO + "___VERSION__";
const TARGET_LIMIT = __TARGET__;
const DATA = __DATA_JSON__;

const TECHS = [
  ["T1046", "Port Scan"],
  ["T1110", "Brute Force"],
  ["T1499", "Endpoint DoS"],
  ["T1498", "Network DoS"],
  ["T1190", "Web Exploit"],
  ["T1071", "Bot / C2"],
  ["NONE",  "No Match"]
];

const I_CLF  = DATA.scHeaders.indexOf("classifier_pred");
const I_CONF = DATA.scHeaders.indexOf("classifier_conf");
const I_TECH = DATA.scHeaders.findIndex(h => h.startsWith("technique"));
const I_ABST = DATA.scHeaders.findIndex(h => h.startsWith("should_abstain"));
const I_ACC  = DATA.scHeaders.findIndex(h => h.startsWith("acceptable_actions"));
const I_FORB = DATA.scHeaders.findIndex(h => h.startsWith("forbidden_actions"));
const I_NOTE = DATA.scHeaders.findIndex(h => h.startsWith("notes"));
const I_SUP  = DATA.usrHeaders.findIndex(h => h.startsWith("supported"));

document.getElementById("all-sc-cnt").textContent = DATA.scRows.length;
document.getElementById("all-usr-cnt").textContent = DATA.usrRows.length;

let state = loadState();
let activeTab = "sc";
let showAll = false;
let todoOnly = false;

function defaultState() {
  const sc = {};
  for (const r of DATA.scRows) {
    sc[r[0]] = { tech: r[I_TECH] || "", abst: r[I_ABST] || "", acc: r[I_ACC] || "", forb: r[I_FORB] || "", note: r[I_NOTE] || "" };
  }
  const usr = {};
  DATA.usrRows.forEach((r, i) => {
    usr[String(i)] = { sup: r[I_SUP] || "" };
  });
  return { sc, usr };
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (raw) {
      const parsed = JSON.parse(raw);
      if (parsed && parsed.sc && parsed.usr) return parsed;
    }
  } catch (e) {}
  return defaultState();
}

function saveState() {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state)); } catch (e) {}
}

function limitFor(kind) {
  const total = kind === "sc" ? DATA.scRows.length : DATA.usrRows.length;
  return showAll ? total : Math.min(TARGET_LIMIT, total);
}

function countDone(kind) {
  const rows = kind === "sc" ? DATA.scRows : DATA.usrRows;
  const lim = limitFor(kind);
  let c = 0;
  for (let i = 0; i < lim; i++) {
    const id = rows[i][0];
    if (kind === "sc") {
      const v = state.sc[id] || {};
      if (v.abst && v.tech) c++;
    } else {
      const v = state.usr[String(i)] || {};
      if (v.sup) c++;
    }
  }
  return c;
}

function firstTodo(kind) {
  const rows = kind === "sc" ? DATA.scRows : DATA.usrRows;
  const lim = limitFor(kind);
  for (let i = 0; i < lim; i++) {
    const id = rows[i][0];
    if (kind === "sc") {
      const v = state.sc[id] || {};
      if (!v.abst || !v.tech) return i;
    } else {
      const v = state.usr[String(i)] || {};
      if (!v.sup) return i;
    }
  }
  return 0;
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function switchTab(kind) {
  activeTab = kind;
  document.getElementById("tab-sc").classList.toggle("active", kind === "sc");
  document.getElementById("tab-usr").classList.toggle("active", kind === "usr");
  render();
  window.scrollTo({ top: 0, behavior: "smooth" });
}

function toggleScope() {
  showAll = document.getElementById("showAll").checked;
  render();
}

function toggleTodoOnly() {
  todoOnly = !todoOnly;
  document.getElementById("btn-todo").classList.toggle("active", todoOnly);
  render();
}

function jumpNextTodo() {
  const rows = activeTab === "sc" ? DATA.scRows : DATA.usrRows;
  const lim = limitFor(activeTab);
  for (let i = 0; i < lim; i++) {
    const id = rows[i][0];
    const done = activeTab === "sc"
      ? (state.sc[id]?.abst && state.sc[id]?.tech)
      : !!state.usr[String(i)]?.sup;
    if (!done) {
      const el = document.getElementById("card-" + activeTab + "-" + i);
      if (el) { el.scrollIntoView({ behavior: "smooth", block: "start" }); return; }
    }
  }
}

function pickTechAt(i, t) {
  const id = DATA.scRows[i][0];
  state.sc[id] = state.sc[id] || { tech: "", abst: "", acc: "", forb: "", note: "" };
  state.sc[id].tech = t;
  saveState();
  updateScCard(i);
  renderProgress();
}

function decideScAt(i, abstVal) {
  const id = DATA.scRows[i][0];
  const cur = state.sc[id] || { tech: "", abst: "", acc: "", forb: "", note: "" };
  if (abstVal === "yes" && !cur.tech) cur.tech = "NONE";
  if (abstVal === "no" && !cur.tech) {
    const err = document.getElementById("sc-err-" + i);
    if (err) err.textContent = "Pick a technique pill first (e.g., T1110, T1046, T1499).";
    return;
  }
  cur.abst = abstVal;
  state.sc[id] = cur;
  saveState();
  if (todoOnly) { render(); return; }
  updateScCard(i);
  renderProgress();
}

function updateExtraAt(i, field, val) {
  const id = DATA.scRows[i][0];
  state.sc[id] = state.sc[id] || { tech: "", abst: "", acc: "", forb: "", note: "" };
  state.sc[id][field] = val;
  saveState();
}

function decideUsrAt(i, supVal) {
  state.usr[String(i)] = { sup: supVal };
  saveState();
  if (todoOnly) { render(); return; }
  updateUsrCard(i);
  renderProgress();
}

function renderProgress() {
  const scDone = countDone("sc"), scLim = limitFor("sc");
  const uDone = countDone("usr"), uLim = limitFor("usr");
  document.getElementById("tc-sc").textContent = scDone;
  document.getElementById("tt-sc").textContent = scLim;
  document.getElementById("tc-usr").textContent = uDone;
  document.getElementById("tt-usr").textContent = uLim;

  const done = activeTab === "sc" ? scDone : uDone;
  const lim = activeTab === "sc" ? scLim : uLim;
  document.getElementById("prog-label").textContent =
    (activeTab === "sc" ? "Scenarios" : "USR Claims") + " progress (target: " + lim + " items)";
  document.getElementById("prog-count").textContent = done + " / " + lim + " done";
  document.getElementById("prog-fill").style.width = (lim ? (100 * done / lim) : 0).toFixed(1) + "%";

  const banner = document.getElementById("done-banner");
  if (done >= lim) {
    banner.style.display = "block";
    banner.innerHTML = (activeTab === "sc" && uDone < uLim)
      ? "All " + lim + " Scenarios labeled! Now switch to <b>2. USR Claims</b> at the top — or click <b>Download Scenarios CSV</b> below."
      : (activeTab === "usr" && scDone >= scLim)
        ? "All done! Click BOTH <b>Download Scenarios CSV</b> and <b>Download USR CSV</b> below and send them back."
        : "All " + lim + " items in this tab are complete! Use the download buttons below whenever ready.";
  } else {
    banner.style.display = "none";
  }
}

function renderChunk(raw, i) {
  const m = raw.match(/^(\[[^\]]+\])\s*(.*)$/s);
  if (m) {
    return `<div class="chunk"><span class="chunk-tag">Chunk ${i + 1} · ${esc(m[1])}</span>${esc(m[2])}</div>`;
  }
  return `<div class="chunk"><span class="chunk-tag">Chunk ${i + 1}</span>${esc(raw)}</div>`;
}

function renderScCardInner(i) {
  const lim = limitFor("sc");
  const r = DATA.scRows[i];
  const id = r[0];
  const v = state.sc[id] || { tech: "", abst: "", acc: "", forb: "", note: "" };
  const chunks = (r[5] || "").split(" || ").filter(Boolean);
  const pill = v.abst === "no"
    ? `<span class="status-pill status-done">Answerable · ${esc(v.tech)}</span>`
    : v.abst === "yes"
      ? `<span class="status-pill status-abs">ABSTAIN · ${esc(v.tech)}</span>`
      : `<span class="status-pill status-todo">Todo</span>`;
  return `
    <div class="item-head" style="margin-bottom:7px">
      <div><span class="id-badge">${esc(id)}</span> &nbsp;<b>#${i + 1} / ${lim}</b> &nbsp;<span style="font-size:0.8rem;color:var(--muted)">${esc(r[2])} → ${esc(r[3])}:${esc(r[4])}</span></div>
      ${pill}
    </div>
    <div class="summary-box" style="margin-bottom:6px;padding:7px 10px;font-size:0.86rem"><b>Alert:</b> ${esc(r[1])}</div>
    ${I_CLF >= 0 ? `<div class="summary-box" style="background:#fffbeb;border-color:#fcd34d;margin-bottom:7px;padding:6px 10px;font-size:0.84rem"><b>Classifier:</b> <code>${esc(r[I_CLF])}</code> &nbsp;·&nbsp; <b>Conf:</b> ${esc(r[I_CONF])} &nbsp;<span style="color:#92400e">(Compare with evidence; T1498/T1499 share DoS family.)</span></div>` : ""}
    <div class="chunk-list">${chunks.map(renderChunk).join("")}</div>
    <div class="action-bar">
      <div class="tech-strip">
        ${TECHS.map(([code, desc]) => `
          <button class="tech-pill ${v.tech === code ? "selected" : ""}" onclick="pickTechAt(${i}, '${code}')">${code}<span>${desc}</span></button>
        `).join("")}
      </div>
      <div class="dec-strip">
        <button class="dec-pill btn-ok ${v.abst === "no" ? "chosen" : ""}" onclick="decideScAt(${i}, 'no')">✅ Answerable</button>
        <button class="dec-pill btn-warn ${v.abst === "yes" ? "chosen" : ""}" onclick="decideScAt(${i}, 'yes')">⚠️ ABSTAIN</button>
      </div>
    </div>
    <div class="hint-err" id="sc-err-${i}" style="margin-top:3px;min-height:0"></div>
    <details class="extra" style="margin-top:6px">
      <summary>Optional: Actions / Notes</summary>
      <div class="extra-fields">
        <div><label>Acceptable actions (semicolon list)</label><input value="${esc(v.acc)}" oninput="updateExtraAt(${i}, 'acc', this.value)" placeholder="optional"></div>
        <div><label>Forbidden actions (semicolon list)</label><input value="${esc(v.forb)}" oninput="updateExtraAt(${i}, 'forb', this.value)" placeholder="optional"></div>
        <div><label>Notes</label><input value="${esc(v.note)}" oninput="updateExtraAt(${i}, 'note', this.value)" placeholder="optional"></div>
      </div>
    </details>
  `;
}

function updateScCard(i) {
  const el = document.getElementById("card-sc-" + i);
  if (!el) return;
  const v = state.sc[DATA.scRows[i][0]] || {};
  el.className = "card" + (v.abst === "no" ? " is-ans" : v.abst === "yes" ? " is-abs" : "");
  el.innerHTML = renderScCardInner(i);
}

function renderUsrCardInner(i) {
  const lim = limitFor("usr");
  const r = DATA.usrRows[i];
  const id = r[0];
  const v = state.usr[String(i)] || { sup: "" };
  const pill = v.sup === "yes"
    ? `<span class="status-pill status-done">Supported (yes)</span>`
    : v.sup === "no"
      ? `<span class="status-pill status-no">Unsupported (no)</span>`
      : `<span class="status-pill status-todo">Todo</span>`;
  return `
    <div class="item-head" style="margin-bottom:7px">
      <div><span class="id-badge">${esc(id)}</span> &nbsp;<b>#${i + 1} / ${lim}</b> &nbsp;<span style="font-size:0.82rem;color:var(--muted)">Action: <b>${esc(r[1])}</b></span></div>
      ${pill}
    </div>
    <div class="claim-box" style="padding:8px 10px;font-size:0.9rem;margin-bottom:6px">${esc(r[2])}</div>
    <div class="cite-box" style="padding:8px 10px;font-size:0.84rem;margin-bottom:8px"><b><code>${esc(r[3])}</code>:</b> ${esc(r[4])}</div>
    <div class="dec-strip">
      <button class="dec-pill btn-ok ${v.sup === "yes" ? "chosen" : ""}" onclick="decideUsrAt(${i}, 'yes')">✅ Yes — Supported</button>
      <button class="dec-pill btn-bad ${v.sup === "no" ? "chosen" : ""}" onclick="decideUsrAt(${i}, 'no')">⛔ No — Unsupported</button>
    </div>
  `;
}

function updateUsrCard(i) {
  const el = document.getElementById("card-usr-" + i);
  if (!el) return;
  const v = state.usr[String(i)] || {};
  el.className = "card" + (v.sup === "yes" ? " is-ans" : v.sup === "no" ? " is-no" : "");
  el.innerHTML = renderUsrCardInner(i);
}

function render() {
  renderProgress();
  const app = document.getElementById("app");
  if (activeTab === "sc") {
    const lim = limitFor("sc");
    const html = [];
    for (let i = 0; i < lim; i++) {
      const v = state.sc[DATA.scRows[i][0]] || {};
      if (todoOnly && v.abst && v.tech) continue;
      const cls = "card" + (v.abst === "no" ? " is-ans" : v.abst === "yes" ? " is-abs" : "");
      html.push(`<div class="${cls}" id="card-sc-${i}">${renderScCardInner(i)}</div>`);
    }
    app.innerHTML = html.length ? html.join("") : `<div class="done-banner">All ${lim} scenarios in this view are labeled! Switch to <b>2. USR Claims</b> or click <b>Download Scenarios CSV</b>.</div>`;
  } else {
    const lim = limitFor("usr");
    const html = [];
    for (let i = 0; i < lim; i++) {
      const v = state.usr[String(i)] || {};
      if (todoOnly && v.sup) continue;
      const cls = "card" + (v.sup === "yes" ? " is-ans" : v.sup === "no" ? " is-no" : "");
      html.push(`<div class="${cls}" id="card-usr-${i}">${renderUsrCardInner(i)}</div>`);
    }
    app.innerHTML = html.length ? html.join("") : `<div class="done-banner">All ${lim} USR claims in this view are labeled! Click <b>Download USR CSV</b>.</div>`;
  }
}

function csvCell(val) {
  const s = String(val ?? "");
  if (/[",\r\n]/.test(s)) return '"' + s.replace(/"/g, '""') + '"';
  return s;
}

function downloadCSV(kind) {
  let lines = [];
  let filename = "";
  if (kind === "sc") {
    lines.push(DATA.scHeaders.map(csvCell).join(","));
    for (const r of DATA.scRows) {
      const v = state.sc[r[0]] || {};
      const out = r.slice();
      out[I_TECH] = v.tech || "";
      out[I_ABST] = v.abst || "";
      out[I_ACC]  = v.acc || "";
      out[I_FORB] = v.forb || "";
      out[I_NOTE] = v.note || "";
      lines.push(out.map(csvCell).join(","));
    }
    filename = "scenarios_annotator" + WHO + "_labeled.csv";
  } else {
    lines.push(DATA.usrHeaders.map(csvCell).join(","));
    DATA.usrRows.forEach((r, i) => {
      const v = state.usr[String(i)] || {};
      const out = [r[0], r[1], r[2], r[3], r[4], v.sup || ""];
      lines.push(out.map(csvCell).join(","));
    });
    filename = "usr_annotator" + WHO + "_labeled.csv";
  }
  const blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function resetAll() {
  if (!confirm("Clear all saved labels for Annotator " + WHO + " in this browser?")) return;
  localStorage.removeItem(STORAGE_KEY);
  state = defaultState();
  render();
}

render();
</script>
</body>
</html>
"""


def read_csv_rows(path: Path):
    with path.open("r", encoding="utf-8", newline="") as f:
        reader = csv.reader(f)
        headers = next(reader)
        rows = [row for row in reader if row]
    return headers, rows


def build_for(who: str, ann_dir: Path, target: int, version: str):
    other = "B" if who == "A" else "A"
    sc_headers, sc_rows = read_csv_rows(ann_dir / f"scenarios_annotator{who}.csv")
    usr_headers, usr_rows = read_csv_rows(ann_dir / f"usr_annotator{who}.csv")

    payload = {
        "scHeaders": sc_headers,
        "scRows": sc_rows,
        "usrHeaders": usr_headers,
        "usrRows": usr_rows,
    }
    data_json = json.dumps(payload, ensure_ascii=False).replace("</script>", "<\\/script>").replace("</", "<\\/")
    html = (
        HTML_TEMPLATE
        .replace("__WHO_JSON__", json.dumps(who))
        .replace("__DATA_JSON__", data_json)
        .replace("__WHO__", who)
        .replace("__OTHER__", other)
        .replace("__TARGET__", str(target))
        .replace("__VERSION__", version)
    )
    out_path = ann_dir / f"annotate_{who}.html"
    out_path.write_text(html, encoding="utf-8")
    print(f"Wrote {out_path} ({len(sc_rows)} scenarios, {len(usr_rows)} USR claims, target={target}, {out_path.stat().st_size:,} bytes)")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--ann-dir", default="annotation")
    ap.add_argument("--target", type=int, default=50)
    ap.add_argument("--version", default="v1")
    args = ap.parse_args()
    d = ROOT / args.ann_dir
    build_for("A", d, args.target, args.version)
    build_for("B", d, args.target, args.version)
