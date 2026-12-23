"""Self-contained interactive HTML report.

One file, no external assets: inline CSS, inline JavaScript, inline SVG icons. The
findings table, KPI cards and charts are server-rendered HTML so the report stays fully
readable with scripting disabled and prints cleanly; the inline script only adds
filtering, sorting and the light/dark toggle on top of that markup.

Every string that comes from a manifest, lockfile or finding goes through
:func:`html.escape` (text and attributes alike), and the document contains no
timestamp, random id or ``http://`` URL, so two renders of one scan are byte-identical.
See docs/REPORT.md for the layout and interaction contract.
"""

from __future__ import annotations

import html
import json
import math
from collections import Counter

from .analyzer import CATEGORY_CAPS, CATEGORY_LABELS, Analysis, Finding
from .model import Severity
from .paths import display_path
from .version import __version__

VERDICTS = {
    "A": "ship it",
    "B": "minor cleanup",
    "C": "needs work",
    "D": "risky",
    "F": "do not ship",
}

GRADE_CLASS = {
    "A": "ok",
    "B": "ok",
    "C": "warn",
    "D": "bad",
    "F": "bad",
}

LICENCE_LABELS = {
    "public-domain": "Public domain",
    "permissive": "Permissive",
    "weak-copyleft": "Weak copyleft",
    "copyleft": "Copyleft",
    "proprietary": "Proprietary",
    "unknown": "Unknown",
}

RING_RADIUS = 52
RING_CIRCUMFERENCE = 2 * math.pi * RING_RADIUS

STYLE = """
*,*::before,*::after{box-sizing:border-box}
:root{
  --bg:#070b13;--panel:#0d1524;--panel-2:#101a2c;--line:#1c2940;--line-soft:#152033;
  --text:#e4ebf5;--muted:#93a4bd;--faint:#64748b;
  --accent:#38bdf8;--accent-soft:rgba(56,189,248,.14);
  --ok:#34d399;--ok-bg:rgba(52,211,153,.14);
  --warn:#fbbf24;--warn-bg:rgba(251,191,36,.13);
  --bad:#fb7185;--bad-bg:rgba(251,113,133,.14);
  --c-critical:#ff5d73;--c-critical-bg:rgba(255,93,115,.14);
  --c-high:#ff9a62;--c-high-bg:rgba(255,154,98,.14);
  --c-medium:#fbbf24;--c-medium-bg:rgba(251,191,36,.13);
  --c-low:#38bdf8;--c-low-bg:rgba(56,189,248,.13);
  --c-info:#94a3b8;--c-info-bg:rgba(148,163,184,.14);
  --topbar-bg:rgba(8,13,22,.84);
  --glow:radial-gradient(1100px 480px at 12% -12%,rgba(56,189,248,.13),transparent 62%),
         radial-gradient(900px 420px at 96% -18%,rgba(52,211,153,.09),transparent 58%);
  --shadow:0 18px 40px rgba(0,0,0,.35);
  --mono:ui-monospace,SFMono-Regular,"Cascadia Mono",Consolas,"Liberation Mono",monospace;
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  color-scheme:dark;
}
html[data-theme="light"]{
  --bg:#f2f5fb;--panel:#ffffff;--panel-2:#f7f9fd;--line:#d9e2ef;--line-soft:#e8eef7;
  --text:#0f1b2d;--muted:#4d5f78;--faint:#7a8aa0;
  --accent:#0284c7;--accent-soft:rgba(2,132,199,.10);
  --ok:#047857;--ok-bg:rgba(4,120,87,.11);
  --warn:#a16207;--warn-bg:rgba(161,98,7,.12);
  --bad:#c81e3a;--bad-bg:rgba(200,30,58,.10);
  --c-critical:#c81e3a;--c-critical-bg:rgba(200,30,58,.10);
  --c-high:#c2410c;--c-high-bg:rgba(194,65,12,.10);
  --c-medium:#a16207;--c-medium-bg:rgba(161,98,7,.12);
  --c-low:#0369a1;--c-low-bg:rgba(3,105,161,.10);
  --c-info:#475569;--c-info-bg:rgba(71,85,105,.12);
  --topbar-bg:rgba(255,255,255,.86);
  --glow:radial-gradient(1100px 480px at 12% -12%,rgba(2,132,199,.08),transparent 62%),
         radial-gradient(900px 420px at 96% -18%,rgba(4,120,87,.07),transparent 58%);
  --shadow:0 14px 30px rgba(15,23,42,.08);
  color-scheme:light;
}
html:not(.js) .js-only{display:none !important}
body{margin:0;min-height:100vh;background-color:var(--bg);background-image:var(--glow);
     background-repeat:no-repeat;color:var(--text);font:14px/1.55 var(--sans);
     -webkit-font-smoothing:antialiased}
a{color:var(--accent)}
.mono{font-family:var(--mono)}
.sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
.topbar{position:sticky;top:0;z-index:20;display:flex;align-items:center;justify-content:space-between;
  gap:16px;padding:11px 28px;border-bottom:1px solid var(--line);background:var(--topbar-bg);
  backdrop-filter:blur(12px)}
.brand{display:flex;align-items:center;gap:10px;font-size:15px;font-weight:700;letter-spacing:.2px}
.brand svg{color:var(--accent)}
.ver{font:600 11px/1 var(--mono);padding:4px 7px;border-radius:999px;border:1px solid var(--line);
  color:var(--muted);background:var(--panel-2)}
.top-right{display:flex;align-items:center;gap:10px}
.eco{font:600 11.5px/1 var(--mono);text-transform:uppercase;letter-spacing:.09em;padding:6px 9px;
  border-radius:6px;background:var(--accent-soft);color:var(--accent)}
.btn{display:inline-flex;align-items:center;gap:6px;font:600 12px/1 var(--sans);color:var(--muted);
  background:var(--panel-2);border:1px solid var(--line);border-radius:8px;padding:7px 10px;cursor:pointer}
.btn:hover{color:var(--text);border-color:var(--accent)}
.btn svg{width:14px;height:14px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round}
.btn:focus-visible,.search input:focus-visible,select:focus-visible,.chip:focus-visible,
.ev summary:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.wrap{max-width:1180px;margin:0 auto;padding:26px 28px 52px}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:var(--shadow)}
.hero{position:relative;overflow:hidden;padding:26px 28px 24px}
.hero::before{content:"";position:absolute;inset:0 0 auto 0;height:2px;
  background:linear-gradient(90deg,var(--accent),transparent 62%)}
.hero-head{display:flex;justify-content:space-between;align-items:flex-start;gap:28px;flex-wrap:wrap}
.eyebrow{display:inline-flex;align-items:center;gap:9px;font:600 11px/1 var(--sans);
  letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.eyebrow .dot{width:7px;height:7px;border-radius:50%;background:var(--accent);
  box-shadow:0 0 0 4px var(--accent-soft)}
h1{margin:10px 0 3px;font-size:26px;line-height:1.2;letter-spacing:-.2px}
.path{margin:0;font:12.5px/1.5 var(--mono);color:var(--muted);word-break:break-all}
.meta{margin:6px 0 0;font-size:12.5px;color:var(--muted)}
.sep{color:var(--faint);margin:0 4px}
.scorecard{display:flex;align-items:center;gap:22px;flex-wrap:wrap}
.ring-wrap{position:relative;width:132px;height:132px;flex:none}
.ring-track{fill:none;stroke:var(--line-soft);stroke-width:10}
.ring-fill{fill:none;stroke-width:10;stroke-linecap:round;transition:stroke-dashoffset .7s ease}
.g-a,.g-b{stroke:var(--ok)}
.g-c{stroke:var(--warn)}
.g-d,.g-f{stroke:var(--bad)}
.ring-label{position:absolute;inset:0;display:flex;align-items:center;justify-content:center;gap:2px}
.score-num{font:700 40px/1 var(--mono);letter-spacing:-1px}
.score-of{font:600 13px/1 var(--mono);color:var(--faint);transform:translateY(9px)}
.score-meta{display:flex;flex-direction:column;align-items:flex-start;gap:9px}
.grade{display:inline-flex;align-items:center;font:700 11.5px/1 var(--sans);letter-spacing:.07em;
  text-transform:uppercase;padding:6px 11px;border-radius:999px}
.grade.ok{background:var(--ok-bg);color:var(--ok)}
.grade.warn{background:var(--warn-bg);color:var(--warn)}
.grade.bad{background:var(--bad-bg);color:var(--bad)}
.verdict{font-size:14px;color:var(--muted)}
.verdict b{color:var(--text);font-weight:650}
.lost{font:12.5px/1 var(--mono);color:var(--faint)}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin-top:22px}
.kpi{background:var(--panel-2);border:1px solid var(--line);border-radius:12px;padding:11px 13px}
.kpi b{display:block;font:700 21px/1.15 var(--mono)}
.kpi span{display:block;margin-top:5px;font:600 10.5px/1.25 var(--sans);letter-spacing:.09em;
  text-transform:uppercase;color:var(--muted)}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px;margin-top:16px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:16px 18px;
  box-shadow:var(--shadow)}
.card-head{display:flex;align-items:baseline;justify-content:space-between;gap:10px;margin-bottom:14px}
h3{margin:0;font-size:12px;letter-spacing:.09em;text-transform:uppercase;color:var(--muted)}
.card-sub{font:11.5px/1 var(--mono);color:var(--faint);white-space:nowrap}
.bar-row{display:grid;grid-template-columns:120px 1fr 46px;align-items:center;gap:10px;padding:4px 0}
.bar-label{font:12px/1.2 var(--mono);color:var(--muted);overflow:hidden;text-overflow:ellipsis;
  white-space:nowrap}
.bar-track{height:9px;border-radius:99px;background:var(--line-soft);overflow:hidden}
.bar-fill{height:100%;border-radius:99px;background:linear-gradient(90deg,var(--accent),var(--ok));
  transition:width .6s ease}
.bar-fill.pen{background:linear-gradient(90deg,var(--bad),var(--warn))}
.bar-val{font:700 12px/1 var(--mono);text-align:right}
.stack{display:flex;height:12px;border-radius:99px;overflow:hidden;background:var(--line-soft);
  margin-bottom:14px}
.stack span{height:100%}
.lc-public-domain{background:#2dd4bf}
.lc-permissive{background:#34d399}
.lc-weak-copyleft{background:#fbbf24}
.lc-copyleft{background:#fb923c}
.lc-proprietary{background:#f87171}
.lc-unknown{background:#64748b}
.legend{list-style:none;margin:0;padding:0;display:grid;gap:7px}
.legend li{display:grid;grid-template-columns:10px 1fr auto;gap:9px;align-items:center;font-size:12.5px}
.legend .swatch{width:10px;height:10px;border-radius:3px}
.lg-name{color:var(--muted)}
.lg-val{font:600 12px/1 var(--mono)}
.dupes{list-style:none;margin:0;padding:0;display:grid;gap:8px}
.dupes li{display:flex;justify-content:space-between;gap:12px;align-items:baseline;font-size:12.5px;
  padding-bottom:8px;border-bottom:1px dashed var(--line-soft)}
.dupes li:last-child{border-bottom:0;padding-bottom:0}
.dupes code{font:600 12.5px/1 var(--mono);word-break:break-all}
.vers{font:12px/1.3 var(--mono);color:var(--muted);text-align:right}
.stack-col{display:grid;gap:14px;align-content:start}
.kv{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:7px 16px}
.kv div{display:flex;justify-content:space-between;gap:8px;align-items:baseline;font-size:12.5px;
  border-bottom:1px dashed var(--line-soft);padding-bottom:6px}
.kv span{color:var(--muted)}
.kv b{font:700 12.5px/1 var(--mono)}
.empty{margin:4px 0 0;font-size:12.5px;color:var(--muted)}
.empty.ok{color:var(--ok)}
.findings{margin-top:28px}
.section-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;flex-wrap:wrap;
  margin-bottom:12px}
h2{margin:0;font-size:17px;letter-spacing:-.1px}
.count-badge{display:inline-block;margin-left:6px;font:700 11px/1 var(--mono);padding:4px 7px;
  border-radius:999px;background:var(--accent-soft);color:var(--accent);vertical-align:2px}
.hint{margin:0;font-size:12.5px;color:var(--muted)}
.toolbar{display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:12px}
.search{position:relative;flex:1 1 250px;min-width:210px;display:flex;align-items:center}
.search svg{position:absolute;left:11px;width:15px;height:15px;fill:none;stroke:var(--faint);
  stroke-width:2;stroke-linecap:round;pointer-events:none}
.search input{width:100%;padding:9px 38px 9px 34px;border-radius:10px;border:1px solid var(--line);
  background:var(--panel);color:var(--text);font:13px/1.2 var(--sans)}
.search input::placeholder{color:var(--faint)}
.search kbd{position:absolute;right:10px;font:600 10.5px/1 var(--mono);color:var(--faint);
  border:1px solid var(--line);border-radius:5px;padding:3px 5px;background:var(--panel-2)}
.chips{display:flex;gap:6px;flex-wrap:wrap}
.chip{display:inline-flex;align-items:center;gap:6px;font:600 11.5px/1 var(--sans);padding:7px 10px;
  border-radius:999px;border:1px solid var(--line);background:var(--panel);color:var(--muted);
  cursor:pointer;transition:border-color .15s,color .15s,background .15s}
.chip b{font:700 11px/1 var(--mono)}
.chip:hover{color:var(--text)}
.chip[aria-pressed="true"]{color:var(--text);border-color:var(--accent);background:var(--accent-soft)}
.chip[data-sev="critical"]::before,.chip[data-sev="high"]::before,.chip[data-sev="medium"]::before,
.chip[data-sev="low"]::before,.chip[data-sev="info"]::before{content:"";width:7px;height:7px;
  border-radius:50%}
.chip[data-sev="critical"]::before{background:var(--c-critical)}
.chip[data-sev="high"]::before{background:var(--c-high)}
.chip[data-sev="medium"]::before{background:var(--c-medium)}
.chip[data-sev="low"]::before{background:var(--c-low)}
.chip[data-sev="info"]::before{background:var(--c-info)}
.select{display:inline-flex;align-items:center;gap:7px;font-size:12px;color:var(--muted)}
.select select{font:600 12px/1 var(--sans);padding:7px 9px;border-radius:9px;border:1px solid var(--line);
  background:var(--panel);color:var(--text)}
.count{margin-left:auto;font:600 12px/1 var(--mono);color:var(--muted);white-space:nowrap}
.table-wrap{background:var(--panel);border:1px solid var(--line);border-radius:14px;
  box-shadow:var(--shadow);overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
thead th{text-align:left;padding:11px 14px;font:600 10.5px/1 var(--sans);letter-spacing:.1em;
  text-transform:uppercase;color:var(--muted);background:var(--panel-2);border-bottom:1px solid var(--line);
  white-space:nowrap}
tbody td{padding:13px 14px;vertical-align:top;border-bottom:1px solid var(--line-soft)}
tbody tr:last-child td{border-bottom:0}
tr.finding{--row:var(--c-info)}
tr.finding.sev-critical{--row:var(--c-critical)}
tr.finding.sev-high{--row:var(--c-high)}
tr.finding.sev-medium{--row:var(--c-medium)}
tr.finding.sev-low{--row:var(--c-low)}
tr.finding.sev-info{--row:var(--c-info)}
tr.finding td:first-child{box-shadow:inset 3px 0 0 var(--row)}
tr.finding:hover{background:var(--panel-2)}
.col-sev{width:98px}
.col-cat{width:152px}
.col-pkg{width:196px}
.pill{display:inline-block;font:700 10.5px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase;
  padding:5px 8px;border-radius:6px;white-space:nowrap}
.pill-critical{color:var(--c-critical);background:var(--c-critical-bg)}
.pill-high{color:var(--c-high);background:var(--c-high-bg)}
.pill-medium{color:var(--c-medium);background:var(--c-medium-bg)}
.pill-low{color:var(--c-low);background:var(--c-low-bg)}
.pill-info{color:var(--c-info);background:var(--c-info-bg)}
.tag{display:inline-block;font:600 11px/1.25 var(--mono);color:var(--muted);background:var(--panel-2);
  border:1px solid var(--line);border-radius:6px;padding:4px 7px}
.col-pkg code{font:600 12.5px/1.45 var(--mono);word-break:break-word}
.ftitle{font-weight:650;font-size:13.5px;line-height:1.4}
.fdetail{margin-top:3px;color:var(--muted);font-size:12.5px;line-height:1.5}
.ffix{margin-top:6px;display:flex;gap:7px;align-items:baseline;font-size:12.5px;color:var(--ok)}
.fix-tag{flex:none;font:700 10px/1 var(--mono);letter-spacing:.08em;text-transform:uppercase;
  padding:3px 5px;border-radius:4px;background:var(--ok-bg);color:var(--ok)}
.ev{margin-top:7px;font-size:12px;color:var(--muted)}
.ev summary{cursor:pointer;font:600 10.5px/1 var(--mono);letter-spacing:.06em;text-transform:uppercase;
  color:var(--faint)}
.ev summary:hover{color:var(--accent)}
.ev pre{margin:7px 0 0;padding:10px 12px;background:var(--panel-2);border:1px solid var(--line);
  border-radius:8px;font:11.5px/1.5 var(--mono);color:var(--muted);white-space:pre-wrap;
  word-break:break-word}
.empty-row td{padding:26px 14px;text-align:center;color:var(--muted)}
.clean{display:flex;gap:14px;align-items:center;padding:20px 24px;border-radius:14px;
  border:1px solid var(--line);background:var(--panel);box-shadow:var(--shadow)}
.clean .tick{width:38px;height:38px;flex:none;border-radius:50%;background:var(--ok-bg);color:var(--ok);
  display:flex;align-items:center;justify-content:center}
.clean .tick svg{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:2.4;
  stroke-linecap:round;stroke-linejoin:round}
.clean b{display:block;font-size:14.5px}
.clean span{font-size:12.5px;color:var(--muted)}
.notes{margin-top:24px}
.notes h2{font-size:12px;letter-spacing:.09em;text-transform:uppercase;color:var(--muted);
  margin:0 0 9px}
.notes ul{list-style:none;margin:0;padding:0;display:grid;gap:6px}
.notes li{position:relative;padding-left:16px;font-size:12.5px;color:var(--muted)}
.notes li::before{content:"";position:absolute;left:2px;top:7px;width:5px;height:5px;
  border-radius:50%;background:var(--faint)}
footer{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);display:flex;
  justify-content:space-between;gap:12px;flex-wrap:wrap;font-size:12px;color:var(--faint)}
footer code{font-family:var(--mono)}
@media (max-width:720px){
  .topbar{padding:10px 16px}
  .wrap{padding:18px 16px 40px}
  .hero{padding:20px 18px}
  .col-cat{display:none}
  .grid{grid-template-columns:1fr}
}
@media print{
  body{background:#fff;color:#000}
  .topbar,.toolbar,.js-only{display:none !important}
  .panel,.card,.table-wrap,.clean{box-shadow:none;border-color:#ccc;background:#fff}
  .wrap{max-width:none;padding:0}
  tr.finding{background:#fff !important}
}
@media (prefers-reduced-motion:reduce){
  *{transition:none !important;animation:none !important}
}
"""

SCRIPT = """
(function () {
  var doc = document.documentElement;
  doc.classList.add("js");
  var KEY = "dep-radar-theme";
  function stored() { try { return localStorage.getItem(KEY); } catch (e) { return null; } }
  function save(value) { try { localStorage.setItem(KEY, value); } catch (e) {} }
  var saved = stored();
  if (saved === "light" || saved === "dark") doc.setAttribute("data-theme", saved);
  var toggle = document.getElementById("theme-toggle");
  function syncTheme() {
    if (!toggle) return;
    var light = doc.getAttribute("data-theme") === "light";
    toggle.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
    var text = toggle.querySelector(".theme-text");
    if (text) text.textContent = light ? "Dark" : "Light";
  }
  if (toggle) toggle.addEventListener("click", function () {
    var next = doc.getAttribute("data-theme") === "light" ? "dark" : "light";
    doc.setAttribute("data-theme", next);
    save(next);
    syncTheme();
  });
  syncTheme();

  var table = document.getElementById("findings-table");
  if (!table) return;
  var tbody = table.querySelector("tbody");
  var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr.finding"));
  var emptyRow = document.getElementById("empty-row");
  var input = document.getElementById("q");
  var catSelect = document.getElementById("cat");
  var sortSelect = document.getElementById("sort");
  var countOut = document.getElementById("count");
  var chips = Array.prototype.slice.call(document.querySelectorAll(".chip[data-sev]"));
  var state = { sev: "all", cat: "all", sort: "rank", q: "" };

  function attr(row, name) { return row.getAttribute(name) || ""; }
  function apply() {
    var terms = state.q.toLowerCase().split(/\\s+/).filter(Boolean);
    var shown = 0;
    rows.forEach(function (row) {
      var hay = attr(row, "data-search");
      var ok = (state.sev === "all" || attr(row, "data-sev") === state.sev) &&
               (state.cat === "all" || attr(row, "data-cat") === state.cat) &&
               terms.every(function (term) { return hay.indexOf(term) !== -1; });
      row.hidden = !ok;
      if (ok) shown += 1;
    });
    if (emptyRow) emptyRow.hidden = shown !== 0;
    if (countOut) countOut.textContent = shown + " of " + rows.length + " findings";
  }
  function order() {
    var mode = state.sort;
    var sorted = rows.slice().sort(function (a, b) {
      var tie = (+attr(a, "data-idx")) - (+attr(b, "data-idx"));
      if (mode === "package") {
        return attr(a, "data-pkg").localeCompare(attr(b, "data-pkg")) || tie;
      }
      if (mode === "category") {
        return (attr(a, "data-cat") + " " + attr(a, "data-pkg"))
          .localeCompare(attr(b, "data-cat") + " " + attr(b, "data-pkg")) || tie;
      }
      return ((+attr(a, "data-rank")) - (+attr(b, "data-rank"))) || tie;
    });
    sorted.forEach(function (row) { tbody.insertBefore(row, emptyRow || null); });
  }
  chips.forEach(function (chip) {
    chip.addEventListener("click", function () {
      state.sev = attr(chip, "data-sev") || "all";
      chips.forEach(function (other) {
        other.setAttribute("aria-pressed", other === chip ? "true" : "false");
      });
      apply();
    });
  });
  if (input) input.addEventListener("input", function () { state.q = input.value || ""; apply(); });
  if (catSelect) catSelect.addEventListener("change", function () {
    state.cat = catSelect.value;
    apply();
  });
  if (sortSelect) sortSelect.addEventListener("change", function () {
    state.sort = sortSelect.value;
    order();
  });
  document.addEventListener("keydown", function (event) {
    if (!input) return;
    var tag = (event.target && event.target.tagName) || "";
    if (event.key === "/" && tag !== "INPUT" && tag !== "SELECT" && tag !== "TEXTAREA") {
      event.preventDefault();
      input.focus();
      input.select();
    } else if (event.key === "Escape" && document.activeElement === input) {
      input.value = "";
      state.q = "";
      apply();
      input.blur();
    }
  });
  apply();
})();
"""

RADAR_ICON = (
    '<svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" '
    'stroke-width="1.7" stroke-linecap="round" aria-hidden="true">'
    '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.5"/>'
    '<path d="M12 12 18.6 5.4"/>'
    '<circle cx="15.3" cy="9.7" r="1.05" fill="currentColor" stroke="none"/></svg>'
)

SEARCH_ICON = (
    '<svg viewBox="0 0 24 24" aria-hidden="true">'
    '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/></svg>'
)

THEME_ICON = (
    '<svg viewBox="0 0 24 24" aria-hidden="true">'
    '<circle cx="12" cy="12" r="4.2"/>'
    '<path d="M12 2.5v2.2M12 19.3v2.2M4.2 4.2l1.6 1.6M18.2 18.2l1.6 1.6'
    'M2.5 12h2.2M19.3 12h2.2M4.2 19.8l1.6-1.6M18.2 5.8l1.6-1.6"/></svg>'
)

TICK_ICON = (
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M5 12.8l4.4 4.4L19 6.8"/></svg>'
)


def _e(value: object) -> str:
    """Escape text for element content and quoted attribute values."""
    return html.escape(str(value), quote=True)


def _severity_counts(analysis: Analysis) -> dict[Severity, int]:
    counts: dict[Severity, int] = Counter(finding.severity for finding in analysis.findings)
    return counts


def _category_counts(analysis: Analysis) -> list[tuple[str, int]]:
    counts = Counter(finding.category for finding in analysis.findings)
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))


def _source_scan_line(analysis: Analysis) -> str:
    scan = analysis.import_scan
    if scan.files_scanned == 0:
        return "source scan skipped \u2014 unused direct dependencies are not reported"
    parts = [str(scan.files_scanned) + " files"]
    kinds = []
    if scan.python_files:
        kinds.append(str(scan.python_files) + " python")
    if scan.js_files:
        kinds.append(str(scan.js_files) + " js")
    if kinds:
        parts.append("(" + ", ".join(kinds) + ")")
    return (
        "source scan "
        + " ".join(parts)
        + " \u00b7 "
        + str(len(scan.modules))
        + " modules imported"
    )


def _kpi(label: str, value: object) -> str:
    return (
        '<div class="kpi"><b>' + _e(value) + "</b><span>" + _e(label) + "</span></div>"
    )


def _score_card(analysis: Analysis) -> str:
    score = analysis.score
    grade = analysis.grade
    circumference = RING_CIRCUMFERENCE
    offset = circumference * (1 - score / 100)
    ring = (
        '<div class="ring-wrap">'
        '<svg viewBox="0 0 120 120" width="132" height="132" role="img" '
        'aria-label="Supply-chain score '
        + _e(score)
        + ' out of 100, grade '
        + _e(grade)
        + '">'
        '<circle class="ring-track" cx="60" cy="60" r="'
        + str(RING_RADIUS)
        + '"/>'
        '<circle class="ring-fill g-'
        + _e(grade.lower())
        + '" cx="60" cy="60" r="'
        + str(RING_RADIUS)
        + '" stroke-dasharray="'
        + format(circumference, ".1f")
        + '" stroke-dashoffset="'
        + format(offset, ".1f")
        + '" transform="rotate(-90 60 60)"/>'
        "</svg>"
        '<div class="ring-label"><span class="score-num">'
        + _e(score)
        + '</span><span class="score-of">/100</span></div>'
        "</div>"
    )
    meta = (
        '<div class="score-meta">'
        '<span class="grade '
        + GRADE_CLASS[grade]
        + '">Grade '
        + _e(grade)
        + "</span>"
        '<span class="verdict">Verdict <b>'
        + _e(VERDICTS[grade])
        + "</b></span>"
        '<span class="lost">100 \u2212 '
        + _e(100 - score)
        + ' pts lost</span>'
        "</div>"
    )
    return '<div class="scorecard">' + ring + meta + "</div>"


def _kpis(analysis: Analysis) -> str:
    stats = analysis.stats
    cards = [
        ("Packages", stats.total),
        ("Direct", stats.direct),
        ("Transitive", stats.transitive),
        ("Max depth", stats.max_depth),
        ("Mean depth", stats.mean_depth),
        ("Duplicates", stats.duplicate_versions),
        ("Advisories", analysis.advisories_checked),
        ("Findings", len(analysis.findings)),
    ]
    return '<div class="kpis">' + "".join(_kpi(label, value) for label, value in cards) + "</div>"


def _depth_card(analysis: Analysis) -> str:
    histogram = analysis.stats.depth_histogram
    head = (
        '<div class="card-head"><h3>Dependency depth</h3>'
        '<span class="card-sub">max '
        + _e(analysis.stats.max_depth)
        + " \u00b7 mean "
        + _e(analysis.stats.mean_depth)
        + "</span></div>"
    )
    if not histogram:
        return '<section class="card">' + head + '<p class="empty">No resolved packages.</p></section>'
    peak = max(histogram.values()) or 1
    rows = []
    for depth in sorted(histogram):
        count = histogram[depth]
        percent = round(100 * count / peak, 1)
        rows.append(
            '<div class="bar-row"><span class="bar-label">depth '
            + _e(depth)
            + '</span><div class="bar-track"><div class="bar-fill" style="width:'
            + format(percent, ".1f")
            + '%"></div></div><span class="bar-val">'
            + _e(count)
            + "</span></div>"
        )
    note = ""
    if analysis.stats.orphaned:
        note = (
            '<p class="empty">'
            + _e(len(analysis.stats.orphaned))
            + " package(s) are unreachable from the project root.</p>"
        )
    return '<section class="card">' + head + "".join(rows) + note + "</section>"


def _licence_card(analysis: Analysis) -> str:
    summary = analysis.licence_summary
    total = sum(summary.values())
    head = (
        '<div class="card-head"><h3>Licences</h3>'
        '<span class="card-sub">'
        + _e(total)
        + " packages</span></div>"
    )
    if not total:
        return '<section class="card">' + head + '<p class="empty">No packages.</p></section>'
    ordered = sorted(summary.items(), key=lambda item: (-item[1], item[0]))
    segments = []
    legend = []
    for category, count in ordered:
        share = 100 * count / total
        label = LICENCE_LABELS.get(category, category)
        css = "lc-" + category
        segments.append(
            '<span class="'
            + _e(css)
            + '" style="width:'
            + format(share, ".1f")
            + '%" title="'
            + _e(label + ": " + str(count) + " packages (" + format(share, ".1f") + "%)")
            + '"></span>'
        )
        legend.append(
            '<li><span class="swatch '
            + _e(css)
            + '"></span><span class="lg-name">'
            + _e(label)
            + '</span><span class="lg-val">'
            + _e(count)
            + " \u00b7 "
            + format(share, ".1f")
            + "%</span></li>"
        )
    return (
        '<section class="card">'
        + head
        + '<div class="stack">'
        + "".join(segments)
        + '</div><ul class="legend">'
        + "".join(legend)
        + "</ul></section>"
    )


def _penalty_card(analysis: Analysis) -> str:
    lost = 100 - analysis.score
    head = (
        '<div class="card-head"><h3>Where the points went</h3>'
        '<span class="card-sub">'
        + ("" if not analysis.penalties else "100 \u2212 " + _e(lost) + " = " + _e(analysis.score))
        + "</span></div>"
    )
    if not analysis.penalties:
        return (
            '<section class="card">'
            + head
            + '<p class="empty ok">Nothing lost \u2014 no penalty-bearing findings.</p></section>'
        )
    peak = max(points for _, points in analysis.penalties) or 1.0
    rows = []
    for category, points in analysis.penalties:
        percent = round(100 * points / peak, 1)
        label = CATEGORY_LABELS.get(category, category)
        cap = CATEGORY_CAPS.get(category)
        title = label + " \u2212" + str(points) + (" (cap " + str(cap) + ")" if cap else "")
        rows.append(
            '<div class="bar-row"><span class="bar-label" title="'
            + _e(title)
            + '">'
            + _e(category)
            + '</span><div class="bar-track"><div class="bar-fill pen" style="width:'
            + format(percent, ".1f")
            + '%"></div></div><span class="bar-val">\u2212'
            + _e(points)
            + "</span></div>"
        )
    return '<section class="card">' + head + "".join(rows) + "</section>"


def _duplicate_card(analysis: Analysis) -> str:
    duplicates = analysis.stats.duplicates
    head = (
        '<div class="card-head"><h3>Duplicate versions</h3>'
        '<span class="card-sub">'
        + _e(len(duplicates))
        + " packages</span></div>"
    )
    if not duplicates:
        return (
            '<section class="card">'
            + head
            + '<p class="empty ok">No duplicate versions.</p></section>'
        )
    items = []
    names = sorted(duplicates)
    for name in names[:8]:
        items.append(
            "<li><code>"
            + _e(name)
            + '</code><span class="vers">'
            + _e(" / ".join(duplicates[name]))
            + "</span></li>"
        )
    more = ""
    if len(names) > 8:
        more = '<p class="empty">\u2026 and ' + _e(len(names) - 8) + " more</p>"
    return (
        '<section class="card">'
        + head
        + '<ul class="dupes">'
        + "".join(items)
        + "</ul>"
        + more
        + "</section>"
    )


def _coverage_card(analysis: Analysis) -> str:
    scan = analysis.import_scan
    head = (
        '<div class="card-head"><h3>Scan coverage</h3>'
        '<span class="card-sub">source import scan</span></div>'
    )
    if scan.files_scanned == 0:
        return (
            '<section class="card">'
            + head
            + '<p class="empty">Source import scanning was not run for this scan.</p></section>'
        )
    rows = [
        ("Files scanned", scan.files_scanned),
        ("Python files", scan.python_files),
        ("JS/TS files", scan.js_files),
        ("Modules imported", len(scan.modules)),
    ]
    cells = "".join(
        "<div><span>" + _e(label) + "</span><b>" + _e(value) + "</b></div>"
        for label, value in rows
    )
    return '<section class="card">' + head + '<div class="kv">' + cells + "</div></section>"


def _toolbar(analysis: Analysis) -> str:
    counts = _severity_counts(analysis)
    total = len(analysis.findings)
    chips = [
        '<button class="chip" type="button" data-sev="all" aria-pressed="true">All <b>'
        + _e(total)
        + "</b></button>"
    ]
    for severity in Severity:
        if severity not in counts:
            continue
        chips.append(
            '<button class="chip" type="button" data-sev="'
            + _e(severity.value)
            + '" aria-pressed="false">'
            + _e(severity.value.capitalize())
            + " <b>"
            + _e(counts[severity])
            + "</b></button>"
        )
    options = ['<option value="all">All categories (' + _e(total) + ")</option>"]
    for category, count in _category_counts(analysis):
        options.append(
            '<option value="'
            + _e(category)
            + '">'
            + _e(CATEGORY_LABELS.get(category, category))
            + " ("
            + _e(count)
            + ")</option>"
        )
    return (
        '<div class="toolbar js-only" role="group" aria-label="Filter findings">'
        '<div class="search">'
        + SEARCH_ICON
        + '<input id="q" type="search" placeholder="Search package, finding or fix" '
        'aria-label="Search findings" autocomplete="off" spellcheck="false">'
        "<kbd>/</kbd></div>"
        '<div class="chips" role="group" aria-label="Severity filter">'
        + "".join(chips)
        + "</div>"
        '<label class="select"><span>Category</span>'
        '<select id="cat">'
        + "".join(options)
        + "</select></label>"
        '<label class="select"><span>Sort</span>'
        '<select id="sort"><option value="rank">Severity</option>'
        '<option value="package">Package A\u2013Z</option>'
        '<option value="category">Category</option></select></label>'
        '<output id="count" class="count" aria-live="polite">'
        + _e(total)
        + " of "
        + _e(total)
        + " findings</output>"
        "</div>"
    )


def _search_blob(finding: Finding) -> str:
    parts = [
        finding.package,
        finding.category,
        finding.severity.value,
        finding.title,
        finding.detail,
        finding.suggestion,
    ]
    return " ".join(part for part in parts if part).lower()


def _finding_row(index: int, finding: Finding) -> str:
    severity = finding.severity.value
    cells = [
        '<td class="col-sev"><span class="pill pill-'
        + _e(severity)
        + '">'
        + _e(severity)
        + "</span></td>",
        '<td class="col-cat"><span class="tag">' + _e(finding.category) + "</span></td>",
        '<td class="col-pkg"><code>' + _e(finding.package) + "</code></td>",
    ]
    body = ['<div class="ftitle">' + _e(finding.title) + "</div>"]
    if finding.detail:
        body.append('<div class="fdetail">' + _e(finding.detail) + "</div>")
    if finding.suggestion:
        body.append(
            '<div class="ffix"><span class="fix-tag">fix</span><span>'
            + _e(finding.suggestion)
            + "</span></div>"
        )
    if finding.evidence:
        evidence = json.dumps(finding.evidence, indent=2, ensure_ascii=False, sort_keys=True)
        body.append(
            '<details class="ev"><summary>Evidence</summary><pre>'
            + _e(evidence)
            + "</pre></details>"
        )
    cells.append('<td class="col-body">' + "".join(body) + "</td>")
    return (
        '<tr class="finding sev-'
        + _e(severity)
        + '" data-sev="'
        + _e(severity)
        + '" data-cat="'
        + _e(finding.category)
        + '" data-pkg="'
        + _e(finding.package)
        + '" data-rank="'
        + _e(finding.severity.rank)
        + '" data-idx="'
        + _e(index)
        + '" data-search="'
        + _e(_search_blob(finding))
        + '">'
        + "".join(cells)
        + "</tr>"
    )


def _findings_section(analysis: Analysis) -> str:
    total = len(analysis.findings)
    head = (
        '<div class="section-head"><h2 id="findings-title">Findings'
        '<span class="count-badge">'
        + _e(total)
        + "</span></h2>"
        '<p class="hint">Ordered by severity. Each row names the package, why it matters and the fix.</p>'
        "</div>"
    )
    if not analysis.findings:
        clean = (
            '<div class="clean"><span class="tick">'
            + TICK_ICON
            + "</span><div><b>No findings</b>"
            "<span>Every check ran and this tree came back clean.</span></div></div>"
        )
        return '<section class="findings" aria-labelledby="findings-title">' + head + clean + "</section>"
    rows = "".join(_finding_row(index, finding) for index, finding in enumerate(analysis.findings))
    empty_row = (
        '<tr id="empty-row" class="empty-row" hidden>'
        '<td colspan="4">No findings match the current filter.</td></tr>'
    )
    return (
        '<section class="findings" aria-labelledby="findings-title">'
        + head
        + _toolbar(analysis)
        + '<div class="table-wrap"><table id="findings-table">'
        "<thead><tr>"
        '<th scope="col">Severity</th><th scope="col">Category</th>'
        '<th scope="col">Package</th><th scope="col">Finding &amp; fix</th>'
        "</tr></thead><tbody>"
        + rows
        + empty_row
        + "</tbody></table></div></section>"
    )


def _notes_section(analysis: Analysis) -> str:
    notes = list(analysis.project.warnings)
    if analysis.import_scan.files_scanned == 0:
        notes.append(
            "Source import scanning was not run, so unused direct dependencies were not checked."
        )
    if not notes:
        return ""
    items = "".join("<li>" + _e(note) + "</li>" for note in notes)
    return '<section class="notes"><h2>Scan notes</h2><ul>' + items + "</ul></section>"


def render_html(analysis: Analysis) -> str:
    """Render the self-contained interactive HTML report for *analysis*."""
    project = analysis.project
    stats = analysis.stats
    name = project.root.name or "project"
    lock = project.lockfile or "none"
    if project.lockfile_version:
        lock += " (v" + str(project.lockfile_version) + ")"
    manifests = ", ".join(project.manifests) or "none"
    hero = (
        '<section class="hero panel">'
        '<div class="hero-head">'
        "<div>"
        '<div class="eyebrow"><span class="dot"></span>Offline supply-chain audit'
        '<span class="sep">\u00b7</span><span class="mono">'
        + _e(project.ecosystem.value)
        + "</span></div>"
        "<h1>"
        + _e(name)
        + "</h1>"
        '<p class="path">'
        + _e(display_path(project.root))
        + "</p>"
        '<p class="meta">manifests <span class="mono">'
        + _e(manifests)
        + '</span><span class="sep">\u00b7</span>lockfile <span class="mono">'
        + _e(lock)
        + "</span></p>"
        '<p class="meta">'
        + _e(_source_scan_line(analysis))
        + "</p>"
        "</div>"
        + _score_card(analysis)
        + "</div>"
        + _kpis(analysis)
        + "</section>"
    )
    cards = (
        '<div class="grid">'
        + _depth_card(analysis)
        + _licence_card(analysis)
        + _penalty_card(analysis)
        + '<div class="stack-col">'
        + _duplicate_card(analysis)
        + _coverage_card(analysis)
        + "</div>"
        + "</div>"
    )
    title = "dep-radar report \u2013 " + name
    return (
        "<!doctype html>\n"
        '<html lang="en" data-theme="dark">\n<head>\n'
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        '<meta name="color-scheme" content="dark light">\n'
        '<meta name="description" content="Offline supply-chain audit report generated by dep-radar '
        + _e(__version__)
        + '">\n'
        "<title>"
        + _e(title)
        + "</title>\n<style>"
        + STYLE
        + "</style>\n</head>\n<body>\n"
        '<header class="topbar">'
        '<div class="brand">'
        + RADAR_ICON
        + "<span>dep-radar</span>"
        '<span class="ver">v'
        + _e(__version__)
        + "</span></div>"
        '<div class="top-right">'
        '<span class="eco">'
        + _e(project.ecosystem.value)
        + "</span>"
        '<button id="theme-toggle" class="btn js-only" type="button" '
        'aria-label="Switch to light theme">'
        + THEME_ICON
        + '<span class="theme-text">Light</span></button>'
        "</div></header>\n"
        '<main class="wrap">\n'
        + hero
        + "\n"
        + cards
        + "\n"
        + _findings_section(analysis)
        + "\n"
        + _notes_section(analysis)
        + "\n"
        '<footer><span>Generated offline by dep-radar '
        + _e(__version__)
        + " \u00b7 no network access \u00b7 deterministic output \u00b7 "
        + _e(stats.total)
        + " packages analysed</span>"
        "<span>Score: 100 \u2212 capped per-category penalties, see <code>docs/SCORING.md</code></span>"
        "</footer>\n"
        "</main>\n<script>"
        + SCRIPT
        + "</script>\n</body>\n</html>\n"
    )
