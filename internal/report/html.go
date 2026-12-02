package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/yusufaksin/coselimbo/internal/oracle"
)

// WriteHTMLScorecard generates a self-contained static HTML scorecard.
func WriteHTMLScorecard(path string, r *oracle.Report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	rawJSON, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("marshal scorecard json: %w", err)
	}
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	html := strings.Replace(scorecardHTMLTemplate, "__REPORT_JSON__", safeJSON, 1)
	return os.WriteFile(path, []byte(html), 0o644)
}

const scorecardHTMLTemplate = `<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CoseLimbo v0.2.0 - CBOR, COSE &amp; WebAuthn Differential Scorecard</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Crect x='2' y='2' width='60' height='60' rx='14' fill='%2309090b' stroke='%2332323c' stroke-width='3'/%3E%3Cpath d='M32 10 L50 18 V33 C50 44 42 51 32 55 C22 51 14 44 14 33 V18 Z' fill='%23121216' stroke='%234ade80' stroke-width='2.5'/%3E%3Ctext x='32' y='38' text-anchor='middle' font-family='ui-monospace,SFMono-Regular,Menlo,monospace' font-size='18' font-weight='700' fill='%23f4f4f5'%3ECL%3C/text%3E%3C/svg%3E" />
<style>
  :root,
  [data-theme="dark"] {
    --bg: #09090b;
    --surface: #121216;
    --surface-2: #18181d;
    --hover: #1d1d24;
    --border: #23232a;
    --border-strong: #32323c;
    --text: #f4f4f5;
    --text-dim: #a1a1aa;
    --text-muted: #8b8b94;

    --pass-bg: rgba(34, 197, 94, 0.12);
    --pass-fg: #4ade80;
    --pass-bd: rgba(34, 197, 94, 0.32);

    --fail-bg: rgba(239, 68, 68, 0.14);
    --fail-fg: #f87171;
    --fail-bd: rgba(239, 68, 68, 0.38);

    --crash-bg: rgba(249, 115, 22, 0.2);
    --crash-fg: #fb923c;
    --crash-bd: rgba(249, 115, 22, 0.55);

    --ambig-bg: rgba(59, 130, 246, 0.11);
    --ambig-fg: #93c5fd;
    --ambig-bd: rgba(59, 130, 246, 0.28);

    --na-bg: rgba(113, 113, 122, 0.14);
    --na-fg: #71717a;
    --na-bd: rgba(113, 113, 122, 0.3);

    --div-bg: rgba(245, 158, 11, 0.13);
    --div-fg: #fbbf24;
    --div-bd: rgba(245, 158, 11, 0.36);

    --accent: #e4e4e7;
    --accent-soft: rgba(255, 255, 255, 0.06);
    --backdrop: rgba(0, 0, 0, 0.58);
    --code-bg: #0c0c10;
    --shadow: 0 20px 50px rgba(0, 0, 0, 0.65);
  }

  [data-theme="light"] {
    --bg: #f8f8f7;
    --surface: #ffffff;
    --surface-2: #f4f4f5;
    --hover: #efefef;
    --border: #e4e4e7;
    --border-strong: #d4d4d8;
    --text: #18181b;
    --text-dim: #52525b;
    --text-muted: #5c5c66;

    --pass-bg: rgba(22, 163, 74, 0.1);
    --pass-fg: #15803d;
    --pass-bd: rgba(22, 163, 74, 0.3);

    --fail-bg: rgba(220, 38, 38, 0.09);
    --fail-fg: #b91c1c;
    --fail-bd: rgba(220, 38, 38, 0.32);

    --crash-bg: rgba(234, 88, 12, 0.13);
    --crash-fg: #c2410c;
    --crash-bd: rgba(234, 88, 12, 0.45);

    --ambig-bg: rgba(37, 99, 235, 0.08);
    --ambig-fg: #1d4ed8;
    --ambig-bd: rgba(37, 99, 235, 0.25);

    --na-bg: rgba(113, 113, 122, 0.1);
    --na-fg: #71717a;
    --na-bd: rgba(113, 113, 122, 0.26);

    --div-bg: rgba(217, 119, 6, 0.1);
    --div-fg: #b45309;
    --div-bd: rgba(217, 119, 6, 0.32);

    --accent: #18181b;
    --accent-soft: rgba(24, 24, 27, 0.05);
    --backdrop: rgba(24, 24, 27, 0.28);
    --code-bg: #f4f4f5;
    --shadow: 0 20px 50px rgba(24, 24, 27, 0.16);
  }

  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
    line-height: 1.45;
    -webkit-font-smoothing: antialiased;
  }
  :root {
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  }

  /* Sticky Compact Top Bar */
  .topbar {
    position: sticky;
    top: 0;
    z-index: 30;
    background: var(--bg);
    border-bottom: 1px solid var(--border);
  }
  .topbar-inner {
    max-width: 1440px;
    margin: 0 auto;
    padding: 12px 24px;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
  }
  .brand {
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .brand h1 {
    margin: 0;
    font-size: 1.08rem;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .ver-pill {
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 2px 7px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--border-strong);
    color: var(--text-dim);
  }
  .stat-pills {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
  }
  .stat-pill {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    font-family: var(--mono);
    font-size: 0.76rem;
    padding: 4px 10px;
    border-radius: 6px;
    background: var(--surface);
    border: 1px solid var(--border);
    color: var(--text-dim);
  }
  .stat-pill strong {
    color: var(--text);
    font-weight: 700;
  }
  .stat-pill.pill-warn strong { color: var(--div-fg); }
  .stat-pill.pill-crash { border-color: var(--crash-bd); background: var(--crash-bg); }
  .stat-pill.pill-crash strong { color: var(--crash-fg); }

  .top-actions {
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .btn-ghost {
    display: inline-flex;
    align-items: center;
    gap: 6px;
    background: var(--surface);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 0.78rem;
    font-weight: 500;
    text-decoration: none;
    cursor: pointer;
    transition: border-color 0.12s ease, color 0.12s ease;
  }
  .btn-ghost:hover {
    border-color: var(--border-strong);
    color: var(--text);
  }

  .main {
    max-width: 1440px;
    margin: 0 auto;
    padding: 20px 24px 72px;
  }

  /* Highlighted Live Findings Strip (4 compact cards) */
  .strip-label {
    display: flex;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 10px;
  }
  .strip-label h2 {
    margin: 0;
    font-size: 0.76rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: var(--text-muted);
  }
  .gen-ts {
    font-family: var(--mono);
    font-size: 0.72rem;
    color: var(--text-muted);
  }
  .highlights-grid {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 22px;
  }
  @media (max-width: 1120px) {
    .highlights-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  }
  @media (max-width: 640px) {
    .highlights-grid { grid-template-columns: 1fr; }
  }
  .hl-card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
    display: flex;
    flex-direction: column;
    gap: 6px;
  }
  .hl-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 6px;
  }
  .hl-lib {
    font-family: var(--mono);
    font-size: 0.78rem;
    font-weight: 700;
    color: var(--text);
  }
  .hl-title {
    font-size: 0.81rem;
    font-weight: 600;
    color: var(--text);
  }
  .hl-desc {
    font-size: 0.75rem;
    color: var(--text-dim);
    margin: 0;
  }
  .hl-code {
    font-family: var(--mono);
    font-size: 0.7rem;
    color: var(--text-muted);
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 4px;
    padding: 3px 6px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  /* 4 Layer Tabs */
  .tabs-bar {
    display: flex;
    flex-wrap: wrap;
    gap: 4px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 16px;
  }
  .tab-btn {
    background: transparent;
    border: none;
    border-bottom: 2px solid transparent;
    color: var(--text-dim);
    font-size: 0.85rem;
    font-weight: 600;
    padding: 9px 14px;
    cursor: pointer;
    display: inline-flex;
    align-items: center;
    gap: 7px;
    margin-bottom: -1px;
    transition: color 0.12s ease, border-color 0.12s ease;
  }
  .tab-btn:hover { color: var(--text); }
  .tab-btn.active {
    color: var(--text);
    border-bottom-color: var(--text);
  }
  .tab-count {
    font-family: var(--mono);
    font-size: 0.72rem;
    padding: 1px 6px;
    border-radius: 999px;
    background: var(--surface-2);
    border: 1px solid var(--border);
    color: var(--text-muted);
  }
  .tab-btn.active .tab-count {
    color: var(--text);
    border-color: var(--border-strong);
  }

  /* Per-tab compact adapter compliance strip */
  .compliance-strip {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    margin-bottom: 14px;
  }
  .comp-item {
    flex: 1 1 210px;
    max-width: 340px;
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 9px 12px;
  }
  .comp-top {
    display: flex;
    justify-content: space-between;
    align-items: baseline;
    gap: 8px;
    margin-bottom: 3px;
  }
  .comp-name {
    font-family: var(--mono);
    font-size: 0.79rem;
    font-weight: 600;
  }
  .comp-pct {
    font-family: var(--mono);
    font-size: 0.8rem;
    font-weight: 700;
  }
  .comp-sub {
    font-family: var(--mono);
    font-size: 0.7rem;
    color: var(--text-muted);
    display: flex;
    justify-content: space-between;
    margin-bottom: 6px;
  }
  .bar-track {
    width: 100%;
    height: 4px;
    background: var(--surface-2);
    border-radius: 999px;
    overflow: hidden;
  }
  .bar-fill {
    height: 100%;
    border-radius: 999px;
  }

  /* Filter + Search Toolbar */
  .toolbar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
    margin-bottom: 12px;
  }
  .filter-pills {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .filter-pill {
    background: var(--surface);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 5px 10px;
    font-size: 0.78rem;
    font-weight: 500;
    cursor: pointer;
    transition: all 0.12s ease;
  }
  .filter-pill:hover {
    border-color: var(--border-strong);
    color: var(--text);
  }
  .filter-pill.active {
    background: var(--text);
    color: var(--bg);
    border-color: var(--text);
  }
  .search-box {
    background: var(--surface);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 11px;
    font-size: 0.8rem;
    min-width: 260px;
    outline: none;
  }
  .search-box:focus {
    border-color: var(--border-strong);
  }

  /* Legend */
  .legend {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    font-size: 0.73rem;
    color: var(--text-muted);
    margin-bottom: 10px;
  }
  .legend-item {
    display: inline-flex;
    align-items: center;
    gap: 5px;
  }

  /* Matrix Table */
  .table-wrap {
    overflow: auto;
    max-height: calc(100vh - 180px);
    border: 1px solid var(--border);
    border-radius: 8px;
    background: var(--surface);
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.81rem;
  }
  thead th {
    position: sticky;
    top: 0;
    z-index: 20;
    background: var(--surface-2);
    color: var(--text-dim);
    font-weight: 600;
    font-size: 0.72rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    text-align: left;
    padding: 8px 9px;
    border-bottom: 1px solid var(--border);
    box-shadow: inset 0 -1px 0 var(--border);
    white-space: nowrap;
  }
  thead th.col-ad {
    text-align: center;
    font-family: var(--mono);
    text-transform: none;
    letter-spacing: 0;
    font-size: 0.72rem;
  }
  tbody tr {
    border-bottom: 1px solid var(--border);
    cursor: pointer;
    transition: background 0.08s ease;
  }
  tbody tr:last-child { border-bottom: none; }
  tbody tr:hover { background: var(--hover); }
  tbody tr.selected { background: var(--accent-soft); }
  td {
    padding: 7px 9px;
    vertical-align: middle;
  }
  .td-center { text-align: center; }
  .case-id {
    font-family: var(--mono);
    font-size: 0.78rem;
    font-weight: 600;
    color: var(--text);
  }
  .case-title {
    font-size: 0.74rem;
    color: var(--text-muted);
    margin-top: 2px;
  }
  .rfc-txt {
    font-family: var(--mono);
    font-size: 0.73rem;
    color: var(--text-dim);
    white-space: nowrap;
  }
  .sub-meta {
    display: block;
    font-family: var(--mono);
    font-size: 0.66rem;
    color: var(--text-muted);
    margin-top: 2px;
    max-width: 130px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    margin-left: auto;
    margin-right: auto;
  }

  /* Semantic Badges */
  .badge {
    display: inline-block;
    font-family: var(--mono);
    font-size: 0.69rem;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 4px;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .b-pass  { background: var(--pass-bg);  color: var(--pass-fg);  border-color: var(--pass-bd); }
  .b-fail  { background: var(--fail-bg);  color: var(--fail-fg);  border-color: var(--fail-bd); }
  .b-crash { background: var(--crash-bg); color: var(--crash-fg); border-color: var(--crash-bd); }
  .b-ambig { background: var(--ambig-bg); color: var(--ambig-fg); border-color: var(--ambig-bd); }
  .b-na    { background: var(--na-bg);    color: var(--na-fg);    border-color: var(--na-bd); }
  .b-div   { background: var(--div-bg);   color: var(--div-fg);   border-color: var(--div-bd); }
  .b-exp   { background: var(--surface-2); color: var(--text-dim); border-color: var(--border); }

  .flags-col {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: 3px;
  }

  .empty-state {
    padding: 36px 20px;
    text-align: center;
    color: var(--text-muted);
    font-size: 0.86rem;
  }

  /* Right Slide-Over Inspector Drawer */
  .drawer-backdrop {
    position: fixed;
    inset: 0;
    z-index: 50;
    background: var(--backdrop);
    opacity: 0;
    pointer-events: none;
    transition: opacity 0.18s ease;
  }
  .drawer-backdrop.open {
    opacity: 1;
    pointer-events: auto;
  }
  .drawer {
    position: fixed;
    top: 0;
    right: 0;
    bottom: 0;
    z-index: 60;
    width: min(580px, 95vw);
    background: var(--surface);
    border-left: 1px solid var(--border);
    box-shadow: var(--shadow);
    transform: translateX(100%);
    transition: transform 0.2s cubic-bezier(0.16, 1, 0.3, 1);
    display: flex;
    flex-direction: column;
  }
  .drawer.open {
    transform: translateX(0);
  }
  .drawer-head {
    padding: 16px 20px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: flex-start;
    justify-content: space-between;
    gap: 12px;
  }
  .drawer-id {
    font-family: var(--mono);
    font-size: 0.92rem;
    font-weight: 700;
    word-break: break-all;
  }
  .drawer-sub {
    font-size: 0.78rem;
    color: var(--text-dim);
    margin-top: 3px;
  }
  .drawer-body {
    padding: 18px 20px 32px;
    overflow-y: auto;
    display: flex;
    flex-direction: column;
    gap: 14px;
  }
  .kv-row {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    align-items: center;
  }
  .desc-p {
    margin: 0;
    font-size: 0.83rem;
    color: var(--text-dim);
  }
  .callout {
    padding: 9px 12px;
    border-radius: 6px;
    font-family: var(--mono);
    font-size: 0.76rem;
    word-break: break-word;
  }
  .callout-crash { background: var(--crash-bg); border: 1px solid var(--crash-bd); color: var(--crash-fg); }
  .callout-fail  { background: var(--fail-bg);  border: 1px solid var(--fail-bd);  color: var(--fail-fg); }
  .callout-div   { background: var(--div-bg);   border: 1px solid var(--div-bd);   color: var(--div-fg); }

  .hex-panel {
    background: var(--code-bg);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
  }
  .hex-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    margin-bottom: 6px;
    font-family: var(--mono);
    font-size: 0.7rem;
    color: var(--text-muted);
  }
  .hex-body {
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--text-dim);
    word-break: break-all;
    max-height: 140px;
    overflow-y: auto;
  }

  .ad-list {
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .ad-card {
    background: var(--surface-2);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 10px 12px;
  }
  .ad-card-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 8px;
    margin-bottom: 4px;
  }
  .ad-card-name {
    font-family: var(--mono);
    font-size: 0.8rem;
    font-weight: 700;
  }
  .ad-kv {
    font-family: var(--mono);
    font-size: 0.72rem;
    color: var(--text-dim);
    margin-top: 3px;
    word-break: break-all;
  }
  .ad-err {
    font-family: var(--mono);
    font-size: 0.72rem;
    margin-top: 6px;
    padding: 6px 8px;
    border-radius: 4px;
    background: var(--code-bg);
    border: 1px solid var(--border);
    color: var(--fail-fg);
    word-break: break-word;
  }
  .ad-err.is-crash {
    color: var(--crash-fg);
    border-color: var(--crash-bd);
    background: var(--crash-bg);
  }
</style>
</head>
<body>

<header class="topbar">
  <div class="topbar-inner">
    <div class="brand">
      <h1>CoseLimbo</h1>
      <span class="ver-pill">v0.2.0</span>
    </div>
    <div class="stat-pills" id="stat-pills"></div>
    <div class="top-actions">
      <button type="button" class="btn-ghost" id="theme-toggle" aria-label="Toggle light or dark theme">Light Mode</button>
      <a class="btn-ghost" href="https://github.com/yusufaksin/coselimbo" target="_blank" rel="noopener noreferrer">GitHub</a>
    </div>
  </div>
</header>

<main class="main">
  <div class="strip-label">
    <h2>Highlighted Live Findings</h2>
    <span class="gen-ts" id="gen-ts"></span>
  </div>
  <section class="highlights-grid" id="highlights-grid"></section>

  <nav class="tabs-bar" id="tabs-bar" role="tablist"></nav>

  <section class="compliance-strip" id="compliance-strip"></section>

  <div class="toolbar">
    <div class="filter-pills" id="filter-pills"></div>
    <input type="search" id="search-box" class="search-box" placeholder="Search ID, title, RFC, error..." />
  </div>

  <div class="legend">
    <span class="legend-item"><span class="badge b-pass">&#10003; PASS</span> Matches Expected</span>
    <span class="legend-item"><span class="badge b-fail">&#10007; FAIL</span> Violates Expected</span>
    <span class="legend-item"><span class="badge b-crash">CRASH</span> Unhandled Panic / OOB</span>
    <span class="legend-item"><span class="badge b-ambig">AMBIGUOUS</span> Spec-ambiguous</span>
    <span class="legend-item"><span class="badge b-na">N/A</span> Unsupported</span>
  </div>

  <div class="table-wrap" id="table-wrap"></div>
</main>

<div class="drawer-backdrop" id="drawer-backdrop"></div>
<aside class="drawer" id="drawer" aria-hidden="true">
  <div class="drawer-head">
    <div>
      <div class="drawer-id" id="drawer-id"></div>
      <div class="drawer-sub" id="drawer-sub"></div>
    </div>
    <button type="button" class="btn-ghost" id="drawer-close">Close</button>
  </div>
  <div class="drawer-body" id="drawer-body"></div>
</aside>

<script>
const REPORT = __REPORT_JSON__;

const LAYERS = [
  { kind: 'webauthn_attestation', label: 'WebAuthn Registration' },
  { kind: 'webauthn_assertion',   label: 'WebAuthn Login' },
  { kind: 'cose_sign1',           label: 'COSE_Sign1' },
  { kind: 'cbor',                 label: 'CBOR / COSE_Key' }
];

const HIGHLIGHTS = [
  {
    lib: 'ugorji/go/codec v1.3.2',
    badge: 'DATA CORRUPTION',
    badgeCls: 'b-fail',
    title: '17B Stale Tail-Byte Corruption',
    desc: 'Duplicate CBOR map key changing indef-bstr to indef-array overwrites slice prefix, returning corrupted h\'01026262\'.',
    code: 'a30127035f426161426262ff039f0102ff'
  },
  {
    lib: '@simplewebauthn/server v14.1.0',
    badge: 'CRASH / DoS',
    badgeCls: 'b-crash',
    title: 'CBOR Tag, Empty x5c & TPM Crashes',
    desc: 'Unhandled TypeError on CBOR-tagged attestationObject (.get is not a function), empty x5c:[], and DataView OOB RangeError in TPM.',
    code: 'TypeError / RangeError (5 corpus + fuzz)'
  },
  {
    lib: 'fido2-lib v4.0.2',
    badge: 'CRASH / DoS',
    badgeCls: 'b-crash',
    title: '27B Login Truncation & TPM OOB',
    desc: 'Truncated <37B login authData and malformed TPM certInfo/pubArea throw unhandled DataView RangeError crashes.',
    code: 'RangeError: Offset outside DataView bounds'
  },
  {
    lib: 'ldclabs/cose v1.4.0',
    badge: 'SPEC VIOLATION',
    badgeCls: 'b-div',
    title: 'Tag 98 / Tag 999 Confusion',
    desc: 'key/cbor.go omits TagsMd: TagsForbidden on fxamacker/cbor DecOptions (TagsAllowed default), so key.UnmarshalCBOR silently unwraps Tag 98 and Tag 999 as COSE_Sign1.',
    code: 'cose-wrong-tag-98 / cose-wrong-tag-999'
  }
];

let activeKind = (LAYERS.find(l => REPORT.cases.some(c => c.kind === l.kind)) || LAYERS[0]).kind;
let activeFilter = 'all';
let searchQuery = '';
let selectedCaseID = null;

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, v);
    }
  }
  if (children) {
    for (const ch of (Array.isArray(children) ? children : [children])) {
      if (ch == null) continue;
      node.appendChild(typeof ch === 'string' ? document.createTextNode(ch) : ch);
    }
  }
  return node;
}

// Semantic PASS / FAIL badge formatting based on Expected vs actual Status.
function formatVerdictCell(expected, status) {
  if (status === 'ERROR') {
    return { text: 'CRASH', cls: 'badge b-crash' };
  }
  if (status === 'UNSUPPORTED') {
    return { text: 'N/A', cls: 'badge b-na' };
  }
  if (expected === 'ACCEPT' || expected === 'REJECT') {
    if (status === expected) {
      return { text: '\u2713 ' + status, cls: 'badge b-pass' };
    }
    return { text: '\u2717 ' + status, cls: 'badge b-fail' };
  }
  // SPEC_AMBIGUOUS -> neutral blue/slate
  return { text: status, cls: 'badge b-ambig' };
}

function pctColor(pct) {
  if (pct >= 85) return 'var(--pass-fg)';
  if (pct >= 65) return 'var(--div-fg)';
  return 'var(--fail-fg)';
}

function initTheme() {
  let saved = 'dark';
  try {
    const stored = localStorage.getItem('coselimbo-theme');
    if (stored === 'light' || stored === 'dark') saved = stored;
  } catch (_) {}
  applyTheme(saved);
  document.getElementById('theme-toggle').addEventListener('click', () => {
    const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
    const next = cur === 'dark' ? 'light' : 'dark';
    applyTheme(next);
    try { localStorage.setItem('coselimbo-theme', next); } catch (_) {}
  });
}

function applyTheme(theme) {
  document.documentElement.setAttribute('data-theme', theme);
  document.getElementById('theme-toggle').textContent = theme === 'dark' ? 'Light Mode' : 'Dark Mode';
}

function renderTopBarAndHighlights() {
  const s = REPORT.summary;
  const pills = document.getElementById('stat-pills');
  pills.innerHTML = '';

  const items = [
    { label: 'Cases', val: s.total_cases, cls: '' },
    { label: 'Adapters', val: REPORT.adapters.length, cls: '' },
    { label: 'Divergences', val: s.total_divergences, cls: s.total_divergences > 0 ? 'pill-warn' : '' },
    { label: 'Crashes', val: s.crash_cases || 0, cls: (s.crash_cases || 0) > 0 ? 'pill-crash' : '' }
  ];
  for (const it of items) {
    pills.appendChild(el('span', { className: 'stat-pill ' + it.cls }, [
      el('strong', { textContent: String(it.val) }),
      document.createTextNode(' ' + it.label)
    ]));
  }

  document.getElementById('gen-ts').textContent = 'Snapshot ' + REPORT.generated_at;

  const grid = document.getElementById('highlights-grid');
  grid.innerHTML = '';
  for (const h of HIGHLIGHTS) {
    grid.appendChild(el('article', { className: 'hl-card' }, [
      el('div', { className: 'hl-head' }, [
        el('span', { className: 'hl-lib', textContent: h.lib }),
        el('span', { className: 'badge ' + h.badgeCls, textContent: h.badge })
      ]),
      el('div', { className: 'hl-title', textContent: h.title }),
      el('p', { className: 'hl-desc', textContent: h.desc }),
      el('div', { className: 'hl-code', title: h.code, textContent: h.code })
    ]));
  }
}

function renderTabs() {
  const bar = document.getElementById('tabs-bar');
  bar.innerHTML = '';
  for (const layer of LAYERS) {
    const count = REPORT.cases.filter(c => c.kind === layer.kind).length;
    if (count === 0) continue;
    bar.appendChild(el('button', {
      type: 'button',
      role: 'tab',
      'aria-selected': activeKind === layer.kind ? 'true' : 'false',
      className: 'tab-btn' + (activeKind === layer.kind ? ' active' : ''),
      onClick: () => {
        activeKind = layer.kind;
        activeFilter = 'all';
        renderTabs();
        renderComplianceStrip();
        renderFilters();
        renderTable();
      }
    }, [
      document.createTextNode(layer.label),
      el('span', { className: 'tab-count', textContent: String(count) })
    ]));
  }
}

function renderComplianceStrip() {
  const strip = document.getElementById('compliance-strip');
  strip.innerHTML = '';
  const adapters = REPORT.adapters.filter(a => a.supported_kind === activeKind);
  for (const ad of adapters) {
    const st = (REPORT.summary.per_adapter || {})[ad.name] || {};
    const pct = typeof st.compliance_pct === 'number' ? st.compliance_pct : 0;
    const fill = el('div', { className: 'bar-fill' });
    fill.style.width = pct + '%';
    fill.style.background = pctColor(pct);

    const errText = (st.error || 0) > 0 ? (' · CRASH:' + st.error) : '';
    const unsText = (st.unsupported || 0) > 0 ? (' · N/A:' + st.unsupported) : '';

    strip.appendChild(el('div', { className: 'comp-item' }, [
      el('div', { className: 'comp-top' }, [
        el('span', { className: 'comp-name', textContent: ad.name }),
        el('span', { className: 'comp-pct', style: 'color:' + pctColor(pct), textContent: pct.toFixed(1) + '%' })
      ]),
      el('div', { className: 'comp-sub' }, [
        el('span', { textContent: ad.language + ' · ' + (st.spec_compliant || 0) + '/' + (st.spec_expected || 0) + ' RFC' }),
        el('span', { textContent: 'A:' + (st.accept || 0) + ' R:' + (st.reject || 0) + unsText + errText })
      ]),
      el('div', { className: 'bar-track' }, [fill])
    ]));
  }
}

function layerCases() {
  return REPORT.cases.filter(c => c.kind === activeKind);
}

function renderFilters() {
  const lc = layerCases();
  const defs = [
    ['all', 'All (' + lc.length + ')'],
    ['divergences', 'Divergences (' + lc.filter(c => c.verdict === 'DIVERGENCE').length + ')'],
    ['violations', 'Spec Violations (' + lc.filter(c => c.spec_violation).length + ')'],
    ['crashes', 'Crashes (' + lc.filter(c => c.crash_detected).length + ')']
  ];
  const container = document.getElementById('filter-pills');
  container.innerHTML = '';
  for (const [key, label] of defs) {
    container.appendChild(el('button', {
      type: 'button',
      className: 'filter-pill' + (activeFilter === key ? ' active' : ''),
      textContent: label,
      onClick: () => {
        activeFilter = key;
        renderFilters();
        renderTable();
      }
    }));
  }
}

function matchesSearchAndFilter(c) {
  if (activeFilter === 'divergences' && c.verdict !== 'DIVERGENCE') return false;
  if (activeFilter === 'violations' && !c.spec_violation) return false;
  if (activeFilter === 'crashes' && !c.crash_detected) return false;

  if (searchQuery) {
    const q = searchQuery.toLowerCase();
    const hay = [
      c.id, c.title, c.category, c.rfc_ref, c.expected, c.description,
      ...(c.divergence_reasons || []),
      c.spec_violation_note || '',
      ...Object.values(c.results || {}).map(r => (r.error || '') + ' ' + (r.parsed_alg || ''))
    ].join(' ').toLowerCase();
    if (!hay.includes(q)) return false;
  }
  return true;
}

function renderTable() {
  const wrap = document.getElementById('table-wrap');
  wrap.innerHTML = '';

  const adapters = REPORT.adapters.filter(a => a.supported_kind === activeKind);
  const cases = layerCases().filter(matchesSearchAndFilter);

  if (cases.length === 0) {
    wrap.appendChild(el('div', { className: 'empty-state', textContent: 'No test cases match the active filter and search query.' }));
    return;
  }

  const headCells = [
    el('th', { textContent: 'Case' }),
    el('th', { textContent: 'RFC' }),
    el('th', { textContent: 'Expected' }),
    el('th', { textContent: 'Flags' }),
    ...adapters.map(a => el('th', { className: 'col-ad', textContent: a.name }))
  ];

  const tbody = el('tbody');
  for (const c of cases) {
    const flags = [];
    if (c.crash_detected) {
      flags.push(el('span', { className: 'badge b-crash', textContent: 'CRASH' }));
    }
    if (c.verdict === 'DIVERGENCE') {
      flags.push(el('span', { className: 'badge b-div', textContent: 'DIVERGENCE' }));
    }
    if (c.spec_violation) {
      flags.push(el('span', { className: 'badge b-fail', textContent: 'SPEC_VIOLATION' }));
    }
    if (flags.length === 0) {
      flags.push(el('span', { className: 'badge b-exp', textContent: 'AGREE' }));
    }

    const rowCells = [
      el('td', {}, [
        el('div', { className: 'case-id', textContent: c.id }),
        el('div', { className: 'case-title', textContent: c.title })
      ]),
      el('td', { className: 'rfc-txt', textContent: c.rfc_ref }),
      el('td', {}, [el('span', { className: 'badge b-exp', textContent: c.expected })]),
      el('td', {}, [el('div', { className: 'flags-col' }, flags)])
    ];

    for (const ad of adapters) {
      const r = (c.results || {})[ad.name] || { status: 'ERROR' };
      const cell = formatVerdictCell(c.expected, r.status);
      const cellNodes = [el('span', { className: cell.cls, textContent: cell.text })];
      if (r.status === 'ACCEPT' && r.parsed_alg) {
        cellNodes.push(el('span', { className: 'sub-meta', title: r.parsed_alg, textContent: r.parsed_alg }));
      }
      rowCells.push(el('td', { className: 'td-center' }, cellNodes));
    }

    tbody.appendChild(el('tr', {
      'data-case-id': c.id,
      className: selectedCaseID === c.id ? 'selected' : '',
      onClick: () => openDrawer(c, adapters)
    }, rowCells));
  }

  wrap.appendChild(el('table', {}, [
    el('thead', {}, [el('tr', {}, headCells)]),
    tbody
  ]));
}

function updateSelectedRow() {
  const rows = document.querySelectorAll('#table-wrap tbody tr[data-case-id]');
  for (const row of rows) {
    row.classList.toggle('selected', row.getAttribute('data-case-id') === selectedCaseID);
  }
}

async function copyHexText(text) {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (_) {}
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return Boolean(ok);
  } catch (_) {
    return false;
  }
}

function openDrawer(c, adapters) {
  selectedCaseID = c.id;
  updateSelectedRow();

  document.getElementById('drawer-id').textContent = c.id;
  document.getElementById('drawer-sub').textContent = c.title;

  const body = document.getElementById('drawer-body');
  body.innerHTML = '';

  body.appendChild(el('div', { className: 'kv-row' }, [
    el('span', { className: 'badge b-exp', textContent: c.kind }),
    el('span', { className: 'badge b-exp', textContent: c.rfc_ref }),
    el('span', { className: 'badge b-exp', textContent: 'Expected: ' + c.expected })
  ]));

  body.appendChild(el('p', { className: 'desc-p', textContent: c.description }));

  if (c.crash_detected) {
    body.appendChild(el('div', {
      className: 'callout callout-crash',
      textContent: 'CRASH / POTENTIAL DoS CVE: ' + (c.crash_adapters || []).join(', ')
    }));
  }
  if (c.spec_violation && c.spec_violation_note) {
    body.appendChild(el('div', {
      className: 'callout callout-fail',
      textContent: 'SPEC_VIOLATION: ' + c.spec_violation_note
    }));
  }
  if (c.divergence_reasons && c.divergence_reasons.length > 0) {
    body.appendChild(el('div', {
      className: 'callout callout-div',
      textContent: 'DIVERGENCE: ' + c.divergence_reasons.join(' | ')
    }));
  }

  const byteLen = Math.floor((c.input_hex || '').length / 2);
  const copyBtn = el('button', {
    type: 'button',
    className: 'btn-ghost',
    textContent: 'Copy Hex',
    onClick: async () => {
      const ok = await copyHexText(c.input_hex || '');
      copyBtn.textContent = ok ? 'Copied' : 'Copy failed';
      setTimeout(() => { copyBtn.textContent = 'Copy Hex'; }, 1400);
    }
  });
  body.appendChild(el('div', { className: 'hex-panel' }, [
    el('div', { className: 'hex-head' }, [
      el('span', { textContent: 'RAW WIRE HEX (' + byteLen + ' bytes)' }),
      copyBtn
    ]),
    el('div', { className: 'hex-body', textContent: c.input_hex || '' })
  ]));

  const adList = el('div', { className: 'ad-list' });
  for (const ad of adapters) {
    const r = (c.results || {})[ad.name] || { status: 'ERROR', error: 'missing response' };
    const cell = formatVerdictCell(c.expected, r.status);
    const cardNodes = [
      el('div', { className: 'ad-card-head' }, [
        el('span', { className: 'ad-card-name', textContent: ad.name }),
        el('span', { className: cell.cls, textContent: cell.text })
      ]),
      el('div', { className: 'ad-kv', textContent: ad.language + ' · ' + ad.library })
    ];
    if (r.parsed_alg) cardNodes.push(el('div', { className: 'ad-kv', textContent: 'parsed_alg: ' + r.parsed_alg }));
    if (r.parsed_kid) cardNodes.push(el('div', { className: 'ad-kv', textContent: 'parsed_kid: ' + r.parsed_kid }));
    if (r.credential_id) cardNodes.push(el('div', { className: 'ad-kv', textContent: 'credential_id: ' + r.credential_id }));
    if (r.payload_hex) cardNodes.push(el('div', { className: 'ad-kv', textContent: 'payload_hex: ' + r.payload_hex }));
    if (r.error) {
      cardNodes.push(el('div', {
        className: 'ad-err' + (r.status === 'ERROR' ? ' is-crash' : ''),
        textContent: r.error
      }));
    }
    adList.appendChild(el('div', { className: 'ad-card' }, cardNodes));
  }
  body.appendChild(adList);

  document.getElementById('drawer-backdrop').classList.add('open');
  const drawer = document.getElementById('drawer');
  drawer.classList.add('open');
  drawer.setAttribute('aria-hidden', 'false');
}

function closeDrawer() {
  selectedCaseID = null;
  document.getElementById('drawer-backdrop').classList.remove('open');
  const drawer = document.getElementById('drawer');
  drawer.classList.remove('open');
  drawer.setAttribute('aria-hidden', 'true');
  updateSelectedRow();
}

document.getElementById('drawer-close').addEventListener('click', closeDrawer);
document.getElementById('drawer-backdrop').addEventListener('click', closeDrawer);
document.addEventListener('keydown', (ev) => {
  if (ev.key === 'Escape' && selectedCaseID !== null) closeDrawer();
});
document.getElementById('search-box').addEventListener('input', (ev) => {
  searchQuery = ev.target.value.trim();
  renderTable();
});

initTheme();
renderTopBarAndHighlights();
renderTabs();
renderComplianceStrip();
renderFilters();
renderTable();
</script>
</body>
</html>
`
