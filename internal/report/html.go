package report

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/DelaxSS/coselimbo/internal/oracle"
)

// WriteHTMLScorecard generates a zero-dependency, single-file, dark-themed
// interactive HTML scorecard inspired by x509-limbo (ready for GitHub Pages).
func WriteHTMLScorecard(path string, r *oracle.Report) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}

	rawJSON, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("marshal scorecard json: %w", err)
	}
	// Prevent embedded JSON from prematurely closing the <script> tag.
	safeJSON := strings.ReplaceAll(string(rawJSON), "</", `<\/`)

	html := strings.Replace(scorecardHTMLTemplate, "__REPORT_JSON__", safeJSON, 1)
	return os.WriteFile(path, []byte(html), 0o644)
}

const scorecardHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CoseLimbo — CBOR, COSE &amp; WebAuthn Differential Scorecard</title>
<style>
  :root {
    --bg: #0b0f17;
    --bg-elev: #111827;
    --bg-card: #141c2b;
    --bg-hover: #1b2538;
    --border: #243044;
    --text: #e5e7eb;
    --text-dim: #94a3b8;
    --text-muted: #64748b;
    --accept-bg: rgba(16, 185, 129, 0.14);
    --accept-fg: #34d399;
    --accept-bd: rgba(16, 185, 129, 0.38);
    --reject-bg: rgba(244, 63, 94, 0.12);
    --reject-fg: #fb7185;
    --reject-bd: rgba(244, 63, 94, 0.34);
    --unsup-bg: rgba(100, 116, 139, 0.16);
    --unsup-fg: #94a3b8;
    --unsup-bd: rgba(100, 116, 139, 0.38);
    --err-bg: rgba(234, 88, 12, 0.18);
    --err-fg: #fb923c;
    --err-bd: rgba(234, 88, 12, 0.45);
    --div-bg: rgba(245, 158, 11, 0.16);
    --div-fg: #fbbf24;
    --div-bd: rgba(245, 158, 11, 0.42);
    --viol-bg: rgba(239, 68, 68, 0.18);
    --viol-fg: #f87171;
    --viol-bd: rgba(239, 68, 68, 0.48);
    --accent: #38bdf8;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, Helvetica, Arial, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    line-height: 1.45;
  }
  .container {
    max-width: 1480px;
    margin: 0 auto;
    padding: 24px 20px 64px;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    align-items: baseline;
    justify-content: space-between;
    gap: 12px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 20px;
  }
  header h1 {
    margin: 0;
    font-size: 1.55rem;
    letter-spacing: -0.02em;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .logo-tag {
    font-size: 0.72rem;
    font-family: var(--mono);
    padding: 3px 8px;
    border-radius: 999px;
    background: rgba(56, 189, 248, 0.14);
    color: var(--accent);
    border: 1px solid rgba(56, 189, 248, 0.35);
    text-transform: uppercase;
  }
  .meta-line {
    font-size: 0.82rem;
    color: var(--text-dim);
    font-family: var(--mono);
  }
  .summary-grid {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }
  .card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .card .label {
    font-size: 0.75rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    margin-bottom: 6px;
  }
  .card .value {
    font-size: 1.75rem;
    font-weight: 700;
    font-family: var(--mono);
  }
  .card .sub {
    font-size: 0.78rem;
    color: var(--text-muted);
    margin-top: 4px;
  }
  .val-div { color: var(--div-fg); }
  .val-viol { color: var(--viol-fg); }
  .val-ok { color: var(--accept-fg); }
  .val-accent { color: var(--accent); }

  .section-title {
    font-size: 0.92rem;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--text-dim);
    margin: 22px 0 10px;
    display: flex;
    align-items: center;
    justify-content: space-between;
  }
  .adapters-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(245px, 1fr));
    gap: 10px;
    margin-bottom: 22px;
  }
  .adapter-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
  }
  .adapter-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 6px;
    margin-bottom: 4px;
  }
  .adapter-name {
    font-family: var(--mono);
    font-weight: 600;
    font-size: 0.86rem;
  }
  .adapter-pct {
    font-family: var(--mono);
    font-weight: 700;
    font-size: 0.85rem;
  }
  .adapter-lib {
    font-size: 0.74rem;
    color: var(--text-muted);
    font-family: var(--mono);
    margin-bottom: 8px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }
  .bar-track {
    width: 100%;
    height: 6px;
    background: #1f2937;
    border-radius: 999px;
    overflow: hidden;
    margin-bottom: 7px;
  }
  .bar-fill {
    height: 100%;
    border-radius: 999px;
    transition: width 0.25s ease;
  }
  .adapter-counts {
    display: flex;
    gap: 8px;
    font-size: 0.72rem;
    font-family: var(--mono);
    color: var(--text-dim);
  }

  .toolbar {
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    justify-content: space-between;
    background: var(--bg-elev);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 10px 14px;
    margin-bottom: 18px;
  }
  .filters {
    display: flex;
    flex-wrap: wrap;
    gap: 6px;
  }
  .filter-btn {
    background: var(--bg-card);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 6px 11px;
    font-size: 0.8rem;
    cursor: pointer;
    font-weight: 500;
    transition: all 0.12s ease;
  }
  .filter-btn:hover {
    border-color: var(--accent);
    color: var(--text);
  }
  .filter-btn.active {
    background: rgba(56, 189, 248, 0.16);
    border-color: var(--accent);
    color: #fff;
  }
  .search-input {
    background: var(--bg);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 7px 12px;
    font-size: 0.83rem;
    min-width: 260px;
    outline: none;
  }
  .search-input:focus {
    border-color: var(--accent);
  }

  .table-wrap {
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--bg-card);
    margin-bottom: 24px;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    font-size: 0.82rem;
  }
  thead th {
    background: #0f1623;
    color: var(--text-dim);
    font-weight: 600;
    text-align: left;
    padding: 10px 10px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
    position: sticky;
    top: 0;
  }
  thead th.col-adapter {
    text-align: center;
    font-family: var(--mono);
    font-size: 0.76rem;
  }
  tbody tr.case-row {
    cursor: pointer;
    border-bottom: 1px solid rgba(36, 48, 68, 0.7);
    transition: background 0.1s ease;
  }
  tbody tr.case-row:hover {
    background: var(--bg-hover);
  }
  tbody tr.case-row.selected {
    background: rgba(56, 189, 248, 0.09);
  }
  td {
    padding: 8px 10px;
    vertical-align: middle;
  }
  .case-id {
    font-family: var(--mono);
    font-weight: 600;
    color: #f3f4f6;
    font-size: 0.79rem;
  }
  .case-title {
    font-size: 0.75rem;
    color: var(--text-muted);
    margin-top: 2px;
  }
  .rfc-cell {
    font-family: var(--mono);
    font-size: 0.74rem;
    color: var(--text-dim);
    white-space: nowrap;
  }
  .cell-center { text-align: center; }

  .pill {
    display: inline-block;
    font-family: var(--mono);
    font-size: 0.7rem;
    font-weight: 700;
    padding: 2px 7px;
    border-radius: 5px;
    border: 1px solid transparent;
    white-space: nowrap;
  }
  .pill-accept { background: var(--accept-bg); color: var(--accept-fg); border-color: var(--accept-bd); }
  .pill-reject { background: var(--reject-bg); color: var(--reject-fg); border-color: var(--reject-bd); }
  .pill-unsup  { background: var(--unsup-bg);  color: var(--unsup-fg);  border-color: var(--unsup-bd); }
  .pill-err    { background: var(--err-bg);    color: var(--err-fg);    border-color: var(--err-bd); }
  .pill-div    { background: var(--div-bg);    color: var(--div-fg);    border-color: var(--div-bd); }
  .pill-viol   { background: var(--viol-bg);   color: var(--viol-fg);   border-color: var(--viol-bd); }
  .pill-agree  { background: rgba(148, 163, 184, 0.1); color: var(--text-dim); border-color: rgba(148, 163, 184, 0.25); }
  .pill-exp    { background: rgba(56, 189, 248, 0.08); color: var(--text-dim); border-color: rgba(56, 189, 248, 0.22); }
  .sub-alg {
    display: block;
    font-family: var(--mono);
    font-size: 0.67rem;
    color: var(--text-muted);
    margin-top: 2px;
    max-width: 125px;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
    margin-left: auto;
    margin-right: auto;
  }
  .badges-stack {
    display: flex;
    flex-direction: column;
    gap: 4px;
    align-items: flex-start;
  }

  tr.detail-row td {
    background: #0d131f;
    padding: 16px 18px;
    border-bottom: 2px solid var(--accent);
  }
  .detail-grid {
    display: grid;
    grid-template-columns: 1fr;
    gap: 14px;
  }
  .detail-header {
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    gap: 10px;
    align-items: center;
  }
  .detail-desc {
    color: var(--text-dim);
    font-size: 0.85rem;
    margin: 0;
  }
  .callout {
    padding: 9px 12px;
    border-radius: 7px;
    font-size: 0.8rem;
    font-family: var(--mono);
  }
  .callout-div { background: var(--div-bg); border: 1px solid var(--div-bd); color: var(--div-fg); }
  .callout-viol { background: var(--viol-bg); border: 1px solid var(--viol-bd); color: var(--viol-fg); }
  .hex-box {
    background: #070a10;
    border: 1px solid var(--border);
    border-radius: 7px;
    padding: 10px 12px;
    font-family: var(--mono);
    font-size: 0.76rem;
    color: #cbd5e1;
    word-break: break-all;
    position: relative;
  }
  .hex-top {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 6px;
    color: var(--text-muted);
    font-size: 0.72rem;
  }
  .copy-btn {
    background: var(--bg-card);
    color: var(--text-dim);
    border: 1px solid var(--border);
    border-radius: 5px;
    padding: 2px 8px;
    font-size: 0.72rem;
    cursor: pointer;
  }
  .copy-btn:hover { border-color: var(--accent); color: #fff; }
  .results-cards {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(280px, 1fr));
    gap: 10px;
  }
  .res-card {
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 10px 12px;
    font-size: 0.78rem;
  }
  .res-card-head {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 6px;
  }
  .res-kv {
    font-family: var(--mono);
    font-size: 0.73rem;
    color: var(--text-dim);
    margin: 3px 0;
    word-break: break-all;
  }
  .res-err {
    font-family: var(--mono);
    font-size: 0.73rem;
    color: var(--reject-fg);
    background: rgba(244, 63, 94, 0.08);
    padding: 5px 7px;
    border-radius: 5px;
    margin-top: 5px;
    word-break: break-word;
  }
  .empty-state {
    padding: 28px;
    text-align: center;
    color: var(--text-muted);
    font-size: 0.88rem;
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>CoseLimbo <span class="logo-tag">CBOR / COSE / WebAuthn Scorecard</span></h1>
    </div>
    <div class="meta-line" id="meta-line"></div>
  </header>

  <div class="summary-grid" id="summary-grid"></div>

  <div class="section-title">
    <span>Production Library Compliance</span>
    <span style="font-size:0.75rem;color:var(--text-muted)">Compliance = matches Expected (ACCEPT / REJECT), excluding SPEC_AMBIGUOUS &amp; UNSUPPORTED</span>
  </div>
  <div class="adapters-grid" id="adapters-grid"></div>

  <div class="toolbar">
    <div class="filters" id="filters"></div>
    <input type="search" id="search" class="search-input" placeholder="Search case ID, RFC, title, error..." />
  </div>

  <div id="matrices"></div>
</div>

<script>
const REPORT = __REPORT_JSON__;

let activeFilter = 'all';
let searchQuery = '';
let expandedCaseID = null;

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

function statusClass(status) {
  if (status === 'ACCEPT') return 'pill pill-accept';
  if (status === 'REJECT') return 'pill pill-reject';
  if (status === 'UNSUPPORTED') return 'pill pill-unsup';
  return 'pill pill-err';
}

function barColor(pct) {
  if (pct >= 85) return '#10b981';
  if (pct >= 65) return '#f59e0b';
  return '#f43f5e';
}

function renderHeaderAndSummary() {
  document.getElementById('meta-line').textContent =
    'Generated ' + REPORT.generated_at + '  |  RFC 8949 / 9052 / 9053 · W3C WebAuthn L2/L3';

  const s = REPORT.summary;
  const grid = document.getElementById('summary-grid');
  grid.innerHTML = '';

  const cards = [
    {
      label: 'Total Corpus Cases',
      value: String(s.total_cases),
      cls: 'val-accent',
      sub: s.cose_sign1_cases + ' COSE · ' + s.cbor_cases + ' CBOR · ' + (s.webauthn_cases || 0) + ' WebAuthn'
    },
    {
      label: 'Production Adapters',
      value: String(REPORT.adapters.length),
      cls: 'val-ok',
      sub: REPORT.adapters.filter(a => a.language === 'Go').length + ' Go  ·  ' +
           REPORT.adapters.filter(a => a.language === 'Node.js').length + ' Node.js'
    },
    {
      label: 'Divergences',
      value: String(s.total_divergences),
      cls: 'val-div',
      sub: s.status_divergences + ' status  ·  ' + s.field_divergences + ' parsed-field'
    },
    {
      label: 'Spec Violations',
      value: String(s.spec_violations),
      cls: 'val-viol',
      sub: s.silent_spec_violations + ' unanimous (hidden under AGREE)'
    }
  ];

  for (const c of cards) {
    grid.appendChild(el('div', { className: 'card' }, [
      el('div', { className: 'label', textContent: c.label }),
      el('div', { className: 'value ' + c.cls, textContent: c.value }),
      el('div', { className: 'sub', textContent: c.sub })
    ]));
  }

  const ag = document.getElementById('adapters-grid');
  ag.innerHTML = '';
  for (const ad of REPORT.adapters) {
    const stat = s.per_adapter[ad.name] || {};
    const pct = typeof stat.compliance_pct === 'number' ? stat.compliance_pct : 0;
    const fill = el('div', { className: 'bar-fill' });
    fill.style.width = pct + '%';
    fill.style.background = barColor(pct);

    ag.appendChild(el('div', { className: 'adapter-card' }, [
      el('div', { className: 'adapter-top' }, [
        el('span', { className: 'adapter-name', textContent: ad.name }),
        el('span', { className: 'adapter-pct', textContent: pct.toFixed(1) + '%' })
      ]),
      el('div', { className: 'adapter-lib', title: ad.library, textContent: ad.language + ' · ' + ad.supported_kind + ' · ' + ad.library }),
      el('div', { className: 'bar-track' }, [fill]),
      el('div', { className: 'adapter-counts' }, [
        el('span', { style: 'color:var(--accept-fg)', textContent: 'ACC:' + (stat.accept || 0) }),
        el('span', { style: 'color:var(--reject-fg)', textContent: 'REJ:' + (stat.reject || 0) }),
        el('span', { style: 'color:var(--unsup-fg)', textContent: 'UNS:' + (stat.unsupported || 0) }),
        el('span', { style: 'margin-left:auto', textContent: (stat.spec_compliant || 0) + '/' + (stat.spec_expected || 0) + ' RFC' })
      ])
    ]));
  }
}

function renderFilters() {
  const counts = {
    all: REPORT.cases.length,
    divergences: REPORT.cases.filter(c => c.verdict === 'DIVERGENCE').length,
    violations: REPORT.cases.filter(c => c.spec_violation).length,
    cose_sign1: REPORT.cases.filter(c => c.kind === 'cose_sign1').length,
    cbor: REPORT.cases.filter(c => c.kind === 'cbor').length,
    webauthn: REPORT.cases.filter(c => c.kind === 'webauthn_attestation').length
  };
  const defs = [
    ['all', 'All (' + counts.all + ')'],
    ['divergences', 'Divergences (' + counts.divergences + ')'],
    ['violations', 'Spec Violations (' + counts.violations + ')'],
    ['cose_sign1', 'COSE_Sign1 (' + counts.cose_sign1 + ')'],
    ['cbor', 'CBOR / COSE_Key (' + counts.cbor + ')'],
    ['webauthn', 'WebAuthn / Passkey (' + counts.webauthn + ')']
  ];
  const f = document.getElementById('filters');
  f.innerHTML = '';
  for (const [key, label] of defs) {
    f.appendChild(el('button', {
      className: 'filter-btn' + (activeFilter === key ? ' active' : ''),
      textContent: label,
      onClick: () => {
        activeFilter = key;
        renderFilters();
        renderMatrices();
      }
    }));
  }
}

function matchesFilter(c) {
  if (activeFilter === 'divergences' && c.verdict !== 'DIVERGENCE') return false;
  if (activeFilter === 'violations' && !c.spec_violation) return false;
  if (activeFilter === 'cose_sign1' && c.kind !== 'cose_sign1') return false;
  if (activeFilter === 'cbor' && c.kind !== 'cbor') return false;
  if (activeFilter === 'webauthn' && c.kind !== 'webauthn_attestation') return false;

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

function buildDetailRow(c, adapters, colSpan) {
  const items = [];

  items.push(el('div', { className: 'detail-header' }, [
    el('div', {}, [
      el('strong', { style: 'font-family:var(--mono);font-size:0.95rem;', textContent: c.id }),
      el('span', { style: 'margin-left:10px;color:var(--text-dim);font-size:0.82rem;', textContent: c.rfc_ref + ' · Expected: ' + c.expected })
    ]),
    el('button', {
      className: 'copy-btn',
      textContent: 'Close',
      onClick: (ev) => {
        ev.stopPropagation();
        expandedCaseID = null;
        renderMatrices();
      }
    })
  ]));

  items.push(el('p', { className: 'detail-desc', textContent: c.description }));

  if (c.spec_violation && c.spec_violation_note) {
    items.push(el('div', { className: 'callout callout-viol', textContent: 'SPEC_VIOLATION: ' + c.spec_violation_note }));
  }
  if (c.divergence_reasons && c.divergence_reasons.length > 0) {
    items.push(el('div', { className: 'callout callout-div', textContent: 'DIVERGENCE: ' + c.divergence_reasons.join(' | ') }));
  }

  const byteLen = Math.floor((c.input_hex || '').length / 2);
  const copyBtn = el('button', {
    className: 'copy-btn',
    textContent: 'Copy Hex',
    onClick: (ev) => {
      ev.stopPropagation();
      if (navigator.clipboard) {
        navigator.clipboard.writeText(c.input_hex);
        copyBtn.textContent = 'Copied!';
        setTimeout(() => { copyBtn.textContent = 'Copy Hex'; }, 1200);
      }
    }
  });
  items.push(el('div', { className: 'hex-box' }, [
    el('div', { className: 'hex-top' }, [
      el('span', { textContent: 'RAW WIRE BYTES (' + byteLen + ' bytes)' }),
      copyBtn
    ]),
    el('div', { textContent: c.input_hex })
  ]));

  const cards = [];
  for (const ad of adapters) {
    const r = (c.results || {})[ad.name] || { status: 'ERROR', error: 'missing' };
    const cardChildren = [
      el('div', { className: 'res-card-head' }, [
        el('span', { style: 'font-family:var(--mono);font-weight:600;', textContent: ad.name }),
        el('span', { className: statusClass(r.status), textContent: r.status })
      ])
    ];
    if (r.parsed_alg) cardChildren.push(el('div', { className: 'res-kv', textContent: 'parsed_alg: ' + r.parsed_alg }));
    if (r.parsed_kid) cardChildren.push(el('div', { className: 'res-kv', textContent: 'parsed_kid: ' + r.parsed_kid }));
    if (r.credential_id) cardChildren.push(el('div', { className: 'res-kv', textContent: 'credential_id: ' + r.credential_id }));
    if (r.payload_hex) cardChildren.push(el('div', { className: 'res-kv', textContent: 'payload_hex: ' + r.payload_hex }));
    if (r.error) cardChildren.push(el('div', { className: 'res-err', textContent: r.error }));
    cards.push(el('div', { className: 'res-card' }, cardChildren));
  }
  items.push(el('div', { className: 'results-cards' }, cards));

  return el('tr', { className: 'detail-row' }, [
    el('td', { colspan: String(colSpan) }, [
      el('div', { className: 'detail-grid' }, items)
    ])
  ]);
}

function renderKindTable(container, title, kind) {
  const adapters = REPORT.adapters.filter(a => a.supported_kind === kind);
  const cases = REPORT.cases.filter(c => c.kind === kind && matchesFilter(c));
  if (cases.length === 0) return;

  container.appendChild(el('div', { className: 'section-title' }, [
    el('span', { textContent: title + ' (' + cases.length + ')' }),
    el('span', { style: 'font-size:0.74rem;color:var(--text-muted)', textContent: 'Click any row to inspect wire bytes & adapter diagnostics' })
  ]));

  const headCells = [
    el('th', { textContent: 'Test Case' }),
    el('th', { textContent: 'RFC' }),
    el('th', { textContent: 'Expected' }),
    el('th', { textContent: 'Verdict' }),
    ...adapters.map(a => el('th', { className: 'col-adapter', textContent: a.name }))
  ];

  const tbody = el('tbody');
  const colSpan = 4 + adapters.length;

  for (const c of cases) {
    const badges = [];
    if (c.verdict === 'DIVERGENCE') {
      badges.push(el('span', { className: 'pill pill-div', textContent: 'DIVERGENCE' }));
    } else {
      badges.push(el('span', { className: 'pill pill-agree', textContent: 'AGREE' }));
    }
    if (c.spec_violation) {
      badges.push(el('span', { className: 'pill pill-viol', textContent: 'SPEC_VIOLATION' }));
    }

    const rowCells = [
      el('td', {}, [
        el('div', { className: 'case-id', textContent: c.id }),
        el('div', { className: 'case-title', textContent: c.title })
      ]),
      el('td', { className: 'rfc-cell', textContent: c.rfc_ref }),
      el('td', {}, [el('span', { className: 'pill pill-exp', textContent: c.expected })]),
      el('td', {}, [el('div', { className: 'badges-stack' }, badges)])
    ];

    for (const ad of adapters) {
      const r = (c.results || {})[ad.name] || { status: 'ERROR' };
      const cellContent = [el('span', { className: statusClass(r.status), textContent: r.status })];
      if (r.status === 'ACCEPT' && r.parsed_alg) {
        cellContent.push(el('span', { className: 'sub-alg', title: r.parsed_alg, textContent: r.parsed_alg }));
      }
      rowCells.push(el('td', { className: 'cell-center' }, cellContent));
    }

    const tr = el('tr', {
      className: 'case-row' + (expandedCaseID === c.id ? ' selected' : ''),
      onClick: () => {
        expandedCaseID = (expandedCaseID === c.id) ? null : c.id;
        renderMatrices();
      }
    }, rowCells);

    tbody.appendChild(tr);

    if (expandedCaseID === c.id) {
      tbody.appendChild(buildDetailRow(c, adapters, colSpan));
    }
  }

  const tbl = el('table', {}, [el('thead', {}, [el('tr', {}, headCells)]), tbody]);
  container.appendChild(el('div', { className: 'table-wrap' }, [tbl]));
}

function renderMatrices() {
  const m = document.getElementById('matrices');
  m.innerHTML = '';
  renderKindTable(m, 'WebAuthn / Passkey Attestation Differential Matrix', 'webauthn_attestation');
  renderKindTable(m, 'COSE_Sign1 Differential Matrix', 'cose_sign1');
  renderKindTable(m, 'CBOR & COSE_Key Differential Matrix', 'cbor');
  if (!m.childNodes.length) {
    m.appendChild(el('div', { className: 'table-wrap' }, [
      el('div', { className: 'empty-state', textContent: 'No test cases match the current filter and search query.' })
    ]));
  }
}

document.getElementById('search').addEventListener('input', (ev) => {
  searchQuery = ev.target.value.trim();
  renderMatrices();
});

renderHeaderAndSummary();
renderFilters();
renderMatrices();
</script>
</body>
</html>
`
