"""HTML report renderer — tabbed executive dashboard."""

import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Dict, List

from ghosthound import __version__
from ghosthound.models import SEVERITY_ORDER
from ghosthound.aggregation.correlation import format_exposure_summary, get_exposure_breakdown
from ghosthound.reports import json_report
from ghosthound.reports.models import GhostHoundReport

THEME = {
    "bg": "#080808",
    "bg_card": "#0f1410",
    "bg_elevated": "#141a16",
    "border": "#1e3a2f",
    "green_dark": "#0b3d2e",
    "green_mid": "#14532d",
    "green_accent": "#1a6b4a",
    "green_glow": "#22c55e",
    "green_soft": "#4ade80",
    "text": "#f5f5f5",
    "text_muted": "#9ca3af",
    "text_dim": "#6b7280",
}

SEVERITY_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#3b82f6",
    "INFO": "#6b7280",
}

RISK_LEVEL_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#22c55e",
    "MINIMAL": "#4ade80",
}


def _esc(text: str) -> str:
    return html.escape(str(text))


def _severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity.upper(), THEME["text_muted"])
    return f'<span class="badge" style="--badge-color:{color}">{_esc(severity)}</span>'


def _tab_btn(tab_id: str, label: str, active: bool = False, count: str = "") -> str:
    active_cls = " active" if active else ""
    badge = f'<span class="tab-count">{count}</span>' if count else ""
    return (
        f'<button type="button" class="tab-btn{active_cls}" data-tab="{tab_id}" '
        f'onclick="switchTab(\'{tab_id}\')">{_esc(label)}{badge}</button>'
    )


def render(report: GhostHoundReport) -> str:
    insights = report.insights
    ds = report.domain_summary
    risk = report.risk
    generated = insights.collection.generated_at if insights else datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    findings_count = len(report.aggregated_findings)
    paths = _collect_attack_paths(report)
    paths_count = len(paths)
    risk_color = RISK_LEVEL_COLORS.get(risk.level, THEME["green_glow"])
    json_embed = json.dumps(json.loads(json_report.render(report))).replace("</", "<\\/")

    priv_count = str(len(insights.privileged_accounts)) if insights else "0"
    graph_data = _build_attack_path_graph_data(paths)
    graph_embed = json.dumps(graph_data).replace("</", "<\\/")
    tabs = (
        _tab_btn("overview", "Overview", active=True)
        + _tab_btn("findings", "Findings", count=str(findings_count))
        + _tab_btn("attack-paths", "Attack Paths", count=str(paths_count))
        + _tab_btn("network", "Path Graph", count=str(paths_count))
        + _tab_btn("privileged", "Privileged", count=priv_count)
        + _tab_btn("mitre", "MITRE ATT&CK")
    )

    t = THEME
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>GhostHound Report — {_esc(insights.executive.domain if insights else 'AD')}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap" rel="stylesheet">
<link rel="stylesheet" href="https://unpkg.com/vis-network@9.1.9/styles/vis-network.min.css">
<style>
{_css(t, risk_color)}
</style>
</head>
<body>
<div class="container">

  <header class="header">
    <div class="brand">
      <div class="brand-icon">&#128058;</div>
      <div>
        <h1>GhostHound</h1>
        <p>Active Directory Attack Surface Intelligence</p>
      </div>
    </div>
    <div class="header-actions">
      <div class="export-bar">
        <button type="button" id="btn-export-pdf" class="btn-export no-print" onclick="downloadPDF(this)">Export PDF</button>
        <button type="button" class="btn-export no-print" onclick="prepareForPrint().then(function(){{ window.print(); }})">Print</button>
        <button type="button" class="btn-export" onclick="downloadHTML()">Download HTML</button>
        <button type="button" class="btn-export" onclick="downloadJSON()">Export JSON</button>
      </div>
      {_render_collection_info(insights)}
    </div>
  </header>

  <nav class="tab-bar" role="tablist">{tabs}</nav>

  <div id="tab-overview" class="tab-panel active">
    {_render_risk_banner(report, risk_color)}
    {_render_executive_summary(insights)}
    {_render_attack_narrative(insights)}
    {_render_quick_wins(insights)}
    {_render_attack_surface(insights)}
    <div class="section-title">Top Findings</div>
    <div class="card">{_render_overview_findings(report)}</div>
    <div class="section-title">Severity Breakdown</div>
    <div class="grid">{_render_severity_cards(report)}</div>
  </div>

  <div id="tab-findings" class="tab-panel">
    <div class="section-title">Security Findings ({findings_count})</div>
    {_render_expandable_findings(report)}
  </div>

  <div id="tab-attack-paths" class="tab-panel">
    {_render_attack_paths_grouped(paths)}
  </div>

  <div id="tab-network" class="tab-panel">
    {_render_path_graph(paths)}
  </div>

  <div id="tab-privileged" class="tab-panel">
    <div class="section-title">Privileged Accounts ({priv_count})</div>
    {_render_privileged_section(insights)}
  </div>

  <div id="tab-mitre" class="tab-panel">
    <div class="section-title">MITRE ATT&CK Matrix</div>
    {_render_mitre_matrix(insights)}
  </div>

  <footer>
    <div class="footer-brand">GhostHound v{__version__}</div>
    <div class="footer-tagline">Lightweight Active Directory<br>Attack Surface Intelligence Engine</div>
    <div class="footer-meta">Generated at:<br><strong>{_esc(generated)}</strong></div>
  </footer>
</div>

<script id="ghosthound-json" type="application/json">{json_embed}</script>
<script id="ghosthound-graph" type="application/json">{graph_embed}</script>
<script src="https://unpkg.com/vis-network@9.1.9/standalone/umd/vis-network.min.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/html2pdf.js/0.10.1/html2pdf.bundle.min.js"></script>
<script>
let networkGraph = null;
let attackPathsData = null;
let graphNodesDs = null;
let graphEdgesDs = null;

function switchTab(tabId) {{
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + tabId).classList.add('active');
  document.querySelector('[data-tab="' + tabId + '"]').classList.add('active');
  if (tabId === 'network') initNetworkGraph();
}}

const graphTypeColors = {{
  user: {{ background: '#1e3a8a', border: '#3b82f6' }},
  group: {{ background: '#7c2d12', border: '#f97316' }},
  computer: {{ background: '#14532d', border: '#22c55e' }},
  step: {{ background: '#1f2937', border: '#6b7280' }},
}};
const graphSevEdge = {{
  CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#eab308', LOW: '#3b82f6', INFO: '#6b7280'
}};

function buildGraphNode(n) {{
  const c = graphTypeColors[n.type] || graphTypeColors.step;
  return {{
    id: n.id,
    label: n.label,
    title: n.type.charAt(0).toUpperCase() + n.type.slice(1),
    color: {{ background: c.background, border: c.border, highlight: {{ background: c.border, border: '#f5f5f5' }} }},
    font: {{ color: '#f5f5f5', size: 14, face: 'Plus Jakarta Sans' }},
    size: n.type === 'step' ? 14 : 22,
    shape: n.type === 'step' ? 'box' : 'dot',
    margin: 12,
  }};
}}

function buildGraphEdge(e, i, severity) {{
  const color = graphSevEdge[severity] || '#22c55e';
  return {{
    id: i,
    from: e.from,
    to: e.to,
    label: e.label,
    color: {{ color, highlight: '#4ade80' }},
    font: {{ color: '#d1d5db', size: 11, strokeWidth: 0, align: 'horizontal' }},
    arrows: 'to',
    width: 2,
  }};
}}

function renderSelectedPath() {{
  if (!attackPathsData || !graphNodesDs || !graphEdgesDs) return;
  const sel = document.getElementById('path-selector');
  const info = document.getElementById('path-graph-info');
  const statsNodes = document.getElementById('network-stats-nodes');
  const statsEdges = document.getElementById('network-stats-edges');

  graphNodesDs.clear();
  graphEdgesDs.clear();

  if (!sel || sel.value === '') {{
    if (info) info.textContent = 'Select an attack path from the dropdown to visualize it.';
    if (statsNodes) statsNodes.textContent = '0';
    if (statsEdges) statsEdges.textContent = '0';
    return;
  }}

  const path = attackPathsData.paths[parseInt(sel.value, 10)];
  if (!path) return;

  graphNodesDs.add(path.nodes.map(buildGraphNode));
  graphEdgesDs.add(path.edges.map((e, i) => buildGraphEdge(e, i, path.severity)));

  if (statsNodes) statsNodes.textContent = path.nodes.length;
  if (statsEdges) statsEdges.textContent = path.edges.length;
  if (info) info.textContent = path.description || path.route;

  networkGraph.setOptions({{
    layout: {{
      hierarchical: {{
        enabled: true,
        direction: 'LR',
        sortMethod: 'directed',
        nodeSpacing: 150,
        levelSeparation: 200,
        shakeTowards: 'roots',
      }}
    }},
    physics: {{ enabled: false }},
  }});
  networkGraph.fit({{ animation: {{ duration: 400, easingFunction: 'easeInOutQuad' }} }});
}}

function initNetworkGraph() {{
  if (typeof vis === 'undefined') return;
  const el = document.getElementById('network-canvas');
  if (!el) return;

  if (!attackPathsData) {{
    const raw = document.getElementById('ghosthound-graph').textContent;
    attackPathsData = JSON.parse(raw);
  }}

  if (!networkGraph) {{
    graphNodesDs = new vis.DataSet([]);
    graphEdgesDs = new vis.DataSet([]);
    networkGraph = new vis.Network(el, {{ nodes: graphNodesDs, edges: graphEdgesDs }}, {{
      physics: {{ enabled: false }},
      interaction: {{ hover: true, tooltipDelay: 80, navigationButtons: true, keyboard: true }},
    }});
  }}
  renderSelectedPath();
}}
function downloadJSON() {{
  const data = document.getElementById('ghosthound-json').textContent;
  const blob = new Blob([data], {{type: 'application/json'}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'ghosthound_report.json';
  a.click();
}}
function downloadHTML() {{
  const blob = new Blob([document.documentElement.outerHTML], {{type: 'text/html'}});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'ghosthound_report.html';
  a.click();
}}

function snapshotNetworkGraph() {{
  return new Promise(resolve => {{
    if (!networkGraph) {{ resolve(false); return; }}
    networkGraph.fit({{ animation: false }});
    setTimeout(() => {{
      const canvas = document.querySelector('#network-canvas canvas');
      const container = document.getElementById('network-canvas');
      if (!canvas || !container) {{ resolve(false); return; }}
      try {{
        const positions = networkGraph.getPositions();
        const ids = Object.keys(positions);
        if (ids.length) {{
          let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
          ids.forEach(id => {{
            const p = positions[id];
            minX = Math.min(minX, p.x); minY = Math.min(minY, p.y);
            maxX = Math.max(maxX, p.x); maxY = Math.max(maxY, p.y);
          }});
          const pad = 100;
          const neededH = Math.max(520, (maxY - minY) + pad * 2);
          container.style.height = neededH + 'px';
          container.style.minHeight = neededH + 'px';
          container.style.overflow = 'visible';
          networkGraph.setSize(container.clientWidth || 900, neededH);
          networkGraph.fit({{ animation: false }});
        }}
        setTimeout(() => {{
          const dataUrl = canvas.toDataURL('image/png');
          const img = document.createElement('img');
          img.src = dataUrl;
          img.alt = 'Attack path graph';
          img.className = 'network-print-image';
          img.style.width = '100%';
          img.style.height = 'auto';
          img.style.display = 'block';
          container.innerHTML = '';
          container.appendChild(img);
          resolve(true);
        }}, 600);
      }} catch (e) {{
        resolve(false);
      }}
    }}, 700);
  }});
}}

async function prepareForPrint() {{
  document.querySelectorAll('details').forEach(d => {{ d.open = true; }});
  document.querySelectorAll('.tab-panel').forEach(p => {{
    p.classList.add('active');
    p.style.display = 'block';
  }});
  if (typeof initNetworkGraph === 'function') initNetworkGraph();
  const sel = document.getElementById('path-selector');
  if (sel && sel.options.length > 1) {{
    sel.selectedIndex = 1;
    if (typeof renderSelectedPath === 'function') renderSelectedPath();
    await new Promise(r => setTimeout(r, 900));
    await snapshotNetworkGraph();
  }}
}}

async function downloadPDF(btn) {{
  const exportBtn = btn || document.getElementById('btn-export-pdf');
  const label = exportBtn ? exportBtn.textContent : 'Export PDF';
  const hidden = [];
  if (exportBtn) {{
    exportBtn.disabled = true;
    exportBtn.textContent = 'Generating PDF...';
  }}
  try {{
    if (typeof html2pdf === 'undefined') {{
      throw new Error('PDF library not loaded');
    }}
    document.querySelectorAll('.no-print, .tab-bar').forEach(el => {{
      hidden.push([el, el.style.display]);
      el.style.display = 'none';
    }});
    document.body.classList.add('pdf-export-mode');
    await prepareForPrint();

    const domainEl = document.querySelector('.exec-domain');
    const domainSlug = domainEl
      ? domainEl.textContent.trim().toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_|_$/g, '')
      : 'report';

    const opt = {{
      margin: [6, 6, 6, 6],
      filename: 'ghosthound_' + domainSlug + '_report.pdf',
      image: {{ type: 'jpeg', quality: 0.95 }},
      html2canvas: {{
        scale: 2,
        useCORS: true,
        allowTaint: true,
        backgroundColor: '#080808',
        logging: false,
        scrollY: -window.scrollY,
        windowWidth: document.documentElement.scrollWidth,
      }},
      jsPDF: {{ unit: 'mm', format: 'a4', orientation: 'portrait' }},
      pagebreak: {{
        mode: ['css', 'legacy'],
        before: '.tab-panel:not(#tab-overview)',
        avoid: ['.risk-banner', '.attack-narrative-card', '.network-wrap'],
      }},
    }};

    await html2pdf().set(opt).from(document.querySelector('.container')).save();
  }} catch (err) {{
    console.error('PDF export failed:', err);
    alert('PDF export failed. Use the Print button and choose Save as PDF.');
  }} finally {{
    document.body.classList.remove('pdf-export-mode');
    hidden.forEach(([el, display]) => {{ el.style.display = display; }});
    if (exportBtn) {{
      exportBtn.disabled = false;
      exportBtn.textContent = label;
    }}
  }}
}}
</script>
</body>
</html>"""


def _css(t: dict, risk_color: str) -> str:
    return f"""
  :root {{
    --bg: {t['bg']}; --bg-card: {t['bg_card']}; --bg-elevated: {t['bg_elevated']};
    --border: {t['border']}; --green-dark: {t['green_dark']}; --green-mid: {t['green_mid']};
    --green-accent: {t['green_accent']}; --green-glow: {t['green_glow']}; --green-soft: {t['green_soft']};
    --text: {t['text']}; --text-muted: {t['text_muted']}; --text-dim: {t['text_dim']};
    --font-sans: 'Plus Jakarta Sans', 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    --font-mono: 'JetBrains Mono', 'Cascadia Code', 'Consolas', monospace;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
    font-size: 15px;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
  }}
  body::before {{
    content: ''; position: fixed; inset: 0;
    background: radial-gradient(ellipse 80% 50% at 50% -20%, rgba(20,83,45,.35), transparent);
    pointer-events: none; z-index: 0;
  }}
  .container {{ position: relative; z-index: 1; max-width: 1280px; margin: 0 auto; padding: 1.5rem 2rem 3rem; }}

  .header {{ display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 1.5rem;
             padding-bottom: 1rem; border-bottom: 1px solid var(--border); }}
  .brand {{ display: flex; align-items: center; gap: 1rem; }}
  .brand-icon {{ width: 48px; height: 48px; background: linear-gradient(135deg, var(--green-dark), var(--green-accent));
                 border: 1px solid var(--green-glow); border-radius: 12px; display: flex; align-items: center;
                 justify-content: center; font-size: 1.5rem; }}
  .brand h1 {{ font-size: 1.5rem; font-weight: 800; letter-spacing: -0.03em; }}
  .brand p {{ font-size: 0.85rem; color: var(--text-muted); font-weight: 500; }}
  .header-actions {{ display: flex; flex-direction: column; align-items: flex-end; gap: 0.75rem; }}
  .export-bar {{ display: flex; gap: 0.5rem; flex-wrap: wrap; justify-content: flex-end; }}
  .btn-export {{ background: var(--green-dark); color: var(--green-soft); border: 1px solid var(--green-accent);
                 padding: 0.45rem 0.9rem; border-radius: 8px; font-size: 0.8rem; cursor: pointer; font-weight: 500; }}
  .btn-export:hover:not(:disabled) {{ background: var(--green-accent); color: var(--text); }}
  .btn-export:disabled {{ opacity: 0.6; cursor: wait; }}
  .btn-disabled {{ opacity: 0.45; cursor: not-allowed; }}

  .collection-info {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px;
                      padding: 0.75rem 1rem; font-size: 0.78rem; min-width: 200px; }}
  .collection-info h4 {{ font-size: 0.65rem; text-transform: uppercase; letter-spacing: 0.1em;
                         color: var(--green-soft); margin-bottom: 0.4rem; }}
  .collection-info div {{ color: var(--text-muted); margin: 0.15rem 0; }}
  .collection-info strong {{ color: var(--text); }}

  .tab-bar {{ display: flex; gap: 0.25rem; padding-top: 1rem; border-bottom: 1px solid var(--border); overflow-x: auto; }}
  .tab-btn {{ background: transparent; border: none; color: var(--text-muted); padding: 0.85rem 1.1rem;
              font-size: 0.88rem; cursor: pointer; border-bottom: 2px solid transparent; margin-bottom: -1px;
              display: flex; align-items: center; gap: 0.4rem; white-space: nowrap; }}
  .tab-btn:hover {{ color: var(--green-soft); background: rgba(20,83,45,.15); }}
  .tab-btn.active {{ color: var(--text); border-bottom-color: var(--green-glow); background: rgba(20,83,45,.25); }}
  .tab-count {{ background: var(--green-dark); color: var(--green-soft); font-size: 0.68rem; padding: 0.1rem 0.45rem;
                border-radius: 999px; border: 1px solid var(--green-accent); }}
  .tab-panel {{ display: none; padding: 2rem 0; animation: fadeIn .3s ease; }}
  .tab-panel.active {{ display: block; }}
  @keyframes fadeIn {{ from {{ opacity:0; transform: translateY(6px); }} to {{ opacity:1; transform: none; }} }}

  .risk-banner {{ background: linear-gradient(135deg, var(--bg-card), var(--green-dark));
                  border: 1px solid var(--border); border-radius: 16px; padding: 2rem; margin-bottom: 1.5rem;
                  display: grid; grid-template-columns: 1fr auto; gap: 2rem; align-items: start; }}
  .risk-score {{ font-size: 3.25rem; font-weight: 800; color: {risk_color}; line-height: 1; letter-spacing: -0.04em; }}
  .risk-score span {{ font-size: 1.2rem; color: var(--text-dim); font-weight: 400; }}
  .risk-label {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--text-muted); margin-bottom: 0.4rem; }}
  .risk-pill {{ display: inline-block; margin-top: 0.6rem; padding: 0.35rem 0.9rem; border-radius: 999px;
                background: {risk_color}22; border: 1px solid {risk_color}; color: {risk_color};
                font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }}
  .risk-factors {{ margin-top: 1.25rem; padding-top: 1rem; border-top: 1px solid var(--border); }}
  .risk-factors h4 {{ font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.1em; color: var(--text-muted); margin-bottom: 0.5rem; }}
  .factor-row {{ display: flex; gap: 0.75rem; padding: 0.35rem 0; font-size: 0.88rem; }}
  .factor-score {{ color: var(--green-glow); font-weight: 600; font-family: var(--font-mono); min-width: 2.5rem; font-size: 0.82rem; }}
  .risk-stats {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
  .risk-stat {{ text-align: center; padding: 0.75rem 1rem; background: rgba(0,0,0,.3); border-radius: 10px;
                border: 1px solid var(--border); min-width: 72px; }}
  .risk-stat .val {{ font-size: 1.4rem; font-weight: 700; }}
  .risk-stat .lbl {{ font-size: 0.68rem; color: var(--text-muted); text-transform: uppercase; }}

  .exec-summary {{ background: var(--bg-card); border: 1px solid var(--border); border-left: 4px solid var(--green-glow);
                   border-radius: 12px; padding: 1.75rem; margin-bottom: 1.5rem; }}
  .exec-summary h2 {{ font-size: 1.15rem; margin-bottom: 1rem; color: var(--text); }}
  .exec-domain {{ color: var(--green-soft); font-weight: 600; }}
  .exec-posture {{ margin: 1rem 0; }}
  .exec-posture .lbl {{ font-size: 0.75rem; text-transform: uppercase; color: var(--text-muted); }}
  .exec-posture .val {{ font-size: 1.5rem; font-weight: 800; color: {risk_color}; }}
  .exec-bullets {{ margin: 1rem 0 1rem 1.25rem; color: var(--text-muted); }}
  .exec-bullets li {{ margin: 0.35rem 0; }}
  .exec-primary {{ margin-top: 1rem; padding: 0.75rem 1rem; background: rgba(20,83,45,.2); border-radius: 8px;
                   border-left: 3px solid var(--green-accent); }}
  .exec-primary strong {{ color: var(--green-soft); font-size: 0.75rem; text-transform: uppercase; }}
  .exec-primary p {{ color: var(--text); margin-top: 0.25rem; font-size: 0.95rem; }}

  .attack-narrative-card {{
    background: linear-gradient(135deg, rgba(239,68,68,.08), var(--bg-card));
    border: 1px solid rgba(239,68,68,.25);
    border-left: 4px solid #ef4444;
    border-radius: 12px;
    padding: 1.35rem 1.5rem;
    margin-bottom: 1.5rem;
  }}
  .attack-narrative-card h3 {{
    font-size: 1.05rem;
    font-weight: 800;
    color: #fca5a5;
    margin-bottom: 0.35rem;
    letter-spacing: -0.02em;
  }}
  .attack-narrative-sub {{
    font-size: 0.8rem;
    color: var(--text-muted);
    margin-bottom: 1.1rem;
    line-height: 1.5;
  }}
  .narrative-steps {{
    list-style: none;
    margin: 0 0 1.1rem;
    padding: 0;
    counter-reset: narrative;
  }}
  .narrative-step {{
    counter-increment: narrative;
    display: flex;
    align-items: flex-start;
    gap: 0.85rem;
    padding: 0.45rem 0;
    font-size: 0.92rem;
    color: var(--text);
    line-height: 1.45;
  }}
  .narrative-step::before {{
    content: counter(narrative);
    flex-shrink: 0;
    width: 1.65rem;
    height: 1.65rem;
    border-radius: 999px;
    background: rgba(239,68,68,.15);
    border: 1px solid rgba(239,68,68,.35);
    color: #fca5a5;
    font-size: 0.75rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: var(--font-mono);
    margin-top: 0.05rem;
  }}
  .narrative-ratings {{
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem 1.25rem;
    padding-top: 0.85rem;
    border-top: 1px solid rgba(239,68,68,.2);
  }}
  .narrative-rating {{
    display: flex;
    align-items: center;
    gap: 0.5rem;
    font-size: 0.82rem;
  }}
  .narrative-rating .lbl {{
    color: var(--text-dim);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    font-size: 0.68rem;
    font-weight: 600;
  }}
  .narrative-rating .val {{
    font-weight: 700;
    padding: 0.2rem 0.55rem;
    border-radius: 6px;
    font-size: 0.72rem;
    text-transform: uppercase;
  }}
  .narrative-rating .val.high {{ background: rgba(249,115,22,.2); color: #fdba74; }}
  .narrative-rating .val.critical {{ background: rgba(239,68,68,.2); color: #fca5a5; }}
  .narrative-rating .val.medium {{ background: rgba(234,179,8,.15); color: #fde047; }}

  .quick-wins-card {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-left: 4px solid var(--green-glow);
    border-radius: 12px;
    padding: 1.25rem 1.5rem;
    margin-bottom: 1.5rem;
  }}
  .quick-wins-card h3 {{
    font-size: 1rem;
    font-weight: 700;
    color: var(--green-soft);
    margin-bottom: 0.35rem;
  }}
  .quick-wins-sub {{
    font-size: 0.78rem;
    color: var(--text-dim);
    margin-bottom: 1rem;
  }}
  .quick-wins-list {{
    list-style: none;
    margin: 0;
    padding: 0;
  }}
  .quick-win-item {{
    display: flex;
    align-items: flex-start;
    gap: 0.85rem;
    padding: 0.65rem 0;
    border-bottom: 1px solid rgba(30,58,47,.6);
  }}
  .quick-win-item:last-child {{ border-bottom: none; padding-bottom: 0; }}
  .quick-win-num {{
    flex-shrink: 0;
    width: 1.75rem;
    height: 1.75rem;
    border-radius: 8px;
    background: var(--green-dark);
    border: 1px solid var(--green-accent);
    color: var(--green-soft);
    font-size: 0.78rem;
    font-weight: 700;
    display: flex;
    align-items: center;
    justify-content: center;
    font-family: var(--font-mono);
  }}
  .quick-win-body {{ flex: 1; min-width: 0; }}
  .quick-win-action {{
    font-size: 0.92rem;
    font-weight: 600;
    color: var(--text);
    line-height: 1.45;
  }}
  .quick-win-meta {{
    margin-top: 0.25rem;
    font-size: 0.72rem;
    color: var(--text-dim);
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }}

  .surface-card {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 12px;
                   padding: 1.5rem; margin-bottom: 1.5rem; }}
  .surface-card h3 {{ font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.08em;
                      color: var(--green-soft); margin-bottom: 1rem; }}
  .surface-row {{ display: grid; grid-template-columns: 110px 1fr 60px; align-items: center; gap: 1rem;
                  margin-bottom: 0.65rem; font-size: 0.88rem; }}
  .surface-label {{ color: var(--text-muted); }}
  .surface-bar {{ height: 10px; background: var(--bg-elevated); border-radius: 5px; overflow: hidden; }}
  .surface-fill {{ height: 100%; background: linear-gradient(90deg, var(--green-dark), var(--green-glow)); border-radius: 5px; }}
  .surface-val {{ text-align: right; color: var(--text); font-weight: 600; font-variant-numeric: tabular-nums; }}

  .section-title {{ font-size: 1.05rem; font-weight: 700; margin: 1.5rem 0 1rem; padding-bottom: 0.5rem;
                    border-bottom: 1px solid var(--border); color: var(--text); letter-spacing: -0.02em; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }}
  .card {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 12px; padding: 1.25rem; }}
  .stat-card {{ background: var(--bg-card); border: 1px solid var(--border); border-left: 3px solid var(--accent, var(--green-glow));
                border-radius: 10px; padding: 1rem; }}
  .stat-label {{ font-size: 0.72rem; color: var(--text-muted); text-transform: uppercase; }}
  .stat-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 0.2rem; }}

  .top-finding {{ padding: 0.85rem 0; border-bottom: 1px solid var(--border); }}
  .top-finding:last-child {{ border-bottom: none; }}
  .top-finding-header {{ display: flex; justify-content: space-between; gap: 1rem; }}
  .top-finding-title {{ font-weight: 600; font-size: 0.92rem; }}
  .top-finding-count {{ color: var(--green-soft); font-weight: 700; white-space: nowrap; }}
  .top-finding-exposure {{ font-size: 0.8rem; color: var(--green-glow); margin-top: 0.3rem;
                           padding: 0.3rem 0.6rem; background: rgba(20,83,45,.2); border-radius: 6px; display: inline-block; }}
  .exposure-breakdown {{
    margin: 0.5rem 0 0.75rem;
    padding: 0.75rem 1rem;
    background: rgba(20,83,45,.12);
    border: 1px solid var(--border);
    border-radius: 8px;
  }}
  .exposure-breakdown-total {{
    font-size: 0.88rem;
    font-weight: 700;
    color: var(--text);
    margin-bottom: 0.45rem;
  }}
  .exposure-breakdown-row {{
    display: flex;
    align-items: baseline;
    gap: 0.6rem;
    padding: 0.15rem 0 0.15rem 0.75rem;
    font-size: 0.82rem;
    color: var(--text-muted);
  }}
  .exposure-breakdown-row .exp-count {{
    min-width: 2.25rem;
    font-weight: 700;
    font-family: var(--font-mono);
    color: var(--green-soft);
  }}
  .exposure-breakdown-row.privileged .exp-count {{ color: #f97316; }}
  .exposure-breakdown-row.critical .exp-count {{ color: #ef4444; }}
  .exposure-breakdown-row.high .exp-count {{ color: #f97316; }}
  .exposure-breakdown-row.medium .exp-count {{ color: #eab308; }}

  .finding-details {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px;
                      margin-bottom: 0.65rem; overflow: hidden; }}
  .finding-details summary {{ padding: 1rem 1.25rem; cursor: pointer; list-style: none; display: flex;
                               align-items: center; justify-content: space-between; gap: 1rem; }}
  .finding-details summary::-webkit-details-marker {{ display: none; }}
  .finding-details summary::after {{ content: '▼'; font-size: 0.7rem; color: var(--green-soft); transition: transform .2s; }}
  .finding-details[open] summary::after {{ transform: rotate(180deg); }}
  .finding-summary-left {{ display: flex; align-items: center; gap: 0.75rem; flex-wrap: wrap; }}
  .finding-summary-title {{ font-weight: 600; color: var(--text); }}
  .finding-summary-count {{ color: var(--text-muted); font-size: 0.85rem; }}
  .finding-body {{ padding: 0 1.25rem 1.25rem; border-top: 1px solid var(--border); }}
  .finding-desc {{ color: var(--text-muted); font-size: 0.88rem; margin: 1rem 0; }}
  .affected-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 0.35rem;
                    max-height: 320px; overflow-y: auto; font-family: var(--font-mono); font-size: 0.78rem; color: var(--green-soft); }}
  .affected-item {{ padding: 0.25rem 0.5rem; background: var(--bg-elevated); border-radius: 4px; }}

  /* Attack paths — grouped & collapsible */
  .path-overview {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 0.75rem;
                    margin-bottom: 1.5rem; }}
  .path-overview-card {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 10px;
                         padding: 1rem; text-align: center; }}
  .path-overview-card .num {{ font-size: 1.75rem; font-weight: 800; letter-spacing: -0.03em; }}
  .path-overview-card .lbl {{ font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.08em;
                              color: var(--text-muted); margin-top: 0.2rem; font-weight: 600; }}
  .path-overview-card.critical .num {{ color: #ef4444; }}
  .path-overview-card.high .num {{ color: #f97316; }}
  .path-overview-card.medium .num {{ color: #eab308; }}
  .path-overview-card.total .num {{ color: var(--green-soft); }}

  .path-category {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 12px;
                    margin-bottom: 0.85rem; overflow: hidden; }}
  .path-category > summary {{ padding: 1rem 1.25rem; cursor: pointer; list-style: none; display: flex;
                              align-items: center; justify-content: space-between; gap: 1rem;
                              font-weight: 700; font-size: 0.95rem; letter-spacing: -0.01em; }}
  .path-category > summary::-webkit-details-marker {{ display: none; }}
  .path-category > summary::after {{ content: '▸'; color: var(--green-soft); font-size: 0.85rem; transition: transform .2s; }}
  .path-category[open] > summary::after {{ transform: rotate(90deg); }}
  .path-category-body {{ padding: 0 1rem 1rem; border-top: 1px solid var(--border); }}

  .path-type-label {{ font-size: 0.7rem; text-transform: uppercase; letter-spacing: 0.1em;
                      color: var(--green-soft); font-weight: 600; margin: 1rem 0 0.5rem; padding-left: 0.25rem; }}

  .path-compact {{ background: var(--bg-elevated); border: 1px solid var(--border); border-radius: 8px;
                   margin-bottom: 0.5rem; overflow: hidden; }}
  .path-compact > summary {{ padding: 0.75rem 1rem; cursor: pointer; list-style: none; display: flex;
                             align-items: center; justify-content: space-between; gap: 0.75rem; flex-wrap: wrap; }}
  .path-compact > summary::-webkit-details-marker {{ display: none; }}
  .path-compact > summary::after {{ content: '▼'; font-size: 0.6rem; color: var(--text-dim); flex-shrink: 0; }}
  .path-compact[open] > summary::after {{ transform: rotate(180deg); color: var(--green-soft); }}
  .path-compact-left {{ display: flex; align-items: center; gap: 0.6rem; flex-wrap: wrap; min-width: 0; }}
  .path-compact-id {{ font-family: var(--font-mono); font-size: 0.75rem; color: var(--text-dim); font-weight: 600; }}
  .path-compact-route {{ font-size: 0.84rem; color: var(--text-muted); font-weight: 500;
                         white-space: nowrap; overflow: hidden; text-overflow: ellipsis; max-width: 420px; }}
  .path-compact-risk {{ font-family: var(--font-mono); font-size: 0.75rem; color: var(--green-glow); font-weight: 600;
                        white-space: nowrap; }}
  .path-compact-body {{ padding: 0 1rem 1rem; border-top: 1px solid var(--border); }}

  .path-item {{ background: transparent; border: none; padding: 0; margin: 0; }}
  .path-item-header {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 0.75rem;
                         margin-bottom: 0.75rem; padding-top: 0.75rem; }}
  .path-id {{ font-size: 0.9rem; font-weight: 700; color: var(--text); font-family: var(--font-mono); }}
  .path-risk-badge {{ font-size: 0.8rem; color: var(--green-glow); font-weight: 600; font-family: var(--font-mono);
                      background: rgba(20,83,45,.3); padding: 0.3rem 0.65rem; border-radius: 6px; }}
  .chain-visual {{ text-align: center; padding: 0.75rem 0; }}
  .chain-node {{ background: var(--bg-card); border: 1px solid var(--green-accent); border-radius: 8px;
                 padding: 0.55rem 1rem; display: inline-block; color: var(--text); font-weight: 600;
                 font-size: 0.88rem; min-width: 140px; }}
  .chain-arrow {{ color: var(--green-glow); font-size: 1.1rem; padding: 0.25rem 0; line-height: 1; }}
  .chain-edge {{ color: var(--text-dim); font-size: 0.72rem; font-weight: 600; text-transform: uppercase;
                 letter-spacing: 0.08em; font-family: var(--font-mono); }}
  .path-impact {{ margin-top: 0.75rem; padding: 0.65rem 0.9rem; background: rgba(239,68,68,.08); border-radius: 8px;
                  border-left: 3px solid #ef4444; }}
  .path-impact strong {{ color: #ef4444; font-size: 0.68rem; text-transform: uppercase; letter-spacing: 0.06em; }}
  .path-impact p {{ color: var(--text-muted); font-size: 0.85rem; margin-top: 0.2rem; }}

  .path-show-more {{ text-align: center; padding: 0.65rem; margin-top: 0.25rem; }}
  .path-show-more summary {{ cursor: pointer; color: var(--green-soft); font-size: 0.82rem; font-weight: 600;
                             list-style: none; }}
  .path-show-more summary::-webkit-details-marker {{ display: none; }}

  code {{ font-family: var(--font-mono); font-size: 0.85em; }}

  .priv-card {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 12px;
                padding: 1.25rem; margin-bottom: 1rem; border-left: 4px solid #ef4444; }}
  .priv-card.high {{ border-left-color: #f97316; }}
  .priv-header {{ display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 0.75rem; }}
  .priv-name {{ font-size: 1.05rem; font-weight: 700; color: var(--text); }}
  .priv-groups {{ color: var(--green-soft); font-size: 0.85rem; margin-bottom: 0.75rem; }}
  .priv-findings {{ font-size: 0.85rem; color: var(--text-muted); }}
  .priv-findings ul {{ margin: 0.35rem 0 0 1.25rem; }}
  .priv-findings li {{ margin: 0.2rem 0; }}

  .mitre-table-wrap {{ overflow-x: auto; border: 1px solid var(--border); border-radius: 12px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 0.88rem; }}
  th {{ background: var(--green-dark); color: var(--green-soft); padding: 0.85rem 1rem; text-align: left;
        font-size: 0.72rem; text-transform: uppercase; }}
  td {{ padding: 0.85rem 1rem; border-top: 1px solid var(--border); color: var(--text-muted); }}
  tr:hover td {{ background: rgba(20,83,45,.1); color: var(--text); }}
  .badge {{ display: inline-block; padding: 0.2rem 0.6rem; border-radius: 6px; font-size: 0.65rem;
            font-weight: 700; color: #fff; background: var(--badge-color); text-transform: uppercase;
            letter-spacing: 0.04em; font-family: var(--font-sans); }}

  footer {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 1.5rem;
            text-align: center; padding: 2.5rem 0 1rem; border-top: 1px solid var(--border); margin-top: 2rem; }}
  .footer-brand {{ font-size: 1.1rem; font-weight: 700; color: var(--green-soft); }}
  .footer-tagline {{ font-size: 0.8rem; color: var(--text-dim); line-height: 1.5; }}
  .footer-meta {{ font-size: 0.8rem; color: var(--text-dim); }}
  .footer-meta strong {{ color: var(--text-muted); }}

  .network-wrap {{
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow: hidden;
  }}
  .network-meta {{
    display: flex;
    flex-wrap: wrap;
    gap: 1rem 1.5rem;
    align-items: center;
    justify-content: space-between;
    padding: 1rem 1.25rem;
    border-bottom: 1px solid var(--border);
    font-size: 0.85rem;
    color: var(--text-muted);
  }}
  .network-legend {{
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem 1.25rem;
    align-items: center;
  }}
  .legend-item {{
    display: inline-flex;
    align-items: center;
    gap: 0.4rem;
    font-size: 0.78rem;
    color: var(--text-dim);
  }}
  .legend-dot {{
    width: 10px;
    height: 10px;
    border-radius: 50%;
    border: 2px solid;
  }}
  .legend-dot.user {{ background: #1e3a8a; border-color: #3b82f6; }}
  .legend-dot.group {{ background: #7c2d12; border-color: #f97316; }}
  .legend-dot.computer {{ background: #14532d; border-color: #22c55e; }}
  .legend-dot.step {{ background: #1f2937; border-color: #6b7280; border-radius: 2px; }}
  .path-graph-controls {{
    display: flex;
    flex-wrap: wrap;
    gap: 0.75rem 1rem;
    align-items: center;
    padding: 0.85rem 1.25rem;
    border-bottom: 1px solid var(--border);
    background: var(--bg-elevated);
  }}
  .path-graph-controls .filter-label {{
    font-size: 0.75rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.05em;
    color: var(--text-dim);
    flex-shrink: 0;
  }}
  .path-selector {{
    flex: 1;
    min-width: 260px;
    max-width: 100%;
    padding: 0.55rem 0.75rem;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg-card);
    color: var(--text);
    font-family: var(--font-sans);
    font-size: 0.85rem;
    cursor: pointer;
  }}
  .path-selector:focus {{
    outline: none;
    border-color: var(--green-accent);
    box-shadow: 0 0 0 2px rgba(34,197,94,.15);
  }}
  #path-graph-info {{
    padding: 0.75rem 1.25rem;
    font-size: 0.82rem;
    color: var(--text-muted);
    border-bottom: 1px solid var(--border);
    line-height: 1.5;
    min-height: 2.75rem;
  }}
  #network-stats-nodes, #network-stats-edges {{ color: var(--text); }}
  #network-canvas {{
    width: 100%;
    height: 560px;
    background: radial-gradient(ellipse at center, #0f1410 0%, #080808 70%);
  }}
  .network-empty {{
    padding: 3rem 1.5rem;
    text-align: center;
    color: var(--text-muted);
    background: var(--bg-card);
    border: 1px solid var(--border);
    border-radius: 12px;
  }}

  @media (max-width: 768px) {{
    .risk-banner {{ grid-template-columns: 1fr; }}
    .container {{ padding: 1rem; }}
    .surface-row {{ grid-template-columns: 80px 1fr 50px; }}
  }}

  body.pdf-export-mode .tab-panel {{
    display: block !important;
    padding: 1.5rem 0;
    overflow: visible !important;
  }}
  body.pdf-export-mode .finding-details,
  body.pdf-export-mode .path-category,
  body.pdf-export-mode .path-compact,
  body.pdf-export-mode .network-wrap,
  body.pdf-export-mode .affected-grid,
  body.pdf-export-mode #network-canvas {{
    overflow: visible !important;
    max-height: none !important;
  }}
  body.pdf-export-mode .path-compact-route {{
    white-space: normal !important;
    max-width: none !important;
    overflow: visible !important;
  }}
  body.pdf-export-mode .path-graph-controls,
  body.pdf-export-mode #path-graph-info,
  body.pdf-export-mode .path-selector,
  body.pdf-export-mode .network-legend,
  body.pdf-export-mode .network-meta {{
    display: none !important;
  }}

  @media print {{
    @page {{ size: A4 portrait; margin: 10mm; }}
    body::before {{ display: none !important; }}
    body {{ background: #0a0a0a !important; color: #f5f5f5 !important; font-size: 11pt; overflow: visible !important; }}
    .container {{ max-width: 100%; padding: 0; overflow: visible !important; }}
    .export-bar, .tab-bar, .no-print {{ display: none !important; }}
    .path-graph-controls, #path-graph-info, .path-selector, .network-legend, .network-meta {{
      display: none !important;
    }}
    .tab-panel {{
      display: block !important;
      page-break-before: always;
      page-break-inside: auto;
      break-inside: auto;
      padding: 1rem 0;
      animation: none;
      overflow: visible !important;
    }}
    #tab-overview {{ page-break-before: avoid; }}
    #tab-network {{ page-break-inside: avoid; }}

    .finding-details, .path-category, .path-compact, .network-wrap,
    .surface-bar, .mitre-table-wrap, .card, .priv-card, .quick-wins-card {{
      overflow: visible !important;
    }}

    .risk-banner, .exec-summary, .attack-narrative-card, .surface-card {{
      break-inside: avoid;
      page-break-inside: avoid;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }}

    .path-category, .finding-details, .path-compact {{
      break-inside: auto;
      page-break-inside: auto;
    }}

    .path-compact-route {{
      white-space: normal !important;
      overflow: visible !important;
      text-overflow: unset !important;
      max-width: none !important;
    }}

    .affected-grid {{
      max-height: none !important;
      overflow: visible !important;
    }}

    .chain-visual, .path-compact-body, .finding-body {{
      overflow: visible !important;
    }}

    .network-wrap {{
      overflow: visible !important;
      border: none;
    }}

    #network-canvas {{
      height: auto !important;
      min-height: 480px;
      overflow: visible !important;
      page-break-inside: avoid;
    }}

    .network-print-image {{
      width: 100% !important;
      height: auto !important;
      max-width: 100%;
      object-fit: contain;
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }}

    .mitre-table-wrap {{ overflow: visible !important; }}

    footer {{
      page-break-before: always;
      border-top: 1px solid #333;
      margin-top: 2rem;
    }}

    * {{
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }}
  }}
"""


def _render_collection_info(insights) -> str:
    if not insights:
        return ""
    c = insights.collection
    return f"""
    <div class="collection-info">
      <h4>Collection</h4>
      <div>Source: <strong>{_esc(c.source)}</strong></div>
      <div>Objects: <strong>{c.object_count:,}</strong></div>
      <div>Generated: <strong>{_esc(c.generated_at)}</strong></div>
      <div>GhostHound: <strong>v{_esc(c.version)}</strong></div>
    </div>"""


def _render_risk_banner(report: GhostHoundReport, risk_color: str) -> str:
    risk = report.risk
    ds = report.domain_summary
    factors = ""
    for f in risk.factors:
        factors += f'<div class="factor-row"><span class="factor-score">+{f.score}</span><span>{_esc(f.name)}</span></div>'
    factors_block = f'<div class="risk-factors"><h4>Risk Factors</h4>{factors}</div>' if factors else ""
    return f"""
    <div class="risk-banner">
      <div>
        <div class="risk-label">GhostHound Risk Score</div>
        <div class="risk-score">{risk.score}<span> / {risk.max_score}</span></div>
        <div class="risk-pill">{_esc(risk.level)}</div>
        {factors_block}
      </div>
      <div class="risk-stats">
        <div class="risk-stat"><div class="val">{ds.total_users:,}</div><div class="lbl">Users</div></div>
        <div class="risk-stat"><div class="val">{ds.total_computers:,}</div><div class="lbl">Computers</div></div>
        <div class="risk-stat"><div class="val">{ds.total_groups:,}</div><div class="lbl">Groups</div></div>
        <div class="risk-stat"><div class="val">{len(report.aggregated_findings)}</div><div class="lbl">Findings</div></div>
      </div>
    </div>"""


def _render_executive_summary(insights) -> str:
    if not insights:
        return ""
    e = insights.executive
    bullets = "".join(f"<li>{_esc(b)}</li>" for b in e.bullets)
    return f"""
    <div class="exec-summary">
      <h2>Executive Summary</h2>
      <div>Domain: <span class="exec-domain">{_esc(e.domain)}</span></div>
      <div class="exec-posture">
        <div class="lbl">Security Posture</div>
        <div class="val">{_esc(e.posture)}</div>
      </div>
      <p style="color:var(--text-muted);margin:.75rem 0 .25rem">The environment contains:</p>
      <ul class="exec-bullets">{bullets}</ul>
      <div class="exec-primary">
        <strong>Primary Risk</strong>
        <p>{_esc(e.primary_risk)}</p>
      </div>
    </div>"""


def _render_attack_narrative(insights) -> str:
    if not insights or not insights.attack_narrative:
        return ""

    n = insights.attack_narrative
    steps = "".join(f'<li class="narrative-step">{_esc(step)}</li>' for step in n.steps)
    likelihood_cls = n.likelihood.lower()
    impact_cls = n.impact.lower()
    summary = (
        f'<p class="attack-narrative-sub">{_esc(n.summary)}</p>'
        if n.summary else ""
    )

    return f"""
    <div class="attack-narrative-card">
      <h3>{_esc(n.title)}</h3>
      {summary}
      <ol class="narrative-steps">{steps}</ol>
      <div class="narrative-ratings">
        <div class="narrative-rating">
          <span class="lbl">Likelihood</span>
          <span class="val {likelihood_cls}">{_esc(n.likelihood)}</span>
        </div>
        <div class="narrative-rating">
          <span class="lbl">Impact</span>
          <span class="val {impact_cls}">{_esc(n.impact)}</span>
        </div>
      </div>
    </div>"""


def _render_quick_wins(insights) -> str:
    if not insights or not insights.quick_wins:
        return ""

    items = ""
    for idx, win in enumerate(insights.quick_wins, start=1):
        color = SEVERITY_COLORS.get(win.severity.upper(), THEME["text_muted"])
        items += f"""
        <li class="quick-win-item">
          <span class="quick-win-num">{idx}</span>
          <div class="quick-win-body">
            <div class="quick-win-action">{_esc(win.action)}</div>
            <div class="quick-win-meta" style="color:{color}">{_esc(win.severity)} · {_esc(win.category)}</div>
          </div>
        </li>"""

    return f"""
    <div class="quick-wins-card">
      <h3>Top {len(insights.quick_wins)} Quick Wins</h3>
      <p class="quick-wins-sub">Prioritized actions to reduce attack surface with minimal effort.</p>
      <ol class="quick-wins-list">{items}</ol>
    </div>"""


def _render_exposure_breakdown(finding) -> str:
    """Render privileged vs standard breakdown for credential findings."""
    breakdown = get_exposure_breakdown(finding)
    if not breakdown:
        return ""

    if breakdown["kind"] == "credential":
        labels = breakdown["labels"]
        rows = ""
        for line in breakdown["lines"]:
            if line["count"] <= 0:
                continue
            rows += f"""
          <div class="exposure-breakdown-row {line['tier']}">
            <span class="exp-count">{line['count']}</span>
            <span>{_esc(line['label'])}</span>
          </div>"""
        if not rows:
            return ""
        return f"""
        <div class="exposure-breakdown">
          <div class="exposure-breakdown-total">{breakdown['total']} {_esc(labels['total'])}</div>
          {rows}
        </div>"""

    rows = ""
    for line in breakdown["lines"]:
        if line["count"] <= 0:
            continue
        rows += f"""
          <div class="exposure-breakdown-row {line['tier']}">
            <span class="exp-count">{line['count']}</span>
            <span>{_esc(line['label'])}</span>
          </div>"""
    if not rows:
        return ""
    return f"""
        <div class="exposure-breakdown">
          <div class="exposure-breakdown-total">{breakdown['total']} Attack Paths</div>
          {rows}
        </div>"""


def _render_attack_surface(insights) -> str:
    if not insights or not insights.attack_surface:
        return ""
    rows = ""
    for m in insights.attack_surface:
        bar = "█" * m.bar_units
        rows += f"""
        <div class="surface-row">
          <span class="surface-label">{_esc(m.label)}</span>
          <div class="surface-bar"><div class="surface-fill" style="width:{max(4, m.bar_units * 8)}%"></div></div>
          <span class="surface-val">{m.value:,}</span>
        </div>"""
    return f'<div class="surface-card"><h3>Attack Surface</h3>{rows}</div>'


def _render_severity_cards(report: GhostHoundReport) -> str:
    cards = ""
    for severity in sorted(report.risk.breakdown.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
        count = report.risk.breakdown[severity]
        color = SEVERITY_COLORS.get(severity, THEME["text_muted"])
        cards += f'<div class="stat-card" style="--accent:{color}"><div class="stat-label">{_esc(severity)}</div><div class="stat-value">{count}</div></div>'
    return cards


def _render_expandable_findings(report: GhostHoundReport) -> str:
    if not report.aggregated_findings:
        return '<p style="color:var(--text-muted)">No findings.</p>'
    html_parts = []
    for idx, f in enumerate(report.aggregated_findings):
        count = len(f.affected_objects) or f.count
        affected_html = "".join(
            f'<div class="affected-item">{_esc(o)}</div>' for o in f.affected_objects
        )
        exposure_html = _render_exposure_breakdown(f)
        if not exposure_html:
            exposure = format_exposure_summary(f)
            exposure_html = (
                f'<p style="color:var(--green-glow);font-size:0.85rem;margin-bottom:0.75rem">{_esc(exposure)}</p>'
                if exposure else ""
            )
        mitre = ", ".join(_esc(m.technique) for m in f.mitre)
        html_parts.append(f"""
        <details class="finding-details" id="finding-{idx}">
          <summary>
            <div class="finding-summary-left">
              {_severity_badge(f.severity)}
              <span class="finding-summary-title">{_esc(f.title)}</span>
              <span class="finding-summary-count">{count} affected</span>
            </div>
          </summary>
          <div class="finding-body">
            {exposure_html}
            <div class="finding-desc">{_esc(f.description)}</div>
            <p style="font-size:0.8rem;color:var(--text-dim);margin-bottom:0.5rem">
              Impact: {_esc(f.impact)} &nbsp;|&nbsp; MITRE: {mitre or '—'}
            </p>
            <div class="affected-grid">{affected_html}</div>
          </div>
        </details>""")
    return "".join(html_parts)


def _path_type(path) -> str:
    """Classify attack path for grouping."""
    nodes_text = " ".join(path.nodes).upper() if path.nodes else ""
    if any(x in nodes_text for x in (
        "GENERICALL", "GENERICWRITE", "FORCECHANGEPASSWORD", "ADDMEMBER", "SPN INJECTION",
    )):
        return "ACL Escalation"
    if "DOMAIN ADMIN" in nodes_text or "DOMAIN COMPROMISE" in nodes_text:
        return "Domain Compromise"
    if "KERBEROAST" in nodes_text or "AS-REP" in nodes_text:
        return "Credential Abuse"
    if "ADMIN" in " ".join(path.edges).upper() if path.edges else "":
        return "Lateral Movement"
    return "Privilege Escalation"


def _path_route_summary(path) -> str:
    if path.nodes:
        return " → ".join(path.nodes[:5])
    return f"{path.source} → {path.target}"


_PATH_STEP_NODES = {
    "KERBEROASTABLE", "AS-REP ROASTABLE", "CRACKED PASSWORD",
    "USER COMPROMISE", "OBTAIN", "ACCESS",
}


def _infer_path_node_type(name: str) -> str:
    upper = name.upper()
    if upper in _PATH_STEP_NODES:
        return "step"
    if upper == "DOMAIN ADMINS" or (upper.isupper() and " " in upper and len(upper) < 40):
        return "group"
    if "@" not in name and "." in name and not upper.startswith("CN="):
        return "computer"
    return "user"


def _build_attack_path_graph_data(paths: list) -> dict:
    """Serialize attack paths for single-path graph visualization."""
    paths = _dedupe_paths(paths)
    graph_paths = []
    for idx, path in enumerate(paths):
        node_list = list(path.nodes) if path.nodes else [path.source, path.target]
        edge_list = list(path.edges) if path.edges else ["Path"]
        nodes = []
        seen = set()
        for node in node_list:
            if node in seen:
                continue
            seen.add(node)
            nodes.append({
                "id": node,
                "label": node if len(node) <= 24 else node[:21] + "...",
                "type": _infer_path_node_type(node),
            })
        edges = []
        for i in range(len(node_list) - 1):
            edges.append({
                "from": node_list[i],
                "to": node_list[i + 1],
                "label": edge_list[i] if i < len(edge_list) else "→",
            })
        graph_paths.append({
            "id": idx,
            "severity": path.severity.upper(),
            "route": _path_route_summary(path),
            "description": path.description or "",
            "risk_score": path.risk_score,
            "nodes": nodes,
            "edges": edges,
        })
    return {"paths": graph_paths}


def _render_path_selector(graph_paths: list) -> str:
    by_severity: Dict[str, list] = defaultdict(list)
    for entry in graph_paths:
        by_severity[entry["severity"]].append(entry)

    options = '<option value="">— Select an attack path —</option>'
    for sev in sorted(by_severity.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
        group = ""
        for entry in by_severity[sev]:
            route = _esc(entry["route"][:90])
            group += f'<option value="{entry["id"]}">#{entry["id"] + 1:03d} · {route}</option>'
        options += (
            f'<optgroup label="{_esc(sev)} ({len(by_severity[sev])})">{group}</optgroup>'
        )
    return (
        f'<select id="path-selector" class="path-selector" '
        f'onchange="renderSelectedPath()">{options}</select>'
    )


def _render_path_graph(paths: list) -> str:
    paths = _dedupe_paths(paths)
    if not paths:
        return """
    <div class="section-title">Path Graph</div>
    <div class="network-empty">No attack paths available to visualize.</div>"""

    graph_paths = _build_attack_path_graph_data(paths)["paths"]
    selector = _render_path_selector(graph_paths)
    total = len(graph_paths)

    return f"""
    <div class="section-title">Path Graph</div>
    <div class="network-wrap">
      <div class="network-meta">
        <div>
          <strong id="network-stats-nodes" style="color:var(--text)">0</strong> nodes,
          <strong id="network-stats-edges" style="color:var(--text)">0</strong> edges
          &nbsp;·&nbsp; {total:,} paths available
        </div>
        <div class="network-legend">
          <span class="legend-item"><span class="legend-dot user"></span> User</span>
          <span class="legend-item"><span class="legend-dot group"></span> Group</span>
          <span class="legend-item"><span class="legend-dot computer"></span> Computer</span>
          <span class="legend-item"><span class="legend-dot step"></span> Step</span>
        </div>
      </div>
      <div class="path-graph-controls">
        <span class="filter-label">Attack path</span>
        {selector}
      </div>
      <div id="path-graph-info">Select an attack path from the dropdown to visualize it.</div>
      <div id="network-canvas"></div>
    </div>"""


def _dedupe_paths(paths: list) -> list:
    seen = set()
    unique = []
    for p in paths:
        key = p.format_chain()
        if key in seen:
            continue
        seen.add(key)
        unique.append(p)
    return sorted(unique, key=lambda p: (-p.risk_score, p.source))


def _render_attack_paths_grouped(paths: list) -> str:
    if not paths:
        return '<p style="color:var(--text-muted)">No attack paths detected.</p>'

    paths = _dedupe_paths(paths)
    total = len(paths)

    by_severity: Dict[str, Dict[str, list]] = defaultdict(lambda: defaultdict(list))
    sev_counts: Dict[str, int] = defaultdict(int)
    for path in paths:
        sev = path.severity.upper()
        ptype = _path_type(path)
        by_severity[sev][ptype].append(path)
        sev_counts[sev] += 1

    overview = f"""
    <div class="section-title">Attack Paths ({total:,})</div>
    <div class="path-overview">
      <div class="path-overview-card total"><div class="num">{total:,}</div><div class="lbl">Total Paths</div></div>
      <div class="path-overview-card critical"><div class="num">{sev_counts.get('CRITICAL', 0)}</div><div class="lbl">Critical</div></div>
      <div class="path-overview-card high"><div class="num">{sev_counts.get('HIGH', 0)}</div><div class="lbl">High</div></div>
      <div class="path-overview-card medium"><div class="num">{sev_counts.get('MEDIUM', 0)}</div><div class="lbl">Medium</div></div>
    </div>
    <p style="color:var(--text-muted);font-size:0.88rem;margin-bottom:1.25rem">
      Paths are grouped by severity and type. Expand a category or individual path to view the full chain.
    </p>"""

    path_idx = 0
    categories_html = ""
    preview_limit = 8

    for sev in sorted(by_severity.keys(), key=lambda s: SEVERITY_ORDER.get(s, 99)):
        type_groups = by_severity[sev]
        sev_total = sum(len(v) for v in type_groups.values())
        sev_color = SEVERITY_COLORS.get(sev, THEME["green_glow"])
        type_body = ""

        for ptype in sorted(type_groups.keys()):
            type_paths = type_groups[ptype]
            items = ""
            visible = type_paths[:preview_limit]
            hidden = type_paths[preview_limit:]

            for path in visible:
                path_idx += 1
                items += _render_path_compact(path, path_idx)

            if hidden:
                hidden_html = ""
                for path in hidden:
                    path_idx += 1
                    hidden_html += _render_path_compact(path, path_idx)
                items += f"""
                <details class="path-show-more">
                  <summary>Show {len(hidden)} more {ptype.lower()} paths</summary>
                  {hidden_html}
                </details>"""

            type_body += f"""
            <div class="path-type-label">{_esc(ptype)} ({len(type_paths)})</div>
            {items}"""

        categories_html += f"""
        <details class="path-category" style="border-left:3px solid {sev_color}">
          <summary>
            <span>{_severity_badge(sev)} {_esc(sev)} Paths</span>
            <span style="color:var(--text-muted);font-size:0.85rem;font-weight:500">{sev_total} paths</span>
          </summary>
          <div class="path-category-body">{type_body}</div>
        </details>"""

    return overview + categories_html


def _render_path_compact(path, index: int) -> str:
    risk_display = min(100, path.risk_score if path.risk_score else 50)
    route = _path_route_summary(path)
    chain = _render_chain_visual(path)
    impact = path.impact or "Potential privilege escalation or domain compromise."
    likelihood_html = ""
    if getattr(path, "likelihood", ""):
        likelihood_html = f"""
          <div class="path-likelihood">
            <strong>Likelihood</strong> <span class="val {path.likelihood.lower()}">{_esc(path.likelihood)}</span>
            &nbsp;|&nbsp; <strong>Impact</strong> <span class="val">{_esc(path.impact or path.severity)}</span>
          </div>"""
    return f"""
    <details class="path-compact">
      <summary>
        <div class="path-compact-left">
          <span class="path-compact-id">#{index:03d}</span>
          {_severity_badge(path.severity)}
          <span class="path-compact-route">{_esc(route)}</span>
        </div>
        <span class="path-compact-risk">Risk {risk_display}/100</span>
      </summary>
      <div class="path-compact-body">
        <div class="path-item">
          <div class="chain-visual">{chain}</div>
          <div class="path-impact">
            <strong>Impact</strong>
            <p>{_esc(impact)}</p>
          </div>
          {likelihood_html}
        </div>
      </div>
    </details>"""


def _render_attack_paths_enhanced(paths: list) -> str:
    """Legacy wrapper — use grouped renderer."""
    return _render_attack_paths_grouped(paths)


def _render_chain_visual(path) -> str:
    parts = []
    if path.nodes:
        for i, node in enumerate(path.nodes):
            label = node
            if i == 0:
                label = f"User:<br>{_esc(node)}"
            parts.append(f'<div class="chain-node">{label}</div>')
            if i < len(path.edges):
                parts.append('<div class="chain-arrow">↓</div>')
                parts.append(f'<div class="chain-edge">{_esc(path.edges[i])}</div>')
                parts.append('<div class="chain-arrow">↓</div>')
    else:
        parts.append(f'<div class="chain-node">{_esc(path.source)}</div>')
        parts.append('<div class="chain-arrow">↓</div>')
        parts.append(f'<div class="chain-node">{_esc(path.target)}</div>')
    return "\n".join(parts)


def _render_privileged_section(insights) -> str:
    if not insights or not insights.privileged_accounts:
        return '<p style="color:var(--text-muted)">No privileged accounts identified.</p>'
    cards = []
    for p in insights.privileged_accounts:
        cls = "priv-card" if p.severity == "CRITICAL" else "priv-card high"
        groups = " · ".join(_esc(g) for g in p.groups) or "Privileged member"
        findings = "".join(f"<li>{_esc(f)}</li>" for f in p.findings)
        cards.append(f"""
        <div class="{cls}">
          <div class="priv-header">
            <span class="priv-name">{_esc(p.display_name)}</span>
            {_severity_badge(p.severity)}
          </div>
          <div class="priv-groups">{groups}</div>
          <div class="priv-findings"><strong>Findings:</strong><ul>{findings}</ul></div>
        </div>""")
    return "".join(cards)


def _render_mitre_matrix(insights) -> str:
    if not insights or not insights.mitre_matrix:
        return '<p style="color:var(--text-muted)">No MITRE mappings available.</p>'
    rows = ""
    for row in insights.mitre_matrix:
        rows += f"""
        <tr>
          <td><strong>{_esc(row.name)}</strong> <code style="color:var(--green-soft)">{_esc(row.technique)}</code></td>
          <td>{row.count:,}</td>
          <td>{_severity_badge(row.severity)}</td>
        </tr>"""
    return f"""
    <div class="mitre-table-wrap">
      <table>
        <thead><tr><th>Technique</th><th>Count</th><th>Severity</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </div>"""


def _render_overview_findings(report: GhostHoundReport) -> str:
    if not report.aggregated_findings:
        return '<p style="color:var(--text-muted)">No findings.</p>'
    top = sorted(
        report.aggregated_findings,
        key=lambda f: (
            SEVERITY_ORDER.get(f.severity.upper(), 99),
            -(f.exposure.privileged if f.exposure else 0),
            -(len(f.affected_objects) or f.count),
        ),
    )[:12]
    items = ""
    for f in top:
        count = len(f.affected_objects) or f.count
        noun = "accounts" if count != 1 else "account"
        exp = _render_exposure_breakdown(f)
        if not exp:
            summary = format_exposure_summary(f)
            exp = f'<div class="top-finding-exposure">{_esc(summary)}</div>' if summary else ""
        items += f"""
        <div class="top-finding">
          <div class="top-finding-header">
            <span class="top-finding-title">{_severity_badge(f.severity)} {_esc(f.title)}</span>
            <span class="top-finding-count">{count} {noun}</span>
          </div>
          {exp}
        </div>"""
    return items


def _collect_attack_paths(report: GhostHoundReport) -> list:
    paths = list(report.attack_paths)
    if not paths:
        for f in report.aggregated_findings:
            paths.extend(f.attack_paths)
    return _dedupe_paths(paths)


def write(report: GhostHoundReport, output_path: str = "ghosthound_report.html") -> str:
    content = render(report)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)
    return output_path
