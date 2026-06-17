"""
CERBERUS - Report Generator v2.0
Produces a professional HTML security dashboard with device fingerprint.
"""

import os
import json
from datetime import datetime
from scanner import ScanResult, CATEGORY_ICONS, RISK_ICONS
from risk_engine import RiskAssessment

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def _risk_badge(risk: str) -> str:
    colors = {
        "safe":     ("#00ff88", "#003322"),
        "low":      ("#00bfff", "#002233"),
        "medium":   ("#ffd700", "#332200"),
        "high":     ("#ff6b35", "#331100"),
        "critical": ("#ff0044", "#330011"),
    }
    fg, bg = colors.get(risk, ("#aaa", "#222"))
    icon = RISK_ICONS.get(risk, "")
    return (
        f'<span class="badge" style="background:{bg};color:{fg};'
        f'border:1px solid {fg};padding:3px 10px;border-radius:12px;'
        f'font-size:0.78em;font-weight:700;letter-spacing:1px;">'
        f'{icon} {risk.upper()}</span>'
    )


def _cat_icon(cat: str) -> str:
    return CATEGORY_ICONS.get(cat, "🔌")


def generate_report(scan: ScanResult, assessment: RiskAssessment, output_path: str | None = None) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if output_path is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        fn = f"{scan.target.replace('.', '_')}_{ts}.html"
        output_path = os.path.join(REPORTS_DIR, fn)

    # ── Port rows ─────────────────────────────────────────────────────────────
    port_rows = ""
    for p in scan.open_ports:
        banner = p.banner or "<em style='color:#555'>—</em>"
        port_rows += f"""
        <tr>
          <td><strong style="color:#00bfff">{p.port}</strong></td>
          <td>{_cat_icon(p.category)} {p.service}</td>
          <td><span class="cat-pill cat-{p.category}">{p.category}</span></td>
          <td>{_risk_badge(p.risk_level)}</td>
          <td style="font-family:monospace;font-size:0.8em;color:#aaa;max-width:260px;
              overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{banner}">{banner[:80]}</td>
        </tr>"""
    if not port_rows:
        port_rows = '<tr><td colspan="5" style="text-align:center;color:#555;padding:2rem">No open ports detected.</td></tr>'

    # ── Rule rows ─────────────────────────────────────────────────────────────
    rule_rows = ""
    for r in assessment.triggered_rules:
        color = "#ff6b35" if r.score_added >= 25 else "#ffd700"
        rule_rows += f"""
        <tr>
          <td style="color:#ccc">{r.name}</td>
          <td style="color:#aaa;font-size:0.85em">{r.description}</td>
          <td style="color:{color};font-weight:700;text-align:center">+{r.score_added}</td>
        </tr>"""
    if not rule_rows:
        rule_rows = '<tr><td colspan="3" style="text-align:center;color:#555;padding:1rem">No risk rules triggered.</td></tr>'

    # ── Recommendation cards ──────────────────────────────────────────────────
    rec_cards = ""
    for i, rec in enumerate(assessment.recommendations, 1):
        rec_cards += f"""
        <div class="rec-card">
          <div class="rec-num">{i:02d}</div>
          <p>{rec}</p>
        </div>"""

    # ── Chart data ────────────────────────────────────────────────────────────
    cat_counts: dict[str, int] = {}
    for p in scan.open_ports:
        cat_counts[p.category] = cat_counts.get(p.category, 0) + 1
    cat_labels = json.dumps(list(cat_counts.keys()))
    cat_data   = json.dumps(list(cat_counts.values()))

    risk_order  = ["safe", "low", "medium", "high", "critical"]
    risk_counts = {r: 0 for r in risk_order}
    for p in scan.open_ports:
        risk_counts[p.risk_level] = risk_counts.get(p.risk_level, 0) + 1
    risk_data   = json.dumps([risk_counts[r] for r in risk_order])
    risk_colors = json.dumps(["#00ff88","#00bfff","#ffd700","#ff6b35","#ff0044"])

    score      = assessment.capped_score
    gauge_col  = assessment.threat_color
    scan_time  = datetime.fromtimestamp(scan.start_time).strftime("%Y-%m-%d %H:%M:%S")

    # ── Device fingerprint section ────────────────────────────────────────────
    dp = scan.device_profile
    if dp:
        conf_colors = {"High": "#00ff88", "Medium": "#ffd700", "Low": "#888"}
        conf_col = conf_colors.get(dp.confidence, "#888")
        evidence_items = "".join(f"<li>{e}</li>" for e in dp.evidence)
        fingerprint_section = f"""
  <div class="card-dark">
    <div class="card-title">🔍 Device Fingerprint</div>
    <div style="display:flex;gap:2rem;flex-wrap:wrap;align-items:flex-start">
      <div style="text-align:center;min-width:120px">
        <div style="font-size:4rem;line-height:1">{dp.icon}</div>
        <div style="margin-top:.5rem;font-size:.75rem;color:#aaa;letter-spacing:.08em;text-transform:uppercase">{dp.device_type}</div>
      </div>
      <div style="flex:1;min-width:220px">
        <table style="width:100%">
          <tr><td style="color:#666;font-size:.8rem;padding:4px 8px 4px 0;white-space:nowrap">Device Type</td>
              <td style="color:#e2e8f0;font-weight:600">{dp.device_type}</td></tr>
          <tr><td style="color:#666;font-size:.8rem;padding:4px 8px 4px 0">OS Guess</td>
              <td style="color:#00bfff">{dp.os_guess}</td></tr>
          <tr><td style="color:#666;font-size:.8rem;padding:4px 8px 4px 0">Confidence</td>
              <td style="color:{conf_col};font-weight:700">{dp.confidence}</td></tr>
          {'<tr><td style="color:#666;font-size:.8rem;padding:4px 8px 4px 0">Vendor Hint</td><td style="color:#aaa">' + dp.vendor_hint + '</td></tr>' if dp.vendor_hint else ''}
        </table>
        <div style="margin-top:1rem">
          <div style="font-size:.72rem;color:#555;text-transform:uppercase;letter-spacing:.1em;margin-bottom:.4rem">Evidence</div>
          <ul style="margin:0;padding-left:1.2rem;color:#888;font-size:.82rem;line-height:1.7">{evidence_items}</ul>
        </div>
      </div>
    </div>
  </div>"""
    else:
        fingerprint_section = ""

    threat_desc = {
        "SECURE":   "The target has a minimal attack surface. Continue monitoring and keep services patched.",
        "LOW":      "A few low-risk findings were identified. Review recommendations to harden the configuration.",
        "MEDIUM":   "Moderate risk detected. Several services may expose unnecessary attack surface.",
        "HIGH":     "High-risk configuration detected. Critical services are exposed. Immediate action advised.",
        "CRITICAL": "Severe vulnerabilities detected. The target is at significant risk. Act immediately.",
    }.get(assessment.threat_level, "")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>CERBERUS Report — {scan.target}</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet"/>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  :root {{
    --bg:#0a0c10; --surface:#111318; --border:#1e2230;
    --accent:#00bfff; --text:#e2e8f0; --muted:#64748b;
  }}
  *,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif}}

  .cerberus-header{{background:linear-gradient(135deg,#0a0c10,#0d1117,#0a0c10);
    border-bottom:1px solid var(--border);padding:2.5rem 0 2rem;text-align:center;position:relative;overflow:hidden}}
  .cerberus-header::before{{content:'';position:absolute;inset:0;
    background:radial-gradient(ellipse 60% 80% at 50% 0%,rgba(0,191,255,.08),transparent);pointer-events:none}}
  .ascii-art{{font-family:'Courier New',monospace;font-size:clamp(.38rem,1.1vw,.72rem);
    line-height:1.25;color:var(--accent);white-space:pre;display:inline-block;
    text-shadow:0 0 12px rgba(0,191,255,.5);margin-bottom:1rem}}
  .header-title{{font-size:clamp(1.6rem,4vw,2.8rem);font-weight:900;letter-spacing:.25em;
    color:var(--accent);text-shadow:0 0 20px rgba(0,191,255,.6);margin-bottom:.25rem}}
  .header-sub{{font-size:.9rem;color:var(--muted);letter-spacing:.1em;text-transform:uppercase}}
  .header-meta{{margin-top:1.5rem;display:flex;justify-content:center;gap:1rem;flex-wrap:wrap}}
  .meta-chip{{background:rgba(0,191,255,.08);border:1px solid rgba(0,191,255,.2);
    border-radius:8px;padding:.4rem 1rem;font-size:.82rem;color:#aaa}}
  .meta-chip strong{{color:var(--accent)}}

  .content{{max-width:1200px;margin:0 auto;padding:2rem 1.5rem 4rem}}

  .card-dark{{background:var(--surface);border:1px solid var(--border);
    border-radius:12px;padding:1.5rem;margin-bottom:1.5rem}}
  .card-title{{font-size:.72rem;font-weight:700;letter-spacing:.15em;text-transform:uppercase;
    color:var(--muted);margin-bottom:1rem;padding-bottom:.75rem;border-bottom:1px solid var(--border)}}

  .score-wrap{{display:flex;align-items:center;gap:2rem;flex-wrap:wrap}}
  .gauge-container{{position:relative;width:160px;height:160px;flex-shrink:0}}
  .gauge-canvas{{width:100%;height:100%}}
  .gauge-label{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}}
  .gauge-score{{font-size:2.4rem;font-weight:900;color:{gauge_col};line-height:1}}
  .gauge-denom{{font-size:.8rem;color:var(--muted)}}
  .threat-badge{{display:inline-block;padding:.5rem 1.5rem;border-radius:100px;
    font-size:1.1rem;font-weight:900;letter-spacing:.15em;
    border:2px solid {gauge_col};color:{gauge_col};background:{gauge_col}18;margin-bottom:.5rem}}
  .score-desc{{color:var(--muted);font-size:.9rem;line-height:1.6}}

  table{{width:100%;border-collapse:collapse}}
  th{{font-size:.68rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;
    color:var(--muted);padding:.6rem .8rem;border-bottom:1px solid var(--border);text-align:left}}
  td{{padding:.75rem .8rem;font-size:.88rem;border-bottom:1px solid rgba(30,34,48,.6);vertical-align:middle}}
  tr:hover td{{background:rgba(0,191,255,.04)}}
  tr:last-child td{{border-bottom:none}}

  .cat-pill{{display:inline-block;padding:2px 8px;border-radius:6px;font-size:.72em;
    font-weight:600;letter-spacing:.06em;text-transform:uppercase}}
  .cat-web{{background:#0e2a3a;color:#00bfff}}
  .cat-gaming{{background:#1a2a0a;color:#7fff00}}
  .cat-database{{background:#2a0a0a;color:#ff6b35}}
  .cat-remote{{background:#1a1a2a;color:#9b59b6}}
  .cat-transfer{{background:#2a200a;color:#ffd700}}
  .cat-admin{{background:#2a0a14;color:#ff0044}}
  .cat-network{{background:#0a1a2a;color:#00bcd4}}
  .cat-iot{{background:#1a0a2a;color:#c084fc}}
  .cat-media{{background:#2a1a0a;color:#fb923c}}
  .cat-vpn{{background:#0a2a1a;color:#34d399}}
  .cat-print{{background:#1a1a0a;color:#facc15}}
  .cat-messaging{{background:#0a0a2a;color:#818cf8}}
  .cat-proxy{{background:#1a0a1a;color:#f472b6}}
  .cat-devops{{background:#0a1a2a;color:#38bdf8}}
  .cat-email{{background:#1a0a0a;color:#f87171}}
  .cat-unknown{{background:#1a1a1a;color:#888}}

  .rec-card{{display:flex;gap:1rem;padding:1rem 1.2rem;
    background:rgba(0,191,255,.04);border:1px solid rgba(0,191,255,.12);
    border-radius:8px;margin-bottom:.75rem;align-items:flex-start}}
  .rec-num{{font-size:1.1rem;font-weight:900;color:var(--accent);opacity:.5;
    flex-shrink:0;min-width:2rem;font-family:'Courier New',monospace}}
  .rec-card p{{margin:0;color:#b0bec5;font-size:.9rem;line-height:1.6}}

  .charts-grid{{display:grid;grid-template-columns:1fr 1fr;gap:1.5rem}}
  @media(max-width:700px){{.charts-grid{{grid-template-columns:1fr}}}}
  .chart-wrap{{position:relative;height:260px}}

  .report-footer{{text-align:center;color:var(--muted);font-size:.78rem;
    margin-top:3rem;padding-top:1.5rem;border-top:1px solid var(--border);letter-spacing:.06em}}
  .report-footer strong{{color:var(--accent)}}
</style>
</head>
<body>

<header class="cerberus-header">
  <div class="ascii-art">        /\\___/\\       /\\___/\\       /\\___/\\
       ( o   o )     ( o   o )     ( o   o )
       (  =^=  )     (  =^=  )     (  =^=  )
        )     (       )     (       )     (
       ( (   ) )     ( (   ) )     ( (   ) )
      (__(   )__)   (__(   )__)   (__(   )__)
         |   |         |   |         |   |
          \\_/           \\_/           \\_/
            \\____________|____________/
                         |
                    _____|_____
                   /           \\
                  /   CERBERUS  \\
                 /_______________\\</div>
  <div class="header-title">⚔ CERBERUS ⚔</div>
  <div class="header-sub">Guardian of Gaming Realms — Security Assessment Report v2.0</div>
  <div class="header-meta">
    <div class="meta-chip">🎯 Target: <strong>{scan.target}</strong></div>
    <div class="meta-chip">🏷️ Hostname: <strong>{scan.hostname or "unresolved"}</strong></div>
    <div class="meta-chip">{scan.device_profile.icon if scan.device_profile else "❓"} Device: <strong>{scan.device_profile.device_type if scan.device_profile else "Unknown"}</strong></div>
    <div class="meta-chip">🕐 Scanned: <strong>{scan_time}</strong></div>
    <div class="meta-chip">⏱️ Duration: <strong>{scan.scan_duration}s</strong></div>
    <div class="meta-chip">🚪 Open Ports: <strong>{len(scan.open_ports)}</strong></div>
  </div>
</header>

<main class="content">

  {fingerprint_section}

  <div class="card-dark">
    <div class="card-title">⚠ Risk Assessment</div>
    <div class="score-wrap">
      <div class="gauge-container">
        <canvas id="gaugeChart" class="gauge-canvas"></canvas>
        <div class="gauge-label">
          <span class="gauge-score">{score}</span>
          <span class="gauge-denom">/100</span>
        </div>
      </div>
      <div>
        <div class="threat-badge">{assessment.threat_icon} {assessment.threat_level}</div>
        <div class="score-desc">
          Rules triggered: <strong style="color:{gauge_col}">{len(assessment.triggered_rules)}</strong>
          &nbsp;·&nbsp; Raw score: <strong style="color:{gauge_col}">{assessment.total_score}</strong> pts
          <br><br>{threat_desc}
        </div>
      </div>
    </div>
  </div>

  <div class="charts-grid">
    <div class="card-dark">
      <div class="card-title">📊 Services by Category</div>
      <div class="chart-wrap"><canvas id="catChart"></canvas></div>
    </div>
    <div class="card-dark">
      <div class="card-title">🎯 Ports by Risk Level</div>
      <div class="chart-wrap"><canvas id="riskChart"></canvas></div>
    </div>
  </div>

  <div class="card-dark">
    <div class="card-title">🚪 Open Ports & Services</div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Port</th><th>Service</th><th>Category</th><th>Risk Level</th><th>Banner</th></tr></thead>
        <tbody>{port_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="card-dark">
    <div class="card-title">🔍 Risk Rules Triggered</div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Rule</th><th>Description</th><th style="text-align:center">Score</th></tr></thead>
        <tbody>{rule_rows}</tbody>
      </table>
    </div>
  </div>

  <div class="card-dark">
    <div class="card-title">💡 Security Recommendations</div>
    {rec_cards}
  </div>

  <div class="report-footer">
    Generated by <strong>CERBERUS v2.0</strong> — Guardian of Gaming Realms
    &nbsp;·&nbsp; For authorized security assessments only &nbsp;·&nbsp; {scan_time}
  </div>
</main>

<script>
new Chart(document.getElementById('gaugeChart').getContext('2d'), {{
  type:'doughnut',
  data:{{datasets:[{{data:[{score},{100-score}],backgroundColor:['{gauge_col}','#1e2230'],
    borderWidth:0,circumference:270,rotation:225}}]}},
  options:{{cutout:'78%',plugins:{{tooltip:{{enabled:false}}}},animation:{{duration:800}}}}
}});
new Chart(document.getElementById('catChart').getContext('2d'), {{
  type:'doughnut',
  data:{{labels:{cat_labels},datasets:[{{data:{cat_data},
    backgroundColor:['#00bfff','#7fff00','#ff6b35','#9b59b6','#ffd700','#ff0044','#00bcd4','#c084fc','#fb923c','#34d399'],
    borderColor:'#111318',borderWidth:2}}]}},
  options:{{plugins:{{legend:{{labels:{{color:'#aaa',font:{{size:12}}}}}}}}}}
}});
new Chart(document.getElementById('riskChart').getContext('2d'), {{
  type:'bar',
  data:{{labels:['Safe','Low','Medium','High','Critical'],
    datasets:[{{label:'Ports',data:{risk_data},backgroundColor:{risk_colors},borderRadius:4}}]}},
  options:{{plugins:{{legend:{{display:false}}}},
    scales:{{x:{{ticks:{{color:'#aaa'}},grid:{{color:'#1e2230'}}}},
             y:{{ticks:{{color:'#aaa',stepSize:1}},grid:{{color:'#1e2230'}}}}}}}}
}});
</script>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path
