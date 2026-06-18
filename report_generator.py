"""
CERBERUS - Report Generator v3.1
Professional HTML security assessment dashboard with CVE intelligence,
device fingerprint, and full port analysis.
"""

import os, json
from datetime import datetime
from scanner import ScanResult, CATEGORY_ICONS, RISK_ICONS
from risk_engine import RiskAssessment
from cve_database import lookup_cves, CVEEntry

REPORTS_DIR = os.path.join(os.path.dirname(__file__), "reports")


def _risk_badge(risk: str) -> str:
    cfg = {
        "safe":     ("#00ff88","#003322"),
        "low":      ("#00bfff","#002233"),
        "medium":   ("#ffd700","#332200"),
        "high":     ("#ff6b35","#331100"),
        "critical": ("#ff0044","#330011"),
    }
    fg,bg = cfg.get(risk,("#aaa","#222"))
    icon  = RISK_ICONS.get(risk,"")
    return (f'<span style="background:{bg};color:{fg};border:1px solid {fg};'
            f'padding:3px 10px;border-radius:12px;font-size:.78em;font-weight:700;'
            f'letter-spacing:1px;white-space:nowrap">{icon} {risk.upper()}</span>')

def _cvss_badge(score: float, severity: str) -> str:
    if score >= 9.0:   fg,bg = "#ff0044","#330011"
    elif score >= 7.0: fg,bg = "#ff6b35","#331100"
    elif score >= 4.0: fg,bg = "#ffd700","#332200"
    else:               fg,bg = "#00bfff","#002233"
    icons = {"Critical":"💀","High":"🔴","Medium":"🟡","Low":"🔵"}
    icon = icons.get(severity,"⚪")
    return (f'<span style="background:{bg};color:{fg};border:1px solid {fg};'
            f'padding:3px 8px;border-radius:12px;font-size:.78em;font-weight:700;">'
            f'{icon} {score:.1f}</span>')

def _cat_pill(cat: str) -> str:
    cfg = {
        "web":"#0e2a3a,#00bfff","gaming":"#1a2a0a,#7fff00","database":"#2a0a0a,#ff6b35",
        "remote":"#1a1a2a,#9b59b6","transfer":"#2a200a,#ffd700","admin":"#2a0a14,#ff0044",
        "network":"#0a1a2a,#00bcd4","iot":"#1a0a2a,#c084fc","mobile":"#1a0a2a,#c084fc",
        "media":"#2a1a0a,#fb923c","vpn":"#0a2a1a,#34d399","print":"#1a1a0a,#facc15",
        "messaging":"#0a0a2a,#818cf8","proxy":"#1a0a1a,#f472b6","devops":"#0a1a2a,#38bdf8",
        "email":"#1a0a0a,#f87171","unknown":"#1a1a1a,#888",
    }
    bg,fg = cfg.get(cat,"#1a1a1a,#888").split(",")
    icon  = CATEGORY_ICONS.get(cat,"🔌")
    return (f'<span style="background:{bg};color:{fg};padding:2px 8px;'
            f'border-radius:6px;font-size:.72em;font-weight:600;letter-spacing:.06em;'
            f'text-transform:uppercase">{icon} {cat}</span>')

def _cve_rows(cves: list[CVEEntry]) -> str:
    if not cves:
        return '<tr><td colspan="5" style="color:#555;text-align:center;padding:.8rem">No CVEs in database for this service</td></tr>'
    rows = ""
    for c in cves:
        badge  = _cvss_badge(c.cvss_score, c.severity)
        ref    = c.references[0] if c.references else "#"
        cve_link = (f'<a href="{ref}" target="_blank" '
                    f'style="color:{c.cvss_color};font-weight:700;text-decoration:none;'
                    f'font-family:monospace">{c.cve_id}</a>' if ref != "#"
                    else f'<span style="color:{c.cvss_color};font-weight:700;font-family:monospace">{c.cve_id}</span>')
        rows += f"""
        <tr style="background:{c.severity_bg}">
          <td style="padding:.65rem .8rem">{cve_link}</td>
          <td style="padding:.65rem .8rem">{badge}</td>
          <td style="padding:.65rem .8rem;font-size:.8em;color:#aaa">{c.affected}</td>
          <td style="padding:.65rem .8rem;font-size:.82em;color:#ccc">{c.description[:160]}{'…' if len(c.description)>160 else ''}</td>
          <td style="padding:.65rem .8rem;font-size:.78em;color:#7ec8e3;line-height:1.5">{c.patch_action}</td>
        </tr>"""
    return rows


def generate_report(scan: ScanResult, assessment: RiskAssessment,
                    output_path: str | None = None) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    if output_path is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = os.path.join(REPORTS_DIR, f"{scan.target.replace('.','_')}_{ts}.html")

    scan_time = datetime.fromtimestamp(scan.start_time).strftime("%Y-%m-%d %H:%M:%S")
    dp        = scan.device_profile
    score     = assessment.capped_score
    gauge_col = assessment.threat_color

    # ── Port table rows ───────────────────────────────────────────────────────
    port_rows = ""
    for p in scan.open_ports:
        cves = lookup_cves(p.service, p.banner, p.version)
        top_cve = cves[0] if cves else None
        cve_cell = ""
        if top_cve:
            cve_cell = (f'<a href="{top_cve.references[0] if top_cve.references else "#"}" '
                        f'target="_blank" style="color:{top_cve.cvss_color};font-weight:700;'
                        f'font-family:monospace;text-decoration:none;font-size:.82em">'
                        f'{top_cve.cve_id}</a>'
                        f'<span style="color:#555;font-size:.75em"> +{len(cves)-1} more</span>'
                        if len(cves) > 1 else
                        f'<a href="{top_cve.references[0] if top_cve.references else "#"}" '
                        f'target="_blank" style="color:{top_cve.cvss_color};font-weight:700;'
                        f'font-family:monospace;text-decoration:none;font-size:.82em">'
                        f'{top_cve.cve_id}</a>')
        else:
            cve_cell = '<span style="color:#444;font-size:.8em">—</span>'
        banner = p.banner or "—"
        version = p.version or "—"
        port_rows += f"""
        <tr>
          <td><strong style="color:#00bfff;font-size:1.05em">{p.port}</strong></td>
          <td>{CATEGORY_ICONS.get(p.category,'🔌')} {p.service}</td>
          <td>{_cat_pill(p.category)}</td>
          <td>{_risk_badge(p.risk_level)}</td>
          <td style="font-family:monospace;font-size:.78em;color:#888">{version[:30]}</td>
          <td style="font-family:monospace;font-size:.78em;color:#666;max-width:200px;
              overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="{banner}">{banner[:60]}</td>
          <td>{cve_cell}</td>
        </tr>"""
    if not port_rows:
        port_rows = '<tr><td colspan="7" style="text-align:center;color:#555;padding:2rem">No open ports detected.</td></tr>'

    # ── CVE accordion sections ────────────────────────────────────────────────
    cve_accordion = ""
    for p in scan.open_ports:
        cves = lookup_cves(p.service, p.banner, p.version)
        if not cves:
            continue
        cve_count  = len(cves)
        crit_count = sum(1 for c in cves if c.cvss_score >= 9.0)
        high_count = sum(1 for c in cves if 7.0 <= c.cvss_score < 9.0)
        badge_crit = f'<span style="background:#330011;color:#ff0044;border:1px solid #ff0044;padding:2px 7px;border-radius:8px;font-size:.72em;font-weight:700;margin-left:.4rem">💀 {crit_count} Critical</span>' if crit_count else ""
        badge_high = f'<span style="background:#331100;color:#ff6b35;border:1px solid #ff6b35;padding:2px 7px;border-radius:8px;font-size:.72em;font-weight:700;margin-left:.4rem">🔴 {high_count} High</span>' if high_count else ""
        cve_accordion += f"""
  <div class="cve-section">
    <div class="cve-header" onclick="toggleCVE('cve-{p.port}')">
      <span style="color:#00bfff;font-weight:700;font-family:monospace;min-width:60px">{p.port}</span>
      <span style="color:#ccc">{CATEGORY_ICONS.get(p.category,'🔌')} {p.service}</span>
      {badge_crit}{badge_high}
      <span style="color:#555;font-size:.82em;margin-left:.5rem">({cve_count} CVEs)</span>
      <span class="cve-toggle" id="toggle-{p.port}">▼</span>
    </div>
    <div class="cve-body" id="cve-{p.port}" style="display:none;overflow-x:auto">
      <table style="width:100%;border-collapse:collapse">
        <thead>
          <tr style="background:#0a0c10">
            <th style="padding:.5rem .8rem;text-align:left;font-size:.68rem;color:#555;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #1e2230">CVE ID</th>
            <th style="padding:.5rem .8rem;text-align:left;font-size:.68rem;color:#555;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #1e2230">CVSS</th>
            <th style="padding:.5rem .8rem;text-align:left;font-size:.68rem;color:#555;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #1e2230">AFFECTED</th>
            <th style="padding:.5rem .8rem;text-align:left;font-size:.68rem;color:#555;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #1e2230">DESCRIPTION</th>
            <th style="padding:.5rem .8rem;text-align:left;font-size:.68rem;color:#555;letter-spacing:.1em;text-transform:uppercase;border-bottom:1px solid #1e2230">PATCH ACTION</th>
          </tr>
        </thead>
        <tbody>{_cve_rows(cves)}</tbody>
      </table>
    </div>
  </div>"""

    if not cve_accordion:
        cve_accordion = '<div style="text-align:center;color:#555;padding:2rem">No CVEs matched the detected services.</div>'

    # ── Risk rule rows ────────────────────────────────────────────────────────
    rule_rows = ""
    for r in assessment.triggered_rules:
        col = "#ff6b35" if r.score_added >= 25 else "#ffd700"
        rule_rows += f"""
        <tr>
          <td style="color:#ccc">{r.name}</td>
          <td style="color:#aaa;font-size:.85em">{r.description}</td>
          <td style="color:{col};font-weight:700;text-align:center">+{r.score_added}</td>
        </tr>"""
    if not rule_rows:
        rule_rows = '<tr><td colspan="3" style="text-align:center;color:#555;padding:1rem">No risk rules triggered.</td></tr>'

    # ── Recommendations ───────────────────────────────────────────────────────
    rec_cards = ""
    for i, rec in enumerate(assessment.recommendations, 1):
        rec_cards += f"""
    <div style="display:flex;gap:1rem;padding:1rem 1.2rem;background:rgba(0,191,255,.04);
        border:1px solid rgba(0,191,255,.12);border-radius:8px;margin-bottom:.75rem;align-items:flex-start">
      <div style="font-size:1.1rem;font-weight:900;color:#00bfff;opacity:.5;
          flex-shrink:0;min-width:2rem;font-family:monospace">{i:02d}</div>
      <p style="margin:0;color:#b0bec5;font-size:.9rem;line-height:1.6">{rec}</p>
    </div>"""

    # ── Chart data ────────────────────────────────────────────────────────────
    cat_counts: dict[str,int] = {}
    for p in scan.open_ports:
        cat_counts[p.category] = cat_counts.get(p.category,0)+1
    risk_order  = ["safe","low","medium","high","critical"]
    risk_counts = {r:0 for r in risk_order}
    for p in scan.open_ports:
        risk_counts[p.risk_level] = risk_counts.get(p.risk_level,0)+1

    # CVE severity breakdown across all open ports
    all_cves_flat: list[CVEEntry] = []
    for p in scan.open_ports:
        all_cves_flat.extend(lookup_cves(p.service, p.banner, p.version))
    seen_ids: set[str] = set()
    unique_cves = []
    for c in all_cves_flat:
        if c.cve_id not in seen_ids:
            seen_ids.add(c.cve_id); unique_cves.append(c)
    cve_sev = {"Critical":0,"High":0,"Medium":0,"Low":0}
    for c in unique_cves:
        cve_sev[c.severity] = cve_sev.get(c.severity,0)+1

    # ── Device fingerprint section ────────────────────────────────────────────
    if dp:
        conf_map = {"High":"#00ff88","Medium":"#ffd700","Low":"#888","None":"#444"}
        conf_col = conf_map.get(dp.confidence,"#888")
        ev_items = "".join(f"<li style='padding:2px 0'>{e}</li>" for e in dp.evidence)
        fp_section = f"""
  <div class="card">
    <div class="card-title">🔍 Device Fingerprint</div>
    <div style="display:flex;gap:2.5rem;flex-wrap:wrap;align-items:flex-start">
      <div style="text-align:center;min-width:130px">
        <div style="font-size:5rem;line-height:1;margin-bottom:.5rem">{dp.icon}</div>
        <div style="font-size:.72rem;color:#aaa;letter-spacing:.08em;text-transform:uppercase;line-height:1.4">{dp.device_type}</div>
      </div>
      <div style="flex:1;min-width:220px">
        <table style="width:100%;border-collapse:collapse">
          <tr><td style="color:#555;font-size:.8rem;padding:5px 10px 5px 0;white-space:nowrap">Device Type</td>
              <td style="color:#e2e8f0;font-weight:600">{dp.device_type}</td></tr>
          <tr><td style="color:#555;font-size:.8rem;padding:5px 10px 5px 0">OS Guess</td>
              <td style="color:#00bfff">{dp.os_guess}</td></tr>
          <tr><td style="color:#555;font-size:.8rem;padding:5px 10px 5px 0">Confidence</td>
              <td style="color:{conf_col};font-weight:700">{dp.confidence}</td></tr>
          {'<tr><td style="color:#555;font-size:.8rem;padding:5px 10px 5px 0">Vendor Hint</td><td style="color:#888">' + dp.vendor_hint + '</td></tr>' if dp.vendor_hint else ""}
          {'<tr><td style="color:#555;font-size:.8rem;padding:5px 10px 5px 0">Ping TTL</td><td style="color:#888">' + str(dp.ttl) + '</td></tr>' if dp.ttl else ""}
        </table>
        <div style="margin-top:1rem">
          <div style="font-size:.7rem;color:#444;text-transform:uppercase;letter-spacing:.1em;margin-bottom:.4rem">Evidence</div>
          <ul style="margin:0;padding-left:1.2rem;color:#777;font-size:.82rem;line-height:1.9">{ev_items}</ul>
        </div>
      </div>
    </div>
  </div>"""
    else:
        fp_section = ""

    threat_desc = {
        "SECURE":   "Minimal attack surface. Maintain patch schedule and monitor logs.",
        "LOW":      "Minor hardening needed. Review open services and apply recommendations.",
        "MEDIUM":   "Moderate risk. Several services need attention before this host is production-ready.",
        "HIGH":     "High-risk configuration. Exposed services pose real compromise risk. Act soon.",
        "CRITICAL": "Critical exposure. Immediate remediation required — this host is at serious risk.",
    }.get(assessment.threat_level, "")

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>CERBERUS Report — {scan.target}</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet"/>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
<style>
  :root{{--bg:#0a0c10;--surface:#111318;--border:#1e2230;--accent:#00bfff;--text:#e2e8f0;--muted:#64748b}}
  *,*::before,*::after{{box-sizing:border-box;margin:0;padding:0}}
  body{{background:var(--bg);color:var(--text);font-family:'Segoe UI',system-ui,sans-serif;min-height:100vh}}

  /* Header */
  .site-header{{background:linear-gradient(135deg,#0a0c10,#0d1117,#0a0c10);
    border-bottom:1px solid var(--border);padding:2.5rem 0 2rem;text-align:center;position:relative;overflow:hidden}}
  .site-header::before{{content:'';position:absolute;inset:0;pointer-events:none;
    background:radial-gradient(ellipse 70% 80% at 50% 0%,rgba(0,191,255,.09),transparent)}}
  .ascii{{font-family:'Courier New',monospace;font-size:clamp(.38rem,1vw,.68rem);
    line-height:1.25;color:#00bfff;white-space:pre;display:inline-block;
    text-shadow:0 0 14px rgba(0,191,255,.5);margin-bottom:1rem}}
  .site-title{{font-size:clamp(1.8rem,4vw,3rem);font-weight:900;letter-spacing:.25em;
    color:#00bfff;text-shadow:0 0 24px rgba(0,191,255,.55);margin-bottom:.2rem}}
  .site-sub{{font-size:.85rem;color:var(--muted);letter-spacing:.12em;text-transform:uppercase}}
  .meta-bar{{margin-top:1.5rem;display:flex;justify-content:center;gap:1rem;flex-wrap:wrap}}
  .meta-chip{{background:rgba(0,191,255,.08);border:1px solid rgba(0,191,255,.18);
    border-radius:8px;padding:.35rem .9rem;font-size:.8rem;color:#999}}
  .meta-chip strong{{color:#00bfff}}

  /* Layout */
  .content{{max-width:1280px;margin:0 auto;padding:2rem 1.5rem 5rem}}

  /* Cards */
  .card{{background:var(--surface);border:1px solid var(--border);
    border-radius:14px;padding:1.5rem;margin-bottom:1.5rem}}
  .card-title{{font-size:.7rem;font-weight:700;letter-spacing:.16em;text-transform:uppercase;
    color:var(--muted);margin-bottom:1rem;padding-bottom:.75rem;border-bottom:1px solid var(--border)}}

  /* Score gauge */
  .score-wrap{{display:flex;align-items:center;gap:2rem;flex-wrap:wrap}}
  .gauge-wrap{{position:relative;width:160px;height:160px;flex-shrink:0}}
  .gauge-wrap canvas{{width:100%;height:100%}}
  .gauge-label{{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center}}
  .gauge-num{{font-size:2.6rem;font-weight:900;color:{gauge_col};line-height:1}}
  .gauge-den{{font-size:.8rem;color:var(--muted)}}
  .threat-pill{{display:inline-block;padding:.5rem 1.8rem;border-radius:100px;
    font-size:1.05rem;font-weight:900;letter-spacing:.18em;margin-bottom:.6rem;
    border:2px solid {gauge_col};color:{gauge_col};background:{gauge_col}18}}

  /* Tables */
  table{{width:100%;border-collapse:collapse}}
  th{{font-size:.66rem;font-weight:700;letter-spacing:.12em;text-transform:uppercase;
    color:var(--muted);padding:.6rem .8rem;border-bottom:1px solid var(--border);text-align:left}}
  td{{padding:.7rem .8rem;font-size:.87rem;border-bottom:1px solid rgba(30,34,48,.55);vertical-align:middle}}
  tr:hover td{{background:rgba(0,191,255,.035)}}
  tr:last-child td{{border-bottom:none}}

  /* Charts */
  .charts-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:1.5rem}}
  .chart-wrap{{position:relative;height:240px}}

  /* CVE accordion */
  .cve-section{{border:1px solid var(--border);border-radius:10px;margin-bottom:.75rem;overflow:hidden}}
  .cve-header{{display:flex;align-items:center;gap:.6rem;padding:.9rem 1.2rem;
    background:#0d1117;cursor:pointer;user-select:none;flex-wrap:wrap}}
  .cve-header:hover{{background:#111520}}
  .cve-toggle{{margin-left:auto;color:#444;font-size:.85rem;transition:.2s}}
  .cve-body{{background:#0a0c10;border-top:1px solid var(--border)}}

  /* Stats bar */
  .stat-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:1rem}}
  .stat-box{{background:var(--surface);border:1px solid var(--border);border-radius:10px;
    padding:1rem 1.2rem;text-align:center}}
  .stat-num{{font-size:2rem;font-weight:900;line-height:1}}
  .stat-lbl{{font-size:.7rem;color:var(--muted);text-transform:uppercase;letter-spacing:.1em;margin-top:.2rem}}

  /* Footer */
  .site-footer{{text-align:center;color:var(--muted);font-size:.76rem;margin-top:3rem;
    padding-top:1.5rem;border-top:1px solid var(--border);letter-spacing:.06em}}
  .site-footer strong{{color:#00bfff}}

  /* Misc */
  a{{color:#00bfff;text-decoration:none}}
  a:hover{{text-decoration:underline}}
  @media(max-width:600px){{.charts-grid{{grid-template-columns:1fr}}}}
</style>
</head>
<body>

<!-- ══ HEADER ══ -->
<header class="site-header">
  <div class="ascii">        /\\___/\\       /\\___/\\       /\\___/\\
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
  <div class="site-title">⚔ CERBERUS ⚔</div>
  <div class="site-sub">Guardian of Gaming Realms — Security Assessment Report v3.1</div>
  <div class="meta-bar">
    <div class="meta-chip">🎯 <strong>{scan.target}</strong></div>
    <div class="meta-chip">🏷️ {scan.hostname or "unresolved"}</div>
    <div class="meta-chip">{dp.icon if dp else "❓"} <strong>{dp.device_type if dp else "Unknown"}</strong></div>
    <div class="meta-chip">🕐 {scan_time}</div>
    <div class="meta-chip">⏱️ {scan.scan_duration}s</div>
    <div class="meta-chip">🔍 {scan.total_probed:,} ports probed</div>
    <div class="meta-chip">🚪 <strong>{len(scan.open_ports)} open</strong></div>
  </div>
</header>

<main class="content">

  <!-- STAT BOXES -->
  <div class="stat-grid" style="margin-bottom:1.5rem">
    <div class="stat-box">
      <div class="stat-num" style="color:#00bfff">{len(scan.open_ports)}</div>
      <div class="stat-lbl">Open Ports</div>
    </div>
    <div class="stat-box">
      <div class="stat-num" style="color:{gauge_col}">{score}</div>
      <div class="stat-lbl">Risk Score /100</div>
    </div>
    <div class="stat-box">
      <div class="stat-num" style="color:#ff0044">{cve_sev.get("Critical",0)}</div>
      <div class="stat-lbl">Critical CVEs</div>
    </div>
    <div class="stat-box">
      <div class="stat-num" style="color:#ff6b35">{cve_sev.get("High",0)}</div>
      <div class="stat-lbl">High CVEs</div>
    </div>
    <div class="stat-box">
      <div class="stat-num" style="color:#ffd700">{cve_sev.get("Medium",0)}</div>
      <div class="stat-lbl">Medium CVEs</div>
    </div>
    <div class="stat-box">
      <div class="stat-num" style="color:#e2e8f0">{len(unique_cves)}</div>
      <div class="stat-lbl">Total CVEs Found</div>
    </div>
  </div>

  <!-- DEVICE FINGERPRINT -->
  {fp_section}

  <!-- RISK SCORE -->
  <div class="card">
    <div class="card-title">⚠ Risk Assessment</div>
    <div class="score-wrap">
      <div class="gauge-wrap">
        <canvas id="gaugeChart"></canvas>
        <div class="gauge-label">
          <span class="gauge-num">{score}</span>
          <span class="gauge-den">/100</span>
        </div>
      </div>
      <div>
        <div class="threat-pill">{assessment.threat_icon} {assessment.threat_level}</div>
        <div style="color:var(--muted);font-size:.9rem;line-height:1.6;max-width:500px">
          Rules triggered: <strong style="color:{gauge_col}">{len(assessment.triggered_rules)}</strong>
          &nbsp;·&nbsp; Raw score: <strong style="color:{gauge_col}">{assessment.total_score}</strong> pts
          <br><br>{threat_desc}
        </div>
      </div>
    </div>
  </div>

  <!-- CHARTS -->
  <div class="charts-grid">
    <div class="card">
      <div class="card-title">📊 Services by Category</div>
      <div class="chart-wrap"><canvas id="catChart"></canvas></div>
    </div>
    <div class="card">
      <div class="card-title">🎯 Ports by Risk Level</div>
      <div class="chart-wrap"><canvas id="riskChart"></canvas></div>
    </div>
    <div class="card">
      <div class="card-title">🛡️ CVE Severity Breakdown</div>
      <div class="chart-wrap"><canvas id="cveChart"></canvas></div>
    </div>
  </div>

  <!-- OPEN PORTS TABLE -->
  <div class="card">
    <div class="card-title">🚪 Open Ports & Services</div>
    <div style="overflow-x:auto">
      <table>
        <thead>
          <tr>
            <th>Port</th><th>Service</th><th>Category</th>
            <th>Risk</th><th>Version</th><th>Banner</th><th>Top CVE</th>
          </tr>
        </thead>
        <tbody>{port_rows}</tbody>
      </table>
    </div>
  </div>

  <!-- CVE INTELLIGENCE -->
  <div class="card">
    <div class="card-title">🔴 CVE Intelligence — Per-Port Vulnerability Analysis</div>
    <p style="color:#555;font-size:.82rem;margin-bottom:1.2rem;line-height:1.6">
      CVEs matched against detected services. Click a port row to expand.
      Data sourced from <a href="https://nvd.nist.gov" target="_blank">NVD (nvd.nist.gov)</a>.
      <strong style="color:#ff6b35">Prioritise Critical and High findings for immediate patching.</strong>
    </p>
    {cve_accordion}
  </div>

  <!-- RISK RULES -->
  <div class="card">
    <div class="card-title">🔍 Risk Rules Triggered</div>
    <div style="overflow-x:auto">
      <table>
        <thead><tr><th>Rule</th><th>Description</th><th style="text-align:center">Score</th></tr></thead>
        <tbody>{rule_rows}</tbody>
      </table>
    </div>
  </div>

  <!-- RECOMMENDATIONS -->
  <div class="card">
    <div class="card-title">💡 Security Recommendations</div>
    {rec_cards}
  </div>

  <!-- FOOTER -->
  <div class="site-footer">
    Generated by <strong>CERBERUS v3.1</strong> — Guardian of Gaming Realms
    &nbsp;·&nbsp; For authorized security assessments only &nbsp;·&nbsp; {scan_time}
  </div>

</main>

<script>
// Gauge
new Chart(document.getElementById('gaugeChart').getContext('2d'),{{
  type:'doughnut',
  data:{{datasets:[{{data:[{score},{100-score}],backgroundColor:['{gauge_col}','#1e2230'],
    borderWidth:0,circumference:270,rotation:225}}]}},
  options:{{cutout:'80%',plugins:{{tooltip:{{enabled:false}}}},animation:{{duration:900}}}}
}});

// Category chart
new Chart(document.getElementById('catChart').getContext('2d'),{{
  type:'doughnut',
  data:{{
    labels:{json.dumps(list(cat_counts.keys()))},
    datasets:[{{data:{json.dumps(list(cat_counts.values()))},
      backgroundColor:['#00bfff','#7fff00','#ff6b35','#9b59b6','#ffd700','#ff0044',
                       '#00bcd4','#c084fc','#fb923c','#34d399','#f87171','#38bdf8'],
      borderColor:'#111318',borderWidth:2}}]
  }},
  options:{{plugins:{{legend:{{labels:{{color:'#aaa',font:{{size:11}}}}}}}}}}
}});

// Risk bar
new Chart(document.getElementById('riskChart').getContext('2d'),{{
  type:'bar',
  data:{{
    labels:['Safe','Low','Medium','High','Critical'],
    datasets:[{{label:'Ports',
      data:{json.dumps([risk_counts[r] for r in risk_order])},
      backgroundColor:['#00ff88','#00bfff','#ffd700','#ff6b35','#ff0044'],
      borderRadius:5}}]
  }},
  options:{{
    plugins:{{legend:{{display:false}}}},
    scales:{{
      x:{{ticks:{{color:'#aaa'}},grid:{{color:'#1e2230'}}}},
      y:{{ticks:{{color:'#aaa',stepSize:1}},grid:{{color:'#1e2230'}}}}
    }}
  }}
}});

// CVE severity pie
new Chart(document.getElementById('cveChart').getContext('2d'),{{
  type:'doughnut',
  data:{{
    labels:['Critical','High','Medium','Low'],
    datasets:[{{
      data:[{cve_sev.get("Critical",0)},{cve_sev.get("High",0)},{cve_sev.get("Medium",0)},{cve_sev.get("Low",0)}],
      backgroundColor:['#ff0044','#ff6b35','#ffd700','#00bfff'],
      borderColor:'#111318',borderWidth:2
    }}]
  }},
  options:{{plugins:{{legend:{{labels:{{color:'#aaa',font:{{size:11}}}}}}}}}}
}});

// CVE accordion toggle
function toggleCVE(id) {{
  const body   = document.getElementById(id);
  const toggle = document.getElementById('toggle-' + id.replace('cve-',''));
  if (body.style.display === 'none') {{
    body.style.display = 'block';
    toggle.textContent = '▲';
  }} else {{
    body.style.display = 'none';
    toggle.textContent = '▼';
  }}
}}
// Auto-expand critical ports
document.querySelectorAll('.cve-header').forEach(h => {{
  if (h.innerHTML.includes('💀')) {{
    const id = h.nextElementSibling.id;
    document.getElementById(id).style.display = 'block';
    const pid = id.replace('cve-','');
    const t = document.getElementById('toggle-' + pid);
    if (t) t.textContent = '▲';
  }}
}});
</script>
</body>
</html>"""

    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    return output_path
