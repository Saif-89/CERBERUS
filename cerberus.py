#!/usr/bin/env python3
"""
CERBERUS — Guardian of Gaming Realms v3.1
Authorized Security Assessment Tool

Usage:
    python cerberus.py 192.168.1.10                    # standard scan
    python cerberus.py 192.168.1.10 --mode full        # all 65535 ports
    python cerberus.py 192.168.1.10 --mode quick       # known ports only
    python cerberus.py 192.168.1.10 --ports 22 80 443  # specific ports
    python cerberus.py 192.168.1.10 --timeout 2.5      # slower networks/phones
"""

import sys, os, argparse, threading
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn, TimeElapsedColumn, TimeRemainingColumn
from rich.text import Text
from rich.rule import Rule
from rich import box
from rich.align import Align
from rich.markup import escape

from scanner import scan_target, CATEGORY_ICONS, RISK_ICONS, SCAN_MODES
from risk_engine import assess_risk
from report_generator import generate_report
from cve_database import lookup_cves

console = Console()

BANNER = r"""
        /\___/\       /\___/\       /\___/\
       ( o   o )     ( o   o )     ( o   o )
       (  =^=  )     (  =^=  )     (  =^=  )
        )     (       )     (       )     (
       ( (   ) )     ( (   ) )     ( (   ) )
      (__(   )__)   (__(   )__)   (__(   )__)
         |   |         |   |         |   |
          \_/           \_/           \_/
            \____________|____________/
                         |
                    _____|_____
                   /           \
                  /   CERBERUS  \
                 /_______________\
                  |  |  |  |  |
                  |__|__|__|__|
"""
LOGO = [
    "  ██████╗███████╗██████╗ ██████╗ ███████╗██████╗ ██╗   ██╗███████╗",
    " ██╔════╝██╔════╝██╔══██╗██╔══██╗██╔════╝██╔══██╗██║   ██║██╔════╝",
    " ██║     █████╗  ██████╔╝██████╔╝█████╗  ██████╔╝██║   ██║███████╗",
    " ██║     ██╔══╝  ██╔══██╗██╔══██╗██╔══╝  ██╔══██╗██║   ██║╚════██║",
    " ╚██████╗███████╗██║  ██║██████╔╝███████╗██║  ██║╚██████╔╝███████║",
    "  ╚═════╝╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝╚═╝  ╚═╝ ╚═════╝ ╚══════╝",
]

RICH_RISK = {
    "safe":"bright_green","low":"bright_cyan",
    "medium":"yellow","high":"red","critical":"bold bright_red",
}
THREAT_COLOR = {
    "SECURE":"bright_green","LOW":"bright_cyan",
    "MEDIUM":"yellow","HIGH":"red","CRITICAL":"bold bright_red",
}
CONF_COLOR = {"High":"bright_green","Medium":"yellow","Low":"dim","None":"dim"}
CVSS_COLOR = {
    lambda s: s >= 9.0: "bold bright_red",
    lambda s: s >= 7.0: "red",
    lambda s: s >= 4.0: "yellow",
    lambda s: s >= 0.0: "bright_cyan",
}

def cvss_rich_color(score: float) -> str:
    if score >= 9.0: return "bold bright_red"
    if score >= 7.0: return "red"
    if score >= 4.0: return "yellow"
    return "bright_cyan"

def print_banner():
    console.print()
    console.print(Align.center(Text(BANNER, style="bold cyan")))
    colors = ["bold bright_cyan","bold bright_cyan","bold cyan","bold cyan","bold blue","bold blue"]
    for line, color in zip(LOGO, colors):
        console.print(Align.center(Text(line, style=color)))
    console.print()
    console.print(Align.center(Text("⚔  Guardian of Gaming Realms  ⚔", style="bold gold1")))
    console.print(Align.center(Text("Authorized Security Assessment Tool v3.1", style="dim")))
    console.print(Align.center(Text(
        "⚠  For authorized security assessments only  ⚠", style="bold red")))
    console.print()

def print_device_profile(profile):
    conf_color = CONF_COLOR.get(profile.confidence, "white")
    lines = [
        f"  {profile.icon}  [bold white]{profile.device_type}[/bold white]\n",
        f"  [dim]OS Guess   :[/dim]  [cyan]{profile.os_guess}[/cyan]",
        f"  [dim]Confidence :[/dim]  [{conf_color}]{profile.confidence}[/{conf_color}]",
    ]
    if profile.vendor_hint:
        lines.append(f"  [dim]Vendor Hint:[/dim]  [dim]{escape(profile.vendor_hint)}[/dim]")
    if profile.ttl is not None:
        lines.append(f"  [dim]Ping TTL   :[/dim]  [dim]{profile.ttl}[/dim]")
    lines.append("\n  [dim]Evidence:[/dim]")
    for ev in profile.evidence[:8]:
        lines.append(f"    [dim]•[/dim] {escape(str(ev))}")
    console.print(Panel(
        "\n".join(lines),
        title="[bold cyan]🔍 DEVICE FINGERPRINT[/bold cyan]",
        border_style="cyan", padding=(0,2),
    ))
    console.print()

def print_cve_section(open_ports):
    """Print top CVEs per open port, focus on high/critical."""
    any_cves = False
    rows_data = []

    for pr in open_ports:
        cves = lookup_cves(pr.service, pr.banner, pr.version)
        if not cves:
            continue
        # Only show high/critical in terminal (full list in HTML)
        top = [c for c in cves if c.cvss_score >= 7.0][:3]
        if not top:
            top = cves[:1]
        for cve in top:
            rows_data.append((pr.port, pr.service, cve))
            any_cves = True

    if not any_cves:
        console.print(Panel(
            "[dim]No CVEs matched the detected services in the offline database.\n"
            "Check the HTML report for full details and check NVD manually for service versions.[/dim]",
            border_style="dim"
        ))
        return

    console.print(Rule("[bold cyan]CVE INTELLIGENCE[/bold cyan]", style="cyan"))
    console.print()

    cve_table = Table(
        box=box.SIMPLE_HEAD, header_style="bold cyan",
        border_style="dim", expand=True, show_lines=True,
    )
    cve_table.add_column("PORT",    min_width=7,  style="bold")
    cve_table.add_column("SERVICE", min_width=16)
    cve_table.add_column("CVE ID",  min_width=18, style="bold")
    cve_table.add_column("CVSS",    min_width=8,  justify="center")
    cve_table.add_column("SEV",     min_width=10)
    cve_table.add_column("SUMMARY", min_width=40)

    for port, service, cve in rows_data:
        cc = cvss_rich_color(cve.cvss_score)
        summary = cve.description[:80] + ("…" if len(cve.description) > 80 else "")
        cve_table.add_row(
            f"[bright_cyan]{port}[/bright_cyan]",
            service,
            f"[{cc}]{cve.cve_id}[/{cc}]",
            f"[{cc}]{cve.cvss_score:.1f}[/{cc}]",
            f"[{cc}]{cve.severity_icon} {cve.severity}[/{cc}]",
            f"[dim]{escape(summary)}[/dim]",
        )

    console.print(cve_table)
    console.print()
    console.print(Panel(
        "[dim]Full CVE details, affected versions, and patch steps are in the HTML report.\n"
        "These findings are for [bold]defensive patch prioritization[/bold] — "
        "identify which services need immediate updating.[/dim]",
        border_style="dim", padding=(0,2),
    ))
    console.print()


def run(target: str, mode: str = "standard", custom_ports=None, timeout: float = 1.0):
    print_banner()

    port_list = custom_ports if custom_ports else SCAN_MODES.get(mode, SCAN_MODES["standard"])
    mode_label = f"custom ({len(port_list)} ports)" if custom_ports else mode

    console.print(Rule("[bold cyan]TARGET ANALYSIS[/bold cyan]", style="cyan"))
    console.print(Panel(
        f"[bold white]Target  :[/bold white]  [bold cyan]{escape(target)}[/bold cyan]\n"
        f"[bold white]Mode    :[/bold white]  [yellow]{mode_label}[/yellow]\n"
        f"[bold white]Ports   :[/bold white]  [dim]{len(port_list):,} ports to probe[/dim]\n"
        f"[bold white]Timeout :[/bold white]  [dim]{timeout}s per port[/dim]",
        title="[bold]⚔ CERBERUS SCAN INITIATED ⚔[/bold]",
        border_style="cyan", padding=(1,2),
    ))
    console.print()

    # ── Scan ─────────────────────────────────────────────────────────────────
    result_holder = {}
    with Progress(
        SpinnerColumn(spinner_name="dots2", style="cyan"),
        TextColumn("[cyan]{task.description}[/cyan]"),
        BarColumn(bar_width=40, style="blue", complete_style="bright_cyan"),
        MofNCompleteColumn(), TimeElapsedColumn(),
        TextColumn("[dim]eta[/dim]"), TimeRemainingColumn(),
        console=console, refresh_per_second=12,
    ) as progress:
        task = progress.add_task(f"Scanning {escape(target)}…", total=len(port_list))
        def do_scan():
            result_holder["scan"] = scan_target(
                target, ports=port_list, max_workers=800, timeout=timeout,
                progress_callback=lambda d, t: progress.update(task, completed=d),
            )
        t = threading.Thread(target=do_scan, daemon=True)
        t.start(); t.join()
        progress.update(task, completed=len(port_list),
                        description="[bright_green]✓ Scan complete![/bright_green]")

    scan = result_holder["scan"]
    console.print()

    # ── Summary stats ─────────────────────────────────────────────────────────
    open_count = len(scan.open_ports)
    hostname   = scan.hostname or "unresolved"
    dp = scan.device_profile

    stats_table = Table.grid(expand=True, padding=(0,1))
    for _ in range(5): stats_table.add_column(justify="center")
    stats_table.add_row(
        Panel(f"[bold cyan]{escape(target)}[/bold cyan]\n[dim]{escape(hostname)}[/dim]",
              title="Target", border_style="cyan", padding=(0,1)),
        Panel(f"[bold bright_green]{open_count}[/bold bright_green]\n[dim]open[/dim]",
              title="Open Ports", border_style="bright_green", padding=(0,1)),
        Panel(f"[bold]{len(port_list):,}[/bold]\n[dim]checked[/dim]",
              title="Probed", border_style="blue", padding=(0,1)),
        Panel(f"[bold]{scan.scan_duration}s[/bold]\n[dim]elapsed[/dim]",
              title="Duration", border_style="dim", padding=(0,1)),
        Panel(f"[bold]{dp.icon if dp else '?'}[/bold]\n[dim]{(dp.device_type.split('/')[0].strip() if dp else 'unknown')[:16]}[/dim]",
              title="Device", border_style="magenta", padding=(0,1)),
    )
    console.print(stats_table)
    console.print()

    # ── Device fingerprint ────────────────────────────────────────────────────
    if dp:
        print_device_profile(dp)

    # ── Open ports table ──────────────────────────────────────────────────────
    if not scan.open_ports:
        console.print(Panel(
            "[bold yellow]⚠  No open TCP ports found.[/bold yellow]\n\n"
            "[dim]• Target may be firewalled (packets dropped silently)\n"
            "• Device may be offline or unreachable\n"
            f"• Try: [cyan]--mode full --timeout 3.0[/cyan] for a thorough sweep\n"
            f"• For phones: most apps use ephemeral ports not scanned by default[/dim]",
            title="[bold yellow]ℹ️  NO OPEN PORTS[/bold yellow]",
            border_style="yellow", padding=(1,2),
        ))
        console.print()
    else:
        console.print(Rule("[bold cyan]OPEN PORTS & SERVICES[/bold cyan]", style="cyan"))
        console.print()
        pt = Table(box=box.SIMPLE_HEAD, header_style="bold cyan",
                   border_style="dim", expand=True)
        pt.add_column("PORT",     style="bold", min_width=7)
        pt.add_column("SERVICE",  min_width=18)
        pt.add_column("CATEGORY", min_width=12)
        pt.add_column("RISK",     min_width=14)
        pt.add_column("VERSION",  min_width=18, style="dim")
        pt.add_column("BANNER",   min_width=24, style="dim")

        for pr in scan.open_ports:
            rc = RICH_RISK.get(pr.risk_level, "white")
            ci = CATEGORY_ICONS.get(pr.category, "🔌")
            ri = RISK_ICONS.get(pr.risk_level, "")
            ver = pr.version or "—"
            ban = (pr.banner or "—")
            if len(ban) > 45: ban = ban[:45] + "…"
            pt.add_row(
                f"[bright_cyan]{pr.port}[/bright_cyan]",
                f"{ci}  {pr.service}",
                pr.category,
                f"[{rc}]{ri} {pr.risk_level.upper()}[/{rc}]",
                escape(ver),
                escape(ban),
            )
        console.print(pt)
        console.print()

        # ── CVE section ───────────────────────────────────────────────────────
        print_cve_section(scan.open_ports)

    # ── Risk scoring ──────────────────────────────────────────────────────────
    assessment = assess_risk(scan)
    console.print(Rule("[bold cyan]RISK SCORING ENGINE[/bold cyan]", style="cyan"))
    console.print()

    if assessment.triggered_rules:
        rt = Table(box=box.SIMPLE_HEAD, header_style="bold cyan",
                   border_style="dim", expand=True)
        rt.add_column("RULE",        min_width=28)
        rt.add_column("DESCRIPTION", min_width=34)
        rt.add_column("SCORE",       justify="right", min_width=8)
        for rule in assessment.triggered_rules:
            sc = "bright_red" if rule.score_added >= 25 else "yellow"
            rt.add_row(f"[bold]{rule.name}[/bold]",
                       f"[dim]{rule.description}[/dim]",
                       f"[{sc}]+{rule.score_added}[/{sc}]")
        console.print(rt)
        console.print()

    tc = THREAT_COLOR.get(assessment.threat_level, "white").replace("bold ","")
    bar_on  = "█" * (assessment.capped_score // 5)
    bar_off = "░" * (20 - len(bar_on))
    console.print(Panel(
        f"\n  Risk Score   [bold {tc}]{assessment.capped_score}/100[/bold {tc}]\n\n"
        f"  [{tc}]{bar_on}[/{tc}][dim]{bar_off}[/dim]\n\n"
        f"  Threat Level:  [{tc}]{assessment.threat_icon}  "
        f"[bold]{assessment.threat_level}[/bold][/{tc}]\n",
        title="[bold]⚠ RISK SCORE[/bold]",
        border_style=tc, padding=(0,2),
    ))
    console.print()

    # ── Recommendations ───────────────────────────────────────────────────────
    console.print(Rule("[bold cyan]SECURITY RECOMMENDATIONS[/bold cyan]", style="cyan"))
    console.print()
    for i, rec in enumerate(assessment.recommendations, 1):
        console.print(Panel(f"[white]{rec}[/white]",
                            title=f"[bold cyan] {i:02d} [/bold cyan]",
                            border_style="dim", padding=(0,1)))
    console.print()

    # ── HTML report ───────────────────────────────────────────────────────────
    console.print(Rule("[bold cyan]REPORT GENERATION[/bold cyan]", style="cyan"))
    console.print()
    report_path = generate_report(scan, assessment)
    console.print(Panel(
        f"[bold bright_green]✅ Report saved![/bold bright_green]\n\n"
        f"[bold white]Path:[/bold white] [cyan]{escape(report_path)}[/cyan]\n\n"
        f"[dim]Open in any browser for the full interactive CVE dashboard.[/dim]",
        title="[bold]📊 HTML DASHBOARD[/bold]",
        border_style="bright_green", padding=(1,2),
    ))
    console.print()
    console.print(Align.center(Text("⚔  CERBERUS scan complete  ⚔", style="bold cyan")))
    console.print()


def main():
    parser = argparse.ArgumentParser(
        description="CERBERUS v3.1 — Authorized Security Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Scan Modes:\n"
            "  quick     ~120 known ports (fastest)\n"
            "  standard  1-10000 + known ports (~10,100 ports)  [default]\n"
            "  full      All 65,535 TCP ports (thorough)\n"
            "  gaming    Gaming ports only\n\n"
            "Examples:\n"
            "  python cerberus.py 192.168.1.10\n"
            "  python cerberus.py 192.168.1.10 --mode full\n"
            "  python cerberus.py 192.168.1.55 --mode full --timeout 2.5\n"
            "  python cerberus.py 192.168.1.10 --ports 22 80 443 5555\n"
        ),
    )
    parser.add_argument("target")
    parser.add_argument("--mode","-m", choices=["quick","standard","full","gaming"],
                        default="standard")
    parser.add_argument("--ports","-p", nargs="+", type=int, metavar="PORT", default=None)
    parser.add_argument("--timeout","-t", type=float, default=1.0, metavar="SECS")
    if len(sys.argv) < 2:
        parser.print_help(); sys.exit(1)
    args = parser.parse_args()
    run(args.target, mode=args.mode, custom_ports=args.ports, timeout=args.timeout)

if __name__ == "__main__":
    main()
