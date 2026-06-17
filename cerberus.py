#!/usr/bin/env python3
"""
CERBERUS — Guardian of Gaming Realms v2.0
Authorized Gaming Infrastructure Security Assessment Tool

Usage:
    python cerberus.py 192.168.1.10                    # standard scan (~1100 ports)
    python cerberus.py 192.168.1.10 --mode full        # all 65535 ports
    python cerberus.py 192.168.1.10 --mode quick       # known ports only
    python cerberus.py 192.168.1.10 --mode gaming      # gaming ports only
    python cerberus.py 192.168.1.10 --ports 22 80 443  # specific ports
    python cerberus.py 192.168.1.10 --timeout 2.0      # slower networks
"""

import sys
import os
import argparse
import time
import threading

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn, TimeElapsedColumn, TimeRemainingColumn
from rich.text import Text
from rich.rule import Rule
from rich import box
from rich.align import Align
from rich.markup import escape
from rich.live import Live
from rich.layout import Layout
from rich.columns import Columns

from scanner import scan_target, CATEGORY_ICONS, RISK_ICONS, SCAN_MODES, PORT_DB
from risk_engine import assess_risk
from report_generator import generate_report

console = Console()


# ── Banner ───────────────────────────────────────────────────────────────────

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

def print_banner():
    console.print()
    console.print(Align.center(Text(BANNER, style="bold cyan")))
    colors = ["bold bright_cyan", "bold bright_cyan", "bold cyan", "bold cyan", "bold blue", "bold blue"]
    for line, color in zip(LOGO, colors):
        console.print(Align.center(Text(line, style=color)))
    console.print()
    console.print(Align.center(Text("⚔  Guardian of Gaming Realms  ⚔", style="bold gold1")))
    console.print(Align.center(Text("Authorized Security Assessment Tool v2.0", style="dim")))
    console.print(Align.center(Text(
        "⚠  For authorized security assessments only  ⚠",
        style="bold red"
    )))
    console.print()


# ── Risk colors ───────────────────────────────────────────────────────────────

RICH_RISK = {
    "safe":     "bright_green",
    "low":      "bright_cyan",
    "medium":   "yellow",
    "high":     "red",
    "critical": "bold bright_red",
}

THREAT_COLOR = {
    "SECURE":   "bright_green",
    "LOW":      "bright_cyan",
    "MEDIUM":   "yellow",
    "HIGH":     "red",
    "CRITICAL": "bold bright_red",
}

CONFIDENCE_COLOR = {
    "High":   "bright_green",
    "Medium": "yellow",
    "Low":    "dim",
}


# ── Device profile display ────────────────────────────────────────────────────

def print_device_profile(profile, scan):
    conf_color = CONFIDENCE_COLOR.get(profile.confidence, "white")

    lines = [
        f"  {profile.icon}  [bold white]{profile.device_type}[/bold white]\n",
        f"  [dim]OS Guess:[/dim]    [cyan]{profile.os_guess}[/cyan]",
        f"  [dim]Confidence:[/dim]  [{conf_color}]{profile.confidence}[/{conf_color}]",
    ]
    if profile.vendor_hint:
        lines.append(f"  [dim]Vendor Hint:[/dim] [dim]{profile.vendor_hint}[/dim]")

    lines.append("\n  [dim]Evidence:[/dim]")
    for ev in profile.evidence[:6]:
        lines.append(f"    [dim]•[/dim] {escape(ev)}")

    console.print(Panel(
        "\n".join(lines),
        title="[bold cyan]🔍 DEVICE FINGERPRINT[/bold cyan]",
        border_style="cyan",
        padding=(0, 2),
    ))
    console.print()


# ── Main run function ─────────────────────────────────────────────────────────

def run(target: str, mode: str = "standard", custom_ports=None, timeout: float = 1.0):
    print_banner()

    # Determine port list
    if custom_ports:
        port_list = custom_ports
        mode_label = f"custom ({len(port_list)} ports)"
    else:
        port_list = SCAN_MODES.get(mode, SCAN_MODES["standard"])
        mode_label = mode

    # ── Target info panel ────────────────────────────────────────────────────
    console.print(Rule("[bold cyan]TARGET ANALYSIS[/bold cyan]", style="cyan"))
    console.print(Panel(
        f"[bold white]Target :[/bold white]   [bold cyan]{escape(target)}[/bold cyan]\n"
        f"[bold white]Mode   :[/bold white]   [yellow]{mode_label}[/yellow]\n"
        f"[bold white]Ports  :[/bold white]   [dim]{len(port_list):,} ports to probe[/dim]\n"
        f"[bold white]Timeout:[/bold white]   [dim]{timeout}s per port[/dim]",
        title="[bold]⚔ CERBERUS SCAN INITIATED ⚔[/bold]",
        border_style="cyan",
        padding=(1, 2),
    ))
    console.print()

    # ── Scanning with live progress ───────────────────────────────────────────
    scan_result = None
    _progress_state = {"completed": 0, "total": len(port_list)}

    def progress_cb(done, total):
        _progress_state["completed"] = done
        _progress_state["total"] = total

    with Progress(
        SpinnerColumn(spinner_name="dots2", style="cyan"),
        TextColumn("[cyan]{task.description}[/cyan]"),
        BarColumn(bar_width=45, style="blue", complete_style="bright_cyan"),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TextColumn("[dim]eta[/dim]"),
        TimeRemainingColumn(),
        console=console,
        refresh_per_second=10,
    ) as progress:
        task = progress.add_task(f"Scanning {escape(target)}...", total=len(port_list))

        # Run scan in background thread and update progress bar
        result_holder = {}
        def do_scan():
            result_holder["scan"] = scan_target(
                target,
                ports=port_list,
                max_workers=600,
                timeout=timeout,
                progress_callback=lambda d, t: progress.update(task, completed=d),
            )

        t = threading.Thread(target=do_scan, daemon=True)
        t.start()
        t.join()
        scan_result = result_holder["scan"]
        progress.update(task, completed=len(port_list),
                        description=f"[bright_green]✓ Scan complete![/bright_green]")

    console.print()

    # ── Summary stats ─────────────────────────────────────────────────────────
    open_count = len(scan_result.open_ports)
    hostname   = scan_result.hostname or "unresolved"

    stats_table = Table.grid(expand=True, padding=(0, 1))
    for _ in range(5):
        stats_table.add_column(justify="center")
    stats_table.add_row(
        Panel(f"[bold cyan]{escape(target)}[/bold cyan]\n[dim]{escape(hostname)}[/dim]",
              title="Target", border_style="cyan", padding=(0,1)),
        Panel(f"[bold bright_green]{open_count}[/bold bright_green]\n[dim]open[/dim]",
              title="Open Ports", border_style="bright_green", padding=(0,1)),
        Panel(f"[bold]{len(port_list):,}[/bold]\n[dim]checked[/dim]",
              title="Probed", border_style="blue", padding=(0,1)),
        Panel(f"[bold]{scan_result.scan_duration}s[/bold]\n[dim]elapsed[/dim]",
              title="Duration", border_style="dim", padding=(0,1)),
        Panel(f"[bold]{scan_result.device_profile.icon if scan_result.device_profile else '?'}[/bold]\n[dim]fingerprint[/dim]",
              title="Device", border_style="magenta", padding=(0,1)),
    )
    console.print(stats_table)
    console.print()

    # ── Device fingerprint ────────────────────────────────────────────────────
    if scan_result.device_profile:
        print_device_profile(scan_result.device_profile, scan_result)

    if not scan_result.open_ports:
        console.print(Panel(
            "[bold yellow]⚠  No open TCP ports found in the scanned range.[/bold yellow]\n\n"
            "[dim]Possible reasons:\n"
            "  • Target is behind a strict firewall dropping all packets\n"
            "  • Device is offline or not reachable from this network\n"
            "  • Timeout too low — try [cyan]--timeout 3.0[/cyan]\n"
            "  • Ports are open on UDP only (this tool scans TCP)\n"
            "  • For smartphones: run [cyan]--mode full[/cyan] to probe all 65535 ports[/dim]",
            title="[bold yellow]ℹ️ NO OPEN PORTS DETECTED[/bold yellow]",
            border_style="yellow",
            padding=(1, 2),
        ))
        console.print()
    else:
        # ── Open ports table ──────────────────────────────────────────────────
        console.print(Rule("[bold cyan]OPEN PORTS & SERVICES[/bold cyan]", style="cyan"))
        console.print()

        port_table = Table(
            box=box.SIMPLE_HEAD,
            header_style="bold cyan",
            border_style="dim",
            expand=True,
        )
        port_table.add_column("PORT",     style="bold", min_width=7)
        port_table.add_column("SERVICE",  min_width=18)
        port_table.add_column("CATEGORY", min_width=12)
        port_table.add_column("RISK",     min_width=14)
        port_table.add_column("BANNER",   style="dim", min_width=24)

        for pr in scan_result.open_ports:
            risk_color  = RICH_RISK.get(pr.risk_level, "white")
            cat_icon    = CATEGORY_ICONS.get(pr.category, "🔌")
            risk_icon   = RISK_ICONS.get(pr.risk_level, "")
            banner_text = pr.banner or "—"
            if len(banner_text) > 55:
                banner_text = banner_text[:55] + "…"
            port_table.add_row(
                f"[bright_cyan]{pr.port}[/bright_cyan]",
                f"{cat_icon}  {pr.service}",
                pr.category,
                f"[{risk_color}]{risk_icon} {pr.risk_level.upper()}[/{risk_color}]",
                escape(banner_text),
            )

        console.print(port_table)
        console.print()

    # ── Risk assessment ───────────────────────────────────────────────────────
    assessment = assess_risk(scan_result)

    console.print(Rule("[bold cyan]RISK SCORING ENGINE[/bold cyan]", style="cyan"))
    console.print()

    if assessment.triggered_rules:
        rules_table = Table(box=box.SIMPLE_HEAD, header_style="bold cyan",
                            border_style="dim", expand=True)
        rules_table.add_column("RULE",        min_width=28)
        rules_table.add_column("DESCRIPTION", min_width=32)
        rules_table.add_column("SCORE",       justify="right", min_width=10)
        for rule in assessment.triggered_rules:
            sc = "bright_red" if rule.score_added >= 25 else "yellow"
            rules_table.add_row(
                f"[bold]{rule.name}[/bold]",
                f"[dim]{rule.description}[/dim]",
                f"[{sc}]+{rule.score_added}[/{sc}]",
            )
        console.print(rules_table)
        console.print()

    # Score bar
    tc = THREAT_COLOR.get(assessment.threat_level, "white")
    bar_on  = "█" * (assessment.capped_score // 5)
    bar_off = "░" * (20 - len(bar_on))
    console.print(Panel(
        f"\n  Risk Score   [{tc}][bold]{assessment.capped_score}/100[/bold][/{tc}]\n\n"
        f"  [{tc}]{bar_on}[/{tc}][dim]{bar_off}[/dim]\n\n"
        f"  Threat Level:  [{tc}]{assessment.threat_icon}  [bold]{assessment.threat_level}[/bold][/{tc}]\n",
        title="[bold]⚠ RISK SCORE[/bold]",
        border_style=tc.replace("bold ", ""),
        padding=(0, 2),
    ))
    console.print()

    # ── Recommendations ───────────────────────────────────────────────────────
    console.print(Rule("[bold cyan]SECURITY RECOMMENDATIONS[/bold cyan]", style="cyan"))
    console.print()
    for i, rec in enumerate(assessment.recommendations, 1):
        console.print(Panel(
            f"[white]{rec}[/white]",
            title=f"[bold cyan] {i:02d} [/bold cyan]",
            border_style="dim",
            padding=(0, 1),
        ))
    console.print()

    # ── HTML report ───────────────────────────────────────────────────────────
    console.print(Rule("[bold cyan]REPORT GENERATION[/bold cyan]", style="cyan"))
    console.print()
    report_path = generate_report(scan_result, assessment)
    console.print(Panel(
        f"[bold bright_green]✅ Report saved![/bold bright_green]\n\n"
        f"[bold white]Path:[/bold white] [cyan]{escape(report_path)}[/cyan]\n\n"
        f"[dim]Open in any browser to view the full interactive dashboard.[/dim]",
        title="[bold]📊 HTML DASHBOARD[/bold]",
        border_style="bright_green",
        padding=(1, 2),
    ))
    console.print()
    console.print(Align.center(Text("⚔  CERBERUS scan complete  ⚔", style="bold cyan")))
    console.print()


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CERBERUS v2.0 — Authorized Gaming Infrastructure Security Assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Scan Modes:\n"
            "  quick     ~100 well-known gaming & service ports (fastest)\n"
            "  standard  1-1023 + all known gaming/service ports (~1100 ports)  [default]\n"
            "  full      All 65535 TCP ports (~3–8 min depending on target)\n"
            "  gaming    Gaming ports only (Minecraft, Steam, Rust, etc.)\n\n"
            "Examples:\n"
            "  python cerberus.py 192.168.1.10\n"
            "  python cerberus.py 192.168.1.10 --mode full\n"
            "  python cerberus.py 192.168.1.10 --mode quick --timeout 2.0\n"
            "  python cerberus.py 192.168.1.10 --ports 22 80 443 8080 25565\n"
        ),
    )
    parser.add_argument("target", help="IP address or hostname to scan")
    parser.add_argument(
        "--mode", "-m",
        choices=["quick", "standard", "full", "gaming"],
        default="standard",
        help="Scan mode (default: standard)",
    )
    parser.add_argument(
        "--ports", "-p",
        nargs="+",
        type=int,
        metavar="PORT",
        default=None,
        help="Specific ports to scan (overrides --mode)",
    )
    parser.add_argument(
        "--timeout", "-t",
        type=float,
        default=1.0,
        metavar="SECS",
        help="Per-port connection timeout in seconds (default: 1.0; use 2–3 for remote targets)",
    )

    if len(sys.argv) < 2:
        parser.print_help()
        sys.exit(1)

    args = parser.parse_args()
    run(args.target, mode=args.mode, custom_ports=args.ports, timeout=args.timeout)


if __name__ == "__main__":
    main()
