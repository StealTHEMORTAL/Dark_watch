"""
Live CLI Dashboard — real-time threat stats view.
Auto-refreshes every 5 seconds.
"""

import os
import time
import sys
from datetime import datetime
from core.banner import Colors, print_section
from core.logger import get_recent_logs
from core.reporter import compute_stats
from core.config import load_config


def clear_screen():
    os.system("cls" if os.name == "nt" else "clear")


def render_dashboard():
    logs = get_recent_logs(100)
    stats = compute_stats(logs)
    cfg = load_config()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    watch_dir = cfg.get("watch_directory", "./downloads")

    SEV_BARS = {
        "CRITICAL": Colors.RED,
        "HIGH":     Colors.RED,
        "MEDIUM":   Colors.YELLOW,
        "LOW":      Colors.BLUE,
        "CLEAN":    Colors.GREEN,
    }

    output = []
    output.append(f"\n{Colors.RED}{Colors.BOLD}  ██████╗  █████╗ ██████╗ ██╗  ██╗  ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗{Colors.RESET}")
    output.append(f"{Colors.CYAN}  ╔══════════════════════ LIVE DASHBOARD ══════════════════════╗{Colors.RESET}")
    output.append(f"{Colors.CYAN}  ║{Colors.RESET}  {Colors.WHITE}Time:{Colors.RESET} {now}   {Colors.CYAN}Watch Dir:{Colors.RESET} {watch_dir[:25]}  {Colors.CYAN}║{Colors.RESET}")
    output.append(f"{Colors.CYAN}  ╚═════════════════════════════════════════════════════════════╝{Colors.RESET}")

    # Stats grid
    output.append(f"\n  {Colors.BOLD}┌─────────────────┬─────────────────┬──────────────────┐{Colors.RESET}")
    output.append(f"  {Colors.BOLD}│  TOTAL SCANS    │  FILE SCANS     │  ONION SCANS     │{Colors.RESET}")
    output.append(f"  │  {Colors.WHITE}{stats['total_scans']:<13}{Colors.RESET}  │  {Colors.WHITE}{stats['file_scans']:<13}{Colors.RESET}  │  {Colors.WHITE}{stats['onion_scans']:<14}{Colors.RESET}  │")
    output.append(f"  └─────────────────┴─────────────────┴──────────────────┘")

    output.append(f"\n  {Colors.BOLD}THREATS FOUND: {Colors.RED}{stats['threats_found']}{Colors.RESET}\n")

    # Severity bars
    output.append(f"  {Colors.BOLD}Severity Breakdown:{Colors.RESET}")
    for sev, count in stats["by_severity"].items():
        filled = min(count * 2, 30)
        bar = "█" * filled + "░" * (30 - filled)
        col = SEV_BARS.get(sev, Colors.WHITE)
        output.append(f"  {col}{sev:<10}{Colors.RESET} {bar} {count}")

    # Recent events
    output.append(f"\n  {Colors.BOLD}Recent Activity:{Colors.RESET}")
    output.append(f"  {Colors.GRAY}{'─'*60}{Colors.RESET}")
    recent = logs[-10:] if logs else []
    if not recent:
        output.append(f"  {Colors.GRAY}No events yet. Run scans to populate.{Colors.RESET}")
    else:
        for log in reversed(recent):
            ts = log.get("timestamp", "")[:16]
            sev = log.get("severity", "?")
            target = os.path.basename(log.get("target", ""))[:35]
            etype = log.get("event_type", "")[:12]
            col = SEV_BARS.get(sev, Colors.WHITE)
            output.append(f"  {Colors.GRAY}{ts}{Colors.RESET}  {col}{sev:<8}{Colors.RESET}  {Colors.CYAN}{etype:<14}{Colors.RESET}  {target}")

    output.append(f"\n  {Colors.GRAY}[Auto-refresh every 5s | Press Ctrl+C to exit]{Colors.RESET}")
    return "\n".join(output)


def show_dashboard():
    try:
        while True:
            clear_screen()
            print(render_dashboard())
            time.sleep(5)
    except KeyboardInterrupt:
        print(f"\n\n  {Colors.YELLOW}[!] Dashboard closed.{Colors.RESET}\n")
