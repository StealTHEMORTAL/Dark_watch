"""
Reporting & Notification System — Part 4 of the Blueprint.
Generates summary and full reports from logged events.
Optionally exports to PDF via fpdf2.
"""

import os
import json
from datetime import datetime
from core.banner import Colors, c, print_section, print_threat
from core.logger import get_recent_logs
from core.config import load_config


# ─── Severity Color Map ───────────────────────────────────────────────────────

SEV_COLORS = {
    "CRITICAL": Colors.RED,
    "HIGH":     Colors.RED,
    "MEDIUM":   Colors.YELLOW,
    "LOW":      Colors.BLUE,
    "CLEAN":    Colors.GREEN,
    "INFO":     Colors.CYAN,
}

# ─── Summary Stats ────────────────────────────────────────────────────────────

def compute_stats(logs: list) -> dict:
    stats = {
        "total_scans": len(logs),
        "file_scans": 0,
        "onion_scans": 0,
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "CLEAN": 0},
        "threats_found": 0,
    }
    for log in logs:
        et = log.get("event_type", "")
        sev = log.get("severity", "")
        if "FILE" in et:
            stats["file_scans"] += 1
        if "ONION" in et:
            stats["onion_scans"] += 1
        if sev in stats["by_severity"]:
            stats["by_severity"][sev] += 1
        if sev in ("CRITICAL", "HIGH", "MEDIUM"):
            stats["threats_found"] += 1
    return stats


# ─── Console Reports ──────────────────────────────────────────────────────────

def show_report(report_type: str = "summary", export_path: str = None):
    print_section("📋  THREAT REPORT")
    logs = get_recent_logs(200)

    if not logs:
        print(c("  No scan logs found yet. Run some scans first!", Colors.YELLOW))
        return

    stats = compute_stats(logs)

    # Summary card
    print(f"  {Colors.CYAN}┌─────────────────────────────────────────────┐{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.BOLD}  SCAN SUMMARY{Colors.RESET}                               {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.RESET}  Total Scans       : {Colors.WHITE}{stats['total_scans']:<6}{Colors.RESET}                  {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.RESET}  File Scans        : {Colors.WHITE}{stats['file_scans']:<6}{Colors.RESET}                  {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.RESET}  .onion Scans      : {Colors.WHITE}{stats['onion_scans']:<6}{Colors.RESET}                  {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}│{Colors.RESET}  Threats Found     : {Colors.RED}{stats['threats_found']:<6}{Colors.RESET}                  {Colors.CYAN}│{Colors.RESET}")
    print(f"  {Colors.CYAN}└─────────────────────────────────────────────┘{Colors.RESET}")

    # Severity breakdown
    print(f"\n  {Colors.BOLD}Severity Breakdown:{Colors.RESET}")
    for sev, count in stats["by_severity"].items():
        bar = "█" * count + "░" * max(0, 20 - count)
        col = SEV_COLORS.get(sev, Colors.WHITE)
        print(f"  {col}{sev:<10}{Colors.RESET} [{bar}] {count}")

    if report_type == "full":
        print(f"\n  {Colors.BOLD}Recent Events:{Colors.RESET}")
        print(f"  {Colors.GRAY}{'─'*54}{Colors.RESET}")
        for log in logs[-30:]:
            ts = log.get("timestamp", "")[:19]
            sev = log.get("severity", "?")
            target = os.path.basename(log.get("target", ""))[:35]
            etype = log.get("event_type", "")[:12]
            col = SEV_COLORS.get(sev, Colors.WHITE)
            print(f"  {Colors.GRAY}{ts}{Colors.RESET}  {col}{sev:<8}{Colors.RESET}  {Colors.CYAN}{etype:<14}{Colors.RESET}  {target}")

    if export_path:
        export_pdf(logs, stats, export_path)


def show_logs():
    print_section("📜  THREAT LOGS")
    logs = get_recent_logs(50)
    if not logs:
        print(c("  No logs found.", Colors.YELLOW))
        return
    for log in logs:
        ts = log.get("timestamp", "")[:19]
        sev = log.get("severity", "?")
        target = log.get("target", "")
        findings = log.get("details", {}).get("findings", [])
        col = SEV_COLORS.get(sev, Colors.WHITE)
        print(f"  {Colors.GRAY}[{ts}]{Colors.RESET} {col}{sev:<8}{Colors.RESET} {target}")
        if findings:
            for f in findings[:3]:
                print(f"    {Colors.GRAY}↳ {f}{Colors.RESET}")


# ─── PDF Export ───────────────────────────────────────────────────────────────

def export_pdf(logs: list, stats: dict, output_path: str):
    """Export report to PDF using fpdf2."""
    try:
        from fpdf import FPDF
    except ImportError:
        print(c("  [!] fpdf2 not installed. Run: pip install fpdf2", Colors.YELLOW))
        return

    pdf = FPDF()
    pdf.add_page()
    pdf.set_font("Courier", size=11)

    pdf.set_font("Courier", "B", 16)
    pdf.cell(0, 10, "DarkWatch - Threat Analysis Report", ln=True, align="C")
    pdf.set_font("Courier", size=9)
    pdf.cell(0, 6, f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", ln=True, align="C")
    pdf.ln(8)

    pdf.set_font("Courier", "B", 12)
    pdf.cell(0, 8, "SCAN SUMMARY", ln=True)
    pdf.set_font("Courier", size=10)
    pdf.cell(0, 6, f"Total Scans: {stats['total_scans']}  |  File: {stats['file_scans']}  |  Onion: {stats['onion_scans']}  |  Threats: {stats['threats_found']}", ln=True)
    pdf.ln(5)

    pdf.set_font("Courier", "B", 12)
    pdf.cell(0, 8, "RECENT EVENTS (last 50)", ln=True)
    pdf.set_font("Courier", size=9)
    for log in logs[-50:]:
        ts = log.get("timestamp", "")[:19]
        sev = log.get("severity", "?")
        target = log.get("target", "")[:60]
        line = f"[{ts}]  {sev:<8}  {target}"
        pdf.cell(0, 5, line, ln=True)
        findings = log.get("details", {}).get("findings", [])
        for f in findings[:2]:
            pdf.cell(0, 4, f"    -> {f[:80]}", ln=True)

    pdf.output(output_path)
    print(c(f"  [✓] PDF report saved: {output_path}", Colors.GREEN))
