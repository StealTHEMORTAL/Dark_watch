"""
ASCII banner and color utilities for the CLI tool.
"""

from datetime import datetime

# ANSI Color codes
class Colors:
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    BLUE    = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN    = "\033[96m"
    WHITE   = "\033[97m"
    GRAY    = "\033[90m"
    BOLD    = "\033[1m"
    DIM     = "\033[2m"
    RESET   = "\033[0m"

def c(text, color):
    return f"{color}{text}{Colors.RESET}"

def print_banner():
    banner = f"""
{Colors.RED}{Colors.BOLD}
  ██████╗  █████╗ ██████╗ ██╗  ██╗    ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
  ██╔══██╗██╔══██╗██╔══██╗██║ ██╔╝    ██║    ██║██╔══██╗╚══██╔══╝██╔════╝██║  ██║
  ██║  ██║███████║██████╔╝█████╔╝     ██║ █╗ ██║███████║   ██║   ██║     ███████║
  ██║  ██║██╔══██║██╔══██╗██╔═██╗     ██║███╗██║██╔══██║   ██║   ██║     ██╔══██║
  ██████╔╝██║  ██║██║  ██║██║  ██╗    ╚███╔███╔╝██║  ██║   ██║   ╚██████╗██║  ██║
  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝    ╚══╝╚══╝ ╚═╝  ╚═╝   ╚═╝    ╚═════╝╚═╝  ╚═╝
{Colors.RESET}"""

    subtitle = f"""  {Colors.CYAN}┌─────────────────────────────────────────────────────────────────────────────┐
  │  {Colors.YELLOW}⚠  Dark Web Threat Analysis Tool  v1.0  |  CLI Edition{Colors.CYAN}                      │
  │  {Colors.GRAY}Analyze files, .onion sites, and monitor for threats in real-time.{Colors.CYAN}          │
  │  {Colors.GREEN}Status: ONLINE  {Colors.GRAY}|  {Colors.WHITE}Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{Colors.CYAN}                             │
  └─────────────────────────────────────────────────────────────────────────────┘{Colors.RESET}
"""
    print(banner)
    print(subtitle)

def print_section(title):
    print(f"\n{Colors.CYAN}{Colors.BOLD}{'─'*60}")
    print(f"  {title}")
    print(f"{'─'*60}{Colors.RESET}\n")

def print_threat(level, message):
    icons = {
        "CRITICAL": f"{Colors.RED}[!!!]",
        "HIGH":     f"{Colors.RED}[!!] ",
        "MEDIUM":   f"{Colors.YELLOW}[!]  ",
        "LOW":      f"{Colors.BLUE}[~]  ",
        "CLEAN":    f"{Colors.GREEN}[✓]  ",
        "INFO":     f"{Colors.CYAN}[i]  ",
    }
    icon = icons.get(level, f"{Colors.GRAY}[?]  ")
    print(f"  {icon} {Colors.BOLD}{level:8}{Colors.RESET}  {message}")

def print_result_box(title, results: dict):
    print(f"\n  {Colors.CYAN}┌── {Colors.BOLD}{title}{Colors.RESET}{Colors.CYAN} {'─'*(50-len(title))}┐{Colors.RESET}")
    for key, val in results.items():
        print(f"  {Colors.CYAN}│{Colors.RESET}  {Colors.GRAY}{key:<20}{Colors.RESET} {val}")
    print(f"  {Colors.CYAN}└{'─'*54}┘{Colors.RESET}\n")
