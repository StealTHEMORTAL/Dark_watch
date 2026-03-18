#!/usr/bin/env python3
"""
DarkWatch Auto-Installer
Run this script ONCE to install everything needed.
It handles failures gracefully and tells you exactly what to do.

Usage:
  python install.py          ← auto-install everything
  python install.py --check  ← just check what's installed
"""

import sys
import subprocess
import importlib
import os

# ─── Colors ──────────────────────────────────────────────────────
R  = "\033[91m"
G  = "\033[92m"
Y  = "\033[93m"
C  = "\033[96m"
W  = "\033[97m"
GR = "\033[90m"
B  = "\033[1m"
RS = "\033[0m"

def ok(msg):    print(f"  {G}[✓] {msg}{RS}")
def err(msg):   print(f"  {R}[✗] {msg}{RS}")
def warn(msg):  print(f"  {Y}[!] {msg}{RS}")
def info(msg):  print(f"  {C}[i] {msg}{RS}")
def head(msg):  print(f"\n{B}{C}{'─'*60}\n  {msg}\n{'─'*60}{RS}")

def pip_install(package: str, import_name: str = None) -> bool:
    """Install a package and return True if successful."""
    if import_name is None:
        import_name = package.split("[")[0].replace("-", "_")
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install", package, "-q"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE
        )
        importlib.import_module(import_name)
        return True
    except Exception:
        return False

def can_import(name: str) -> bool:
    try:
        importlib.import_module(name)
        return True
    except ImportError:
        return False

def check_python_version():
    head("PYTHON VERSION CHECK")
    v = sys.version_info
    if v.major < 3 or (v.major == 3 and v.minor < 8):
        err(f"Python {v.major}.{v.minor} found — needs 3.8+")
        err("Download: https://www.python.org/downloads/")
        sys.exit(1)
    ok(f"Python {v.major}.{v.minor}.{v.micro} — compatible ✓")

def install_package(pip_name: str, import_name: str, description: str,
                     required: bool = True, fallback_cmd: str = None):
    """Try to install a package, report result with helpful fallback instructions."""
    status = can_import(import_name)
    tag = "REQUIRED" if required else "OPTIONAL"

    if status:
        ok(f"{import_name:<20} already installed  [{description}]")
        return True

    print(f"  {Y}[~] Installing {pip_name:<25} ({description})...{RS}", end="", flush=True)
    result = pip_install(pip_name, import_name)
    if result:
        print(f"  {G}Done ✓{RS}")
        ok(f"{import_name:<20} installed successfully")
        return True
    else:
        print(f"  {R}Failed{RS}")
        err(f"{pip_name} — FAILED TO INSTALL [{tag}]")
        if fallback_cmd:
            warn(f"  Fallback: {fallback_cmd}")
        return False

def check_only():
    """Just check what's installed without installing anything."""
    head("LIBRARY STATUS CHECK")
    checks = [
        ("requests",    "HTTP requests (core)"),
        ("socks",       "SOCKS5 Tor proxy support (PySocks)"),
        ("flask",       "Web interface (Flask)"),
        ("watchdog",    "File system monitor"),
        ("fpdf",        "PDF export (fpdf2)"),
        ("plyer",       "Desktop notifications"),
        ("pefile",      "PE executable analysis"),
        ("yara",        "YARA malware rules"),
    ]
    all_ok = True
    for import_name, desc in checks:
        if can_import(import_name):
            ok(f"{import_name:<20} {desc}")
        else:
            err(f"{import_name:<20} {desc}  ← NOT INSTALLED")
            all_ok = False
    # oletools special check
    try:
        from oletools.olevba import VBA_Parser
        ok(f"{'oletools':<20} Office macro analysis")
    except ImportError:
        err(f"{'oletools':<20} Office macro analysis  ← NOT INSTALLED")
        all_ok = False

    head("TOR STATUS CHECK")
    import socket
    for port in [9050, 9150]:
        try:
            s = socket.socket()
            s.settimeout(1)
            s.connect(("127.0.0.1", port))
            s.close()
            ok(f"Tor SOCKS5 proxy detected on port {port} ✓")
            break
        except Exception:
            warn(f"Tor not detected on port {port}")
    else:
        err("Tor is NOT running. Start it before using 'onion' command.")

    if all_ok:
        print(f"\n  {G}{B}All libraries installed! DarkWatch is ready.{RS}\n")
    else:
        print(f"\n  {Y}Some libraries missing. Run: python install.py{RS}\n")

def main():
    print(f"""
{R}{B}
  ██████╗  █████╗ ██████╗ ██╗  ██╗    ██╗    ██╗ █████╗ ████████╗ ██████╗██╗  ██╗
{RS}{C}  DarkWatch Auto-Installer — installs all dependencies
{RS}""")

    if "--check" in sys.argv:
        check_only()
        return

    check_python_version()

    # ── Upgrade pip ────────────────────────────────────────────
    head("UPGRADING PIP")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", "--upgrade", "pip", "-q"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        ok("pip upgraded to latest version")
    except Exception:
        warn("Could not upgrade pip (non-fatal)")

    # ── Core required packages ─────────────────────────────────
    head("INSTALLING CORE PACKAGES")

    install_package(
        "requests[socks]", "requests",
        "HTTP + SOCKS5 Tor proxy", required=True,
        fallback_cmd="pip install requests PySocks"
    )

    # Check socks (PySocks) separately
    if not can_import("socks"):
        install_package("PySocks", "socks", "SOCKS5 proxy backend", required=True)

    install_package(
        "watchdog", "watchdog",
        "File system monitoring", required=False,
        fallback_cmd="sudo apt-get install python3-watchdog"
    )

    install_package(
        "fpdf2", "fpdf",
        "PDF report generation", required=False,
        fallback_cmd="pip install fpdf2 --upgrade"
    )

    install_package(
        "plyer", "plyer",
        "Desktop notifications", required=False,
        fallback_cmd="pip install plyer"
    )

    install_package(
        "flask", "flask",
        "Web interface (Flask)", required=False,
        fallback_cmd="pip install flask flask-cors"
    )

    install_package(
        "flask-cors", "flask_cors",
        "CORS support for web API", required=False,
        fallback_cmd="pip install flask-cors"
    )

    # ── File analysis packages ─────────────────────────────────
    head("INSTALLING FILE ANALYSIS PACKAGES")

    install_package(
        "pefile", "pefile",
        "Windows PE executable analysis", required=False,
        fallback_cmd="pip install pefile"
    )

    # oletools is a package but import path is different
    try:
        from oletools.olevba import VBA_Parser
        ok(f"{'oletools':<20} already installed  [Office macro analysis]")
    except ImportError:
        print(f"  {Y}[~] Installing oletools (Office macro analysis)...{RS}", end="", flush=True)
        result = pip_install("oletools", "oletools")
        if result:
            print(f"  {G}Done ✓{RS}")
        else:
            print(f"  {R}Failed{RS}")
            err("oletools failed")
            warn("  Fallback: pip install oletools --upgrade")

    # ── YARA — special handling ────────────────────────────────
    head("INSTALLING YARA (special handling)")

    info("YARA requires C compiler. Trying multiple methods...")

    yara_installed = can_import("yara")
    if yara_installed:
        ok(f"yara-python        already installed")
    else:
        # Method 1: direct pip
        print(f"  {Y}[~] Method 1: pip install yara-python...{RS}", end="", flush=True)
        success = False
        try:
            result = subprocess.run(
                [sys.executable, "-m", "pip", "install", "yara-python", "-q"],
                capture_output=True, text=True, timeout=120
            )
            if result.returncode == 0 and can_import("yara"):
                print(f" {G}Done ✓{RS}")
                ok("yara-python installed successfully via pip")
                success = True
            else:
                print(f" {R}Failed{RS}")
        except Exception:
            print(f" {R}Failed{RS}")

        if not success:
            warn("Direct pip failed. YARA needs a C compiler.")
            print(f"""
  {Y}━━━ YARA MANUAL INSTALLATION INSTRUCTIONS ━━━━━━━━━━━━━━━━{RS}

  {W}WINDOWS:{RS}
  1. Get free Visual C++ Build Tools:
     {C}https://visualstudio.microsoft.com/visual-cpp-build-tools/{RS}
  2. Install → select "Desktop development with C++"
  3. Restart, then run: {C}pip install yara-python{RS}

  {W}LINUX (Ubuntu/Debian/Kali):{RS}
  Run:
     {C}sudo apt-get install automake libtool make gcc pkg-config libssl-dev{RS}
     {C}pip install yara-python{RS}
  OR: {C}sudo apt-get install python3-yara{RS}

  {W}FROM YOUR ZIP FILE:{RS}
  1. Extract your yara-python zip
  2. cd into that folder
  3. Run: {C}pip install .{RS}

  {W}macOS:{RS}
     {C}brew install yara && pip3 install yara-python{RS}

  {GR}NOTE: DarkWatch works without YARA — it will skip YARA scans.
  Install YARA when you can for better malware detection.{RS}
""")

    # ── Summary ────────────────────────────────────────────────
    head("INSTALLATION SUMMARY")
    check_only()

    # ── VirusTotal reminder ─────────────────────────────────────
    head("VIRUSTOTAL SETUP (FREE)")
    print(f"""  {W}VirusTotal API is FREE. To enable it:{RS}

  1. Sign up (free): {C}https://www.virustotal.com{RS}
  2. Profile → "API key" → copy your key
  3. Run: {C}python main.py config --set virustotal_api_key YOUR_KEY{RS}

  {GR}Free tier: 500 requests/day | 4 requests/minute{RS}
  {GR}This is more than enough for personal use.{RS}
""")

    # ── Tor reminder ────────────────────────────────────────────
    head("TOR SETUP (for .onion scanning)")
    print(f"""  {W}Option A — Tor Browser (easiest):{RS}
    Download: {C}https://www.torproject.org/download/{RS}
    Then use: {C}python main.py onion URL --tor-port 9150{RS}

  {W}Option B — Linux Tor service:{RS}
    {C}sudo apt-get install tor{RS}
    {C}sudo systemctl start tor{RS}
    Then use: {C}python main.py onion URL --tor-port 9050{RS}
""")

if __name__ == "__main__":
    main()
