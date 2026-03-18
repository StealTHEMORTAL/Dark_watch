#!/usr/bin/env python3
"""
╔══════════════════════════════════════════════════════════╗
║        DARK WEB THREAT ANALYSIS TOOL  v1.0               ║
║        CLI Security Utility | Python                     ║
╚══════════════════════════════════════════════════════════╝
"""

import argparse
import sys
from core.banner import print_banner
from core.monitor import start_monitor
from core.file_analyzer import analyze_file
from core.onion_analyzer import analyze_onion
from core.reporter import show_report, show_logs
from core.dashboard import show_dashboard


def main():
    # Don't print banner for web command (it has its own header)
    import sys
    if len(sys.argv) < 2 or sys.argv[1] != 'web':
        print_banner()

    parser = argparse.ArgumentParser(
        prog="darkwatch",
        description="Dark Web Threat Analysis Tool - CLI Edition",
        formatter_class=argparse.RawTextHelpFormatter
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # --- monitor command ---
    mon_parser = subparsers.add_parser("monitor", help="Start 24/7 background monitoring")
    mon_parser.add_argument("--dir", dest="watch_dir", default="./downloads",
                            help="Directory to watch (default: ./downloads)")
    mon_parser.add_argument("--interval", type=int, default=3,
                            help="Scan interval in seconds (default: 3)")

    # --- scan command ---
    scan_parser = subparsers.add_parser("scan", help="Scan a file for threats")
    scan_parser.add_argument("file", help="Path to the file to analyze")
    scan_parser.add_argument("--vt", action="store_true", help="Check hash against VirusTotal (requires API key)")

    # --- onion command ---
    onion_parser = subparsers.add_parser("onion", help="Analyze a .onion site for threats")
    onion_parser.add_argument("url", help=".onion URL to analyze")
    onion_parser.add_argument("--tor-port", type=int, default=9050, help="Tor SOCKS5 proxy port (default: 9050)")

    # --- report command ---
    rep_parser = subparsers.add_parser("report", help="View threat reports and logs")
    rep_parser.add_argument("--type", choices=["summary", "full", "logs"], default="summary",
                            help="Report type: summary | full | logs")
    rep_parser.add_argument("--export", help="Export report to PDF (provide output path)")

    # --- dashboard command ---
    subparsers.add_parser("dashboard", help="Show live CLI dashboard of threat stats")

    # --- config command ---
    conf_parser = subparsers.add_parser("config", help="Configure tool settings")
    conf_parser.add_argument("--set", nargs=2, metavar=("KEY", "VALUE"), help="Set a config value")
    conf_parser.add_argument("--show", action="store_true", help="Show current configuration")

    # --- web command ---
    web_parser = subparsers.add_parser("web", help="Start the web interface")
    web_parser.add_argument("--host", default="127.0.0.1", help="Host to bind to (default: 127.0.0.1)")
    web_parser.add_argument("--port", type=int, default=5000, help="Port to listen on (default: 5000)")
    web_parser.add_argument("--debug", action="store_true", help="Enable debug mode")

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(0)

    if args.command == "monitor":
        start_monitor(watch_dir=args.watch_dir, interval=args.interval)

    elif args.command == "scan":
        analyze_file(args.file, virustotal=args.vt)

    elif args.command == "onion":
        analyze_onion(args.url, tor_port=args.tor_port)

    elif args.command == "report":
        if args.type == "logs":
            show_logs()
        else:
            show_report(report_type=args.type, export_path=args.export)

    elif args.command == "dashboard":
        show_dashboard()

    elif args.command == "config":
        from core.config import handle_config
        handle_config(args)

    elif args.command == "web":
        # Import and start web server
        try:
            import web_server
            import sys
            # Override sys.argv for the web server
            sys.argv = ['web_server.py', '--host', args.host, '--port', str(args.port)]
            if args.debug:
                sys.argv.append('--debug')
            web_server.main()
        except ImportError as e:
            print(f"[!] Failed to start web server: {e}")
            print("[!] Make sure Flask is installed: pip install flask flask-cors")
            sys.exit(1)


if __name__ == "__main__":
    main()
