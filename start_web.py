#!/usr/bin/env python3
"""
DarkWatch Web Server Launcher
Quick start script for the web interface.
"""

import sys
import argparse

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description='DarkWatch Web Server')
    parser.add_argument('--host', default='127.0.0.1', help='Host to bind to')
    parser.add_argument('--port', type=int, default=5000, help='Port to listen on')
    parser.add_argument('--debug', action='store_true', help='Enable debug mode')
    args = parser.parse_args()
    
    try:
        from web.app import run_web_server
        run_web_server(host=args.host, port=args.port, debug=args.debug)
    except ImportError as e:
        print(f"[!] Error: {e}")
        print("[!] Make sure Flask is installed: pip install flask flask-cors")
        sys.exit(1)
