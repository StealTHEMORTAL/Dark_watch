"""
24/7 Background File Monitor — Part 1 of the Blueprint.
Watches a directory for new files and auto-scans them.
Uses watchdog if available, else falls back to polling.
"""

import os
import time
import sys
from datetime import datetime
from core.banner import Colors, c, print_section, print_threat
from core.file_analyzer import analyze_file
from core.logger import log_event
from core.config import load_config


# ─── Notification ─────────────────────────────────────────────────────────────

def send_notification(title: str, message: str):
    """Desktop notification via plyer (if available)."""
    try:
        from plyer import notification
        notification.notify(title=title, message=message, timeout=8)
    except ImportError:
        pass  # Silent — not critical


# ─── Watchdog-based Monitor ───────────────────────────────────────────────────

def start_watchdog_monitor(watch_dir: str):
    """Use watchdog library for efficient inotify-based monitoring."""
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler

    class ThreatHandler(FileSystemEventHandler):
        def on_created(self, event):
            if event.is_directory:
                return
            filepath = event.src_path
            ts = datetime.now().strftime("%H:%M:%S")
            print(f"\n\n  {Colors.GREEN}{'━'*54}{Colors.RESET}")
            print(f"  {Colors.CYAN}[{ts}]{Colors.RESET} {Colors.YELLOW}⚡ NEW FILE DETECTED:{Colors.RESET}")
            print(f"  {Colors.WHITE}  {filepath}{Colors.RESET}")
            print(f"  {Colors.GRAY}  Waiting for file to finish writing...{Colors.RESET}")
            # Wait until file is fully written
            prev_size = -1
            for _ in range(10):
                try:
                    curr_size = os.path.getsize(filepath)
                    if curr_size == prev_size and curr_size > 0:
                        break
                    prev_size = curr_size
                except Exception:
                    break
                time.sleep(1)
            analyze_file(filepath)
            send_notification("DarkWatch Alert", f"Scanned: {os.path.basename(filepath)}")

        def on_modified(self, event):
            pass  # Ignore modifications to reduce noise

    print(f"  {Colors.GREEN}[watchdog]{Colors.RESET} Using inotify-based monitoring")
    observer = Observer()
    handler = ThreatHandler()
    observer.schedule(handler, watch_dir, recursive=True)
    observer.start()
    return observer


# ─── Polling-based Monitor (fallback) ────────────────────────────────────────

def get_all_files(directory: str) -> set:
    """Recursively get all files in directory."""
    found = set()
    try:
        for root, dirs, files in os.walk(directory):
            for f in files:
                found.add(os.path.join(root, f))
    except Exception:
        pass
    return found

def wait_for_file_ready(filepath: str, timeout: int = 10) -> bool:
    """Wait until file stops growing (fully written)."""
    prev_size = -1
    for _ in range(timeout):
        try:
            curr_size = os.path.getsize(filepath)
            if curr_size == prev_size and curr_size > 0:
                return True
            prev_size = curr_size
        except Exception:
            return False
        time.sleep(1)
    return True  # proceed anyway after timeout

def start_polling_monitor(watch_dir: str, interval: int):
    """Fallback: polling-based monitor. Checks every interval seconds."""
    print(f"  {Colors.YELLOW}[polling]{Colors.RESET} Checking every {interval}s for new files (recursive)\n")

    # Snapshot existing files — don't scan these on startup
    known_files = get_all_files(watch_dir)
    print(f"  {Colors.GRAY}  Existing files in folder: {len(known_files)} — will only scan NEW files{Colors.RESET}\n")

    while True:
        # ── Heartbeat: always print so user knows it's alive ──────────
        ts = datetime.now().strftime("%H:%M:%S")
        sys.stdout.write(
            f"\r  {Colors.GRAY}[{ts}]{Colors.RESET} {Colors.GREEN}WATCHING{Colors.RESET}"
            f" {Colors.GRAY}{watch_dir}  |  {len(known_files)} file(s) tracked{Colors.RESET}      "
        )
        sys.stdout.flush()

        # ── Check for new files ───────────────────────────────────────
        current_files = get_all_files(watch_dir)
        new_files = current_files - known_files

        if new_files:
            for filepath in sorted(new_files):
                # Skip temp/partial files (still being written by browser)
                basename = os.path.basename(filepath)
                if basename.startswith(".") or basename.endswith((".tmp", ".part", ".crdownload")):
                    continue

                ts = datetime.now().strftime("%H:%M:%S")
                print(f"\n\n  {Colors.GREEN}{'━'*54}{Colors.RESET}")
                print(f"  {Colors.CYAN}[{ts}]{Colors.RESET} {Colors.YELLOW}{Colors.BOLD}⚡ NEW FILE DETECTED{Colors.RESET}")
                print(f"  {Colors.WHITE}  → {filepath}{Colors.RESET}")
                print(f"  {Colors.GRAY}    Waiting for write to complete...{Colors.RESET}\n")
                wait_for_file_ready(filepath)
                analyze_file(filepath)
                send_notification("DarkWatch Alert", f"Scanned: {basename}")
                print(f"\n  {Colors.GRAY}  Resuming monitor...{Colors.RESET}")

            known_files = current_files

        time.sleep(interval)


# ─── Main Monitor Entry Point ─────────────────────────────────────────────────

def start_monitor(watch_dir: str = "./downloads", interval: int = 10):
    print_section("👁  24/7 BACKGROUND FILE MONITOR")

    # Ensure watch dir exists
    os.makedirs(watch_dir, exist_ok=True)
    abs_dir = os.path.abspath(watch_dir)

    cfg = load_config()

    print(f"  {Colors.CYAN}Watch Directory:{Colors.RESET} {abs_dir}")
    print(f"  {Colors.CYAN}Poll Interval  :{Colors.RESET} {interval}s (watchdog mode ignores this)")
    print(f"  {Colors.CYAN}Auto Quarantine:{Colors.RESET} {'ON' if cfg.get('auto_quarantine') else 'OFF'}")
    print(f"\n  {Colors.GREEN}[✓] Monitor started. Press Ctrl+C to stop.{Colors.RESET}\n")
    print(f"  {Colors.GRAY}{'─'*54}{Colors.RESET}")

    log_event("MONITOR_START", "INFO", abs_dir, {"interval": interval})

    try:
        # Try watchdog first
        try:
            import watchdog
            observer = start_watchdog_monitor(abs_dir)
            print(f"\n  {Colors.GRAY}Listening for file system events...{Colors.RESET}")
            while True:
                time.sleep(1)
                ts = datetime.now().strftime("%H:%M:%S")
                sys.stdout.write(f"\r  {Colors.GRAY}[{ts}] Watching: {abs_dir} — {Colors.GREEN}ACTIVE{Colors.RESET}   ")
                sys.stdout.flush()
        except ImportError:
            start_polling_monitor(abs_dir, interval)

    except KeyboardInterrupt:
        print(f"\n\n  {Colors.YELLOW}[!] Monitor stopped by user.{Colors.RESET}\n")
        log_event("MONITOR_STOP", "INFO", abs_dir, {})
        try:
            observer.stop()
            observer.join()
        except Exception:
            pass
