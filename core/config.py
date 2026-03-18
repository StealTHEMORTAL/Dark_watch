"""
Configuration management for DarkWatch.
Reads/writes settings to config.json
"""

import json
import os
from core.banner import Colors, c, print_section

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "../config.json")

DEFAULT_CONFIG = {
    "watch_directory": "/home/daffyduck/Downloads/",
    "scan_interval_seconds": 10,
    "virustotal_api_key": "3c9ef2544f999576f54886e979af67e872f3267e6feea7f4efca1e2a6b1095cb",
    "tor_socks_port": 9050,
    "tor_control_port": 9051,
    "notifications_enabled": True,
    "log_file": "./logs/darkwatch.log",
    "report_dir": "./reports",
    "threat_intel_feeds": [
        "https://urlhaus-api.abuse.ch/v1/",
        "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
    ],
    "yara_rules_dir": "/home/daffyduck/Downloads/darkweb_threat_tool/yara_rules_dir/rules",
    "yara_fast_mode": True,  # Only scan high-priority rules for speed
    "max_file_size_mb": 100,
    "auto_quarantine": False,
    "quarantine_dir": "./quarantine",
    "smtp_host": "",
    "smtp_port": 587,
    "smtp_user": "",
    "smtp_pass": "",
    "alert_email": ""
}

def load_config() -> dict:
    if not os.path.exists(CONFIG_PATH):
        save_config(DEFAULT_CONFIG)
        return DEFAULT_CONFIG.copy()
    with open(CONFIG_PATH, "r") as f:
        return json.load(f)

def save_config(cfg: dict):
    os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=2)

def handle_config(args):
    print_section("⚙  CONFIGURATION")
    cfg = load_config()

    if args.show:
        for key, val in cfg.items():
            val_display = ("*" * 8) if ("key" in key.lower() or "pass" in key.lower()) and val else str(val)
            print(f"  {Colors.CYAN}{key:<35}{Colors.RESET} {Colors.WHITE}{val_display}{Colors.RESET}")
        return

    if args.set:
        key, value = args.set
        if key not in cfg:
            print(c(f"  [!] Unknown config key: {key}", Colors.RED))
            return
        # Type coercion
        original = cfg[key]
        if isinstance(original, bool):
            value = value.lower() in ("true", "1", "yes")
        elif isinstance(original, int):
            value = int(value)
        cfg[key] = value
        save_config(cfg)
        print(c(f"  [✓] Config updated: {key} = {value}", Colors.GREEN))
