"""
Logging utility - writes structured threat logs to file and DB.
"""

import logging
import os
import json
from datetime import datetime
from core.config import load_config

_logger = None
LOG_DB = []  # In-memory store for dashboard/reporting

def get_logger():
    global _logger
    if _logger:
        return _logger
    cfg = load_config()
    log_path = cfg.get("log_file", "./logs/darkwatch.log")
    os.makedirs(os.path.dirname(log_path), exist_ok=True)

    _logger = logging.getLogger("darkwatch")
    _logger.setLevel(logging.DEBUG)

    fh = logging.FileHandler(log_path)
    fh.setLevel(logging.DEBUG)
    fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s")
    fh.setFormatter(fmt)
    _logger.addHandler(fh)
    return _logger

def log_event(event_type: str, severity: str, target: str, details: dict):
    """Log a structured threat event."""
    entry = {
        "timestamp": datetime.now().isoformat(),
        "event_type": event_type,   # FILE_SCAN, ONION_SCAN, MONITOR_EVENT
        "severity": severity,       # CRITICAL, HIGH, MEDIUM, LOW, CLEAN
        "target": target,
        "details": details
    }
    LOG_DB.append(entry)
    logger = get_logger()
    logger.info(json.dumps(entry))
    return entry

def get_recent_logs(n=50):
    log_path = load_config().get("log_file", "./logs/darkwatch.log")
    if not os.path.exists(log_path):
        return []
    events = []
    with open(log_path, "r") as f:
        for line in f.readlines()[-n:]:
            try:
                # Extract JSON from log line
                json_start = line.index("{")
                events.append(json.loads(line[json_start:]))
            except (ValueError, json.JSONDecodeError):
                continue
    return events
