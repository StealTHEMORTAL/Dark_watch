"""
File Analysis Engine — Part 2 of the Blueprint.
Supports: hash checks, YARA rules, PE analysis, OLE/Office, VirusTotal API.
"""

import os
import sys
import hashlib
import json
import time
import struct
from datetime import datetime
from core.banner import Colors, c, print_section, print_threat, print_result_box
from core.logger import log_event
from core.config import load_config


# ─── Helpers ─────────────────────────────────────────────────────────────────

def file_hash(path: str) -> dict:
    """Compute MD5, SHA1, SHA256 of a file."""
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            for v in h.values():
                v.update(chunk)
    return {k: v.hexdigest() for k, v in h.items()}

def get_file_magic(path: str) -> str:
    """Read first 16 bytes and identify file type from magic bytes."""
    magic_map = {
        b"MZ":           "Windows PE Executable",
        b"\x7fELF":      "ELF (Linux Executable)",
        b"%PDF":         "PDF Document",
        b"PK\x03\x04":  "ZIP / Office Document (OOXML)",
        b"\xd0\xcf\x11\xe0": "OLE2 / Microsoft Office (Legacy)",
        b"Rar!":         "RAR Archive",
        b"\x1f\x8b":    "GZIP Archive",
        b"\x89PNG":      "PNG Image",
        b"GIF8":         "GIF Image",
        b"\xff\xd8\xff": "JPEG Image",
    }
    try:
        with open(path, "rb") as f:
            header = f.read(16)
        for magic, desc in magic_map.items():
            if header.startswith(magic):
                return desc
    except Exception:
        pass
    return "Unknown / Binary"

def get_entropy(path: str) -> float:
    """Calculate Shannon entropy of file (high entropy may indicate packed/encrypted content)."""
    import math
    counts = [0] * 256
    total = 0
    with open(path, "rb") as f:
        data = f.read()
    for byte in data:
        counts[byte] += 1
        total += 1
    if total == 0:
        return 0.0
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / total
            entropy -= p * math.log2(p)
    return round(entropy, 4)


# ─── PE File Analysis ─────────────────────────────────────────────────────────

def analyze_pe(path: str) -> dict:
    """Basic PE file analysis without pefile library (manual parsing)."""
    results = {"suspicious_imports": [], "warnings": []}
    try:
        with open(path, "rb") as f:
            data = f.read()

        # Check PE header offset
        if len(data) < 64:
            results["warnings"].append("File too small to be valid PE")
            return results

        pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_offset:pe_offset+4] != b"PE\x00\x00":
            results["warnings"].append("Invalid PE signature")
            return results

        # Extract string indicators
        suspicious_strings = [
            b"CreateRemoteThread", b"VirtualAllocEx", b"WriteProcessMemory",
            b"ShellExecute", b"WinExec", b"URLDownloadToFile",
            b"cmd.exe", b"powershell", b"regsvr32",
            b"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            b"IsDebuggerPresent", b"NtQueryInformationProcess"
        ]
        found = [s.decode() for s in suspicious_strings if s in data]
        results["suspicious_imports"] = found

        if found:
            results["warnings"].append(f"Found {len(found)} suspicious API calls")
    except Exception as e:
        results["warnings"].append(f"PE parse error: {e}")
    return results


# ─── Heuristic Checks ────────────────────────────────────────────────────────

def heuristic_check(path: str, file_type: str, entropy: float) -> list:
    """Basic heuristic checks on the file."""
    warnings = []
    size = os.path.getsize(path)

    if entropy > 7.2:
        warnings.append(f"High entropy ({entropy}) — likely packed/encrypted/obfuscated")
    if "Executable" in file_type and size < 5000:
        warnings.append("Suspiciously small executable (possible dropper)")
    if "Executable" in file_type and size > 50_000_000:
        warnings.append("Very large executable — may contain embedded payloads")

    # Check for double extensions in filename
    basename = os.path.basename(path)
    parts = basename.split(".")
    if len(parts) >= 3:
        warnings.append(f"Double extension detected: {basename}")

    # Null byte injection check in filename
    if "\x00" in path:
        warnings.append("Null byte in filename — possible injection attempt")

    return warnings


# ─── VirusTotal Integration ───────────────────────────────────────────────────

def check_virustotal(sha256: str) -> dict:
    """Check hash against VirusTotal API v3."""
    cfg = load_config()
    api_key = cfg.get("virustotal_api_key", "")
    if not api_key:
        return {"error": "No VirusTotal API key configured. Run: python main.py config --set virustotal_api_key YOUR_KEY"}

    try:
        import urllib.request
        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        req = urllib.request.Request(url, headers={"x-apikey": api_key})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "total_engines": sum(stats.values())
        }
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"error": "File hash not found in VirusTotal database"}
        return {"error": f"VirusTotal API error: {e.code}"}
    except Exception as e:
        return {"error": str(e)}


# ─── YARA Scanning ───────────────────────────────────────────────────────────

# Global cache for compiled YARA rules (compile once, reuse many times)
_YARA_RULES_CACHE = None
_YARA_RULES_CACHE_TIME = 0
_YARA_CACHE_TTL = 300  # Cache for 5 minutes

# Cache for file scan results: {sha256_hash: matches_list}
_YARA_FILE_CACHE = {}
_YARA_FILE_CACHE_MAX_SIZE = 100  # Keep last 100 scanned files

# Rule priority patterns (higher = more important, scan first)
RULE_PRIORITY_PATTERNS = {
    "CRITICAL": [
        r"(ransomware|wiper|backdoor|rootkit|exploit|cve[_-]?\d{4}|0day|zero[_-]?day)",
        r"(apt[_-]?| Lazarus| APT\d{2}| cobalt.?strike|meterpreter|metasploit)",
        r"(stuxnet|sunburst|solarwinds|wannacry|petya|notpetya|emotet|trickbot)",
    ],
    "HIGH": [
        r"(malware|trojan|spyware|keylogger|stealer|rat[_-]|miner|botnet)",
        r"(credential|password|credit.?card|banking|crypto|wallet.?stealer)",
        r"(mimikatz|mimikittenz|powersploit|empire|covenant|silver|brute.?ratel)",
    ],
    "MEDIUM": [
        r"(suspicious|generic|hacktool|pentest|obfuscat|packed|vm.?detect)",
        r"(webshell|reverseshell|bindshell|downloader|dropper|loader)",
        r"(cobalt|metasploit|nishang|powerup|powerview|invoke|exfil)",
    ],
    "LOW": [
        r"(pua|pup|adware|toolbar|unused|test|deprecated|old|legacy)",
    ]
}

def _get_rule_priority(rule_filename: str) -> int:
    """
    Determine rule priority based on filename patterns.
    Returns priority score: 100=CRITICAL, 75=HIGH, 50=MEDIUM, 25=LOW, 0=UNKNOWN
    """
    import re
    fname_lower = rule_filename.lower()
    
    for priority, score in [("CRITICAL", 100), ("HIGH", 75), ("MEDIUM", 50), ("LOW", 25)]:
        for pattern in RULE_PRIORITY_PATTERNS[priority]:
            if re.search(pattern, fname_lower, re.IGNORECASE):
                return score
    return 0  # Unknown priority


def _compile_priority_rules(rules_dir: str, min_priority: int = 0):
    """
    Compile YARA rules with priority filtering.
    
    Args:
        rules_dir: Directory containing .yar/.yara files
        min_priority: Minimum priority to include (0=all, 100=only critical)
        
    Returns:
        Compiled YARA rules object or None
    """
    try:
        import yara
        
        rule_files = [
            (f, os.path.join(rules_dir, f), _get_rule_priority(f))
            for f in os.listdir(rules_dir)
            if f.endswith((".yar", ".yara"))
        ]
        
        if not rule_files:
            return None
        
        # Sort by priority (highest first) and filter by min_priority
        rule_files = sorted(
            [(f, fp, p) for f, fp, p in rule_files if p >= min_priority],
            key=lambda x: x[2],
            reverse=True
        )
        
        if not rule_files:
            return None
        
        # Compile with namespaces to prevent name collisions
        valid_rules = {}
        for i, (name, rule_path, priority) in enumerate(rule_files):
            try:
                # Quick compile test
                yara.compile(filepath=rule_path)
                valid_rules[f"p{priority}_ns{i}"] = rule_path
            except Exception:
                continue  # Skip broken rules silently
        
        if valid_rules:
            try:
                return yara.compile(filepaths=valid_rules)
            except Exception:
                pass
        
        return None
        
    except ImportError:
        return None


def yara_scan(path: str, file_hash: str = None, timeout: int = 30, fast_mode: bool = False) -> list:
    """
    Fast YARA scanning with priority-based rule selection and caching.
    
    Args:
        path: File to scan
        file_hash: SHA256 hash of file (for result caching)
        timeout: Max seconds to spend on YARA scanning
        fast_mode: If True, only scan high-priority rules (CRITICAL + HIGH)
        
    Returns:
        List of match strings (empty if no matches)
    """
    import threading
    import time as time_module
    
    global _YARA_RULES_CACHE, _YARA_RULES_CACHE_TIME, _YARA_FILE_CACHE
    
    cfg = load_config()
    rules_dir = cfg.get("yara_rules_dir")
    
    # Check if rules directory exists
    if not rules_dir or not os.path.exists(rules_dir):
        return ["YARA rules directory not found"]

    try:
        import yara
    except ImportError:
        return ["yara-python not installed"]
    
    # Check file result cache first (instant response for already-scanned files)
    cache_key = f"{file_hash}_{fast_mode}" if file_hash else None
    if cache_key and cache_key in _YARA_FILE_CACHE:
        return _YARA_FILE_CACHE[cache_key]
    
    # Determine minimum priority based on fast_mode
    min_priority = 75 if fast_mode else 0  # 75 = HIGH and above
    
    # In fast mode, use a shorter timeout
    scan_timeout = 10 if fast_mode else timeout
    
    # Compile rules (priority-filtered)
    start_time = time_module.time()
    rules = _compile_priority_rules(rules_dir, min_priority=min_priority)
    compile_time = time_module.time() - start_time
    
    if rules is None:
        # Fall back to all rules if priority filtering fails
        rules = _compile_priority_rules(rules_dir, min_priority=0)
        if rules is None:
            return ["Failed to compile YARA rules"]
    
    # Scan with timeout protection using threading
    matches = []
    scan_complete = threading.Event()
    
    def do_scan():
        nonlocal matches
        try:
            result = rules.match(path)
            matches = [str(m) for m in result] if result else []
        except Exception as e:
            matches = [f"YARA scan error: {str(e)[:50]}"]
        finally:
            scan_complete.set()
    
    # Start scan in background thread
    scan_thread = threading.Thread(target=do_scan)
    scan_thread.daemon = True
    scan_thread.start()
    
    # Wait with timeout
    scan_complete.wait(timeout=scan_timeout)
    
    if not scan_complete.is_set():
        # Scan is taking too long
        if fast_mode:
            matches = ["YARA fast scan timeout"]
        else:
            matches = ["YARA scan timeout (file too large or too many rules)"]
    
    # Cache the result
    if cache_key:
        _YARA_FILE_CACHE[cache_key] = matches
        # Limit cache size
        if len(_YARA_FILE_CACHE) > _YARA_FILE_CACHE_MAX_SIZE:
            oldest_key = next(iter(_YARA_FILE_CACHE))
            del _YARA_FILE_CACHE[oldest_key]
    
    return matches


# ─── Main File Analyzer ───────────────────────────────────────────────────────

def analyze_file(filepath: str, virustotal: bool = False):
    print_section("🔍  FILE THREAT ANALYSIS")

    if not os.path.exists(filepath):
        print(c(f"  [✗] File not found: {filepath}", Colors.RED))
        return

    cfg = load_config()
    max_size = cfg.get("max_file_size_mb", 100) * 1024 * 1024
    size = os.path.getsize(filepath)
    if size > max_size:
        print(c(f"  [!] File exceeds max size ({size // (1024*1024)}MB). Skipping.", Colors.YELLOW))
        return

    print(f"  {Colors.CYAN}Target:{Colors.RESET} {filepath}")
    print(f"  {Colors.CYAN}Size  :{Colors.RESET} {size:,} bytes\n")

    findings = []
    severity = "CLEAN"

    # Step 1: Hashes
    print(f"  {Colors.GRAY}[1/5] Computing file hashes...{Colors.RESET}")
    hashes = file_hash(filepath)
    print_result_box("File Hashes", {
        "MD5":    hashes["md5"],
        "SHA1":   hashes["sha1"],
        "SHA256": hashes["sha256"][:32] + "..."
    })

    # Step 2: File type & entropy
    print(f"  {Colors.GRAY}[2/5] Detecting file type & entropy...{Colors.RESET}")
    ftype = get_file_magic(filepath)
    entropy = get_entropy(filepath)
    print_result_box("File Metadata", {
        "Type":    ftype,
        "Entropy": f"{entropy} {'⚠ HIGH' if entropy > 7.2 else '(normal)'}",
    })

    # Step 3: Heuristics
    print(f"  {Colors.GRAY}[3/5] Running heuristic checks...{Colors.RESET}")
    hints = heuristic_check(filepath, ftype, entropy)
    if hints:
        severity = "MEDIUM"
        for h in hints:
            print_threat("MEDIUM", h)
            findings.append(h)
    else:
        print_threat("CLEAN", "No heuristic flags")

    # Step 4: PE Analysis (if executable)
    if "Executable" in ftype or "ELF" in ftype:
        print(f"\n  {Colors.GRAY}[4/5] Analyzing executable structure...{Colors.RESET}")
        pe_results = analyze_pe(filepath)
        if pe_results["suspicious_imports"]:
            severity = "HIGH"
            print_threat("HIGH", f"Suspicious API calls found: {', '.join(pe_results['suspicious_imports'][:5])}")
            findings.extend(pe_results["suspicious_imports"])
        if pe_results["warnings"]:
            for w in pe_results["warnings"]:
                print_threat("MEDIUM", w)
        if not pe_results["suspicious_imports"] and not pe_results["warnings"]:
            print_threat("CLEAN", "No suspicious PE imports detected")
    else:
        print(f"\n  {Colors.GRAY}[4/5] Skipping PE analysis (non-executable){Colors.RESET}")

    # Step 5: YARA
    fast_mode = cfg.get("yara_fast_mode", True)
    mode_str = f"{Colors.GREEN}[FAST MODE]{Colors.RESET}" if fast_mode else f"{Colors.YELLOW}[FULL MODE]{Colors.RESET}"
    print(f"\n  {Colors.GRAY}[5/5] Running YARA rules...{Colors.RESET} {mode_str}")
    yara_hits = yara_scan(filepath, file_hash=hashes["sha256"], fast_mode=fast_mode)
    
    # Filter out status messages from actual YARA matches
    actual_matches = []
    status_messages = []
    
    for hit in yara_hits:
        hit_lower = hit.lower()
        # Status messages contain these keywords
        if any(kw in hit_lower for kw in ["not installed", "not found", "cannot read", "error", "skipped", "no yara"]):
            status_messages.append(hit)
        else:
            actual_matches.append(hit)
    
    # Report actual YARA matches as threats
    if actual_matches:
        severity = "CRITICAL"
        for match in actual_matches:
            print_threat("CRITICAL", f"YARA match: {match}")
            findings.append(f"YARA: {match}")
    
    # Report status (info only, not a threat)
    if status_messages:
        for msg in status_messages:
            print_threat("INFO", f"YARA: {msg}")
    elif not actual_matches:
        print_threat("CLEAN", "No YARA matches found")

    # Step 6: VirusTotal (optional)
    if virustotal:
        print(f"\n  {Colors.GRAY}[+VT] Checking VirusTotal...{Colors.RESET}")
        vt = check_virustotal(hashes["sha256"])
        if "error" in vt:
            print_threat("INFO", vt["error"])
        else:
            mal = vt.get("malicious", 0)
            total = vt.get("total_engines", 0)
            if mal > 0:
                severity = "CRITICAL" if mal > 5 else "HIGH"
                print_threat("CRITICAL" if mal > 5 else "HIGH",
                    f"VirusTotal: {mal}/{total} engines flagged as malicious")
                findings.append(f"VirusTotal: {mal}/{total} detections")
            else:
                print_threat("CLEAN", f"VirusTotal: 0/{total} detections")

    # ─── Final Verdict ───
    print(f"\n  {Colors.CYAN}{'─'*54}")
    verdict_colors = {
        "CLEAN": Colors.GREEN, "LOW": Colors.BLUE,
        "MEDIUM": Colors.YELLOW, "HIGH": Colors.RED, "CRITICAL": Colors.RED
    }
    vc = verdict_colors.get(severity, Colors.WHITE)
    print(f"  {vc}{Colors.BOLD}  VERDICT: {severity}{Colors.RESET}")
    print(f"  {Colors.CYAN}{'─'*54}{Colors.RESET}\n")

    # Log the event
    log_event("FILE_SCAN", severity, filepath, {
        "hashes": hashes,
        "file_type": ftype,
        "entropy": entropy,
        "findings": findings
    })

    if findings:
        print(c(f"  ⚠  {len(findings)} threat indicator(s) found. Check logs for full details.", Colors.YELLOW))
    else:
        print(c("  ✓  File appears clean based on available checks.", Colors.GREEN))
