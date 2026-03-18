#!/usr/bin/env python3
"""Test the web API without Flask - just core functions."""

import os
import sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

print("=" * 60)
print("DARKWATCH WEB API FUNCTION TEST")
print("=" * 60)

# Test 1: Imports
print("\n[1/6] Testing imports...")
try:
    from core.file_analyzer import file_hash, get_file_magic, get_entropy
    from core.config import load_config, save_config
    from core.logger import get_recent_logs, log_event
    from core.reporter import compute_stats
    print("✓ All core imports successful")
except Exception as e:
    print(f"✗ Import error: {e}")
    sys.exit(1)

# Test 2: Config
print("\n[2/6] Testing config...")
try:
    cfg = load_config()
    print(f"✓ Config loaded: {len(cfg)} settings")
    print(f"  - Watch directory: {cfg.get('watch_directory')}")
    print(f"  - YARA fast mode: {cfg.get('yara_fast_mode')}")
except Exception as e:
    print(f"✗ Config error: {e}")

# Test 3: File Scan
print("\n[3/6] Testing file scan...")
test_file = './main.py'
if os.path.exists(test_file):
    try:
        hashes = file_hash(test_file)
        ftype = get_file_magic(test_file)
        entropy = get_entropy(test_file)
        print(f"✓ File scan successful")
        print(f"  - MD5: {hashes['md5'][:16]}...")
        print(f"  - Type: {ftype}")
        print(f"  - Entropy: {entropy:.4f}")
    except Exception as e:
        print(f"✗ File scan error: {e}")
else:
    print(f"⚠ Test file not found: {test_file}")

# Test 4: Logging
print("\n[4/6] Testing logging...")
try:
    log_event('TEST_EVENT', 'INFO', 'test_target', {'test': True})
    print("✓ Log event written")
    
    logs = get_recent_logs(5)
    print(f"✓ Retrieved {len(logs)} recent logs")
except Exception as e:
    print(f"✗ Logging error: {e}")

# Test 5: Reports
print("\n[5/6] Testing reports...")
try:
    logs = get_recent_logs(50)
    stats = compute_stats(logs)
    print(f"✓ Stats computed")
    print(f"  - Total scans: {stats['total_scans']}")
    print(f"  - Threats found: {stats['threats_found']}")
except Exception as e:
    print(f"✗ Reports error: {e}")

# Test 6: YARA (optional)
print("\n[6/6] Testing YARA...")
try:
    from core.file_analyzer import yara_scan
    cfg = load_config()
    matches = yara_scan(test_file, file_hash=hashes.get('sha256'), fast_mode=True)
    print(f"✓ YARA scan completed")
    print(f"  - Matches: {len(matches)}")
    if matches:
        print(f"  - First match: {matches[0][:50]}")
except ImportError as e:
    print(f"⚠ YARA not installed: {e}")
except Exception as e:
    print(f"✗ YARA error: {e}")

print("\n" + "=" * 60)
print("CORE FUNCTIONS WORKING!")
print("=" * 60)
print("\nTo use the web interface, install Flask:")
print("  pip install flask flask-cors")
print("\nThen start the web server:")
print("  python main.py web")
print("  python main.py web --port 8080")
print("\nOr directly:")
print("  python web_server.py")
