#!/usr/bin/env python3
"""Test if YARA rules are being found correctly"""

import os
import sys

# Add project to path
sys.path.insert(0, '/home/daffyduck/Downloads/darkweb_threat_tool')

def find_yara_rules():
    """Find YARA rules in common locations"""
    possible_paths = [
        "/home/daffyduck/Downloads/darkweb_threat_tool/yara_rules_dir/rules",
        "./yara_rules_dir/rules",
        "./rules",
        "./yara_rules",
    ]

    print("🔍 Searching for YARA rules...")
    print("="*60)

    for path in possible_paths:
        exists = os.path.exists(path)
        yar_files = []
        if exists:
            try:
                yar_files = [f for f in os.listdir(path) if f.endswith(('.yar', '.yara'))]
            except:
                pass

        status = "✅ FOUND" if exists and yar_files else "❌ Not found"
        print(f"{status} {path}")
        if yar_files:
            print(f"   └─ {len(yar_files)} rule files")

    print("="*60)

    # Check current config
    try:
        from core.config import load_config
        cfg = load_config()
        configured_path = cfg.get("yara_rules_dir", "Not set")
        print(f"\n📋 Configured path: {configured_path}")
        if configured_path and os.path.exists(configured_path):
            print("   ✅ Path exists")
        else:
            print("   ❌ Path does not exist")
    except Exception as e:
        print(f"\n⚠️ Could not load config: {e}")

if __name__ == "__main__":
    find_yara_rules()
