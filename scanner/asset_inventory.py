#!/usr/bin/env python3
"""
Cryptographic Asset Inventory (with Freshness Check)
Aggregates findings from AST and TLS, and warns if data is stale.
"""
import json
import os
from pathlib import Path
from datetime import datetime, timedelta

def load_json(filepath, max_age_minutes=5):
    if not os.path.exists(filepath):
        return []
    try:
        mtime = os.path.getmtime(filepath)
        file_time = datetime.fromtimestamp(mtime)
        if datetime.now() - file_time > timedelta(minutes=max_age_minutes):
            print(f"[!] Warning: {filepath} is older than {max_age_minutes} minutes. It may be stale.")
    except Exception:
        pass
    with open(filepath, "r") as f:
        return json.load(f)

def build_inventory():
    print("[*] Building Cryptographic Asset Inventory...")
    ast_findings = load_json("reports/ast_scan_result.json")
    tls_findings = load_json("reports/tls_scan_result.json")
    
    inventory = {
        "code_assets": [],
        "network_assets": []
    }
    
    for finding in ast_findings:
        asset = {
            "type": "Code",
            "file": finding.get("file"),
            "line": finding.get("line"),
            "algorithm": finding.get("algorithm"),
            "usage": finding.get("usage_type"),
            "recommendation": finding.get("recommendation")
        }
        inventory["code_assets"].append(asset)
        
    if tls_findings and isinstance(tls_findings, dict) and "hostname" in tls_findings:
        asset = {
            "type": "Network",
            "hostname": tls_findings.get("hostname"),
            "pqc_supported": tls_findings.get("pqc_supported"),
            "pqc_group": tls_findings.get("pqc_group"),
            "tls_version": tls_findings.get("tls_version")
        }
        inventory["network_assets"].append(asset)

    out_path = Path("reports/asset_inventory.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(inventory, f, indent=4)
        
    print(f"[+] Inventory saved to {out_path}")
    print(f"    - Code Assets: {len(inventory['code_assets'])}")
    print(f"    - Network Assets: {len(inventory['network_assets'])}")

if __name__ == "__main__":
    build_inventory()