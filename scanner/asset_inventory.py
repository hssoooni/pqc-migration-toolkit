#!/usr/bin/env python3
"""
Cryptographic Asset Inventory v3
"""
import json
import os
import sys
from pathlib import Path

def load_json(filepath):
    if not os.path.exists(filepath):
        return None
    with open(filepath, "r") as f:
        return json.load(f)

def build_inventory():
    print("[*] Building Cryptographic Asset Inventory...")
    
    ast_data = load_json("reports/ast_scan_result.json")
    tls_data = load_json("reports/tls_scan_result.json")
    
    if not ast_data or not tls_data:
        print("[!] Missing scan results.")
        return False
        
    ast_run_id = ast_data.get("run_id") if isinstance(ast_data, dict) else None
    tls_run_id = tls_data.get("run_id") if isinstance(tls_data, dict) else None
    
    if ast_run_id != tls_run_id:
        print("[!] Run ID mismatch. Scans were performed at different times.")
        return False
        
    inventory = {
        "run_id": ast_run_id,
        "code_assets": [],
        "network_assets": []
    }
    
    for finding in ast_data.get("findings", []):
        inventory["code_assets"].append({
            "type": "Code",
            "file": finding.get("file"),
            "line": finding.get("line"),
            "algorithm": finding.get("algorithm"),
            "usage": finding.get("usage_type"),
            "recommendation": finding.get("recommendation")
        })
        
    if isinstance(tls_data, dict) and "hostname" in tls_data:
        inventory["network_assets"].append({
            "type": "Network",
            "hostname": tls_data.get("hostname"),
            "pqc_supported": tls_data.get("pqc_supported"),
            "pqc_group": tls_data.get("pqc_group"),
            "group_type": tls_data.get("group_type"),
            "tls_version": tls_data.get("tls_version"),
            "status": tls_data.get("status")
        })

    out_path = Path("reports/asset_inventory.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(inventory, f, indent=4)
        
    print(f"[+] Inventory saved with Run ID: {ast_run_id}")
    return True

if __name__ == "__main__":
    success = build_inventory()
    if not success:
        sys.exit(1)