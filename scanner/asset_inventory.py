#!/usr/bin/env python3
"""
Cryptographic Asset Inventory
Aggregates findings from AST Scanner and TLS Checker into a unified inventory.
"""
import json
import os
from pathlib import Path

def load_json(filepath):
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            return json.load(f)
    return []

def build_inventory():
    print("[*] Building Cryptographic Asset Inventory...")
    
    ast_findings = load_json("reports/ast_scan_result.json")
    tls_findings = load_json("reports/tls_scan_result.json")
    
    inventory = {
        "code_assets": [],
        "network_assets": []
    }
    
    # Process AST findings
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
        
    # Process TLS findings
    if tls_findings and "hostname" in tls_findings:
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