#!/usr/bin/env python3
"""
PQC Risk Assessment Engine v5 (Independent UNKNOWN)
"""
import json
from pathlib import Path

def calculate_code_risk(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    
    if "AMBIGUOUS" in usage:
        return "MEDIUM", "Ambiguous usage. Manual review required."

    if "RSA" in algo or "ECC" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            return "HIGH", "Vulnerable to Harvest Now, Decrypt Later (HNDL)."
        elif "SIGNATURE" in usage:
            return "MEDIUM", "Vulnerable to future quantum forgery."
            
    if "SHA-1" in algo:
        return "HIGH", "SHA-1 is classically broken. Replace immediately."
        
    return "LOW", "No immediate action required."

def calculate_network_risk(asset):
    status = asset.get("status", "UNKNOWN").upper()
    
    if status == "PQC_SUPPORTED":
        return "LOW", "Server supports PQC Hybrid Key Exchange."
    elif status == "PQC_NOT_SUPPORTED":
        return "HIGH", "Server does not support PQC."
    else:
        # All other statuses (DNS_ERROR, NETWORK_ERROR, UNKNOWN, etc.) are UNKNOWN
        return "UNKNOWN", f"Scan failed or status is {status}. Risk cannot be determined."

def assess_risks():
    print("[*] Running PQC Risk Assessment v5...")
    
    inventory_path = Path("reports/asset_inventory.json")
    if not inventory_path.exists():
        print("[!] Asset inventory not found.")
        return
        
    with open(inventory_path, "r") as f:
        inventory = json.load(f)
    
    run_id = inventory.get("run_id", "unknown")
    assessed = []
    
    for asset in inventory.get("code_assets", []):
        risk_level, reason = calculate_code_risk(asset)
        asset["risk_level"] = risk_level
        asset["risk_reason"] = reason
        asset["run_id"] = run_id
        assessed.append(asset)
        
    for asset in inventory.get("network_assets", []):
        risk_level, reason = calculate_network_risk(asset)
        asset["risk_level"] = risk_level
        asset["risk_reason"] = reason
        asset["run_id"] = run_id
        assessed.append(asset)
        
    out_path = Path("reports/risk_assessment.json")
    with open(out_path, "w") as f:
        json.dump({"run_id": run_id, "assets": assessed}, f, indent=4)
        
    print(f"[+] Risk assessment saved. Total Assets: {len(assessed)}, Run ID: {run_id}")

if __name__ == "__main__":
    assess_risks()