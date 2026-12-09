#!/usr/bin/env python3
"""
PQC Risk Assessment Engine
Calculates a risk score for each asset based on its cryptographic usage.
"""
import json
from pathlib import Path

def calculate_risk(asset):
    """Calculate risk level based on algorithm and usage."""
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    
    # RSA/ECC for encryption is HIGH risk (harvest now, decrypt later)
    if "RSA" in algo or "ECC" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            return "HIGH", "Vulnerable to Harvest Now, Decrypt Later attacks."
        elif "SIGNATURE" in usage:
            return "MEDIUM", "Vulnerable to future quantum forgery."
            
    # SHA-1 is HIGH risk (already broken classically)
    if "SHA-1" in algo:
        return "CRITICAL", "SHA-1 is cryptographically broken."
        
    return "LOW", "No immediate action required."

def assess_risks():
    print("[*] Running PQC Risk Assessment...")
    
    inventory_path = Path("reports/asset_inventory.json")
    if not inventory_path.exists():
        print("[!] Asset inventory not found. Run asset_inventory.py first.")
        return
        
    with open(inventory_path, "r") as f:
        inventory = json.load(f)
        
    assessed = []
    for asset in inventory.get("code_assets", []):
        risk_level, reason = calculate_risk(asset)
        asset["risk_level"] = risk_level
        asset["risk_reason"] = reason
        assessed.append(asset)
        
    out_path = Path("reports/risk_assessment.json")
    with open(out_path, "w") as f:
        json.dump(assessed, f, indent=4)
        
    print(f"[+] Risk assessment saved to {out_path}")
    print(f"    - Assets assessed: {len(assessed)}")

if __name__ == "__main__":
    assess_risks()