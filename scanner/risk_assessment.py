#!/usr/bin/env python3
"""
PQC Risk Assessment Engine v2
Calculates risk for both code and network assets, considering context.
"""
import json
from pathlib import Path

def calculate_code_risk(asset):
    """Calculate risk for code assets based on algorithm and usage."""
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    
    # AMBIGUOUS usage requires manual review, default to MEDIUM
    if "AMBIGUOUS" in usage:
        return "MEDIUM", "Ambiguous usage. Manual review required."

    # RSA/ECC for encryption is HIGH risk (Harvest Now, Decrypt Later)
    if "RSA" in algo or "ECC" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            return "HIGH", "Vulnerable to Harvest Now, Decrypt Later (HNDL)."
        elif "SIGNATURE" in usage:
            return "MEDIUM", "Vulnerable to future quantum forgery."
            
    # SHA-1 is generally HIGH risk, CRITICAL only if used for passwords (not detected yet)
    if "SHA-1" in algo:
        return "HIGH", "SHA-1 is classically broken. Replace immediately."
        
    return "LOW", "No immediate action required."

def calculate_network_risk(asset):
    """Calculate risk for network assets (TLS)."""
    if asset.get("pqc_supported") is True:
        return "LOW", "Server supports PQC Hybrid Key Exchange."
    else:
        return "HIGH", "Server does not support PQC. Vulnerable to future decryption."

def assess_risks():
    print("[*] Running PQC Risk Assessment v2...")
    
    inventory_path = Path("reports/asset_inventory.json")
    if not inventory_path.exists():
        print("[!] Asset inventory not found. Run asset_inventory.py first.")
        return
        
    with open(inventory_path, "r") as f:
        inventory = json.load(f)
        
    assessed = []
    
    # Assess Code Assets
    for asset in inventory.get("code_assets", []):
        risk_level, reason = calculate_code_risk(asset)
        asset["risk_level"] = risk_level
        asset["risk_reason"] = reason
        assessed.append(asset)
        
    # Assess Network Assets
    for asset in inventory.get("network_assets", []):
        risk_level, reason = calculate_network_risk(asset)
        asset["risk_level"] = risk_level
        asset["risk_reason"] = reason
        assessed.append(asset)
        
    out_path = Path("reports/risk_assessment.json")
    with open(out_path, "w") as f:
        json.dump(assessed, f, indent=4)
        
    print(f"[+] Risk assessment saved to {out_path}")
    print(f"    - Total Assets assessed: {len(assessed)}")

if __name__ == "__main__":
    assess_risks()