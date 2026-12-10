#!/usr/bin/env python3
"""
PQC Risk Assessment Engine v9 (Confidence-Aware + NEEDS_REVIEW)
"""
import json
from pathlib import Path

def calculate_code_risk(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    confidence = asset.get("confidence", "Unknown")
    
    # NEEDS_REVIEW: For ambiguous usage or low confidence
    if "AMBIGUOUS" in usage or confidence == "Low":
        return "NEEDS_REVIEW", "Ambiguous usage or low confidence. Manual review required."

    hndl_context = ""
    if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
        hndl_context = " (Vulnerable to Harvest Now, Decrypt Later)"

    if "RSA" in algo or "ECC" in algo or "ECDH" in algo or "X25519" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            return "HIGH", f"Vulnerable to quantum decryption{hndl_context}."
        elif "SIGNATURE" in usage:
            return "MEDIUM", "Vulnerable to future quantum forgery."
            
    if "SHA-1" in algo:
        return "HIGH", "SHA-1 is classically broken."
        
    return "LOW", "No immediate action required."

def calculate_network_risk(asset):
    status = asset.get("status", "UNKNOWN").upper()
    
    if status == "PQC_SUPPORTED":
        return "LOW", "Supports PQC. Note: Certificate quantum-resistance not guaranteed."
    elif status in ["PQC_NOT_SUPPORTED", "PQC_NOT_NEGOTIATED"]:
        return "HIGH", "Does not negotiate PQC."
    else:
        return "UNKNOWN", f"Scan failed ({status})."

def assess_risks():
    inventory_path = Path("reports/asset_inventory.json")
    if not inventory_path.exists():
        return
    with open(inventory_path, "r") as f:
        inventory = json.load(f)
    
    run_id = inventory.get("run_id", "unknown")
    assessed = []
    seen_code_assets = set()
    
    for asset in inventory.get("code_assets", []):
        key = (asset.get("file"), asset.get("line"), asset.get("algorithm"))
        if key in seen_code_assets: continue
        seen_code_assets.add(key)
        
        level, reason = calculate_code_risk(asset)
        asset.update({"risk_level": level, "risk_reason": reason, "run_id": run_id})
        assessed.append(asset)
        
    for asset in inventory.get("network_assets", []):
        level, reason = calculate_network_risk(asset)
        asset.update({"risk_level": level, "risk_reason": reason, "run_id": run_id})
        assessed.append(asset)
        
    out_path = Path("reports/risk_assessment.json")
    with open(out_path, "w") as f:
        json.dump({"run_id": run_id, "assets": assessed}, f, indent=4)
    print(f"[+] Risk Assessment v9 saved. Assets: {len(assessed)}")

if __name__ == "__main__":
    assess_risks()