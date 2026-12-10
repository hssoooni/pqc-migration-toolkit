#!/usr/bin/env python3
"""
PQC Risk Assessment Engine v6 (No Duplicates, HNDL Context, Signature vs Key Exchange)
"""
import json
from pathlib import Path

def calculate_code_risk(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    
    # HNDL Risk Context
    hndl_context = ""
    if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
        hndl_context = " (Vulnerable to Harvest Now, Decrypt Later attacks)"
        
    if "AMBIGUOUS" in usage:
        return "MEDIUM", "Ambiguous usage. Manual review required."

    if "RSA" in algo or "ECC" in algo or "ECDH" in algo or "X25519" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            return "HIGH", f"Vulnerable to quantum decryption{hndl_context}."
        elif "SIGNATURE" in usage:
            return "MEDIUM", "Vulnerable to future quantum forgery (Signatures)."
            
    if "SHA-1" in algo:
        return "HIGH", "SHA-1 is classically broken. Replace immediately."
        
    return "LOW", "No immediate action required."

def calculate_network_risk(asset):
    status = asset.get("status", "UNKNOWN").upper()
    
    if status == "PQC_SUPPORTED":
        # Important: Supporting hybrid key exchange does not mean the certificate is quantum-safe.
        return "LOW", "Server supports PQC Hybrid Key Exchange. Note: This does NOT guarantee the server's digital certificate is quantum-resistant."
    elif status == "PQC_NOT_SUPPORTED" or status == "PQC_NOT_NEGOTIATED":
        return "HIGH", "Server does not negotiate PQC Hybrid Key Exchange."
    else:
        return "UNKNOWN", f"Scan failed ({status}). Risk cannot be determined."

def assess_risks():
    print("[*] Running PQC Risk Assessment v6...")
    
    inventory_path = Path("reports/asset_inventory.json")
    if not inventory_path.exists():
        print("[!] Asset inventory not found.")
        return
        
    with open(inventory_path, "r") as f:
        inventory = json.load(f)
    
    run_id = inventory.get("run_id", "unknown")
    assessed = []
    
    # Deduplicate Code Assets by (file, line, algorithm)
    seen_code_assets = set()
    
    for asset in inventory.get("code_assets", []):
        # Create a unique key for deduplication
        asset_key = (asset.get("file"), asset.get("line"), asset.get("algorithm"))
        if asset_key in seen_code_assets:
            continue  # Skip duplicate
        seen_code_assets.add(asset_key)
        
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