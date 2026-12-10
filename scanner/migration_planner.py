#!/usr/bin/env python3
"""
PQC Migration Planner v3 (Handles Network Assets & Confidence)
"""
import json
from pathlib import Path

def generate_plan(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    risk = asset.get("risk_level", "UNKNOWN")
    status = asset.get("status", "").upper()
    
    replacement = "Manual Review Required"
    priority = "P3 (Low)"
    action = "Review at next scheduled maintenance."
    
    # Handle Network Assets
    if asset.get("type") == "Network":
        if status == "PQC_SUPPORTED":
            replacement = "Already supports X25519MLKEM768"
            priority = "P4 (Maintain)"
            action = "No action needed for key exchange. Review certificate quantum-resistance separately."
        elif status == "PQC_NOT_SUPPORTED" or status == "PQC_NOT_NEGOTIATED":
            replacement = "Enable X25519MLKEM768 on the server"
            priority = "P1 (Critical)"
            action = "Update server configuration to support hybrid key exchange."
        else:
            replacement = "Re-run scan"
            priority = "P3 (Low)"
            action = f"Scan failed ({status}). Retry or check network."
        return {
            "asset": asset.get("hostname"),
            "algorithm": "TLS Key Exchange",
            "usage": "Key Exchange",
            "risk_level": risk,
            "recommended_replacement": replacement,
            "priority": priority,
            "migration_action": action
        }

    # Handle Code Assets
    if "RSA" in algo or "ECC" in algo or "ECDH" in algo or "X25519" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            replacement = "ML-KEM-768 (Hybrid X25519MLKEM768)"
            priority = "P1 (Critical)"
            action = "Migrate immediately to hybrid key exchange to prevent Harvest Now, Decrypt Later."
        elif "SIGNATURE" in usage:
            replacement = "ML-DSA-65"
            priority = "P2 (High)"
            action = "Plan migration to ML-DSA-65 within the next 12 months."
            
    if "SHA-1" in algo:
        replacement = "SHA-256 or Argon2id"
        priority = "P1 (Critical)"
        action = "Replace SHA-1 immediately with SHA-256 for integrity or Argon2id for passwords."
        
    if risk == "UNKNOWN" or risk == "MEDIUM" and asset.get("confidence") == "Low":
        priority = "P3 (Manual Review)"
        action = "Review manually to determine actual risk and priority."

    return {
        "asset": asset.get("file"),
        "algorithm": algo,
        "usage": usage,
        "risk_level": risk,
        "recommended_replacement": replacement,
        "priority": priority,
        "migration_action": action
    }

def build_migration_plan():
    print("[*] Building PQC Migration Plan v3...")
    
    risk_path = Path("reports/risk_assessment.json")
    if not risk_path.exists():
        print("[!] Risk assessment not found. Run risk_assessment.py first.")
        return
        
    with open(risk_path, "r") as f:
        risk_data = json.load(f)
        
    assets = risk_data.get("assets", [])
    plan = []
    
    for asset in assets:
        plan.append(generate_plan(asset))
        
    out_path = Path("reports/migration_plan.json")
    with open(out_path, "w") as f:
        json.dump({"run_id": risk_data.get("run_id"), "plan": plan}, f, indent=4)
        
    print(f"[+] Migration plan saved to {out_path}")
    print(f"    - Total Planned Assets: {len(plan)}")

if __name__ == "__main__":
    build_migration_plan()