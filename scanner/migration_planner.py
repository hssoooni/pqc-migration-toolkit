#!/usr/bin/env python3
"""
PQC Migration Planner
Generates a concrete migration plan based on risk assessment and asset usage.
"""
import json
from pathlib import Path

def generate_plan(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    risk = asset.get("risk_level", "UNKNOWN")
    
    # Default recommendations
    replacement = "Manual Review Required"
    priority = "P3 (Low)"
    action = "Review at next scheduled maintenance."
    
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
        
    if risk == "UNKNOWN":
        priority = "P4 (Unknown)"
        action = "Re-run scan to determine actual risk."

    return {
        "asset": asset.get("file") or asset.get("hostname"),
        "algorithm": algo,
        "usage": usage,
        "risk_level": risk,
        "recommended_replacement": replacement,
        "priority": priority,
        "migration_action": action
    }

def build_migration_plan():
    print("[*] Building PQC Migration Plan...")
    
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