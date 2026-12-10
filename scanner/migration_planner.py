#!/usr/bin/env python3
"""
PQC Migration Planner v4 (Supports NEEDS_REVIEW)
"""
import json
from pathlib import Path

def generate_plan(asset):
    algo = asset.get("algorithm", "").upper()
    usage = asset.get("usage", "").upper()
    risk = asset.get("risk_level", "UNKNOWN")
    status = asset.get("status", "").upper()
    
    if risk == "NEEDS_REVIEW":
        return {
            "asset": asset.get("file") or asset.get("hostname"),
            "algorithm": algo,
            "usage": usage,
            "risk_level": risk,
            "recommended_replacement": "Manual Review Required",
            "priority": "P3 (Manual Review)",
            "migration_action": "Investigate manually to confirm actual cryptographic usage."
        }

    # Network
    if asset.get("type") == "Network":
        if status == "PQC_SUPPORTED":
            return {"asset": asset.get("hostname"), "priority": "P4 (Maintain)", "recommended_replacement": "Already supports X25519MLKEM768", "migration_action": "No action."}
        elif status in ["PQC_NOT_SUPPORTED", "PQC_NOT_NEGOTIATED"]:
            return {"asset": asset.get("hostname"), "priority": "P1 (Critical)", "recommended_replacement": "Enable X25519MLKEM768", "migration_action": "Update server config."}
        else:
            return {"asset": asset.get("hostname"), "priority": "P3 (Low)", "recommended_replacement": "Re-run scan", "migration_action": f"Scan failed ({status})."}

    # Code
    replacement = "Manual Review Required"
    priority = "P3 (Low)"
    action = "Review at next maintenance."
    
    if "RSA" in algo or "ECC" in algo or "ECDH" in algo or "X25519" in algo:
        if "ENCRYPTION" in usage or "KEY EXCHANGE" in usage:
            replacement = "ML-KEM-768 (Hybrid)"
            priority = "P1 (Critical)"
            action = "Migrate immediately."
        elif "SIGNATURE" in usage:
            replacement = "ML-DSA-65"
            priority = "P2 (High)"
            action = "Plan migration within 12 months."
            
    if "SHA-1" in algo:
        replacement = "SHA-256 or Argon2id"
        priority = "P1 (Critical)"
        action = "Replace immediately."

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
    risk_path = Path("reports/risk_assessment.json")
    if not risk_path.exists(): return
    with open(risk_path, "r") as f:
        data = json.load(f)
    plan = [generate_plan(a) for a in data.get("assets", [])]
    with open("reports/migration_plan.json", "w") as f:
        json.dump({"run_id": data.get("run_id"), "plan": plan}, f, indent=4)
    print(f"[+] Migration Plan saved. Assets: {len(plan)}")

if __name__ == "__main__":
    build_migration_plan()