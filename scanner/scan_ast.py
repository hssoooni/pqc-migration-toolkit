#!/usr/bin/env python3
"""
Multi-Language Scanner (Python AST + Regex for Java, JS, Go, C++)
"""
import sys
import os
import json
import ast
import uuid
import re
from pathlib import Path
from ast_engine import CryptoVisitor

# Regex patterns for non-Python languages
REGEX_PATTERNS = {
    "RSA": r"\b(rsa|RSA|Rsa)\b",
    "ECC": r"\b(ec|EC|Ec|elliptic|Elliptic|P-256|secp256r1)\b",
    "ECDSA": r"\b(ecdsa|ECDSA|Ecdsa)\b",
    "ECDH": r"\b(ecdh|ECDH|Ecdh)\b",
    "X25519": r"\b(x25519|X25519|curve25519)\b",
    "SHA-1": r"\b(sha1|SHA-1|SHA1)\b",
}

def scan_python(filepath):
    """Scan Python files using AST."""
    with open(filepath, "r", encoding="utf-8") as f:
        try:
            tree = ast.parse(f.read(), filename=filepath)
            visitor = CryptoVisitor()
            visitor.current_file = filepath
            visitor.visit(tree)
            return visitor.findings, None
        except SyntaxError as e:
            return [], f"SyntaxError in {filepath}: {e}"

def scan_other(filepath):
    """Scan non-Python files using Regex."""
    findings = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            for line_no, line in enumerate(content.splitlines(), 1):
                for algo, pattern in REGEX_PATTERNS.items():
                    if re.search(pattern, line):
                        rec = ""
                        usage = ""
                        if algo == "RSA":
                            rec = "Replace with ML-KEM or ML-DSA"
                            usage = "Unknown/Ambiguous"
                        elif algo == "ECC" or algo == "ECDSA":
                            rec = "Replace with ML-DSA-65"
                            usage = "Digital Signature"
                        elif algo == "ECDH" or algo == "X25519":
                            rec = "Replace with X25519MLKEM768"
                            usage = "Key Exchange"
                        elif algo == "SHA-1":
                            rec = "Replace with SHA-256 or Argon2id"
                            usage = "Hashing"

                        findings.append({
                            "file": filepath,
                            "line": line_no,
                            "algorithm": algo,
                            "usage_type": usage,
                            "recommendation": rec,
                            "confidence": "Medium"
                        })
    except Exception as e:
        return [], f"Error reading {filepath}: {e}"
    return findings, None

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/scan_ast.py <directory>")
        sys.exit(1)

    target_dir = sys.argv[1]
    all_findings = []
    errors = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "venv", "node_modules"}]
        for file in files:
            filepath = os.path.join(root, file)
            ext = Path(filepath).suffix.lower()
            
            if ext == ".py":
                findings, error = scan_python(filepath)
                if findings: all_findings.extend(findings)
                if error: errors.append(error)
            elif ext in [".java", ".js", ".ts", ".go", ".cpp", ".c", ".h"]:
                findings, error = scan_other(filepath)
                if findings: all_findings.extend(findings)
                if error: errors.append(error)

    run_id = sys.argv[2] if len(sys.argv) > 2 else str(uuid.uuid4())
    result_data = {"run_id": run_id, "findings": all_findings, "errors": errors}
    
    out_path = Path("reports/ast_scan_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(result_data, f, indent=4)

    print(f"[+] Found {len(all_findings)} findings. Saved to {out_path}")
    for f in all_findings:
        print(f"  - {f['file']}:{f['line']} -> {f['algorithm']} ({f['usage_type']}) [Confidence: {f['confidence']}]")
    if errors:
        print(f"[!] {len(errors)} files could not be parsed. See JSON for details.")

if __name__ == "__main__":
    main()