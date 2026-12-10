#!/usr/bin/env python3
"""
PQC AST-based Scanner v3 (with Run ID)
Uses a context-aware engine to accurately detect cryptographic usage.
"""
import sys
import os
import json
import ast
import uuid
from pathlib import Path
from ast_engine import CryptoVisitor

def scan_file(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        try:
            tree = ast.parse(f.read(), filename=filepath)
            visitor = CryptoVisitor()
            visitor.current_file = filepath
            visitor.visit(tree)
            return visitor.findings
        except SyntaxError:
            return []

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/scan_ast.py <directory>")
        sys.exit(1)

    target_dir = sys.argv[1]
    all_findings = []

    for root, dirs, files in os.walk(target_dir):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__", "venv"}]
        for file in files:
            if file.endswith(".py"):
                filepath = os.path.join(root, file)
                findings = scan_file(filepath)
                if findings:
                    all_findings.extend(findings)

    run_id = sys.argv[2] if len(sys.argv) > 2 else str(uuid.uuid4())
    result_data = {"run_id": run_id, "findings": all_findings}
    
    out_path = Path("reports/ast_scan_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(result_data, f, indent=4)

    print(f"[+] Found {len(all_findings)} findings. Saved to {out_path}")
    for f in all_findings:
        print(f"  - {f['file']}:{f['line']} -> {f['algorithm']} ({f['usage_type']}) -> {f['recommendation']}")

if __name__ == "__main__":
    main()