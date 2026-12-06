#!/usr/bin/env python3
"""
PQC AST-based Scanner
Uses Python's AST (Abstract Syntax Tree) to accurately detect cryptographic usage 
without false positives from comments or strings.
"""
import ast
import sys
import os
import json
from pathlib import Path

class CryptoVisitor(ast.NodeVisitor):
    def __init__(self):
        self.findings = []
        self.current_file = ""
        
    def visit_Call(self, node):
        # Look for function calls like rsa.generate_private_key()
        func_name = ""
        if isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                func_name = f"{node.func.value.id}.{node.func.attr}"
            else:
                func_name = node.func.attr
        elif isinstance(node.func, ast.Name):
            func_name = node.func.id

        # Detect RSA usage
        if "rsa" in func_name.lower():
            # Differentiate between encryption and signing
            if "sign" in func_name.lower() or "verify" in func_name.lower():
                self._add_finding(node, "RSA", "Signature", "Replace with ML-DSA-65")
            else:
                self._add_finding(node, "RSA", "Encryption/KeyGen", "Replace with ML-KEM-768")
                
        # Detect ECC usage
        if "ec" in func_name.lower() or "elliptic" in func_name.lower():
            self._add_finding(node, "ECC", "Encryption", "Replace with ML-KEM-768")
            
        # Detect SHA-1 usage
        if "sha1" in func_name.lower() or "sha-1" in func_name.lower():
            self._add_finding(node, "SHA-1", "Hashing", "Replace with SHA-256 or SHA-3")

        self.generic_visit(node)

    def _add_finding(self, node, algo, usage_type, recommendation):
        self.findings.append({
            "file": self.current_file,
            "line": node.lineno,
            "algorithm": algo,
            "usage_type": usage_type,
            "recommendation": recommendation
        })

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

    # Save to JSON for the Web UI
    out_path = Path("reports/ast_scan_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(all_findings, f, indent=4)

    print(f"[+] Found {len(all_findings)} findings. Saved to {out_path}")
    for f in all_findings:
        print(f"  - {f['file']}:{f['line']} -> {f['algorithm']} ({f['usage_type']})")

if __name__ == "__main__":
    main()