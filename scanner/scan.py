#!/usr/bin/env python3
"""
PQC Migration Scanner v0.1
Detects classical cryptography usage (RSA/ECC) and suggests post-quantum alternatives.
"""
import os
import re
import sys
from pathlib import Path

# Search patterns -> Recommended replacement
RULES = [
    {
        "id": "RSA",
        "pattern": r"\b(RSA|rsa|Rsa)\b",
        "risk": "HIGH",
        "recommendation": "Replace with ML-KEM-768 (Key Exchange) or ML-DSA-65 (Signatures)",
    },
    {
        "id": "ECDSA",
        "pattern": r"\b(ECDSA|ecdsa|Ecdsa)\b",
        "risk": "HIGH",
        "recommendation": "Replace with ML-DSA-65",
    },
    {
        "id": "ECDH",
        "pattern": r"\b(ECDH|ecdh|Ecdh)\b",
        "risk": "HIGH",
        "recommendation": "Replace with X25519MLKEM768 (Hybrid)",
    },
    {
        "id": "P-256",
        "pattern": r"\b(P-256|prime256v1|secp256r1)\b",
        "risk": "MEDIUM",
        "recommendation": "Classical curve - Migrate to ML-KEM/ML-DSA",
    },
    {
        "id": "SHA-1",
        "pattern": r"\b(SHA-1|sha1|SHA1)\b",
        "risk": "HIGH",
        "recommendation": "Replace with SHA-256 or SHA-3 immediately",
    },
]

# File extensions to scan
SCAN_EXTENSIONS = {".py", ".js", ".ts", ".java", ".go", ".c", ".cpp", ".h",
                   ".rs", ".rb", ".php", ".yml", ".yaml", ".json", ".toml",
                   ".conf", ".cnf", ".pem", ".crt", ".txt", ".md"}

# Directories to skip
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             "dist", "build", "target", ".idea", ".vscode"}


def scan_file(path: Path):
    """Scans a single file and returns a list of findings."""
    findings = []
    try:
        content = path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    for rule in RULES:
        for match in re.finditer(rule["pattern"], content):
            line_no = content[:match.start()].count("\n") + 1
            findings.append({
                "file": str(path),
                "line": line_no,
                "match": match.group(0),
                "rule": rule["id"],
                "risk": rule["risk"],
                "recommendation": rule["recommendation"],
            })
    return findings


def scan_directory(root: str):
    """Scans an entire directory."""
    root_path = Path(root).resolve()
    all_findings = []
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() in SCAN_EXTENSIONS:
                all_findings.extend(scan_file(fpath))
    return all_findings


def write_markdown_report(findings, out_path: str, target: str):
    """Writes the findings to a Markdown report."""
    lines = []
    lines.append("# PQC Migration Scan Report\n")
    lines.append(f"**Target:** `{target}`\n")
    lines.append(f"**Total Findings:** {len(findings)}\n\n")

    if not findings:
        lines.append("No classical cryptography usage found. 🎉\n")
    else:
        lines.append("## Findings\n")
        lines.append("| # | File | Line | Match | Rule | Risk | Recommendation |")
        lines.append("|---|------|------|-------|------|------|----------------|")
        for i, f in enumerate(findings, 1):
            lines.append(
                f"| {i} | `{f['file']}` | {f['line']} | `{f['match']}` | "
                f"{f['rule']} | {f['risk']} | {f['recommendation']} |"
            )

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[+] Report saved to: {out_path}")


def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/scan.py <directory_or_file>")
        sys.exit(1)

    target = sys.argv[1]
    if not os.path.exists(target):
        print(f"[!] Path does not exist: {target}")
        sys.exit(1)

    print(f"[*] Scanning: {target}")
    findings = scan_directory(target)
    print(f"[+] Found {len(findings)} findings")

    out = "reports/scan_report.md"
    write_markdown_report(findings, out, target)


if __name__ == "__main__":
    main()