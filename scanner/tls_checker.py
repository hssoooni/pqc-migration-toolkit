#!/usr/bin/env python3
"""
TLS Hybrid Key Exchange Checker using OpenSSL
Checks if a target domain supports Post-Quantum Hybrid Key Exchange.
"""
import subprocess
import sys
import json
import re
from pathlib import Path

# Common names for hybrid PQC groups across different providers
PQC_GROUPS = [
    "X25519MLKEM768",
    "X25519Kyber768Draft00",
    "SecP256r1MLKEM768"
]

def check_pqc_tls(hostname, port=443):
    print(f"[*] Testing PQC support for {hostname}:{port} using OpenSSL...")
    
    supported_group = None
    output = ""
    
    # Try each known PQC group name
    for group in PQC_GROUPS:
        cmd = [
            "openssl", "s_client", "-connect", f"{hostname}:{port}",
            "-groups", group,
            "-brief", "-tls1_3"
        ]
        
        try:
            result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=10)
            current_output = result.stdout + result.stderr
            
            if "CONNECTION ESTABLISHED" in current_output:
                supported_group = group
                output = current_output
                break
        except subprocess.TimeoutExpired:
            continue
            
    if supported_group:
        print(f"[+] {hostname} supports PQC group: {supported_group}!")
        status = "SUPPORTED"
    else:
        print(f"[-] {hostname} does NOT support known PQC groups.")
        status = "NOT SUPPORTED"
        # If not supported, run a generic check to get TLS version
        try:
            result = subprocess.run(["openssl", "s_client", "-connect", f"{hostname}:{port}", "-brief", "-tls1_3"], input="Q\n", text=True, capture_output=True)
            output = result.stdout + result.stderr
        except:
            pass

    # Extract protocol version and cipher
    version_match = re.search(r"Protocol version: (\S+)", output)
    cipher_match = re.search(r"Ciphersuite: (\S+)", output)
    
    version = version_match.group(1) if version_match else "Unknown"
    cipher = cipher_match.group(1) if cipher_match else "Unknown"
    
    return {
        "hostname": hostname,
        "pqc_supported": status == "SUPPORTED",
        "pqc_group": supported_group if supported_group else "None",
        "tls_version": version,
        "cipher": cipher
    }

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/tls_checker.py <domain>")
        sys.exit(1)
        
    target = sys.argv[1]
    result = check_pqc_tls(target)
    
    if result:
        out_path = Path("reports/tls_scan_result.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(result, f, indent=4)
        print(f"[+] Result saved to {out_path}")

if __name__ == "__main__":
    main()