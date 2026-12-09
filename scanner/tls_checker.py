#!/usr/bin/env python3
"""
TLS Hybrid Key Exchange Checker v2 (Robust)
Handles DNS errors, timeouts, and distinguishes between network failures and lack of PQC support.
"""
import subprocess
import sys
import json
import re
import socket
from pathlib import Path

PQC_GROUPS = ["X25519MLKEM768", "X25519Kyber768Draft00", "SecP256r1MLKEM768"]

def check_dns(hostname):
    """Check if the domain resolves to an IP."""
    try:
        socket.gethostbyname(hostname)
        return True
    except socket.gaierror:
        return False

def check_pqc_tls(hostname, port=443):
    print(f"[*] Testing PQC support for {hostname}:{port} using OpenSSL...")

    # 1. Check DNS first
    if not check_dns(hostname):
        print(f"[!] DNS Resolution failed for {hostname}. Cannot test PQC.")
        return {
            "hostname": hostname,
            "status": "DNS_ERROR",
            "pqc_supported": False,
            "error": "Could not resolve hostname."
        }

    supported_group = None
    output = ""
    connection_successful = False
    network_error = False

    for group in PQC_GROUPS:
        cmd = [
            "openssl", "s_client", "-connect", f"{hostname}:{port}",
            "-groups", group,
            "-brief", "-tls1_3"
        ]

        try:
            result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=10)
            current_output = result.stdout + result.stderr

            # If OpenSSL failed to connect entirely (e.g., port closed, firewall)
            if result.returncode != 0 and "CONNECTION ESTABLISHED" not in current_output:
                network_error = True
                continue

            if "CONNECTION ESTABLISHED" in current_output:
                connection_successful = True
                # Verify the negotiated group
                group_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", current_output)
                if group_match and group_match.group(1) == group:
                    supported_group = group
                    output = current_output
                    break
        except subprocess.TimeoutExpired:
            network_error = True
            continue

    # Determine the final status
    if supported_group:
        status = "PQC_SUPPORTED"
        print(f"[+] {hostname} supports PQC group: {supported_group} (Verified)!")
    elif network_error and not connection_successful:
        status = "NETWORK_ERROR"
        print(f"[!] Could not establish any TLS connection to {hostname}. Check firewall/port.")
    else:
        status = "PQC_NOT_SUPPORTED"
        print(f"[-] {hostname} connected but does NOT support known PQC groups.")
        # Get generic TLS info if possible
        try:
            result = subprocess.run(["openssl", "s_client", "-connect", f"{hostname}:{port}", "-brief", "-tls1_3"], input="Q\n", text=True, capture_output=True)
            output = result.stdout + result.stderr
        except:
            pass

    # Extract protocol info
    version_match = re.search(r"Protocol version: (\S+)", output)
    cipher_match = re.search(r"Ciphersuite: (\S+)", output)

    return {
        "hostname": hostname,
        "status": status,
        "pqc_supported": status == "PQC_SUPPORTED",
        "pqc_group": supported_group if supported_group else "None",
        "tls_version": version_match.group(1) if version_match else "Unknown",
        "cipher": cipher_match.group(1) if cipher_match else "Unknown"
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