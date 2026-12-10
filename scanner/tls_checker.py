#!/usr/bin/env python3
"""
TLS Hybrid Key Exchange Checker v6 (Aggressive Retries & Precise Error Reporting)
Ensures maximum reliability with retries, timeouts, and network connectivity checks.
"""
import subprocess
import sys
import json
import re
import socket
import uuid
import time
from pathlib import Path
from datetime import datetime

PQC_GROUPS = {
    "X25519MLKEM768": "Standard (NIST FIPS 203)",
    "X25519Kyber768Draft00": "Experimental (Draft)",
    "SecP256r1MLKEM768": "Standard (NIST FIPS 203)"
}

def check_internet():
    """Check if the local machine has internet access."""
    try:
        socket.create_connection(("8.8.8.8", 53), timeout=3)
        return True
    except OSError:
        return False

def check_dns(hostname):
    try:
        socket.gethostbyname(hostname)
        return True
    except socket.gaierror:
        return False

def check_pqc_tls(hostname, port=443):
    print(f"[*] Testing PQC support for {hostname}:{port} using OpenSSL...")

    # 1. Check local internet first
    if not check_internet():
        print("[!] No internet connection detected on this machine.")
        return {
            "hostname": hostname,
            "run_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "status": "LOCAL_NETWORK_ERROR",
            "pqc_supported": False,
            "error": "Local machine has no internet access."
        }

    # 2. Check DNS
    if not check_dns(hostname):
        print(f"[!] DNS Resolution failed for {hostname}.")
        return {
            "hostname": hostname,
            "run_id": str(uuid.uuid4()),
            "timestamp": datetime.now().isoformat(),
            "status": "DNS_ERROR",
            "pqc_supported": False,
            "error": "Could not resolve hostname."
        }

    supported_group = None
    group_type = "None"
    output = ""
    connection_successful = False
    network_error = False
    last_error_msg = ""

    for group, g_type in PQC_GROUPS.items():
        cmd = [
            "openssl", "s_client", "-connect", f"{hostname}:{port}",
            "-servername", hostname,
            "-groups", group,
            "-brief", "-tls1_3"
        ]
        
        # Try up to 3 times to avoid transient network failures
        for attempt in range(3):
            try:
                result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=15)
                current_output = result.stdout + result.stderr

                if result.returncode != 0 and "CONNECTION ESTABLISHED" not in current_output:
                    last_error_msg = current_output
                    if attempt < 2:
                        time.sleep(1)
                        continue
                    else:
                        network_error = True
                        continue

                if "CONNECTION ESTABLISHED" in current_output:
                    connection_successful = True
                    group_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", current_output)
                    if group_match and group_match.group(1) == group:
                        supported_group = group
                        group_type = g_type
                        output = current_output
                        break
                break
            except subprocess.TimeoutExpired:
                if attempt < 2:
                    time.sleep(1)
                    continue
                else:
                    network_error = True
                    continue
        if supported_group:
            break

    if supported_group:
        status = "PQC_SUPPORTED"
        print(f"[+] {hostname} supports PQC group: {supported_group} ({group_type})!")
    elif network_error and not connection_successful:
        status = "NETWORK_ERROR"
        print(f"[!] Could not establish any TLS connection to {hostname} after 3 attempts.")
        print(f"    Last error: {last_error_msg[:200]}")
    else:
        status = "PQC_NOT_SUPPORTED"
        print(f"[-] {hostname} connected but does NOT support known PQC groups.")
        try:
            result = subprocess.run(["openssl", "s_client", "-connect", f"{hostname}:{port}", "-servername", hostname, "-brief", "-tls1_3"], input="Q\n", text=True, capture_output=True)
            output = result.stdout + result.stderr
        except:
            pass

    version_match = re.search(r"Protocol version: (\S+)", output)
    cipher_match = re.search(r"Ciphersuite: (\S+)", output)

    run_id = sys.argv[2] if len(sys.argv) > 2 else str(uuid.uuid4())

    return {
        "hostname": hostname,
        "run_id": run_id,
        "timestamp": datetime.now().isoformat(),
        "status": status,
        "pqc_supported": status == "PQC_SUPPORTED",
        "pqc_group": supported_group if supported_group else "None",
        "group_type": group_type,
        "tls_version": version_match.group(1) if version_match else "Unknown",
        "cipher": cipher_match.group(1) if cipher_match else "Unknown"
    }

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/tls_checker.py <domain> [run_id]")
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