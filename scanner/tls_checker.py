#!/usr/bin/env python3
"""
TLS Hybrid Key Exchange Checker v9 (Real OpenSSL Support & Better Connectivity)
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
    "X25519MLKEM768": "Hybrid (X25519 + ML-KEM)",
    "X25519Kyber768Draft00": "Experimental (Draft)",
    "SecP256r1MLKEM768": "Hybrid (SecP256r1 + ML-KEM)"
}

def check_internet():
    """Check internet by trying to connect to a public DNS and an HTTPS site."""
    try:
        # Try Cloudflare DNS
        socket.create_connection(("1.1.1.1", 53), timeout=3)
        return True
    except OSError:
        pass
    
    try:
        # Try Google HTTPS
        socket.create_connection(("8.8.8.8", 443), timeout=3)
        return True
    except OSError:
        return False

def check_dns(hostname):
    try:
        socket.gethostbyname(hostname)
        return True
    except socket.gaierror:
        return False

def check_openssl_support(group):
    """Actually test if local OpenSSL supports the group by attempting a connection to a known host."""
    # We test against a host that supports PQC (e.g., google.com)
    # If OpenSSL doesn't support the group, it will fail with "unknown group"
    cmd = ["openssl", "s_client", "-connect", "google.com:443", "-groups", group, "-brief", "-tls1_3"]
    try:
        result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=5)
        output = (result.stdout + result.stderr).lower()
        # If OpenSSL says "unknown group", it doesn't support it
        if "unknown group" in output or "no suitable key share" in output:
            return False
        return True
    except Exception:
        return False

def check_pqc_tls(hostname, port=443, run_id=None):
    print(f"[*] Testing PQC support for {hostname}:{port} using OpenSSL...")

    if not run_id:
        run_id = str(uuid.uuid4())

    if not check_internet():
        return {
            "hostname": hostname, "run_id": run_id, "timestamp": datetime.now().isoformat(),
            "status": "LOCAL_NETWORK_ERROR", "pqc_supported": False, "error": "No internet."
        }

    if not check_dns(hostname):
        return {
            "hostname": hostname, "run_id": run_id, "timestamp": datetime.now().isoformat(),
            "status": "DNS_ERROR", "pqc_supported": False, "error": "DNS resolution failed."
        }

    supported_group = None
    group_type = "None"
    output = ""
    connection_successful = False
    network_error = False
    openssl_error = False

    for group, g_type in PQC_GROUPS.items():
        if not check_openssl_support(group):
            openssl_error = True
            continue

        cmd = ["openssl", "s_client", "-connect", f"{hostname}:{port}", "-servername", hostname, "-groups", group, "-brief", "-tls1_3"]
        
        for attempt in range(3):
            try:
                result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=15)
                current_output = result.stdout + result.stderr

                if "CONNECTION ESTABLISHED" not in current_output:
                    if attempt < 2:
                        time.sleep(1)
                        continue
                    else:
                        network_error = True
                        continue

                connection_successful = True
                group_match = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", current_output)
                if group_match and group_match.group(1) == group:
                    supported_group = group
                    group_type = g_type
                    output = current_output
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
    elif openssl_error:
        status = "OPENSSL_UNSUPPORTED"
    elif network_error and not connection_successful:
        status = "NETWORK_ERROR"
    else:
        status = "PQC_NOT_SUPPORTED"
        try:
            result = subprocess.run(["openssl", "s_client", "-connect", f"{hostname}:{port}", "-servername", hostname, "-brief", "-tls1_3"], input="Q\n", text=True, capture_output=True)
            output = result.stdout + result.stderr
        except:
            pass

    version_match = re.search(r"Protocol version: (\S+)", output)
    cipher_match = re.search(r"Ciphersuite: (\S+)", output)

    return {
        "hostname": hostname, "run_id": run_id, "timestamp": datetime.now().isoformat(),
        "status": status, "pqc_supported": status == "PQC_SUPPORTED",
        "pqc_group": supported_group if supported_group else "None",
        "group_type": group_type, "tls_version": version_match.group(1) if version_match else "Unknown",
        "cipher": cipher_match.group(1) if cipher_match else "Unknown"
    }

def main():
    if len(sys.argv) < 2:
        print("Usage: python scanner/tls_checker.py <domain> [run_id]")
        sys.exit(1)

    target = sys.argv[1]
    run_id = sys.argv[2] if len(sys.argv) > 2 else None
    result = check_pqc_tls(target, run_id=run_id)

    if result:
        out_path = Path("reports/tls_scan_result.json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w") as f:
            json.dump(result, f, indent=4)
        print(f"[+] Result saved to {out_path}")

if __name__ == "__main__":
    main()