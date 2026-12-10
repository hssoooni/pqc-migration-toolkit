#!/usr/bin/env python3
"""
TLS Hybrid Key Exchange Checker v11 (Enhanced Classification)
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
    try:
        socket.create_connection(("1.1.1.1", 53), timeout=3)
        return True
    except OSError:
        pass
    try:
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
    """Check local OpenSSL support by trying to use the group against localhost."""
    cmd = ["openssl", "s_client", "-connect", "localhost:1", "-groups", group, "-brief"]
    try:
        result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=5)
        output = (result.stdout + result.stderr).lower()
        if "unknown group" in output or "no suitable key share" in output:
            return False
        return True
    except Exception:
        return None  # Unknown capability

def check_pqc_tls(hostname, port=443, run_id=None):
    print(f"[*] Testing PQC support for {hostname}:{port} using OpenSSL...")

    if not run_id:
        run_id = str(uuid.uuid4())

    if not check_internet():
        return {
            "hostname": hostname, "run_id": run_id, "timestamp": datetime.now().isoformat(),
            "status": "NETWORK_ERROR", "pqc_supported": False, "error": "No internet."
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
    tls_connection_error = False
    tls_handshake_failed = False
    openssl_unsupported = False
    openssl_unknown = False

    for group, g_type in PQC_GROUPS.items():
        support_status = check_openssl_support(group)
        if support_status is False:
            openssl_unsupported = True
            continue
        elif support_status is None:
            openssl_unknown = True
            continue

        cmd = ["openssl", "s_client", "-connect", f"{hostname}:{port}", "-servername", hostname, "-groups", group, "-brief", "-tls1_3"]
        
        for attempt in range(3):
            try:
                result = subprocess.run(cmd, input="Q\n", text=True, capture_output=True, timeout=15)
                current_output = result.stdout + result.stderr

                # Check for TCP/TLS connection errors
                if "connect:errno" in current_output.lower() or "connection refused" in current_output.lower():
                    tls_connection_error = True
                    continue
                
                if "handshake failure" in current_output.lower() or "no suitable key share" in current_output.lower():
                    tls_handshake_failed = True
                    continue

                if "CONNECTION ESTABLISHED" not in current_output:
                    if attempt < 2:
                        time.sleep(1)
                        continue
                    else:
                        tls_handshake_failed = True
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
                    tls_connection_error = True
                    continue
        if supported_group:
            break

    # Determine the final status
    if supported_group:
        status = "PQC_SUPPORTED"
    elif openssl_unsupported:
        status = "OPENSSL_UNSUPPORTED"
    elif openssl_unknown:
        status = "OPENSSL_CAPABILITY_UNKNOWN"
    elif tls_connection_error:
        status = "TLS_CONNECTION_ERROR"
    elif tls_handshake_failed:
        status = "TLS_HANDSHAKE_FAILED"
    else:
        status = "PQC_NOT_NEGOTIATED"
        # Fallback to get generic TLS info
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