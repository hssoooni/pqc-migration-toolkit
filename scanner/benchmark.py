#!/usr/bin/env python3
"""
PQC Benchmarking Script
Measures key sizes, ciphertext sizes, and execution time for ML-KEM and ML-DSA.
"""
import subprocess
import time
import os
from pathlib import Path

# Ensure working directory for outputs
OUT_DIR = Path("bench_output")
OUT_DIR.mkdir(exist_ok=True)

def run_cmd(cmd):
    """Runs a shell command and returns stdout."""
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.returncode != 0:
        print(f"Error running: {cmd}\n{result.stderr}")
        return None
    return result.stdout

def get_file_size(filepath):
    """Returns file size in bytes."""
    return os.path.getsize(filepath)

def bench_mlkem(level):
    """Benchmarks ML-KEM generation and encapsulation."""
    print(f"--- Benchmarking ML-KEM-{level} ---")
    
    priv_key = OUT_DIR / f"mlkem{level}_priv.pem"
    pub_key = OUT_DIR / f"mlkem{level}_pub.pem"
    ciphertext = OUT_DIR / f"mlkem{level}_ct.bin"
    secret = OUT_DIR / f"mlkem{level}_secret.bin"

    # 1. Key Generation
    start = time.perf_counter()
    run_cmd(f'openssl genpkey -algorithm ML-KEM-{level} -out "{priv_key}"')
    keygen_time = (time.perf_counter() - start) * 1000 # ms

    # 2. Extract Public Key
    run_cmd(f'openssl pkey -in "{priv_key}" -pubout -out "{pub_key}"')

    # 3. Encapsulation
    start = time.perf_counter()
    run_cmd(f'openssl pkeyutl -encap -inkey "{pub_key}" -pubin -out "{ciphertext}" -secret "{secret}"')
    encap_time = (time.perf_counter() - start) * 1000 # ms

    return {
        "Algorithm": f"ML-KEM-{level}",
        "KeyGen (ms)": round(keygen_time, 2),
        "Encap (ms)": round(encap_time, 2),
        "PubKey Size (B)": get_file_size(pub_key),
        "PrivKey Size (B)": get_file_size(priv_key),
        "Ciphertext Size (B)": get_file_size(ciphertext),
    }

def bench_mldsa(level):
    """Benchmarks ML-DSA signing and verification."""
    print(f"--- Benchmarking ML-DSA-{level} ---")
    
    priv_key = OUT_DIR / f"mldsa{level}_priv.pem"
    pub_key = OUT_DIR / f"mldsa{level}_pub.pem"
    sig_file = OUT_DIR / f"mldsa{level}_sig.bin"
    msg_file = OUT_DIR / "message.txt"

    # Create a dummy message
    with open(msg_file, "w") as f:
        f.write("Post-Quantum Cryptography Test Message")

    # 1. Key Generation
    start = time.perf_counter()
    run_cmd(f'openssl genpkey -algorithm ML-DSA-{level} -out "{priv_key}"')
    keygen_time = (time.perf_counter() - start) * 1000

    # 2. Extract Public Key
    run_cmd(f'openssl pkey -in "{priv_key}" -pubout -out "{pub_key}"')

    # 3. Signing
    start = time.perf_counter()
    run_cmd(f'openssl pkeyutl -sign -in "{msg_file}" -inkey "{priv_key}" -out "{sig_file}"')
    sign_time = (time.perf_counter() - start) * 1000

    return {
        "Algorithm": f"ML-DSA-{level}",
        "KeyGen (ms)": round(keygen_time, 2),
        "Sign (ms)": round(sign_time, 2),
        "PubKey Size (B)": get_file_size(pub_key),
        "PrivKey Size (B)": get_file_size(priv_key),
        "Signature Size (B)": get_file_size(sig_file),
    }

def write_report(results):
    """Writes results to a Markdown report."""
    report_path = Path("/reports/benchmark_report.md")
    report_path.parent.mkdir(parents=True, exist_ok=True)
    
    with open(report_path, "w") as f:
        f.write("# PQC Benchmark Report\n\n")
        f.write("| Algorithm | KeyGen (ms) | Encap/Sign (ms) | Public Key (Bytes) | Private Key (Bytes) | Output Size (Bytes) |\n")
        f.write("|-----------|-------------|-----------------|--------------------|---------------------|---------------------|\n")
        for r in results:
            output_size = r.get("Ciphertext Size (B)") or r.get("Signature Size (B)")
            encap_sign = r.get("Encap (ms)") or r.get("Sign (ms)")
            f.write(f"| {r['Algorithm']} | {r['KeyGen (ms)']} | {encap_sign} | {r['PubKey Size (B)']} | {r['PrivKey Size (B)']} | {output_size} |\n")
    print(f"[+] Report saved to: {report_path}")

def main():
    results = []
    
    # Run benchmarks
    results.append(bench_mlkem(768))
    results.append(bench_mlkem(1024))
    results.append(bench_mldsa(65))
    results.append(bench_mldsa(87))
    
    write_report(results)
    print(results)
if __name__ == "__main__":
    main()