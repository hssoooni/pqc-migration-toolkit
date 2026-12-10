#!/usr/bin/env python3
"""
PQC Benchmark Framework v2 (with Warm-up and Validation)
Runs cryptographic operations multiple times, validates correctness, and records environment specs.
"""
import time
import statistics
import json
import platform
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
import cryptography

ITERATIONS = 100

def get_environment_info():
    return {
        "python_version": sys.version,
        "cryptography_version": cryptography.__version__,
        "platform": platform.platform(),
        "processor": platform.processor()
    }

def measure(operation, iterations=ITERATIONS):
    """Runs an operation multiple times with warm-up and returns statistics."""
    # Warm-up (1 run without measuring)
    operation()
    
    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        result = operation()
        end = time.perf_counter()
        times.append((end - start) * 1000)

    return {
        "mean_ms": round(statistics.mean(times), 4),
        "median_ms": round(statistics.median(times), 4),
        "p95_ms": round(sorted(times)[int(iterations * 0.95)], 4),
        "stddev_ms": round(statistics.stdev(times), 4),
        "raw_result": result
    }

def benchmark_mlkem_768():
    print("--- Benchmarking ML-KEM-768 (100 iterations) ---")
    
    keygen_stats = measure(lambda: mlkem.MLKEM768PrivateKey.generate())
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()

    encap_stats = measure(lambda: public_key.encapsulate())
    shared_secret, ciphertext = encap_stats["raw_result"]

    decap_stats = measure(lambda: private_key.decapsulate(ciphertext))
    
    # Validation: Ensure decapsulation recovers the same secret
    recovered_secret = private_key.decapsulate(ciphertext)
    if recovered_secret != shared_secret:
        print("[!] ERROR: Shared secret mismatch after decapsulation!")
        sys.exit(1)
    else:
        print("[+] Validation: Shared secret recovered successfully.")

    return {
        "algorithm": "ML-KEM-768",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "encap": {k: v for k, v in encap_stats.items() if k != "raw_result"},
        "decap": {k: v for k, v in decap_stats.items() if k != "raw_result"},
        "pubkey_size": len(public_key.public_bytes_raw()),
        "ciphertext_size": len(ciphertext),
        "secret_size": len(shared_secret)
    }

def benchmark_mldsa_65():
    print("--- Benchmarking ML-DSA-65 (100 iterations) ---")
    
    keygen_stats = measure(lambda: mldsa.MLDSA65PrivateKey.generate())
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()
    message = b"PQC Benchmark Message"

    sign_stats = measure(lambda: private_key.sign(message))
    signature = sign_stats["raw_result"]

    verify_stats = measure(lambda: public_key.verify(signature, message))
    
    # Validation: Ensure verification passes
    try:
        public_key.verify(signature, message)
        print("[+] Validation: Signature verified successfully.")
    except Exception:
        print("[!] ERROR: Signature verification failed!")
        sys.exit(1)

    return {
        "algorithm": "ML-DSA-65",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "sign": {k: v for k, v in sign_stats.items() if k != "raw_result"},
        "verify": {k: v for k, v in verify_stats.items() if k != "raw_result"},
        "pubkey_size": len(public_key.public_bytes_raw()),
        "signature_size": len(signature)
    }

def main():
    results = {
        "environment": get_environment_info(),
        "benchmarks": []
    }
    
    results["benchmarks"].append(benchmark_mlkem_768())
    results["benchmarks"].append(benchmark_mldsa_65())

    out_path = Path("reports/bench_framework_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=4)

    print(f"[+] Results saved to {out_path}")

if __name__ == "__main__":
    main()