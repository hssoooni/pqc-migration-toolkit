#!/usr/bin/env python3
"""
PQC Benchmark Framework
Runs cryptographic operations multiple times and calculates statistics (Mean, Median, P95, StdDev).
"""
import time
import statistics
import json
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa

ITERATIONS = 100  # Number of times to repeat each operation

def measure(operation, iterations=ITERATIONS):
    """Runs an operation multiple times and returns statistics in milliseconds."""
    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        result = operation()
        end = time.perf_counter()
        times.append((end - start) * 1000)  # Convert to ms

    return {
        "mean_ms": round(statistics.mean(times), 4),
        "median_ms": round(statistics.median(times), 4),
        "p95_ms": round(sorted(times)[int(iterations * 0.95)], 4),
        "stddev_ms": round(statistics.stdev(times), 4),
        "raw_result": result
    }

def benchmark_mlkem_768():
    print("--- Benchmarking ML-KEM-768 (100 iterations) ---")
    
    # Key Generation
    keygen_stats = measure(lambda: mlkem.MLKEM768PrivateKey.generate())
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()

    # Encapsulation
    encap_stats = measure(lambda: public_key.encapsulate())
    shared_secret, ciphertext = encap_stats["raw_result"]

    # Decapsulation
    decap_stats = measure(lambda: private_key.decapsulate(ciphertext))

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

    return {
        "algorithm": "ML-DSA-65",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "sign": {k: v for k, v in sign_stats.items() if k != "raw_result"},
        "verify": {k: v for k, v in verify_stats.items() if k != "raw_result"},
        "pubkey_size": len(public_key.public_bytes_raw()),
        "signature_size": len(signature)
    }

def main():
    results = []
    results.append(benchmark_mlkem_768())
    results.append(benchmark_mldsa_65())

    out_path = Path("reports/bench_framework_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=4)

    print(f"[+] Results saved to {out_path}")

if __name__ == "__main__":
    main()