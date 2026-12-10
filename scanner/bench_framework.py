#!/usr/bin/env python3
"""
PQC Benchmark Framework v6 (with Environment Documentation)
"""
import time
import statistics
import json
import platform
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa, rsa, ec, padding
from cryptography.hazmat.primitives import hashes, serialization
import cryptography

ITERATIONS = 100

def get_environment_info():
    return {
        "python_version": sys.version,
        "cryptography_version": cryptography.__version__,
        "platform": platform.platform(),
        "processor": platform.processor(),
        "iterations": ITERATIONS,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S")
    }

def measure(operation, iterations=ITERATIONS):
    operation()  # Warm-up
    times = []
    for _ in range(iterations):
        start = time.perf_counter()
        result = operation()
        end = time.perf_counter()
        times.append((end - start) * 1000)

    q = statistics.quantiles(times, n=100)
    p95 = q[94]

    return {
        "mean_ms": round(statistics.mean(times), 4),
        "median_ms": round(statistics.median(times), 4),
        "p95_ms": round(p95, 4),
        "stddev_ms": round(statistics.stdev(times), 4),
        "raw_result": result
    }

def get_pub_key_size(key):
    if hasattr(key, "public_bytes_raw"):
        return len(key.public_bytes_raw())
    else:
        return len(key.public_bytes(encoding=serialization.Encoding.DER, format=serialization.PublicFormat.SubjectPublicKeyInfo))

def benchmark_mlkem_768():
    print("--- Benchmarking ML-KEM-768 ---")
    keygen_stats = measure(lambda: mlkem.MLKEM768PrivateKey.generate())
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()
    encap_stats = measure(lambda: public_key.encapsulate())
    shared_secret, ciphertext = encap_stats["raw_result"]
    decap_stats = measure(lambda: private_key.decapsulate(ciphertext))

    return {
        "algorithm": "ML-KEM-768",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "encap": {k: v for k, v in encap_stats.items() if k != "raw_result"},
        "decap": {k: v for k, v in decap_stats.items() if k != "raw_result"},
        "pubkey_size": get_pub_key_size(public_key),
        "output_size": len(ciphertext)
    }

def benchmark_mldsa_65():
    print("--- Benchmarking ML-DSA-65 ---")
    keygen_stats = measure(lambda: mldsa.MLDSA65PrivateKey.generate())
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()
    message = b"Benchmark"
    sign_stats = measure(lambda: private_key.sign(message))
    signature = sign_stats["raw_result"]
    verify_stats = measure(lambda: public_key.verify(signature, message))

    return {
        "algorithm": "ML-DSA-65",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "sign": {k: v for k, v in sign_stats.items() if k != "raw_result"},
        "verify": {k: v for k, v in verify_stats.items() if k != "raw_result"},
        "pubkey_size": get_pub_key_size(public_key),
        "output_size": len(signature)
    }

def benchmark_rsa_2048():
    print("--- Benchmarking RSA-2048 (Baseline) ---")
    keygen_stats = measure(lambda: rsa.generate_private_key(public_exponent=65537, key_size=2048))
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()
    message = b"Benchmark"
    
    sign_stats = measure(lambda: private_key.sign(message, padding.PKCS1v15(), hashes.SHA256()))
    signature = sign_stats["raw_result"]
    verify_stats = measure(lambda: public_key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256()))

    return {
        "algorithm": "RSA-2048 (Baseline)",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "sign": {k: v for k, v in sign_stats.items() if k != "raw_result"},
        "verify": {k: v for k, v in verify_stats.items() if k != "raw_result"},
        "pubkey_size": get_pub_key_size(public_key),
        "output_size": len(signature)
    }

def benchmark_ecdsa_p256():
    print("--- Benchmarking ECDSA-P256 (Baseline) ---")
    keygen_stats = measure(lambda: ec.generate_private_key(ec.SECP256R1()))
    private_key = keygen_stats["raw_result"]
    public_key = private_key.public_key()
    message = b"Benchmark"
    
    sign_stats = measure(lambda: private_key.sign(message, ec.ECDSA(hashes.SHA256())))
    signature = sign_stats["raw_result"]
    verify_stats = measure(lambda: public_key.verify(signature, message, ec.ECDSA(hashes.SHA256())))

    return {
        "algorithm": "ECDSA-P256 (Baseline)",
        "keygen": {k: v for k, v in keygen_stats.items() if k != "raw_result"},
        "sign": {k: v for k, v in sign_stats.items() if k != "raw_result"},
        "verify": {k: v for k, v in verify_stats.items() if k != "raw_result"},
        "pubkey_size": get_pub_key_size(public_key),
        "output_size": len(signature)
    }

def main():
    results = {
        "environment": get_environment_info(),
        "benchmarks": []
    }
    
    results["benchmarks"].append(benchmark_mlkem_768())
    results["benchmarks"].append(benchmark_mldsa_65())
    results["benchmarks"].append(benchmark_rsa_2048())
    results["benchmarks"].append(benchmark_ecdsa_p256())

    out_path = Path("reports/bench_framework_result.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "w") as f:
        json.dump(results, f, indent=4)

    print(f"[+] Results saved to {out_path}")

if __name__ == "__main__":
    main()