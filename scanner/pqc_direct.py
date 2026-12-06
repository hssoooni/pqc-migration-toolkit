#!/usr/bin/env python3
"""
Direct PQC Operations using pyca/cryptography
Generates ML-KEM and ML-DSA keys directly in Python without OpenSSL CLI.
"""
from cryptography.hazmat.primitives.asymmetric import mlkem, mldsa
import time

def bench_mlkem_direct():
    print("--- ML-KEM-768 (Direct Python) ---")
    
    # Key Generation
    start = time.perf_counter()
    private_key = mlkem.MLKEM768PrivateKey.generate()
    keygen_time = (time.perf_counter() - start) * 1000
    
    public_key = private_key.public_key()
    
    # Encapsulation
    start = time.perf_counter()
    shared_secret, ciphertext = public_key.encapsulate()
    encap_time = (time.perf_counter() - start) * 1000
    
    # Decapsulation
    start = time.perf_counter()
    recovered_secret = private_key.decapsulate(ciphertext)
    decap_time = (time.perf_counter() - start) * 1000
    
    assert shared_secret == recovered_secret, "Shared secrets do not match!"
    
    print(f"  KeyGen: {keygen_time:.2f} ms")
    print(f"  Encap: {encap_time:.2f} ms")
    print(f"  Decap: {decap_time:.2f} ms")
    print(f"  Public Key Size: {len(public_key.public_bytes_raw())} bytes")
    print(f"  Ciphertext Size: {len(ciphertext)} bytes")
    print(f"  Shared Secret: {len(shared_secret)} bytes")
    
    return {
        "Algorithm": "ML-KEM-768 (Python)",
        "KeyGen (ms)": round(keygen_time, 2),
        "Encap (ms)": round(encap_time, 2),
        "Decap (ms)": round(decap_time, 2),
        "PubKey (B)": len(public_key.public_bytes_raw()),
        "Ciphertext (B)": len(ciphertext),
    }

def bench_mldsa_direct():
    print("--- ML-DSA-65 (Direct Python) ---")
    
    # Key Generation
    start = time.perf_counter()
    private_key = mldsa.MLDSA65PrivateKey.generate()
    keygen_time = (time.perf_counter() - start) * 1000
    
    public_key = private_key.public_key()
    
    message = b"Post-Quantum Cryptography Test"
    
    # Signing
    start = time.perf_counter()
    signature = private_key.sign(message)
    sign_time = (time.perf_counter() - start) * 1000
    
    # Verification
    start = time.perf_counter()
    public_key.verify(signature, message)
    verify_time = (time.perf_counter() - start) * 1000
    
    print(f"  KeyGen: {keygen_time:.2f} ms")
    print(f"  Sign: {sign_time:.2f} ms")
    print(f"  Verify: {verify_time:.2f} ms")
    print(f"  Public Key Size: {len(public_key.public_bytes_raw())} bytes")
    print(f"  Signature Size: {len(signature)} bytes")
    
    return {
        "Algorithm": "ML-DSA-65 (Python)",
        "KeyGen (ms)": round(keygen_time, 2),
        "Sign (ms)": round(sign_time, 2),
        "Verify (ms)": round(verify_time, 2),
        "PubKey (B)": len(public_key.public_bytes_raw()),
        "Signature (B)": len(signature),
    }

if __name__ == "__main__":
    results = []
    results.append(bench_mlkem_direct())
    results.append(bench_mldsa_direct())
    
    print("\n--- Summary ---")
    for r in results:
        print(r)