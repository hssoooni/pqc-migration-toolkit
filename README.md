# Post-Quantum Cryptography Migration Toolkit

A comprehensive toolkit designed to assess cryptographic assets, scan for classical vulnerable algorithms (RSA, ECC, SHA-1), and benchmark Post-Quantum Cryptography (PQC) algorithms (ML-KEM, ML-DSA) recommended by NIST.

## Features

1. **PQC Migration Scanner**: Scans source code directories to identify classical cryptographic usage and provides recommendations for post-quantum replacements.
2. **PQC Benchmarking Lab** (Coming soon): Compares performance, key sizes, and signature sizes between classical algorithms and NIST PQC standards (FIPS 203, FIPS 204).

## Usage

### Prerequisites
- Python 3.10+
- OpenSSL 3.5+ (Required for PQC algorithms)

### 1. Scanner Tool
Run the scanner against any directory to generate a Markdown report:

```bash
python scanner/scan.py <target_directory>
## Benchmark Results

The following table presents the performance and size overhead measured on the local machine using OpenSSL 4.1.0.

| Algorithm | KeyGen (ms) | Encap/Sign (ms) | Public Key (B) | Private Key (B) | Ciphertext/Signature (B) |
|-----------|-------------|-----------------|----------------|-----------------|--------------------------|
| ML-KEM-768 | 57.46 | 47.31 | 1714 | 3494 | 1088 |
| ML-KEM-1024 | 43.80 | 48.13 | 2242 | 4550 | 1568 |
| ML-DSA-65 | 41.01 | 46.30 | 2770 | 5692 | 3309 |
| ML-DSA-87 | 44.50 | 44.88 | 3652 | 6880 | 4627 |