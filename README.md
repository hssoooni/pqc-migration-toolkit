# Post-Quantum Cryptography Migration Toolkit

A comprehensive, enterprise-grade platform designed to assess cryptographic assets, scan for classical vulnerable algorithms (RSA, ECC, SHA-1), benchmark Post-Quantum Cryptography (PQC) algorithms, and generate actionable migration risk assessments.

## Features

1. **Context-Aware AST Code Scanner**: Uses Python's Abstract Syntax Tree (AST) to accurately detect cryptographic usage, resolving aliases and tracing variable origins to differentiate between encryption (ML-KEM) and signatures (ML-DSA) without false positives.
2. **Strict TLS Hybrid Checker**: Connects to web domains, handles DNS errors and timeouts, and strictly verifies if they negotiate Post-Quantum Hybrid Key Exchange (X25519MLKEM768).
3. **Statistical Benchmark Framework**: Measures performance (Mean, Median, P95, StdDev) over 100 iterations for ML-KEM and ML-DSA using `pyca/cryptography`.
4. **Cryptographic Asset Inventory**: Aggregates findings from code and network scans into a unified inventory of cryptographic assets.
5. **PQC Risk Assessment Engine**: Automatically calculates risk levels (CRITICAL, HIGH, MEDIUM) based on algorithm usage (e.g., Harvest-Now-Decrypt-Later vulnerability).
6. **Interactive Web UI**: A Streamlit-based dashboard featuring a colorful Plotly risk chart to visualize cryptographic risk distribution.
7. **Automated Unit Tests**: Includes `pytest` tests to ensure scanner accuracy and reliability.

## Prerequisites

- Python 3.10+
- OpenSSL 3.5+ (Required for TLS checks)
- Streamlit (For the Web UI)
- Plotly (For the risk chart)
- Pytest (For running unit tests)

## Usage

### 1. Interactive Web UI (Recommended)
To launch the interactive dashboard locally:
```bash
streamlit run scanner/app.py
Then open http://localhost:8501 in your browser.

2. Command Line Tools
Context-Aware AST Scanner:
python scanner/scan_ast.py <target_directory>
TLS Checker:
python scanner/tls_checker.py <domain>
Statistical Benchmark:
python scanner/bench_framework.py
Asset Inventory & Risk Assessment:
python scanner/asset_inventory.py
python scanner/risk_assessment.py

3. Run Unit Tests
pytest scanner/test_scanner.py

Benchmark Results (Local Machine)

OpenSSL CLI Results
Algorithm	KeyGen (ms)	Encap/Sign (ms)	Public Key (B)	Private Key (B)	Ciphertext/Signature (B)
ML-KEM-768	57.46	47.31	1714	3494	1088
ML-DSA-65	41.01	46.30	2770	5692	3309

Direct Python Results (Mean over 100 iterations)
Algorithm	KeyGen (ms)	Encap/Sign (ms)	Decap/Verify (ms)	Public Key (B)	Output Size (B)
ML-KEM-768	49.82	0.10	0.09	1184	1088
ML-DSA-65	0.38	0.53	0.12	1952	3309


Limitations
This project covers the primary standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It does not include SLH-DSA (FIPS 205) or official FIPS 140-3 module validation. TLS checks verify the key exchange group, not the quantum-resistance of the server's digital certificate.

License
MIT License