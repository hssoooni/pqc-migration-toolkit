# Post-Quantum Cryptography Migration Toolkit

An extensible, enterprise-grade prototype for cryptographic asset discovery, PQC readiness assessment, and automated migration planning.

## Features (V2)

1. **Context-Aware AST Code Scanner**: Detects legacy algorithms (RSA, ECC, SHA-1), modern key exchanges (X25519, ECDH), and signatures (ECDSA). Resolves aliases, traces variable origins, and differentiates between encryption and signing.
2. **Strict TLS Hybrid Checker**: Connects to domains with aggressive retries, distinguishes between DNS/network/OpenSSL errors, and verifies Post-Quantum Hybrid Key Exchange (X25519MLKEM768).
3. **Statistical Benchmark Framework**: Measures performance (Mean, Median, P95, StdDev) over 100 iterations, includes warm-up runs, and validates cryptographic correctness.
4. **Cryptographic Asset Inventory**: Aggregates findings from code and network scans into a unified inventory with a shared `run_id`.
5. **PQC Risk Assessment Engine**: Automatically calculates risk levels (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN) based on algorithm usage, HNDL context, and network status.
6. **PQC Migration Planner**: Generates a concrete, actionable migration plan for each asset (e.g., RSA -> ML-DSA-65) with priority levels (P1, P2) and specific migration actions.
7. **Interactive Web UI**: A Streamlit dashboard featuring separate tables for code/network assets, environment info, a colorful Plotly risk chart, and the Migration Plan table.
8. **Automated Unit Tests**: Includes 11 `pytest` tests ensuring scanner accuracy, alias resolution, and modern algorithm detection.

## Prerequisites

- Python 3.10+
- OpenSSL 3.5+ (Required for TLS checks)
- Dependencies listed in `requirements.txt`

## Usage

### 1. Install Dependencies
pip install -r requirements.txt
2. Interactive Web UI (Recommended)
streamlit run scanner/app.py
Then open http://localhost:8501 in your browser.

3. Command Line Tools
Context-Aware AST Scanner:

python scanner/scan_ast.py <target_directory>
TLS Checker:

python scanner/tls_checker.py <domain>
Statistical Benchmark:

python scanner/bench_framework.py
Full Assessment Pipeline:

python scanner/asset_inventory.py
python scanner/risk_assessment.py
python scanner/migration_planner.py
4. Run Unit Tests
pytest scanner/test_scanner.py
Benchmark Results (Local Machine)
Algorithm	KeyGen (ms)	Encap/Sign (ms)	Decap/Verify (ms)	Public Key (B)	Output Size (B)
ML-KEM-768	49.82	0.10	0.09	1184	1088
ML-DSA-65	0.38	0.53	0.12	1952	3309
Limitations
This project covers ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It does not include SLH-DSA (FIPS 205) or official FIPS 140-3 module validation. TLS checks verify the key exchange group, not the quantum-resistance of the server's digital certificate. Benchmark results are environment-dependent.

License
MIT License

