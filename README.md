# Post-Quantum Cryptography Migration Toolkit

An extensible prototype for cryptographic asset discovery, PQC readiness assessment, and migration planning.

## Features

1. **Context-Aware AST Code Scanner**: Uses Python's AST to detect cryptographic usage, resolve aliases, trace variable origins (including `public_key()` transfers), differentiate between encryption (ML-KEM) and signatures (ML-DSA), and flag ambiguous key generation for manual review.
2. **Strict TLS Hybrid Checker**: Connects to domains with aggressive retries, handles DNS/local network errors, uses SNI explicitly, verifies local OpenSSL support for PQC groups, and distinguishes between standard (NIST FIPS 203) and experimental groups.
3. **Statistical Benchmark Framework**: Measures performance (Mean, Median, P95, StdDev) over 100 iterations, includes warm-up runs, validates shared secret recovery and signature verification, and records environment specifications.
4. **Cryptographic Asset Inventory**: Aggregates findings from code and network scans into a unified inventory with a shared `run_id` to prevent mixing results from different assessment runs.
5. **PQC Risk Assessment Engine**: Automatically calculates risk levels (CRITICAL, HIGH, MEDIUM, LOW, UNKNOWN) based on algorithm usage, network readiness, and scan status (e.g., network errors result in UNKNOWN, not false HIGH).
6. **Interactive Web UI**: A Streamlit dashboard featuring separate tables for code/network assets, environment info, and a colorful Plotly risk chart.
7. **Automated Unit Tests**: Includes 6 `pytest` tests ensuring scanner accuracy, alias resolution, sign/encrypt differentiation, and AES-GCM recommendation.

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
Full Assessment (CLI):


python scanner/asset_inventory.py
python scanner/risk_assessment.py
4. Run Unit Tests

pytest scanner/test_scanner.py
Benchmark Results (Local Machine)
Algorithm	KeyGen (ms)	Encap/Sign (ms)	Decap/Verify (ms)	Public Key (B)	Output Size (B)
ML-KEM-768	49.82	0.10	0.09	1184	1088
ML-DSA-65	0.38	0.53	0.12	1952	3309
Limitations
This project covers ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It does not include SLH-DSA (FIPS 205) or official FIPS 140-3 module validation. TLS checks verify the key exchange group, not the quantum-resistance of the server's digital certificate. Benchmark results are environment-dependent and should not be used as absolute comparisons. This is a v1.0 Release Candidate.

License
MIT License