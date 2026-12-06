# Post-Quantum Cryptography Migration Toolkit

A comprehensive toolkit designed to assess cryptographic assets, scan for classical vulnerable algorithms (RSA, ECC, SHA-1), and benchmark Post-Quantum Cryptography (PQC) algorithms (ML-KEM, ML-DSA) recommended by NIST.

## Features

1. **AST-Based Code Scanner**: Uses Python's Abstract Syntax Tree (AST) to accurately detect cryptographic usage in code without false positives from comments. Differentiates between RSA encryption and signatures.
2. **TLS Hybrid Key Exchange Checker**: Connects to web domains and strictly verifies if they support Post-Quantum Hybrid Key Exchange (X25519MLKEM768) by parsing the negotiated group from OpenSSL.
3. **PQC Benchmarking Lab**: Compares performance, key sizes, and signature sizes between classical algorithms and NIST PQC standards (FIPS 203, FIPS 204) using both OpenSSL and `pyca/cryptography`.
4. **Interactive Web UI**: A Streamlit-based dashboard to run all tools from a single graphical interface.
5. **Automated Unit Tests**: Includes `pytest` tests to ensure the scanner accuracy and reliability.

## Prerequisites

- Python 3.10+
- OpenSSL 3.5+ (Required for TLS checks)
- Streamlit (For the Web UI)
- Pytest (For running unit tests)

## Usage

### 1. Interactive Web UI (Recommended)
To launch the interactive dashboard:
```bash
streamlit run scanner/app.py                  
Then open http://localhost:8501 in your browser.
2. Command Line Tools
AST Scanner:
python scanner/scan_ast.py <target_directory>
TLS Checker:
python scanner/tls_checker.py <domain>
Direct Python Benchmarks:

python scanner/pqc_direct.py
3. Run Unit Tests
pytest scanner/test_scanner.py
Benchmark Results
1. OpenSSL CLI Results (Includes process startup overhead)
Measured on the local machine using OpenSSL 4.1.0.

Algorithm	KeyGen (ms)	Encap/Sign (ms)	Public Key (B)	Private Key (B)	Ciphertext/Signature (B)
ML-KEM-768	57.46	47.31	1714	3494	1088
ML-KEM-1024	43.80	48.13	2242	4550	1568
ML-DSA-65	41.01	46.30	2770	5692	3309
ML-DSA-87	44.50	44.88	3652	6880	4627

2. Direct Python Results (pyca/cryptography v51.0.1)
These results represent the pure cryptographic operations without CLI overhead, using the official NIST reference sizes.

Algorithm	KeyGen (ms)	Encap/Sign (ms)	Decap/Verify (ms)	Public Key (B)	Private Key (B)	Output Size (B)
ML-KEM-768	49.82	0.10	0.09	1184	2400	1088
ML-DSA-65	0.38	0.53	0.12	1952	4032	3309

Roadmap
☑ Build AST-based scanner for classical algorithms.
☑ Implement PQC benchmark scripts using OpenSSL and Python.
☑ Add strict Hybrid Key Exchange (X25519MLKEM768) verification.
☑ Build interactive Web UI using Streamlit.
☑ Implement Unit Tests using pytest.
Limitations
This project covers the primary standards ML-KEM (FIPS 203) and ML-DSA (FIPS 204). It does not include SLH-DSA (FIPS 205) or official FIPS 140-3 module validation.

License
MIT License 