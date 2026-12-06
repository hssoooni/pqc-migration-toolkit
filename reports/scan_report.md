# PQC Migration Scan Report

**Target:** `samples/`

**Total Findings:** 4


## Findings

| # | File | Line | Match | Rule | Risk | Recommendation |
|---|------|------|-------|------|------|----------------|
| 1 | `C:\Users\hsn35\Desktop\pqc-migration-toolkit\samples\sample_app.py` | 2 | `rsa` | RSA | HIGH | Replace with ML-KEM-768 (Key Exchange) or ML-DSA-65 (Signatures) |
| 2 | `C:\Users\hsn35\Desktop\pqc-migration-toolkit\samples\sample_app.py` | 4 | `RSA` | RSA | HIGH | Replace with ML-KEM-768 (Key Exchange) or ML-DSA-65 (Signatures) |
| 3 | `C:\Users\hsn35\Desktop\pqc-migration-toolkit\samples\sample_app.py` | 5 | `rsa` | RSA | HIGH | Replace with ML-KEM-768 (Key Exchange) or ML-DSA-65 (Signatures) |
| 4 | `C:\Users\hsn35\Desktop\pqc-migration-toolkit\samples\sample_app.py` | 10 | `sha1` | SHA-1 | HIGH | Replace with SHA-256 or SHA-3 immediately |