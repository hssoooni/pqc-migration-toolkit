import sys
import os
import tempfile
import json
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), 'scanner')))

from scan_ast import scan_python as scan_file
from risk_assessment import calculate_code_risk, calculate_network_risk
from migration_planner import generate_plan

def test_ast_detects_rsa():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'RSA' for f in findings)

def test_ast_ignores_comments():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("# We plan to replace RSA in the future.\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert len(findings) == 0

def test_ast_detects_sha1():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("import hashlib\nhash = hashlib.sha1(b'data')\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'SHA-1' for f in findings)

def test_ast_detects_aliased_rsa():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa as my_rsa\n")
        f.write("key = my_rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'RSA' for f in findings)

def test_ast_differentiates_sign_vs_encrypt():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        f.write("sig = key.sign(b'data', None, None)\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['usage_type'] == 'Digital Signature' for f in findings)

def test_ast_rsa_encryption_recommendation():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        f.write("ciphertext = key.encrypt(b'data', None)\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any("AES-GCM" in f['recommendation'] for f in findings)

def test_ast_detects_x25519():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import x25519\n")
        f.write("key = x25519.X25519PrivateKey.generate()\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'X25519/X448' for f in findings)

def test_ast_detects_ecdh():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import ec\n")
        f.write("key = ec.generate_private_key(ec.SECP256R1())\n")
        f.write("shared_key = key.exchange(ec.ECDH(), peer_key)\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'ECDH' for f in findings)

def test_ast_detects_ecdsa():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import ec\n")
        f.write("key = ec.generate_private_key(ec.SECP256R1())\n")
        f.write("sig = key.sign(b'data', ec.ECDSA(hashes.SHA256()))\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'ECDSA' for f in findings)

def test_ast_aliased_x25519():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import x25519 as x\n")
        f.write("key = x.X25519PrivateKey.generate()\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any(f['algorithm'] == 'X25519/X448' for f in findings)

def test_sha1_recommendation_mentions_argon2id():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("import hashlib\nhash = hashlib.sha1(b'password')\n")
        temp_path = f.name
    findings, error = scan_file(temp_path)
    os.unlink(temp_path)
    assert any("Argon2id" in f['recommendation'] for f in findings)

# --- New Tests for Risk & Planner ---

def test_risk_assessment_marks_x25519_as_high():
    asset = {"algorithm": "X25519", "usage": "Key Exchange", "confidence": "High"}
    level, reason = calculate_code_risk(asset)
    assert level == "HIGH", "X25519 for Key Exchange should be HIGH risk"

def test_risk_assessment_marks_network_failure_as_unknown():
    asset = {"status": "DNS_ERROR", "pqc_supported": False}
    level, reason = calculate_network_risk(asset)
    assert level == "UNKNOWN", "Network failure should be UNKNOWN, not HIGH"

def test_migration_planner_handles_network_asset():
    asset = {
        "type": "Network",
        "hostname": "example.com",
        "status": "PQC_NOT_SUPPORTED",
        "risk_level": "HIGH"
    }
    plan = generate_plan(asset)
    assert plan["priority"] == "P1 (Critical)"
    assert "Enable X25519MLKEM768" in plan["recommended_replacement"]