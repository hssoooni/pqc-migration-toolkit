import sys
import os
import tempfile
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), 'scanner')))

from scan_ast import scan_file

def test_ast_detects_rsa():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    assert any(f['algorithm'] == 'RSA' for f in findings), "RSA should be detected in code"

def test_ast_ignores_comments():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("# We plan to replace RSA in the future.\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    assert len(findings) == 0, "Comments should not be flagged as findings"

def test_ast_detects_sha1():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("import hashlib\n")
        f.write("hash = hashlib.sha1(b'data')\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    assert any(f['algorithm'] == 'SHA-1' for f in findings), "SHA-1 should be detected"

def test_ast_detects_aliased_rsa():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa as my_rsa\n")
        f.write("key = my_rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    assert any(f['algorithm'] == 'RSA' for f in findings), "Aliased RSA should be detected"

def test_ast_differentiates_sign_vs_encrypt():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        f.write("sig = key.sign(b'data', None, None)\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    assert any(f['usage_type'] == 'Digital Signature' for f in findings), "Signing should be detected"
    assert any(f['usage_type'] == 'AMBIGUOUS_USAGE' for f in findings), "Key generation should be ambiguous"

def test_ast_detects_rsa_encryption_recommendation():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.py', delete=False) as f:
        f.write("from cryptography.hazmat.primitives.asymmetric import rsa\n")
        f.write("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n")
        f.write("ciphertext = key.encrypt(b'data', None)\n")
        temp_path = f.name

    findings = scan_file(temp_path)
    os.unlink(temp_path)
    
    # Verify the recommendation specifically mentions AES-GCM
    assert any("AES-GCM" in f['recommendation'] for f in findings), "Encryption recommendation should mention AES-GCM (KEM-based encryption)"