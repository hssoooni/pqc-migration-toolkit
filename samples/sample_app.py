import hashlib
from cryptography.hazmat.primitives.asymmetric import rsa, ec

# Legacy code using RSA and ECC
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_key = ec.generate_private_key(ec.SECP256R1())

def hash_password(pw):
    # Weak hash
    return hashlib.sha1(pw.encode()).hexdigest()