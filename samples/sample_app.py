from cryptography.hazmat.primitives.asymmetric import rsa as my_custom_rsa
from cryptography.hazmat.primitives.asymmetric import ec
import hashlib

# Scenario 1: RSA for encryption
key1 = my_custom_rsa.generate_private_key(public_exponent=65537, key_size=2048)

# Scenario 2: RSA for signing
key2 = my_custom_rsa.generate_private_key(public_exponent=65537, key_size=2048)
signature = key2.sign(b"data", padding=None, algorithm=None)

# Scenario 3: ECC for exchange
ec_key = ec.generate_private_key(ec.SECP256R1())

# Scenario 4: SHA-1 for hashing
hash_val = hashlib.sha1(b"password").hexdigest()