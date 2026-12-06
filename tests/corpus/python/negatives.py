"""
rsa.generate_private_key(public_exponent=65537, key_size=2048)
KeyPairGenerator.getInstance("RSA")
"""

# rsa.generate_private_key(public_exponent=65537, key_size=2048)
# hashlib.sha1(b"nope")

def demo():
    """
    rsa.generate_private_key(public_exponent=65537, key_size=2048)
    """
    import hashlib
    import hmac
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    print("The RSA conference is in the city")
    print("hashlib.sha1 is not a call")
    snippet = "hashlib.sha1(b'nope')"
    group = "X25519MLKEM768"
    address = "101 State Street"
    token = "ghp_ThisIsAFakeTokenDoNotPrint000000"
    access = "AKIAFAKEKEYMATERIAL0000"
    hashlib.sha256(b"data")
    hashlib.sha384(b"data")
    hmac.new(b"k", b"m", hashlib.sha256)
    AESGCM(b"k" * 16)
    hashlib.scrypt(b"password", salt=b"salt", n=16384, r=8, p=1)
    from argon2 import PasswordHasher
    PasswordHasher()
    return address
