def test_legacy_call():
    rsa.generate_private_key(public_exponent=65537, key_size=2048)  # btq-expect: py.rsa_keygen
