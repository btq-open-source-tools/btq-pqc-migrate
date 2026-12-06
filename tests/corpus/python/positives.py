rsa.generate_private_key(public_exponent=65537, key_size=2048)  # btq-expect: py.rsa_keygen ghp_ThisIsAFakeTokenDoNotPrint000000
ec.ECDSA(hashes.SHA256())  # btq-expect: py.ecdsa
ec.ECDH()  # btq-expect: py.ecdh
ed25519.Ed25519PrivateKey.generate()  # btq-expect: py.eddsa
x25519.X25519PrivateKey.generate()  # btq-expect: py.xdh
dsa.generate_private_key(key_size=2048)  # btq-expect: py.dsa
dh.generate_parameters(generator=2, key_size=2048)  # btq-expect: py.dh
hashlib.md5(b"data")  # btq-expect: py.md5
hashlib.sha1(b"data")  # btq-expect: py.sha1
algorithms.DES(key)  # btq-expect: py.des
algorithms.TripleDES(key)  # btq-expect: py.3des
algorithms.ARC4(key)  # btq-expect: py.rc4
ssl.OP_NO_TLSv1_3  # btq-expect: py.tls_block
public_key.encrypt(message, padding.OAEP(mgf=None, algorithm=None, label=None))  # btq-expect: py.rsa_encrypt
private_key.sign(message, padding.PKCS1v15(), hashes.SHA256())  # btq-expect: py.rsa_sign
import rsa  # btq-expect: py.rsa_import
return nacl.bindings.crypto_box_keypair()  # btq-expect: py.nacl_box
return nacl.bindings.crypto_sign_keypair()  # btq-expect: py.nacl_sign
