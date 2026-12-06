RSA.Create()  // btq-expect: cs.rsa_keygen
rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)  // btq-expect: cs.rsa_sign
rsa.Encrypt(data, RSAEncryptionPadding.OaepSHA256)  // btq-expect: cs.rsa_encrypt
ECDsa.Create()  // btq-expect: cs.ecdsa
ECDiffieHellman.Create()  // btq-expect: cs.ecdh
Ed25519.Sign(data)  // btq-expect: cs.eddsa
X25519.Agree(privateKey, peer)  // btq-expect: cs.xdh
DSA.Create()  // btq-expect: cs.dsa
DiffieHellman.Create()  // btq-expect: cs.dh
MD5.Create()  // btq-expect: cs.md5
SHA1.Create()  // btq-expect: cs.sha1
DES.Create()  // btq-expect: cs.des
TripleDES.Create()  // btq-expect: cs.3des
RC4.Create()  // btq-expect: cs.rc4
