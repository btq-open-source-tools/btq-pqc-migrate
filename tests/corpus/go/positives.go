"crypto/rsa"  // btq-expect: go.rsa_import
rsa.SignPKCS1v15(rand.Reader, rsaKey, hash, digest)  // btq-expect: go.rsa_sign
rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)  // btq-expect: go.rsa_encrypt
rsa.GenerateKey(rand.Reader, 2048)  // btq-expect: go.rsa_keygen
"crypto/ecdsa"  // btq-expect: go.ecdsa
ecdh.P256()  // btq-expect: go.ecdh
"crypto/ed25519"  // btq-expect: go.eddsa
ecdh.X25519()  // btq-expect: go.xdh
"crypto/dsa"  // btq-expect: go.dsa
dh.GenerateKey(group)  // btq-expect: go.dh
"crypto/md5"  // btq-expect: go.md5
"crypto/sha1"  // btq-expect: go.sha1
des.NewCipher(key)  // btq-expect: go.des
des.NewTripleDESCipher(key)  // btq-expect: go.3des
"crypto/rc4"  // btq-expect: go.rc4
tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}  // btq-expect: go.tls_block
