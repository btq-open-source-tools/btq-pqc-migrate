crypto.generateKeyPairSync("rsa", { modulusLength: 2048 })  // btq-expect: js.rsa_keygen
pki.rsa.generateKeyPair = function(bits, e, options, callback) {  // btq-expect: js.rsa_keygen
name: 'RSASSA-PKCS1-v1_5',  // btq-expect: js.rsa_sign
name: 'RSA-OAEP',  // btq-expect: js.rsa_encrypt
crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])  // btq-expect: js.ecdsa
crypto.createECDH("prime256v1")  // btq-expect: js.ecdh
crypto.generateKeyPairSync("ed25519")  // btq-expect: js.eddsa
crypto.generateKeyPairSync("x25519")  // btq-expect: js.xdh
crypto.generateKeyPairSync("dsa", { modulusLength: 2048 })  // btq-expect: js.dsa
crypto.createDiffieHellman(2048)  // btq-expect: js.dh
crypto.createHash("md5")  // btq-expect: js.md5
crypto.createHash("sha1")  // btq-expect: js.sha1
crypto.createCipheriv("des-cbc", key, iv)  // btq-expect: js.des
crypto.createCipheriv("des-ede3-cbc", key, iv)  // btq-expect: js.3des
crypto.createCipheriv("rc4", key, iv)  // btq-expect: js.rc4
crypto.constants.SSL_OP_NO_TLSv1_3  // btq-expect: js.tls_block
