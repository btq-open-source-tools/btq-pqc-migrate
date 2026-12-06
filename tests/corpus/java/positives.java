KeyPairGenerator.getInstance("RSA")  // btq-expect: java.rsa_keygen
Signature.getInstance("SHA256withRSA")  // btq-expect: java.rsa_sign
Cipher.getInstance("RSA/ECB/PKCS1Padding")  // btq-expect: java.rsa_encrypt
Signature.getInstance("SHA256withECDSA")  // btq-expect: java.ecdsa
KeyAgreement.getInstance("ECDH")  // btq-expect: java.ecdh
Signature.getInstance("Ed25519")  // btq-expect: java.eddsa
KeyAgreement.getInstance("X25519")  // btq-expect: java.xdh
KeyPairGenerator.getInstance("DSA")  // btq-expect: java.dsa
KeyAgreement.getInstance("DH")  // btq-expect: java.dh
MessageDigest.getInstance("MD5")  // btq-expect: java.md5
MessageDigest.getInstance("SHA-1")  // btq-expect: java.sha1
Cipher.getInstance("DES/CBC/PKCS5Padding")  // btq-expect: java.des
Cipher.getInstance("DESede/CBC/PKCS5Padding")  // btq-expect: java.3des
Cipher.getInstance("RC4")  // btq-expect: java.rc4
ssl.setEnabledProtocols(new String[] {"TLSv1.2"})  // btq-expect: java.tls_block
