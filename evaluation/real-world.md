# Read-only scans of public repositories

The clones are not part of this repository. They were shallow clones under a temporary directory and were not committed. The scanner was not given permission to execute their code. No network call was made by the scanner. Counts below are from the scan after the two pattern tightenings described in the spot check.

| language | repository | files scanned | findings | seconds | incomplete | large skipped | binary skipped |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: |
| Python | paramiko/paramiko | 178 | 33 | 0.26 | no | 0 | 3 |
| JavaScript | auth0/node-jsonwebtoken | 70 | 15 | 0.06 | no | 0 | 0 |
| Go | golang/crypto | 370 | 140 | 1.36 | no | 0 | 2 |
| Java | apache/httpcomponents-client | 1257 | 19 | 2.01 | no | 0 | 2 |
| C# | sshnet/SSH.NET | 993 | 75 | 1.45 | no | 4 | 15 |
| Rust | RustCrypto/RSA | 88 | 46 | 0.14 | no | 0 | 9 |

None of the scans crashed. Symlinks were not followed. Files over the size guard and files with a NUL byte were skipped and counted.

The rule ids in the table and the spot check below are from the scan before signatures, key generation, and imports were split from key establishment. A later scan of three repositories is in the next section.

## Scan after the signature split

Read-only scan after signatures, key generation, and imports were split from key establishment. The clones were temporary and were not committed. The scanner did not execute their code and did not open a network connection.

| repository | files scanned | findings | of which hndl | seconds | large skipped | binary skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| golang-jwt/jwt | 73 | 23 | 0 | 0.08 | 0 | 0 |
| digitalbazaar/forge | 163 | 35 | 0 | 0.50 | 0 | 1 |
| pyca/pynacl | 737 | 119 | 78 | 1.02 | 3 | 3 |

Checked lines:

| repository | location | rule | hndl | verdict |
| --- | --- | --- | --- | --- |
| golang-jwt/jwt | rsa.go:6 | go.rsa_import | false | Import of `crypto/rsa`. Not ciphertext. |
| golang-jwt/jwt | rsa.go:88 | go.rsa_sign | false | `rsa.SignPKCS1v15`. A signature, not key establishment. |
| digitalbazaar/forge | lib/rsa.js:910 | js.rsa_keygen | false | `pki.rsa.generateKeyPair`. Key generation. |
| digitalbazaar/forge | lib/rsa.js:988 | js.rsa_sign | false | `RSASSA-PKCS1-v1_5`. A signature. |
| digitalbazaar/forge | package.json:2 | none | | `"name": "node-forge"` is the package's own name. Not reported as `dep.node`. |
| pyca/pynacl | src/nacl/public.py | py.nacl_box | true | `crypto_box_PUBLICKEYBYTES`. Curve25519 box. |
| pyca/pynacl | src/nacl/signing.py | py.nacl_sign | false | `class SigningKey` and `crypto_sign_PUBLICKEYBYTES`. Ed25519. |
| pyca/pynacl | tests/test_bindings.py | py.nacl_box and py.nacl_sign | true and false | `crypto_box_keypair` and `crypto_sign_keypair`. |

The 78 harvest-now findings in PyNaCl are `crypto_box_*` calls. The 41 others are `crypto_sign_*` or `class SigningKey`. None of the signature or import findings in these three trees are marked harvest-now.

## Spot check

Twenty lines were opened and compared with the finding. Private-key bodies were not copied into this note.

| repository | location | rule | verdict |
| --- | --- | --- | --- |
| paramiko | tests/_support/ecdsa-256.key:1 | pem.private_key | Correct. The line is an EC private-key header. The body was not recorded. |
| paramiko | paramiko/rsakey.py:143 | py.rsa | Correct RSA signature (`padding.PKCS1v15` on `sign`). The HNDL flag is conservative: this call signs, it does not encrypt. |
| paramiko | paramiko/kex_ecdh_nist.py:71 | py.ecdh | Correct. `exchange(ec.ECDH(), ...)`. |
| paramiko | paramiko/ecdsakey.py:224 | py.ecdsa | Correct. `ec.ECDSA(...)` passed to `sign`. |
| paramiko | tests/test_kex.py:142 | py.xdh | Correct. `x25519.X25519PrivateKey.from_private_bytes` in a test. |
| node-jsonwebtoken | test/dsa-private.pem:1 | pem.private_key | Correct DSA private-key header. Body not recorded. |
| node-jsonwebtoken | test/async_sign.tests.js:64 | js.rsa | Correct. `generateKeyPairSync('rsa', ...)`. |
| golang/crypto | acme/acme.go:25 | go.ecdsa | Correct import of `crypto/ecdsa`. |
| golang/crypto | ocsp/ocsp.go:16 | go.sha1 | Correct. Blank import of `crypto/sha1`, which registers that hash. |
| golang/crypto | acme/acme.go:787 | go.ecdsa | Correct after a fix. The line is `ecdsa.GenerateKey(elliptic.P256(), ...)`. The first scan also labeled it ECDH because `elliptic.P256` was treated as key agreement. That pattern was removed. The re-scan reports only `go.ecdsa`. |
| golang/crypto | acme/autocert/autocert.go:18 | go.rsa | Correct import of `crypto/rsa`. |
| golang/crypto | acme/jws_test.go:37 | pem.private_key | Correct. A test raw string begins with an RSA private-key header. Body not recorded. |
| httpcomponents-client | SSLConnectionSocketFactory.java:309 | java.tls_block | Not a block. The call is `setEnabledProtocols(supportedProtocols)` with no version literal. The first scan flagged every `setEnabledProtocols` call. The rule now requires a TLS version literal on the same line. The re-scan does not flag this line. |
| httpcomponents-client | TlsHandshakeTimeoutServer.java:93 | java.tls_block | Correct. `setEnabledProtocols(new String[]{ "TLSv1.2" })`. |
| httpcomponents-client | NTLMEngineImpl.java:576 | java.des | Correct. `Cipher.getInstance("DES/ECB/NoPadding")`. |
| httpcomponents-client | NTLMEngineImpl.java:604 | java.rc4 | Correct. `Cipher.getInstance("RC4")`. |
| httpcomponents-client | NTLMEngineImpl.java:1828 | java.md5 | Correct. `MessageDigest.getInstance("MD5")`. |
| SSH.NET | MD5Extensions.cs:11 | cs.md5 | Correct. `MD5.Create()`. |
| SSH.NET | KeyExchangeECCurve25519.net10.cs:16 | cs.ecdh | Correct key establishment. `ECDiffieHellman.Create()` for Curve25519. |
| SSH.NET | RsaKey.cs:152 | cs.rsa | Correct. `RSA.Create()`. |

A keystore hit, `httpclient5-testing/.../test-ca.keystore`, was checked by filename only. The scanner did not read it. The extension rule is doing what it says.

After the two tightenings, 18 of these 20 lines were right on the first scan. The ECDSA `P256` line and the Java protocol-forwarding call were the two that were wrong, and the re-scan matches the corrected reading.
