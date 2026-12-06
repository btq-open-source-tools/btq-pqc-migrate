# Stack notes

Use only the calls below. If the user's version is older than the one named here, say so and do not invent an API. Pages and dates are listed in `SOURCES.md`.

## Python

The `ssl` module uses the OpenSSL it is linked to. OpenSSL 3.5.0, released 8 April 2025, adds ML-KEM, ML-DSA, and SLH-DSA, and its default TLS key shares are X25519MLKEM768 and X25519. Do not set `ssl.OP_NO_TLSv1_3` or a group list that drops X25519MLKEM768.

The `cryptography` 47.0.0 changelog (24 April 2026) adds ML-KEM and ML-DSA when the backend is AWS-LC or BoringSSL. The 48.0.0 changelog (4 May 2026) adds them when the backend is OpenSSL 3.5.0 or later, including the published wheels. The library documents `cryptography.hazmat.primitives.asymmetric.mlkem`, including `MLKEM768PrivateKey.generate`, `encapsulate`, and `decapsulate`. Call that module. Do not reimplement FIPS 203.

## Node.js

The Node.js 24.7.0 release notes (27 August 2025) add ML-KEM through `crypto.encapsulate` and `crypto.decapsulate`, and ML-DSA through `crypto.sign` and `crypto.verify`. The v22 to v24 migration guide says prebuilt Node.js 24 binaries include OpenSSL 3.5.

This skill does not claim that Node negotiates X25519MLKEM768 by default. Check `process.versions.openssl` and any explicit curve or group setting, then confirm with the TLS check against a host the user named.

## Go

Go 1.24 (February 2025) adds `crypto/mlkem` for ML-KEM-768 and ML-KEM-1024 as specified in FIPS 203. `crypto/tls` enables `X25519MLKEM768` by default when `Config.CurvePreferences` is nil. `GODEBUG=tlsmlkem=0` reverts that default. Support for the experimental `X25519Kyber768Draft00` was removed. RFC 10024 obsoletes that pre-standard code point. Do not bring it back.

Go 1.26 (February 2026) enables `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` by default. Disable them with `CurvePreferences` or `GODEBUG=tlssecpmlkem=0`.

Leave `CurvePreferences` empty when the Go version is 1.24 or later and the user wants the default hybrid. A classical-only list turns the hybrid off.

## Java

JEP 527, delivered in JDK 27, adds three TLS 1.3 hybrid groups: X25519MLKEM768 (on by default and first), SecP256r1MLKEM768, and SecP384r1MLKEM1024 (available, not on by default). The default list in that JEP starts with X25519MLKEM768 and also offers x25519. Clients offer those two key shares. Set groups with `jdk.tls.namedGroups` or `SSLParameters.setNamedGroups`. A list that omits the hybrid opts out.

JEP 527 says the platform already had a KEM API and an ML-KEM algorithm before this TLS work. Those earlier documents were not fetched, so this skill does not name them or their calls.

## .NET

The .NET 10 libraries page documents `System.Security.Cryptography.MLKem`, `MLDsa`, and `SlhDsa` for FIPS 203, FIPS 204, and FIPS 205. Generate a key with `MLKem.GenerateKey(MLKemAlgorithm.MLKem768)` and check `MLKem.IsSupported` first. The page says the algorithms are available where the system libraries are OpenSSL 3.5 or later, or Windows CNG with PQC support. It marks `MLDsa`, `SlhDsa`, and `CompositeMLDsa` experimental under `SYSLIB5006`, and says some `MLKem` methods are experimental. Do not wrap those types in a new primitive.

## Rust

The rustls 0.23.22 release notes (30 January 2025) add X25519MLKEM768 for the `aws-lc-rs` provider. It is on by default at a low priority. The `prefer-post-quantum` feature makes that group the most preferred. This skill does not claim that a later rustls release changed the default. That later note was not read.

## SSH

OpenSSH 9.0 (8 April 2022) uses `sntrup761x25519-sha512@openssh.com` by default. OpenSSH 9.9 (19 September 2024) adds `mlkem768x25519-sha256`, available by default, and also offers the name `sntrup761x25519-sha512`. OpenSSH 10.0 (9 April 2025) uses `mlkem768x25519-sha256` by default for key agreement. Do not set `KexAlgorithms` to a list that drops both hybrids.

## CNSA 2.0 and the general default

NIST IR 8547 recommends ML-KEM-768 as the default parameter set. The NSA CNSA 2.0 FAQ dated October 2026, version 2.2, specifies ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) for National Security Systems at all classification levels, AES-256, and SHA-384 or SHA-512. It also allows LMS and XMSS from SP 800-208 for firmware and software signing, and it says ML-DSA may be used for those signatures too. From SP 800-208, the FAQ says only LMS and XMSS are approved for NSS. The multi-tree algorithms HSS and XMSSMT are not allowed. SLH-DSA is not part of CNSA and is not approved for any use in NSS. SLH-DSA remains a NIST signature in FIPS 205 for uses outside that FAQ.

The FAQ states: by 1 January 2027, CNSA 2.0 algorithms are required in new acquisitions for NSS; by 31 December 2030, NSS equipment and services that cannot support CNSA 2.0 must be phased out unless an exception is granted; by 31 December 2031, CNSA 2.0 algorithms are mandated for use for full quantum resistance for NSS, unless otherwise noted.

X25519MLKEM768 is the hybrid this skill prefers for general TLS. It uses ML-KEM-768, not the CNSA ML-KEM-1024 parameter set. Say that difference. Do not describe a commercial application as CNSA compliant.

## What not to flag as the public-key transition

IR 8547 says NIST-approved symmetric primitives with at least 128 bits of classical security are believed to meet at least Category 1, and that some symmetric standards at the 112-bit level will be disallowed in 2030, pointing to SP 800-131A. This skill does not restate SP 800-131A. The scanner's low-severity hits for MD5, SHA-1, DES, Triple-DES, and RC4 are legacy algorithms, not harvest-now-decrypt-later findings.
