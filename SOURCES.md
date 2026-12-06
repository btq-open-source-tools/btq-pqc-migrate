# Sources

Accessed 2026-12-06. A sentence in the skill, the stack notes, or the README is limited to what these pages say. This file is not an endorsement by any of the publishers.

## Identifier index

- RFC 10024
- FIPS 203
- FIPS 204
- FIPS 205
- FIPS 186
- NIST IR 8547
- SP 800-56A
- SP 800-56B
- SP 800-131A
- SP 800-208
- JEP 527

## NIST

NIST IR 8547, Transition to Post-Quantum Cryptography Standards, October 2026.

- https://csrc.nist.gov/pubs/ir/8547/final
- https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf

Used for: the sentence that NIST will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035; the harvest-now-decrypt-later description; Table 2 (ECDSA, EdDSA, and RSA signatures, cited there to FIPS 186); Table 4 (finite-field DH and MQV, elliptic-curve DH and MQV under SP 800-56A, and RSA key establishment under SP 800-56B); the recommendation to use ML-KEM-768 as the default parameter set; ML-KEM-512, ML-KEM-768, and ML-KEM-1024 with categories 1, 3, and 5; the statement that symmetric primitives with at least 128 bits of classical security are believed to meet at least Category 1; the statement that some 112-bit symmetric standards will be disallowed in 2030, with a pointer to SP 800-131A; the statement that HQC was selected and becomes approved after its FIPS is published; the description of hybrid techniques as transitional.

FIPS 186, SP 800-56A, SP 800-56B, and SP 800-131A are named by that report. Those publications were not fetched separately. The skill does not add claims from them beyond the sentences above.

FIPS 203, Module-Lattice-Based Key-Encapsulation Mechanism Standard, 13 August 2024. Parameter sets ML-KEM-512, ML-KEM-768, and ML-KEM-1024.

- https://csrc.nist.gov/pubs/fips/203/final
- https://doi.org/10.6028/NIST.FIPS.203

FIPS 204, Module-Lattice-Based Digital Signature Standard, 13 August 2024. Algorithm name ML-DSA.

- https://csrc.nist.gov/pubs/fips/204/final
- https://doi.org/10.6028/NIST.FIPS.204

FIPS 205, Stateless Hash-Based Digital Signature Standard, 13 August 2024. Algorithm name SLH-DSA.

- https://csrc.nist.gov/pubs/fips/205/final
- https://doi.org/10.6028/NIST.FIPS.205

The CSRC page for FIPS 203, as read on this date, includes a planning note dated 17 November 2025 that an issue will be corrected in a future update. The skill tells the reader to use the current NIST text. The errata spreadsheet was not fetched, so the skill does not describe the issue.

## IETF

RFC 10024, Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3, August 2026, Standards Track.

- https://www.rfc-editor.org/rfc/rfc10024
- https://www.rfc-editor.org/rfc/rfc10024.txt

Used for: the groups X25519MLKEM768 (value 4588, Recommended Y), SecP256r1MLKEM768 (value 4587, Recommended N), and SecP384r1MLKEM1024 (value 4589, Recommended N); the statement that these are TLS 1.3 groups; the hybrid definition printed in that RFC; the obsolete pre-standard code points X25519Kyber768Draft00 (25497) and SecP256r1Kyber768Draft00 (25498).

## NSA

Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ, document header October 2026, version 2.2.

- https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF

Used for: ML-KEM-1024 (FIPS 203) and ML-DSA-87 (FIPS 204) for NSS at all classification levels; AES-256; SHA-384 or SHA-512; LMS and XMSS under SP 800-208 for firmware and software signing, with ML-DSA also allowed for those signatures. From SP 800-208, the FAQ says only LMS and XMSS are approved for NSS. The multi-tree algorithms HSS and XMSSMT are not allowed. SLH-DSA is not part of CNSA and is not approved for any use in NSS. The dates 1 January 2027, 31 December 2030, and 31 December 2031 as printed in the Timeframe section. SP 800-208 was not fetched separately.

## OpenSSL

OpenSSL 3.5.0 release notes, 8 April 2025.

- https://openssl.org/news/openssl-3.5-notes/

Used for: support for ML-KEM, ML-DSA, and SLH-DSA; default TLS key shares X25519MLKEM768 and X25519.

The 3.5.0 `s_client` callback prints `Negotiated TLS1.3 group:` when `SSL_get_peer_tmp_key` fails on TLS 1.3, and otherwise prints `Peer Temp Key:`. `-brief` calls that printer.

- https://github.com/openssl/openssl/blob/openssl-3.5.0/apps/lib/s_cb.c
- https://docs.openssl.org/3.5/man1/openssl-s_client/ for `-brief` and `-groups`

## OpenSSH

Release notes.

- https://www.openssh.com/releasenotes.html

Used for: OpenSSH 9.0 (8 April 2022) default `sntrup761x25519-sha512@openssh.com`; OpenSSH 9.9 (19 September 2024) adds `mlkem768x25519-sha256` and the name `sntrup761x25519-sha512`; OpenSSH 10.0 (9 April 2025) uses `mlkem768x25519-sha256` by default for key agreement.

## Language runtimes

Go 1.24 release notes, February 2025. https://go.dev/doc/go1.24

Used for: `crypto/mlkem` (ML-KEM-768 and ML-KEM-1024); default `crypto/tls` `X25519MLKEM768` when `CurvePreferences` is nil; `GODEBUG=tlsmlkem=0`; removal of `X25519Kyber768Draft00`.

Go 1.26 release notes, February 2026. https://go.dev/doc/go1.26

Used for: default `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, disabled with `CurvePreferences` or `GODEBUG=tlssecpmlkem=0`.

JEP 527, Post-Quantum Hybrid Key Exchange for TLS 1.3, status Closed / Delivered, release 27. https://openjdk.org/jeps/527

Used for: the three hybrid groups, the default order, `jdk.tls.namedGroups`, and `SSLParameters.setNamedGroups`. The JEP says a KEM API and an ML-KEM algorithm already existed. Those earlier documents were not fetched, and their numbers are not used.

.NET 10 libraries. https://learn.microsoft.com/en-us/dotnet/core/whats-new/dotnet-10/libraries

Used for: `MLKem`, `MLDsa`, and `SlhDsa`; `MLKem.GenerateKey(MLKemAlgorithm.MLKem768)`; `IsSupported`; availability on OpenSSL 3.5 or later or Windows CNG with PQC support; experimental marking `SYSLIB5006`.

`cryptography` 47.0.0 changelog, 24 April 2026. https://cryptography.io/en/47.0.0/changelog/

`cryptography` 48.0.0 changelog, 4 May 2026. https://cryptography.io/en/48.0.0/changelog/

ML-KEM module page. https://cryptography.io/en/latest/hazmat/primitives/asymmetric/mlkem/

Used for: backend availability and the `mlkem` module names `MLKEM768PrivateKey.generate`, `encapsulate`, and `decapsulate`.

Node.js 24.7.0, 27 August 2025. https://nodejs.org/en/blog/release/v24.7.0

Used for: `crypto.encapsulate`, `crypto.decapsulate`, and ML-DSA in `crypto.sign` and `crypto.verify`.

Node.js v22 to v24 migration guide. https://nodejs.org/en/blog/migrations/v22-to-v24

Used for: prebuilt Node.js 24 includes OpenSSL 3.5. No Node.js release note read for this skill says that Node negotiates X25519MLKEM768 by default, so the skill does not claim that.

rustls 0.23.22, 30 January 2025. https://github.com/rustls/rustls/releases/tag/v/0.23.22

Used for: X25519MLKEM768 with the `aws-lc-rs` provider, on by default at low priority, and the `prefer-post-quantum` feature. A later rustls default was not read and is not claimed.

## Plugin layout

Claude Code plugin manifest, marketplace file, install commands, and skill frontmatter, read so the package layout and the install lines match the current loader.

- https://code.claude.com/docs/en/plugins/manifest-reference
- https://code.claude.com/docs/en/plugins/install
- https://code.claude.com/docs/en/plugins/marketplace-reference
- https://code.claude.com/docs/en/plugins/create-marketplace
- https://code.claude.com/docs/en/skills

Used for: `plugin.json` fields, `marketplace.json` at `.claude-plugin/marketplace.json` with `name`, `owner`, and `plugins`, and a relative plugin source of `.` for this repository root. The install page says `claude plugin install <name> --marketplace <owner/repo>` adds the marketplace and installs in one step on Claude Code v2.1.292 or later, and `/plugin install <name> --marketplace <owner/repo>` does that in a session on v2.1.275 or later. `/plugin marketplace add <owner/repo>` then `/plugin install <name>@<marketplace>` is the two-step form.

## Left out

These were seen in search results or early-access notes and are not used as guidance:

- A Node.js default hybrid TLS group. Not in the Node.js pages above.
- A rustls release after 0.23.22 making the hybrid the default. Not read.
- JDK 28 early-access notes about ML-DSA in TLS. Not used, because the page is early-access.
- The text of FIPS 186, SP 800-56A, SP 800-56B, SP 800-131A, and SP 800-208, beyond the citations above.
- Any claim that this repository is certified, compliant, or quantum-proof.
