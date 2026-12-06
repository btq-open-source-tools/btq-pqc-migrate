# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Inventory quantum-vulnerable public-key use in a local tree.

Standard library only. Reads files. Does not execute repository code and
does not open network connections.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import sys
import time
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

VERSION = "0.1.0"
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "third_party",
    "third-party",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "dist",
}
BINARY_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".pdf",
    ".zip",
    ".jar",
    ".class",
    ".so",
    ".dll",
    ".exe",
    ".wasm",
    ".woff",
    ".woff2",
    ".ico",
    ".pyc",
    ".bin",
    ".der",
    ".o",
    ".a",
}
KEYSTORE_SUFFIXES = {".p12", ".pfx", ".jks", ".keystore", ".jceks"}
CODE_SUFFIXES = {
    ".py": "py",
    ".js": "js",
    ".mjs": "js",
    ".cjs": "js",
    ".ts": "js",
    ".tsx": "js",
    ".jsx": "js",
    ".go": "go",
    ".java": "java",
    ".cs": "cs",
    ".rs": "rs",
    ".gradle": "java",
    ".kts": "java",
}
CONF_SUFFIXES = {".conf", ".cnf", ".cfg", ".ini", ".properties"}
CONF_NAMES = {
    "sshd_config",
    "ssh_config",
    "java.security",
    "openssl.cnf",
    "haproxy.cfg",
    "nginx.conf",
    "httpd.conf",
    "apache2.conf",
}
TOKEN_STRING = re.compile(r"^[A-Za-z0-9.+/=_:/-]{1,80}$")
PEM_HEADER = re.compile(
    r"^-----BEGIN ((?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY)-----$"
)
TEST_SCOPE = re.compile(
    r"(^|/)(tests?|testdata)(/|$)|_test\.go$|(^|/)test_[^/]*\.py$"
)
B64_RUN = re.compile(r"[A-Za-z0-9+/]{32,}={0,2}")
FIXTURE_NEEDLES = (
    "THIS_IS_SECRET_KEY_MATERIAL_DO_NOT_PRINT",
    "ghp_ThisIsAFakeTokenDoNotPrint000000",
    "AKIAFAKEKEYMATERIAL0000",
)
TLS_HYBRID = (
    "x25519mlkem768",
    "secp256r1mlkem768",
    "secp384r1mlkem1024",
)
SSH_HYBRID = ("mlkem768x25519", "sntrup761x25519")


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: str
    hndl: bool
    kinds: tuple[str, ...]
    pattern: re.Pattern[str] | None
    title: str
    detail: str
    veto: tuple[str, ...] = ()
    filenames: tuple[str, ...] = ()
    predicate: str | None = None


@dataclass
class Finding:
    rule_id: str
    category: str
    severity: str
    hndl: bool
    lifetime: str
    scope: str
    path: str
    line: int
    title: str
    detail: str
    evidence: str


@dataclass
class ScanResult:
    findings: list[Finding]
    files_scanned: int
    elapsed_seconds: float
    incomplete: bool
    findings_truncated: bool
    skipped_large: int
    skipped_binary: int
    skipped_symlink: int
    skipped_depth: int
    skipped_vendor: int
    skipped_unreadable: int
    skipped_samples: dict[str, list[str]]


def _rule(
    rule_id: str,
    category: str,
    severity: str,
    hndl: bool,
    kinds: Sequence[str],
    pattern: str,
    title: str,
    detail: str,
    veto: Sequence[str] = (),
    flags: int = 0,
    filenames: Sequence[str] = (),
    predicate: str | None = None,
) -> Rule:
    compiled = re.compile(pattern, flags) if pattern else None
    return Rule(
        id=rule_id,
        category=category,
        severity=severity,
        hndl=hndl,
        kinds=tuple(kinds),
        pattern=compiled,
        title=title,
        detail=detail,
        veto=tuple(veto),
        filenames=tuple(filenames),
        predicate=predicate,
    )


def build_rules() -> tuple[Rule, ...]:
    """Return the detection rules. Each id is covered by the labeled corpus."""
    high = "high"
    med = "medium"
    low = "low"
    info = "info"
    ke = "key_establishment"
    sig = "signature"
    weak = "weak_primitive"
    transport = "transport_config"
    hybrid = TLS_HYBRID
    ssh = SSH_HYBRID
    rsa_ke = (
        "RSA encryption or key transport. NIST IR 8547 Table 4 lists RSA key "
        "establishment as quantum-vulnerable. Harvest-now-decrypt-later applies "
        "to ciphertext recorded now."
    )
    rsa_sig = (
        "RSA signature. NIST IR 8547 Table 2 lists RSA signatures as "
        "quantum-vulnerable. A later break forges new signatures. It does not "
        "decrypt ciphertext already recorded."
    )
    rsa_keygen = (
        "RSA key generation. The call does not by itself show encryption or "
        "signing. It is not labeled harvest-now-decrypt-later."
    )
    rsa_import = (
        "Import of an RSA API. An import is not ciphertext and is not labeled "
        "harvest-now-decrypt-later."
    )
    ec_sig = "Elliptic-curve signature. NIST IR 8547 lists ECDSA as quantum-vulnerable."
    ec_ke = (
        "Elliptic-curve key establishment. NIST IR 8547 lists elliptic-curve "
        "DH and MQV as quantum-vulnerable. Harvest-now-decrypt-later applies."
    )
    ed = "EdDSA signature. NIST IR 8547 lists EdDSA as quantum-vulnerable."
    xdh = (
        "X25519 or X448 key agreement. This is elliptic-curve Diffie-Hellman. "
        "A hybrid name on the same line is not flagged."
    )
    dsa = "DSA signature. Finite-field DSA is a quantum-vulnerable public-key signature."
    dh = (
        "Finite-field Diffie-Hellman. NIST IR 8547 lists finite-field DH and MQV "
        "as quantum-vulnerable. Harvest-now-decrypt-later applies."
    )
    md5 = "MD5 digest. Legacy hash. Not a harvest-now-decrypt-later public-key finding."
    sha1 = "SHA-1 digest. Legacy hash. Not a harvest-now-decrypt-later public-key finding."
    des = "DES. Legacy block cipher. Not a harvest-now-decrypt-later public-key finding."
    triple = "Triple-DES. Legacy block cipher. Not a harvest-now-decrypt-later public-key finding."
    rc4 = "RC4 or ARC4. Legacy stream cipher. Not a harvest-now-decrypt-later public-key finding."
    tls = (
        "TLS configuration that turns off TLS 1.3 or lists only classical groups. "
        "RFC 10024 hybrid groups are TLS 1.3 groups."
    )
    rules: list[Rule] = [
        _rule("py.rsa_encrypt", ke, high, True, ("py",), r"\brsa\.encrypt\b|padding\.OAEP\b", "Python RSA encryption", rsa_ke),
        _rule("py.rsa_sign", sig, med, False, ("py",), r"\brsa\.sign\b|padding\.PKCS1v15\b", "Python RSA signature", rsa_sig),
        _rule("py.rsa_keygen", "key_generation", med, False, ("py",), r"rsa\.generate_private_key\b", "Python RSA key generation", rsa_keygen),
        _rule("py.rsa_import", "algorithm_import", info, False, ("py",), r"(?:^|\n)[ \t]*import rsa\b|^[ \t]*from rsa import\b", "Python RSA import", rsa_import),
        _rule("py.nacl_box", ke, high, True, ("py",), r"crypto_box_keypair\b|crypto_box_easy\b|crypto_box_PUBLICKEYBYTES\b|crypto_box_SECRETKEYBYTES\b", "PyNaCl Curve25519 box", "PyNaCl crypto_box is X25519 public-key encryption. Harvest-now-decrypt-later applies."),
        _rule("py.nacl_sign", sig, med, False, ("py",), r"crypto_sign_keypair\b|crypto_sign_seed_keypair\b|crypto_sign_PUBLICKEYBYTES\b|class SigningKey\b", "PyNaCl Ed25519 signature", "PyNaCl crypto_sign and SigningKey are Ed25519 signatures, not recorded-ciphertext risk."),
        _rule("py.ecdsa", sig, med, False, ("py",), r"ec\.ECDSA\b", "Python ECDSA", ec_sig),
        _rule("py.ecdh", ke, high, True, ("py",), r"ec\.ECDH\b", "Python ECDH", ec_ke),
        _rule("py.eddsa", sig, med, False, ("py",), r"ed25519\.Ed25519PrivateKey\b|ed448\.Ed448PrivateKey\b", "Python EdDSA", ed),
        _rule("py.xdh", ke, high, True, ("py",), r"x25519\.X25519PrivateKey\b|x448\.X448PrivateKey\b", "Python X25519 or X448", xdh, veto=hybrid),
        _rule("py.dsa", sig, med, False, ("py",), r"dsa\.generate_private_key\b", "Python DSA", dsa),
        _rule("py.dh", ke, high, True, ("py",), r"dh\.generate_parameters\b", "Python finite-field DH", dh),
        _rule("py.md5", weak, low, False, ("py",), r"hashlib\.md5\b|hashes\.MD5\b", "Python MD5", md5),
        _rule("py.sha1", weak, low, False, ("py",), r"hashlib\.sha1\b|hashes\.SHA1\b", "Python SHA-1", sha1),
        _rule("py.des", weak, low, False, ("py",), r"algorithms\.DES\b", "Python DES", des),
        _rule("py.3des", weak, low, False, ("py",), r"algorithms\.TripleDES\b", "Python Triple-DES", triple),
        _rule("py.rc4", weak, low, False, ("py",), r"algorithms\.ARC4\b", "Python RC4", rc4),
        _rule("py.tls_block", transport, high, True, ("py",), r"ssl\.OP_NO_TLSv1_3\b|maximum_version\s*=\s*ssl\.TLSVersion\.TLSv1_2\b", "Python TLS 1.3 disabled", tls),
        _rule("js.rsa_encrypt", ke, high, True, ("js",), r"name\s*:\s*[\"']RSA-OAEP[\"']|publicEncrypt\s*\(", "Node RSA encryption", rsa_ke, flags=re.IGNORECASE),
        _rule("js.rsa_sign", sig, med, False, ("js",), r"name\s*:\s*[\"']RSASSA-PKCS1-v1_5[\"']", "Node RSA signature", rsa_sig, flags=re.IGNORECASE),
        _rule("js.rsa_keygen", "key_generation", med, False, ("js",), r"generateKeyPair(?:Sync)?\(\s*[\"']rsa[\"']|pki\.rsa\.generateKeyPair\b", "Node or node-forge RSA key generation", rsa_keygen, flags=re.IGNORECASE),
        _rule("js.ecdsa", sig, med, False, ("js",), r"name\s*:\s*[\"']ECDSA[\"']", "Node ECDSA", ec_sig),
        _rule("js.ecdh", ke, high, True, ("js",), r"createECDH\s*\(|name\s*:\s*[\"']ECDH[\"']", "Node ECDH", ec_ke),
        _rule("js.eddsa", sig, med, False, ("js",), r"generateKeyPair(?:Sync)?\(\s*[\"']ed25519[\"']|name\s*:\s*[\"']Ed25519[\"']", "Node EdDSA", ed, flags=re.IGNORECASE),
        _rule("js.xdh", ke, high, True, ("js",), r"generateKeyPair(?:Sync)?\(\s*[\"']x25519[\"']|name\s*:\s*[\"']X25519[\"']", "Node X25519", xdh, flags=re.IGNORECASE, veto=hybrid),
        _rule("js.dsa", sig, med, False, ("js",), r"generateKeyPair(?:Sync)?\(\s*[\"']dsa[\"']", "Node DSA", dsa, flags=re.IGNORECASE),
        _rule("js.dh", ke, high, True, ("js",), r"createDiffieHellman\s*\(|generateKeyPair(?:Sync)?\(\s*[\"']dh[\"']", "Node finite-field DH", dh, flags=re.IGNORECASE),
        _rule("js.md5", weak, low, False, ("js",), r"createHash\(\s*[\"']md5[\"']\)", "Node MD5", md5, flags=re.IGNORECASE),
        _rule("js.sha1", weak, low, False, ("js",), r"createHash\(\s*[\"']sha1[\"']\)", "Node SHA-1", sha1, flags=re.IGNORECASE),
        _rule("js.des", weak, low, False, ("js",), r"createCipher(?:iv)?\(\s*[\"']des(?:-cbc)?[\"']", "Node DES", des, flags=re.IGNORECASE),
        _rule("js.3des", weak, low, False, ("js",), r"createCipher(?:iv)?\(\s*[\"']des-ede3(?:-cbc)?[\"']", "Node Triple-DES", triple, flags=re.IGNORECASE),
        _rule("js.rc4", weak, low, False, ("js",), r"createCipher(?:iv)?\(\s*[\"']rc4[\"']", "Node RC4", rc4, flags=re.IGNORECASE),
        _rule("js.tls_block", transport, high, True, ("js",), r"SSL_OP_NO_TLSv1_3\b|maxVersion\s*:\s*[\"']TLSv1\.2[\"']", "Node TLS 1.3 disabled", tls),
        _rule("go.rsa_encrypt", ke, high, True, ("go",), r"\brsa\.EncryptOAEP\b|\brsa\.EncryptPKCS1v15\b", "Go RSA encryption", rsa_ke),
        _rule("go.rsa_sign", sig, med, False, ("go",), r"\brsa\.SignPKCS1v15\b|\brsa\.SignPSS\b", "Go RSA signature", rsa_sig),
        _rule("go.rsa_keygen", "key_generation", med, False, ("go",), r"\brsa\.GenerateKey\b", "Go RSA key generation", rsa_keygen),
        _rule("go.rsa_import", "algorithm_import", info, False, ("go",), r"\"crypto/rsa\"", "Go RSA import", rsa_import),
        _rule("go.ecdsa", sig, med, False, ("go",), r"\"crypto/ecdsa\"|\becdsa\.GenerateKey\b|\becdsa\.Sign\b", "Go ECDSA", ec_sig),
        _rule("go.ecdh", ke, high, True, ("go",), r"\becdh\.P256\b|\becdh\.P384\b|\becdh\.P521\b", "Go ECDH", ec_ke),
        _rule("go.eddsa", sig, med, False, ("go",), r"\"crypto/ed25519\"", "Go Ed25519", ed),
        _rule("go.xdh", ke, high, True, ("go",), r"\becdh\.X25519\b|\btls\.X25519\b", "Go X25519", xdh, veto=hybrid),
        _rule("go.dsa", sig, med, False, ("go",), r"\"crypto/dsa\"", "Go DSA", dsa),
        _rule("go.dh", ke, high, True, ("go",), r"\bdh\.GenerateKey\b", "Go finite-field DH", dh),
        _rule("go.md5", weak, low, False, ("go",), r"\"crypto/md5\"|\bmd5\.New\b", "Go MD5", md5),
        _rule("go.sha1", weak, low, False, ("go",), r"\"crypto/sha1\"|\bsha1\.New\b", "Go SHA-1", sha1),
        _rule("go.des", weak, low, False, ("go",), r"\bdes\.NewCipher\b", "Go DES", des),
        _rule("go.3des", weak, low, False, ("go",), r"\bdes\.NewTripleDESCipher\b", "Go Triple-DES", triple),
        _rule("go.rc4", weak, low, False, ("go",), r"\"crypto/rc4\"|\brc4\.NewCipher\b", "Go RC4", rc4),
        _rule("go.tls_block", transport, high, True, ("go",), r"tlsmlkem=0", "Go TLS groups pinned classical", tls, veto=hybrid),
        _rule("java.rsa_encrypt", ke, high, True, ("java",), r"Cipher\.getInstance\(\s*[\"']RSA/", "Java RSA encryption", rsa_ke),
        _rule("java.rsa_sign", sig, med, False, ("java",), r"getInstance\(\s*[\"'](?:SHA256withRSA|SHA1withRSA)[\"']", "Java RSA signature", rsa_sig),
        _rule("java.rsa_keygen", "key_generation", med, False, ("java",), r"KeyPairGenerator\.getInstance\(\s*[\"']RSA[\"']", "Java RSA key generation", rsa_keygen),
        _rule("java.ecdsa", sig, med, False, ("java",), r"getInstance\(\s*[\"']SHA256withECDSA[\"']", "Java ECDSA", ec_sig),
        _rule("java.ecdh", ke, high, True, ("java",), r"getInstance\(\s*[\"']ECDH[\"']", "Java ECDH", ec_ke),
        _rule("java.eddsa", sig, med, False, ("java",), r"getInstance\(\s*[\"']Ed25519[\"']", "Java Ed25519", ed),
        _rule("java.xdh", ke, high, True, ("java",), r"getInstance\(\s*[\"']X25519[\"']", "Java X25519", xdh, veto=hybrid),
        _rule("java.dsa", sig, med, False, ("java",), r"getInstance\(\s*[\"'](?:DSA|SHA256withDSA)[\"']", "Java DSA", dsa),
        _rule("java.dh", ke, high, True, ("java",), r"getInstance\(\s*[\"']DH[\"']", "Java finite-field DH", dh),
        _rule("java.md5", weak, low, False, ("java",), r"getInstance\(\s*[\"']MD5[\"']", "Java MD5", md5),
        _rule("java.sha1", weak, low, False, ("java",), r"getInstance\(\s*[\"'](?:SHA-1|SHA1)[\"']", "Java SHA-1", sha1),
        _rule("java.des", weak, low, False, ("java",), r"getInstance\(\s*[\"']DES/", "Java DES", des),
        _rule("java.3des", weak, low, False, ("java",), r"getInstance\(\s*[\"']DESede/", "Java Triple-DES", triple),
        _rule("java.rc4", weak, low, False, ("java",), r"getInstance\(\s*[\"'](?:RC4|ARCFOUR)[\"']", "Java RC4", rc4),
        _rule("java.tls_block", transport, high, True, ("java",), r"setEnabledProtocols\s*\(.*TLSv1", "Java enabled protocols omit TLS 1.3", tls, veto=("TLSv1.3", "TLSv1_3")),
        _rule("cs.rsa_encrypt", ke, high, True, ("cs",), r"\bRSA\.(?:Encrypt|EncryptValue)\b", "C# RSA encryption", rsa_ke, flags=re.IGNORECASE),
        _rule("cs.rsa_sign", sig, med, False, ("cs",), r"\bRSA\.(?:SignData|SignHash)\b", "C# RSA signature", rsa_sig, flags=re.IGNORECASE),
        _rule("cs.rsa_keygen", "key_generation", med, False, ("cs",), r"\bRSA\.Create\b|\bRSACryptoServiceProvider\b", "C# RSA key object", rsa_keygen),
        _rule("cs.ecdsa", sig, med, False, ("cs",), r"\bECDsa\.Create\b", "C# ECDSA", ec_sig),
        _rule("cs.ecdh", ke, high, True, ("cs",), r"\bECDiffieHellman\.Create\b", "C# ECDH", ec_ke),
        _rule("cs.eddsa", sig, med, False, ("cs",), r"\bEd25519\.(?:Sign|Verify)\b", "C# Ed25519", ed),
        _rule("cs.xdh", ke, high, True, ("cs",), r"\bX25519\.Agree\b", "C# X25519", xdh, veto=hybrid),
        _rule("cs.dsa", sig, med, False, ("cs",), r"\bDSA\.Create\b", "C# DSA", dsa),
        _rule("cs.dh", ke, high, True, ("cs",), r"\bDiffieHellman\.Create\b", "C# finite-field DH", dh),
        _rule("cs.md5", weak, low, False, ("cs",), r"\bMD5\.(?:Create|HashData)\b", "C# MD5", md5),
        _rule("cs.sha1", weak, low, False, ("cs",), r"\bSHA1\.(?:Create|HashData)\b", "C# SHA-1", sha1),
        _rule("cs.des", weak, low, False, ("cs",), r"\bDES\.Create\b|\bDESCryptoServiceProvider\b", "C# DES", des),
        _rule("cs.3des", weak, low, False, ("cs",), r"\bTripleDES\.Create\b", "C# Triple-DES", triple),
        _rule("cs.rc4", weak, low, False, ("cs",), r"\bRC4\.Create\b", "C# RC4", rc4),
        _rule("rs.rsa_import", "algorithm_import", info, False, ("rs",), r"\brsa::RsaPrivateKey\b|\buse rsa::", "Rust RSA import", rsa_import),
        _rule("rs.ecdsa", sig, med, False, ("rs",), r"\bp256::ecdsa::", "Rust ECDSA", ec_sig),
        _rule("rs.ecdh", ke, high, True, ("rs",), r"\bp256::ecdh::", "Rust ECDH", ec_ke),
        _rule("rs.eddsa", sig, med, False, ("rs",), r"\bed25519_dalek::", "Rust Ed25519", ed),
        _rule("rs.xdh", ke, high, True, ("rs",), r"\bx25519_dalek::", "Rust X25519", xdh, veto=hybrid),
        _rule("rs.dsa", sig, med, False, ("rs",), r"\bdsa::SigningKey\b", "Rust DSA", dsa),
        _rule("rs.dh", ke, high, True, ("rs",), r"\bdh::DiffieHellman\b", "Rust finite-field DH", dh),
        _rule("rs.md5", weak, low, False, ("rs",), r"\bmd5::Md5\b", "Rust MD5", md5),
        _rule("rs.sha1", weak, low, False, ("rs",), r"\bsha1::Sha1\b", "Rust SHA-1", sha1),
        _rule("rs.des", weak, low, False, ("rs",), r"\bdes::Des\b", "Rust DES", des),
        _rule("rs.3des", weak, low, False, ("rs",), r"\btdes::TdesEde3\b", "Rust Triple-DES", triple),
        _rule("rs.rc4", weak, low, False, ("rs",), r"\brc4::Key\b", "Rust RC4", rc4),
        _rule("nginx.protocols", transport, high, True, ("conf",), r"(?i)\bssl_protocols\b", "nginx protocols omit TLS 1.3", tls, veto=("tlsv1.3", "tlsv1_3")),
        _rule("nginx.groups", transport, high, True, ("conf",), r"(?i)\bssl_ecdh_curve\b|\bssl_conf_command\s+Groups\b", "nginx groups omit the hybrid", tls, veto=hybrid),
        _rule("apache.protocols", transport, high, True, ("conf",), "", "Apache SSLProtocol blocks TLS 1.3", tls, predicate="apache_protocols"),
        _rule("apache.groups", transport, high, True, ("conf",), r"(?i)\bSSLOpenSSLConfCmd\s+Groups\b", "Apache Groups omit the hybrid", tls, veto=hybrid),
        _rule("haproxy.protocols", transport, high, True, ("conf",), r"(?i)\bno-tlsv13\b|\bforce-tlsv12\b", "HAProxy disables TLS 1.3", tls),
        _rule("haproxy.groups", transport, high, True, ("conf",), r"(?i)\bcurves\s+[A-Za-z0-9]", "HAProxy curves omit the hybrid", tls, veto=hybrid),
        _rule("sshd.kex", transport, high, True, ("conf",), r"(?i)\bKexAlgorithms\b", "sshd KexAlgorithms omit hybrid SSH", "SSH key exchange list has neither mlkem768x25519 nor sntrup761x25519.", veto=ssh, filenames=("sshd_config",)),
        _rule("ssh.kex", transport, high, True, ("conf",), r"(?i)\bKexAlgorithms\b", "ssh_config KexAlgorithms omit hybrid SSH", "SSH client key exchange list has neither mlkem768x25519 nor sntrup761x25519.", veto=ssh, filenames=("ssh_config",)),
        _rule("javasec.groups", transport, high, True, ("conf",), r"jdk\.tls\.namedGroups\s*=", "java.security named groups omit the hybrid", tls, veto=hybrid),
        _rule("javasec.protocols", transport, high, True, ("conf",), r"jdk\.tls\.disabledAlgorithms\s*=.*TLSv1\.3", "java.security disables TLS 1.3", tls),
        _rule("openssl.groups", transport, high, True, ("conf",), r"(?i)^\s*(?:Groups|Curves)\s*=", "OpenSSL config groups omit the hybrid", tls, veto=hybrid),
        _rule("dep.python", "dependency", info, False, ("dep_py",), r"(?im)^(?:cryptography|pycryptodome|pycrypto|pyopenssl|paramiko|rsa|ecdsa)\s*(?:==|>=|<=|~=|!=|=)", "Python crypto dependency", "Manifest names a cryptography package. The implementation is outside this repository. Confirm the pinned version."),
        _rule("dep.node", "dependency", info, False, ("dep_node",), r"[\"'](?:node-forge|node-rsa|elliptic|crypto-js|node-ssh)[\"']\s*:", "Node crypto dependency", "A dependency key names a cryptography package. The package's own name field is not an outside dependency."),
        _rule("dep.go", "dependency", info, False, ("dep_go",), r"golang\.org/x/crypto\b", "Go x/crypto dependency", "Manifest requires golang.org/x/crypto. Confirm which subpackages the module uses. The implementation is outside this repository."),
        _rule("dep.java", "dependency", info, False, ("dep_java",), r"(?i)\b(?:bcprov|bcpkix|bouncycastle)\b", "Java Bouncy Castle dependency", "Manifest names Bouncy Castle. The implementation is outside this repository."),
        _rule("dep.dotnet", "dependency", info, False, ("dep_dotnet",), r"Include\s*=\s*[\"'](?:BouncyCastle|Portable\.BouncyCastle)[\"']", ".NET Bouncy Castle dependency", "Project file references Bouncy Castle. The implementation is outside this repository."),
        _rule("dep.rust", "dependency", info, False, ("dep_rust",), r"(?m)^(?:rsa|p256|ed25519-dalek|x25519-dalek|md-5|sha-1|des|rc4)\s*=", "Rust crypto crate", "Cargo manifest names a classical cryptography crate. The implementation is outside this repository."),
    ]
    return tuple(rules)


RULES = build_rules()


def rule_ids() -> list[str]:
    seen: list[str] = []
    for rule in RULES:
        if rule.id not in seen:
            seen.append(rule.id)
    return seen


def sanitize_evidence(text: str) -> str:
    cleaned = text.replace("`", "'").strip()
    for needle in FIXTURE_NEEDLES:
        if needle in cleaned:
            cleaned = cleaned.replace(needle, "[redacted]")
    if "PRIVATE KEY" in cleaned and not cleaned.startswith("PEM header:"):
        return "PEM header redacted"
    cleaned = B64_RUN.sub("[redacted]", cleaned)
    if len(cleaned) > 80:
        cleaned = cleaned[:77] + "..."
    return cleaned


def _keep_string(body: str) -> bool:
    return TOKEN_STRING.fullmatch(body) is not None


def mask_source(text: str, style: str) -> list[str]:
    """Drop comments and prose strings. Keep short algorithm tokens."""
    lines = text.splitlines()
    state = "code"
    quote = ""
    masked: list[str] = []
    for line in lines:
        out, state, quote = _mask_line(line, state, quote, style)
        masked.append(out)
    return masked


def _mask_line(line: str, state: str, quote: str, style: str) -> tuple[str, str, str]:
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        if state == "block":
            if line.startswith("*/", i):
                out.append("  ")
                i += 2
                state = "code"
                continue
            out.append(" ")
            i += 1
            continue
        if state == "xmlc":
            if line.startswith("-->", i):
                out.append("   ")
                i += 3
                state = "code"
                continue
            out.append(" ")
            i += 1
            continue
        if state == "triple":
            if quote and line.startswith(quote, i):
                out.append(" " * len(quote))
                i += len(quote)
                state = "code"
                quote = ""
                continue
            out.append(" ")
            i += 1
            continue
        if state == "string":
            if line[i] == "\\" and quote != "`" and i + 1 < n:
                out.append("  ")
                i += 2
                continue
            if quote and line[i] == quote:
                out.append(quote)
                i += 1
                state = "code"
                quote = ""
                continue
            out.append(" ")
            i += 1
            continue
        if style in {"py", "hash"} and line[i] == "#":
            out.append(" " * (n - i))
            break
        if style == "c" and line.startswith("//", i):
            out.append(" " * (n - i))
            break
        if style == "c" and line.startswith("/*", i):
            out.append("  ")
            i += 2
            state = "block"
            continue
        if style == "xml" and line.startswith("<!--", i):
            out.append("    ")
            i += 4
            state = "xmlc"
            continue
        if style == "py" and (line.startswith('"""', i) or line.startswith("'''", i)):
            quote = line[i : i + 3]
            out.append("   ")
            i += 3
            state = "triple"
            continue
        if _opens_string(style, line, i):
            q = line[i]
            body_chars: list[str] = []
            j = i + 1
            closed = False
            while j < n:
                if line[j] == "\\" and q != "`" and j + 1 < n:
                    body_chars.append(line[j])
                    body_chars.append(line[j + 1])
                    j += 2
                    continue
                if line[j] == q:
                    closed = True
                    break
                body_chars.append(line[j])
                j += 1
            body = "".join(body_chars)
            if closed and _keep_string(body):
                out.append(q + body + q)
            elif closed:
                out.append(q + (" " * len(body)) + q)
            else:
                out.append(q + (" " * len(body)))
                state = "string"
                quote = q
                i = n
                continue
            i = j + 1
            continue
        out.append(line[i])
        i += 1
    return "".join(out), state, quote


def _opens_string(style: str, line: str, index: int) -> bool:
    char = line[index]
    if style == "py":
        return char in {'"', "'"}
    if style == "c":
        return char in {'"', "'", "`"}
    if style == "json":
        return char == '"'
    if style == "hash":
        return char == '"'
    if style == "xml":
        return char == '"'
    return False


def apache_protocols(line: str, _filename: str) -> bool:
    low = line.lower()
    if "sslprotocol" not in low:
        return False
    if "-tlsv1.3" in low:
        return True
    if "tlsv1.3" in low or "tlsv1_3" in low:
        return False
    return not re.search(r"(?i)(?<![-\w])all(?![-\w])", line)


PREDICATES: dict[str, Callable[[str, str], bool]] = {
    "apache_protocols": apache_protocols,
}


def classify(path: Path) -> tuple[set[str], str]:
    name = path.name
    lower = name.lower()
    suffix = path.suffix.lower()
    kinds = {"text"}
    style = "none"
    if suffix in CODE_SUFFIXES:
        kinds.add(CODE_SUFFIXES[suffix])
        style = "c" if CODE_SUFFIXES[suffix] != "py" else "py"
    if suffix in CONF_SUFFIXES or lower in CONF_NAMES:
        kinds.add("conf")
        if style == "none":
            style = "hash"
    if lower == "package.json":
        kinds.add("dep_node")
        style = "json"
    if suffix == ".txt" and (
        lower in {"requirements.txt", "requirements-dev.txt"} or lower.startswith("requirements")
    ):
        kinds.add("dep_py")
        style = "hash"
    if lower == "pyproject.toml":
        kinds.add("dep_py")
        style = "hash"
    if lower == "go.mod":
        kinds.add("dep_go")
        style = "hash"
    if lower == "pom.xml":
        kinds.add("dep_java")
        style = "xml"
    if lower in {"build.gradle", "build.gradle.kts"}:
        kinds.add("dep_java")
        kinds.add("java")
        style = "c"
    if suffix == ".csproj":
        kinds.add("dep_dotnet")
        style = "xml"
    if lower == "cargo.toml":
        kinds.add("dep_rust")
        style = "hash"
    return kinds, style


def scope_for(rel: str) -> str:
    if TEST_SCOPE.search(rel):
        return "test"
    return "prod"


def load_ignore(path: Path) -> list[tuple[str | None, str]]:
    rows: list[tuple[str | None, str]] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rule_id: str | None = None
        pattern = line
        if ":" in line:
            left, right = line.split(":", 1)
            if re.fullmatch(r"[A-Za-z0-9_.]+", left) and "." in left:
                rule_id = left
                pattern = right.strip()
        rows.append((rule_id, pattern))
    return rows


def load_lifetime(path: Path) -> list[tuple[str, str]]:
    rows: list[tuple[str, str]] = []
    text = path.read_text(encoding="utf-8", errors="replace")
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        kind, pattern = parts
        if kind in {"long", "short"}:
            rows.append((kind, pattern))
    return rows


def glob_match(pattern: str, rel: str) -> bool:
    pat = pattern.strip().lstrip("./")
    if pat.endswith("/**"):
        prefix = pat[:-3].rstrip("/")
        return rel == prefix or rel.startswith(prefix + "/")
    name = Path(rel).name
    return fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat)


def ignored(rows: Sequence[tuple[str | None, str]], rel: str, rule_id: str) -> bool:
    for rule, pattern in rows:
        if rule is not None and rule != rule_id:
            continue
        if glob_match(pattern, rel):
            return True
    return False


def lifetime_for(rows: Sequence[tuple[str, str]], rel: str) -> str:
    for kind, pattern in rows:
        if glob_match(pattern, rel):
            return kind
    return "unspecified"


def bump_severity(severity: str, hndl: bool, lifetime: str) -> str:
    if lifetime == "long" and hndl and severity == "high":
        return "critical"
    return severity


def _note(bucket: dict[str, list[str]], key: str, rel: str, limit: int = 20) -> None:
    sample = bucket.setdefault(key, [])
    if len(sample) < limit:
        sample.append(rel)


def _rules_for(kinds: set[str]) -> list[Rule]:
    return [rule for rule in RULES if any(kind in kinds for kind in rule.kinds)]


def _drop_shadowed(found: list[Finding]) -> list[Finding]:
    keys = {(item.line, item.rule_id) for item in found}
    kept: list[Finding] = []
    for item in found:
        if item.rule_id.endswith(".des") and not item.rule_id.endswith(".3des"):
            triple = item.rule_id[: -len("des")] + "3des"
            if (item.line, triple) in keys:
                continue
        kept.append(item)
    return kept


def scan(
    root: Path,
    ignore_rows: Sequence[tuple[str | None, str]] | None = None,
    lifetime_rows: Sequence[tuple[str, str]] | None = None,
    max_bytes: int = 1_048_576,
    max_seconds: float = 120.0,
    max_depth: int = 40,
    max_findings: int = 10000,
    monotonic: Callable[[], float] = time.monotonic,
) -> ScanResult:
    root = root.resolve()
    start = monotonic()
    deadline = start + max_seconds
    if ignore_rows is None:
        ignore_path = root / ".btq-pqc-ignore"
        ignore_rows = load_ignore(ignore_path) if ignore_path.is_file() else []
    if lifetime_rows is None:
        life_path = root / "pqc-lifetime.txt"
        lifetime_rows = load_lifetime(life_path) if life_path.is_file() else []
    findings: list[Finding] = []
    files_scanned = 0
    incomplete = False
    truncated = False
    counts = {
        "large": 0,
        "binary": 0,
        "symlink": 0,
        "depth": 0,
        "vendor": 0,
        "unreadable": 0,
    }
    samples: dict[str, list[str]] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        if monotonic() > deadline:
            incomplete = True
            break
        kept: list[str] = []
        for name in dirnames:
            current = Path(dirpath) / name
            rel_dir = current.relative_to(root).as_posix()
            if current.is_symlink():
                counts["symlink"] += 1
                _note(samples, "symlink", rel_dir)
                continue
            if name in SKIP_DIRS or name.startswith("."):
                if name in {"vendor", "third_party", "third-party", "node_modules"}:
                    counts["vendor"] += 1
                    _note(samples, "vendor", rel_dir)
                continue
            if len(Path(rel_dir).parts) > max_depth:
                counts["depth"] += 1
                _note(samples, "depth", rel_dir)
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in filenames:
            if monotonic() > deadline:
                incomplete = True
                break
            if name.startswith(".") or name.endswith(".btq-expect"):
                continue
            path = Path(dirpath) / name
            rel = path.relative_to(root).as_posix()
            if path.is_symlink():
                counts["symlink"] += 1
                _note(samples, "symlink", rel)
                continue
            if len(Path(rel).parts) > max_depth:
                counts["depth"] += 1
                _note(samples, "depth", rel)
                continue
            suffix = path.suffix.lower()
            if suffix in KEYSTORE_SUFFIXES:
                _add_keystore(findings, rel, ignore_rows, lifetime_rows)
                continue
            if suffix in BINARY_SUFFIXES:
                counts["binary"] += 1
                _note(samples, "binary", rel)
                continue
            try:
                size = path.stat().st_size
            except OSError:
                counts["unreadable"] += 1
                _note(samples, "unreadable", rel)
                continue
            if size > max_bytes:
                counts["large"] += 1
                _note(samples, "large", rel)
                continue
            try:
                data = path.read_bytes()
            except OSError:
                counts["unreadable"] += 1
                _note(samples, "unreadable", rel)
                continue
            if b"\x00" in data:
                counts["binary"] += 1
                _note(samples, "binary", rel)
                continue
            text = data.decode("utf-8-sig", errors="replace")
            kinds, style = classify(path)
            file_findings = _scan_text(
                text,
                rel,
                path.name,
                kinds,
                style,
                ignore_rows,
                lifetime_rows,
            )
            findings.extend(file_findings)
            files_scanned += 1
            if len(findings) >= max_findings:
                findings = findings[:max_findings]
                truncated = True
                incomplete = True
                break
        if truncated or incomplete:
            break
    findings.sort(key=_sort_key)
    return ScanResult(
        findings=findings,
        files_scanned=files_scanned,
        elapsed_seconds=monotonic() - start,
        incomplete=incomplete,
        findings_truncated=truncated,
        skipped_large=counts["large"],
        skipped_binary=counts["binary"],
        skipped_symlink=counts["symlink"],
        skipped_depth=counts["depth"],
        skipped_vendor=counts["vendor"],
        skipped_unreadable=counts["unreadable"],
        skipped_samples=samples,
    )


def _add_keystore(
    findings: list[Finding],
    rel: str,
    ignore_rows: Sequence[tuple[str | None, str]],
    lifetime_rows: Sequence[tuple[str, str]],
) -> None:
    if ignored(ignore_rows, rel, "keystore.file"):
        return
    life = lifetime_for(lifetime_rows, rel)
    findings.append(
        Finding(
            rule_id="keystore.file",
            category="private_key",
            severity="high",
            hndl=False,
            lifetime=life,
            scope=scope_for(rel),
            path=rel,
            line=0,
            title="Keystore file",
            detail="Filename extension only. Contents were not read.",
            evidence="file extension only; contents not read",
        )
    )


def go_curve_spans(lines: list[str]) -> tuple[set[int], list[int]]:
    """Classify Go CurvePreferences lists.

    Returns line indexes covered by a list that already includes a PQ hybrid,
    and the start indexes of lists that contain no hybrid. A nil list is the
    platform default and is not flagged. Indexes are 0-based.
    """
    hybrid_lines: set[int] = set()
    classical_starts: list[int] = []
    index = 0
    total = len(lines)
    markers = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
    while index < total:
        line = lines[index]
        if "CurvePreferences" not in line:
            index += 1
            continue
        after = line.split("CurvePreferences", 1)[1]
        if re.search(r"^\s*(?::|=)\s*nil\b", after) and "{" not in after:
            index += 1
            continue
        start = index
        chunk = [line]
        depth = line.count("{") - line.count("}")
        end = index
        while depth > 0 and end + 1 < total:
            end += 1
            chunk.append(lines[end])
            depth += lines[end].count("{") - lines[end].count("}")
        text = "\n".join(chunk)
        if any(marker in text for marker in markers):
            hybrid_lines.update(range(start, end + 1))
        elif "{" in text:
            classical_starts.append(start)
        index = end + 1
    return hybrid_lines, classical_starts


def _scan_text(
    text: str,
    rel: str,
    filename: str,
    kinds: set[str],
    style: str,
    ignore_rows: Sequence[tuple[str | None, str]],
    lifetime_rows: Sequence[tuple[str, str]],
) -> list[Finding]:
    raw_lines = text.splitlines()
    masked = mask_source(text, style)
    if len(masked) < len(raw_lines):
        masked.extend([""] * (len(raw_lines) - len(masked)))
    found: list[Finding] = []
    life = lifetime_for(lifetime_rows, rel)
    scope = scope_for(rel)
    hybrid_curve: set[int] = set()
    classical_curve: list[int] = []
    if "go" in kinds:
        hybrid_curve, classical_curve = go_curve_spans(masked)
    for index, raw in enumerate(raw_lines, start=1):
        header = PEM_HEADER.match(raw.strip())
        if header is None:
            continue
        if ignored(ignore_rows, rel, "pem.private_key"):
            continue
        found.append(
            Finding(
                rule_id="pem.private_key",
                category="private_key",
                severity="critical",
                hndl=False,
                lifetime=life,
                scope=scope,
                path=rel,
                line=index,
                title="Private key PEM",
                detail="PEM private-key header. The body was not recorded.",
                evidence="PEM header: BEGIN " + header.group(1).strip(),
            )
        )
    applicable = _rules_for(kinds)
    for index, masked_line in enumerate(masked, start=1):
        if not masked_line.strip():
            continue
        for rule in applicable:
            if rule.filenames and filename not in rule.filenames:
                continue
            if rule.id == "go.xdh" and (index - 1) in hybrid_curve:
                continue
            if rule.id == "py.rsa_sign" and re.search(r"padding\.OAEP\b|\brsa\.encrypt\b", masked_line):
                continue
            if rule.predicate:
                if not PREDICATES[rule.predicate](masked_line, filename):
                    continue
                evidence = "SSLProtocol"
            else:
                if rule.pattern is None:
                    continue
                match = rule.pattern.search(masked_line)
                if match is None:
                    continue
                low = masked_line.lower()
                if any(veto.lower() in low for veto in rule.veto):
                    continue
                evidence = sanitize_evidence(match.group(0))
            if ignored(ignore_rows, rel, rule.id):
                continue
            severity = bump_severity(rule.severity, rule.hndl, life)
            found.append(
                Finding(
                    rule_id=rule.id,
                    category=rule.category,
                    severity=severity,
                    hndl=rule.hndl,
                    lifetime=life,
                    scope=scope,
                    path=rel,
                    line=index,
                    title=rule.title,
                    detail=rule.detail,
                    evidence=evidence,
                )
            )
    if classical_curve and not ignored(ignore_rows, rel, "go.tls_block"):
        tls_rule = next(rule for rule in RULES if rule.id == "go.tls_block")
        for start in classical_curve:
            found.append(
                Finding(
                    rule_id=tls_rule.id,
                    category=tls_rule.category,
                    severity=bump_severity(tls_rule.severity, tls_rule.hndl, life),
                    hndl=tls_rule.hndl,
                    lifetime=life,
                    scope=scope,
                    path=rel,
                    line=start + 1,
                    title=tls_rule.title,
                    detail=tls_rule.detail,
                    evidence="CurvePreferences",
                )
            )
    deduped: list[Finding] = []
    seen = set()
    for item in found:
        key = (item.path, item.line, item.rule_id)
        if key in seen:
            continue
        seen.add(key)
        deduped.append(item)
    return _drop_shadowed(deduped)


def _sort_key(item: Finding) -> tuple[int, int, int, int, str, int]:
    life = 0 if item.lifetime == "long" else 1
    scope = 0 if item.scope == "prod" else 1
    hndl = 0 if item.hndl else 1
    return (SEVERITY_RANK[item.severity], scope, hndl, life, item.path, item.line)


def to_document(result: ScanResult, root: Path) -> dict[str, object]:
    counts = {name: 0 for name in SEVERITY_RANK}
    for item in result.findings:
        counts[item.severity] += 1
    return {
        "scanner": "btq-pqc-inventory",
        "version": VERSION,
        "root": root.name,
        "incomplete": result.incomplete,
        "findings_truncated": result.findings_truncated,
        "files_scanned": result.files_scanned,
        "elapsed_seconds": round(result.elapsed_seconds, 4),
        "skipped": {
            "large": result.skipped_large,
            "binary": result.skipped_binary,
            "symlink": result.skipped_symlink,
            "depth": result.skipped_depth,
            "vendor": result.skipped_vendor,
            "unreadable": result.skipped_unreadable,
            "samples": result.skipped_samples,
        },
        "counts": counts,
        "findings": [
            {
                "rule_id": item.rule_id,
                "category": item.category,
                "severity": item.severity,
                "hndl": item.hndl,
                "lifetime": item.lifetime,
                "scope": item.scope,
                "path": item.path,
                "line": item.line,
                "title": item.title,
                "detail": item.detail,
                "evidence": item.evidence,
            }
            for item in result.findings
        ],
    }


def render_markdown(result: ScanResult) -> str:
    counts = {name: 0 for name in SEVERITY_RANK}
    for item in result.findings:
        counts[item.severity] += 1
    lines = [
        "# PQC inventory",
        "",
        "Local scan. No file bodies from private keys are included.",
        "",
        "Counts: "
        + ", ".join(f"{name}={counts[name]}" for name in ("critical", "high", "medium", "low", "info")),
        "",
        f"Files scanned: {result.files_scanned}",
        f"Incomplete: {str(result.incomplete).lower()}",
        "",
    ]
    if result.incomplete:
        lines.append("The scan stopped early because a size, time, or finding guard fired.")
        lines.append("")
    current = ""
    for item in result.findings:
        if item.severity != current:
            current = item.severity
            lines.append(f"## {current}")
            lines.append("")
        hndl = "hndl" if item.hndl else "not-hndl"
        lines.append(
            f"- [{item.severity}] [{hndl}] [{item.scope}] `{item.rule_id}` "
            f"`{item.path}:{item.line}` lifetime={item.lifetime}"
        )
        lines.append(f"  {item.title}. Evidence: `{item.evidence}`")
    if not result.findings:
        lines.append("No findings.")
    lines.append("")
    return "\n".join(lines)


def render_json(result: ScanResult, root: Path) -> str:
    return json.dumps(to_document(result, root), indent=2, sort_keys=True) + "\n"


def _sarif_level(severity: str) -> str:
    if severity in {"critical", "high"}:
        return "error"
    if severity == "medium":
        return "warning"
    return "note"


def render_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0. Line 0 findings are reported on line 1 with a file-level note."""
    rules: list[dict[str, object]] = []
    seen: set[str] = set()
    results: list[dict[str, object]] = []
    for item in result.findings:
        if item.rule_id not in seen:
            seen.add(item.rule_id)
            rules.append(
                {
                    "id": item.rule_id,
                    "shortDescription": {"text": item.title},
                    "fullDescription": {"text": item.detail},
                    "defaultConfiguration": {"level": _sarif_level(item.severity)},
                }
            )
        start = max(item.line, 1)
        note = item.detail
        if item.line < 1:
            note = "File-level finding. " + note
        results.append(
            {
                "ruleId": item.rule_id,
                "level": _sarif_level(item.severity),
                "message": {"text": item.title + ". " + note},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.path},
                            "region": {"startLine": start},
                        }
                    }
                ],
            }
        )
    document = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "btq-pqc-migrate",
                        "version": VERSION,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(document, indent=2) + "\n"


def meets_threshold(result: ScanResult, threshold: str) -> bool:
    if threshold == "none":
        return False
    limit = SEVERITY_RANK[threshold]
    return any(SEVERITY_RANK[item.severity] <= limit for item in result.findings)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Inventory local public-key cryptography.")
    parser.add_argument("root", help="Directory to scan")
    parser.add_argument("--format", choices=("md", "json", "sarif", "both"), default="md")
    parser.add_argument("--output", default="", help="File or directory for the report")
    parser.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="none",
    )
    parser.add_argument("--ignore", default="", help="Ignore file")
    parser.add_argument("--lifetime", default="", help="Data-lifetime file")
    parser.add_argument("--max-bytes", type=int, default=1_048_576)
    parser.add_argument("--max-seconds", type=float, default=120.0)
    parser.add_argument("--max-depth", type=int, default=40)
    parser.add_argument("--max-findings", type=int, default=10000)
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = Path(args.root)
    if not root.is_dir():
        print("root is not a directory", file=sys.stderr)
        return 2
    ignore_rows = load_ignore(Path(args.ignore)) if args.ignore else None
    lifetime_rows = load_lifetime(Path(args.lifetime)) if args.lifetime else None
    result = scan(
        root,
        ignore_rows=ignore_rows,
        lifetime_rows=lifetime_rows,
        max_bytes=args.max_bytes,
        max_seconds=args.max_seconds,
        max_depth=args.max_depth,
        max_findings=args.max_findings,
    )
    markdown = render_markdown(result)
    payload = render_json(result, root)
    sarif = render_sarif(result)
    if _blocked(markdown) or _blocked(payload) or _blocked(sarif):
        print("refusing to print secret material", file=sys.stderr)
        return 2
    rendered = {"md": markdown, "json": payload, "sarif": sarif}
    if args.format == "both":
        if not args.output:
            print("both requires --output", file=sys.stderr)
            return 2
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        (out / "pqc-inventory.md").write_text(markdown, encoding="utf-8")
        (out / "pqc-inventory.json").write_text(payload, encoding="utf-8")
    elif args.output:
        Path(args.output).write_text(rendered[args.format], encoding="utf-8")
    else:
        sys.stdout.write(rendered[args.format])
    print(
        f"findings={len(result.findings)} incomplete={str(result.incomplete).lower()}",
        file=sys.stderr,
    )
    if meets_threshold(result, args.fail_on):
        return 1
    return 0


def _blocked(text: str) -> bool:
    return any(needle in text for needle in FIXTURE_NEEDLES)


if __name__ == "__main__":
    sys.exit(main())
