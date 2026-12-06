# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Check whether a host negotiates a hybrid post-quantum TLS group.

Uses the local OpenSSL 3.5+ s_client. The host and port are validated
before they are placed in an argument list. The command is not a shell.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from collections.abc import Sequence
from typing import Callable

HYBRID_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")
GROUP_LIST = ":".join(HYBRID_GROUPS + ("X25519", "secp256r1"))
EXIT_HYBRID = 0
EXIT_CLASSICAL = 1
EXIT_OPENSSL = 2
EXIT_CONNECT = 3
EXIT_USAGE = 4

_DNS = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?))*$"
)
_IPV4 = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_IPV6 = re.compile(r"^[A-Fa-f0-9:]+$")
_OPENSSL = re.compile(r"^[A-Za-z0-9_./+-]+$")
_NEGOTIATED = re.compile(r"Negotiated TLS1\.3 group:\s*(\S+)", re.IGNORECASE)
_PEER = re.compile(r"Peer Temp Key:\s*(\S+)", re.IGNORECASE)
_VERSION = re.compile(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)")

Runner = Callable[[Sequence[str], float], tuple[int, str]]


class UsageError(ValueError):
    """The operator input cannot be passed to OpenSSL."""


def validate_host(host: str) -> str:
    if not host or host.startswith("-") or any(char.isspace() for char in host):
        raise UsageError("invalid host")
    if any(char in host for char in ";|&$`'\"\\<>(){}!*?[]#"):
        raise UsageError("invalid host")
    if _IPV4.fullmatch(host):
        octets = [int(part) for part in host.split(".")]
        if any(octet > 255 for octet in octets):
            raise UsageError("invalid host")
        return host
    if host.count(":") >= 2 and _IPV6.fullmatch(host) and len(host) <= 45:
        return host
    if _DNS.fullmatch(host):
        return host
    raise UsageError("invalid host")


def validate_port(port: object) -> int:
    if isinstance(port, bool) or not isinstance(port, int):
        text = str(port)
        if not text.isdigit():
            raise UsageError("invalid port")
        value = int(text)
    else:
        value = port
    if value < 1 or value > 65535:
        raise UsageError("invalid port")
    return value


def validate_openssl(path: str) -> str:
    if not path or path.startswith("-") or not _OPENSSL.fullmatch(path):
        raise UsageError("invalid openssl path")
    return path


def parse_openssl_version(text: str) -> tuple[int, int, int] | None:
    if "LibreSSL" in text:
        return None
    match = _VERSION.search(text)
    if match is None:
        return None
    return (int(match.group(1)), int(match.group(2)), int(match.group(3)))


def openssl_is_new_enough(version: tuple[int, int, int] | None) -> bool:
    if version is None:
        return False
    major, minor, _patch = version
    return major > 3 or (major == 3 and minor >= 5)


def build_command(openssl: str, host: str, port: int) -> list[str]:
    connect = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    command = [
        openssl,
        "s_client",
        "-connect",
        connect,
        "-tls1_3",
        "-groups",
        GROUP_LIST,
        "-brief",
    ]
    if ":" not in host:
        command.extend(["-servername", host])
    return command


def parse_negotiated_group(text: str) -> str | None:
    match = _NEGOTIATED.search(text)
    if match:
        return match.group(1).rstrip(",")
    peer = _PEER.search(text)
    if peer:
        return peer.group(1).rstrip(",")
    return None


def is_hybrid_group(name: str) -> bool:
    return name.lower() in {item.lower() for item in HYBRID_GROUPS}


def default_runner(argv: Sequence[str], timeout: float) -> tuple[int, str]:
    proc = subprocess.run(
        list(argv),
        shell=False,
        timeout=timeout,
        input=b"",
        capture_output=True,
        check=False,
    )
    text = proc.stdout.decode("utf-8", "replace") + "\n" + proc.stderr.decode("utf-8", "replace")
    return proc.returncode, text


def run_check(
    host: str,
    port: object,
    openssl: str = "openssl",
    timeout: float = 20.0,
    runner: Runner | None = None,
) -> tuple[int, str]:
    try:
        checked_host = validate_host(host)
        checked_port = validate_port(port)
        checked_openssl = validate_openssl(openssl)
    except UsageError as exc:
        return EXIT_USAGE, str(exc)
    if timeout <= 0:
        return EXIT_USAGE, "invalid timeout"
    active = runner or default_runner
    try:
        _code, version_text = active([checked_openssl, "version"], timeout)
    except FileNotFoundError:
        return EXIT_OPENSSL, "OpenSSL was not found"
    except subprocess.TimeoutExpired:
        return EXIT_OPENSSL, "OpenSSL version check timed out"
    version = parse_openssl_version(version_text)
    if not openssl_is_new_enough(version):
        return EXIT_OPENSSL, "OpenSSL 3.5 or later is required"
    try:
        _code, handshake = active(
            build_command(checked_openssl, checked_host, checked_port),
            timeout,
        )
    except FileNotFoundError:
        return EXIT_OPENSSL, "OpenSSL was not found"
    except subprocess.TimeoutExpired:
        return EXIT_CONNECT, "connection timed out"
    group = parse_negotiated_group(handshake)
    if group is None:
        return EXIT_CONNECT, "no negotiated group in OpenSSL output"
    if is_hybrid_group(group):
        return EXIT_HYBRID, group
    return EXIT_CLASSICAL, group


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Report the negotiated TLS group.")
    parser.add_argument("host")
    parser.add_argument("--port", default="443")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--timeout", type=float, default=20.0)
    args = parser.parse_args(list(argv) if argv is not None else None)
    code, detail = run_check(args.host, args.port, args.openssl, args.timeout)
    print(detail)
    return code


if __name__ == "__main__":
    sys.exit(main())
