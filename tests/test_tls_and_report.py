# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""TLS input validation and the local report writer."""

from __future__ import annotations

import ast
import subprocess
from collections.abc import Sequence
from pathlib import Path

from conftest import ROOT, load_script

TLS = load_script("pqc_tls_check")
REPORT = load_script("pqc_report")


def test_hostile_hosts_never_call_openssl() -> None:
    called: list[Sequence[str]] = []

    def runner(argv: Sequence[str], timeout: float) -> tuple[int, str]:
        called.append(argv)
        assert timeout > 0
        return 0, "OpenSSL 3.5.0"

    hostile = [
        "example.com;id",
        "example.com|id",
        "$(id)",
        "`id`",
        "example.com && id",
        "example.com\nid",
        "-help",
        "a b.com",
        "",
        "bad host",
        "example.com/evil",
    ]
    for host in hostile:
        code, _detail = TLS.run_check(host, 443, runner=runner)
        assert code == TLS.EXIT_USAGE
    assert called == []
    for port in ("443;rm", "abc", 0, 65536, -1):
        code, _detail = TLS.run_check("example.com", port, runner=runner)
        assert code == TLS.EXIT_USAGE
    code, _detail = TLS.run_check("example.com", 443, openssl="openssl;id", runner=runner)
    assert code == TLS.EXIT_USAGE
    assert called == []


def test_version_and_group_results() -> None:
    def runner(text: str):
        def _run(argv: Sequence[str], timeout: float) -> tuple[int, str]:
            assert isinstance(timeout, float)
            assert timeout > 0
            if list(argv[1:]) == ["version"]:
                return 0, text
            joined = " ".join(argv)
            assert "shell" not in joined
            assert ";" not in joined
            return 0, "Negotiated TLS1.3 group: X25519MLKEM768\n"

        return _run

    code, detail = TLS.run_check("example.com", "443", runner=runner("OpenSSL 3.5.0 8 Apr 2025"))
    assert code == TLS.EXIT_HYBRID
    assert detail == "X25519MLKEM768"
    code, _detail = TLS.run_check("example.com", 443, runner=runner("OpenSSL 3.4.1"))
    assert code == TLS.EXIT_OPENSSL
    code, _detail = TLS.run_check("example.com", 443, runner=runner("LibreSSL 3.5.0"))
    assert code == TLS.EXIT_OPENSSL

    def classical(argv: Sequence[str], timeout: float) -> tuple[int, str]:
        assert timeout == 5
        if list(argv[1:]) == ["version"]:
            return 0, "OpenSSL 4.0.0"
        return 1, "Peer Temp Key: X25519,\n"

    code, detail = TLS.run_check("127.0.0.1", 443, timeout=5, runner=classical)
    assert code == TLS.EXIT_CLASSICAL
    assert detail == "X25519"

    def down(argv: Sequence[str], timeout: float) -> tuple[int, str]:
        if list(argv[1:]) == ["version"]:
            return 0, "OpenSSL 3.5.1"
        raise subprocess.TimeoutExpired(cmd=list(argv), timeout=timeout)

    code, _detail = TLS.run_check("localhost", 443, runner=down)
    assert code == TLS.EXIT_CONNECT

    def empty(argv: Sequence[str], _timeout: float) -> tuple[int, str]:
        if list(argv[1:]) == ["version"]:
            return 0, "OpenSSL 3.5.0"
        return 1, "connect:errno=61\n"

    code, _detail = TLS.run_check("::1", 443, runner=empty)
    assert code == TLS.EXIT_CONNECT
    command = TLS.build_command("openssl", "::1", 443)
    assert command[0] == "openssl"
    assert "[::1]:443" in command
    assert "-servername" not in command


def test_tls_source_does_not_use_shell() -> None:
    source = (ROOT / "scripts" / "pqc_tls_check.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.keyword) and node.arg == "shell":
            assert isinstance(node.value, ast.Constant)
            assert node.value.value is False


def test_report_redacts_and_groups(tmp_path: Path) -> None:
    document = {
        "findings": [
            {
                "path": "services/pay/a.py",
                "line": 4,
                "rule_id": "py.rsa",
                "category": "key_establishment",
                "severity": "high",
                "lifetime": "long",
                "detail": "RSA remains.",
                "evidence": "rsa.generate_private_key",
            },
            {
                "path": "services/pay/requirements.txt",
                "line": 1,
                "rule_id": "dep.python",
                "category": "dependency",
                "severity": "info",
                "lifetime": "unspecified",
                "detail": "Package is outside the repository.",
                "evidence": "cryptography",
            },
            {
                "path": "keys/rsa.pem",
                "line": 1,
                "rule_id": "pem.private_key",
                "category": "private_key",
                "severity": "critical",
                "lifetime": "unspecified",
                "detail": "header only",
                "evidence": "PEM header: BEGIN RSA PRIVATE KEY THIS_IS_SECRET_KEY_MATERIAL_DO_NOT_PRINT",
            },
        ]
    }
    changes = [{"path": "services/pay/a.py", "line": 4, "summary": "Recorded a local edit."}]
    report = REPORT.build_report(document, changes)
    assert "services/pay" in report
    assert "services/pay/a.py:4" in report
    assert "Still classical" in report
    assert "Out of repository" in report
    assert "THIS_IS_SECRET_KEY_MATERIAL_DO_NOT_PRINT" not in report
    assert "[redacted]" in report
    inventory = tmp_path / "inventory.json"
    changes_path = tmp_path / "changes.json"
    output = tmp_path / "report.md"
    inventory.write_text(__import__("json").dumps(document), encoding="utf-8")
    changes_path.write_text(__import__("json").dumps(changes), encoding="utf-8")
    assert REPORT.main([str(inventory), "--changes", str(changes_path), "--output", str(output)]) == 0
    assert "Recorded a local edit." in output.read_text(encoding="utf-8")
