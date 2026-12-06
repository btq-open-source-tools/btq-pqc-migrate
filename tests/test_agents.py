# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""CLI formats, adapter sync, and the stdio MCP server."""

from __future__ import annotations

import ast
import json
import socket
from pathlib import Path

from conftest import ROOT, load_script

INV = load_script("pqc_inventory")


def test_cli_json_markdown_and_sarif(tmp_path: Path, capsys) -> None:
    from btq_pqc_migrate.__main__ import main

    (tmp_path / "a.py").write_text(
        "public_key.encrypt(message, padding.OAEP(mgf=None, algorithm=None, label=None))\n",
        encoding="utf-8",
    )
    assert main(["scan", str(tmp_path), "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["findings"][0]["rule_id"] == "py.rsa_encrypt"
    assert payload["findings"][0]["hndl"] is True

    assert main(["scan", str(tmp_path), "--format", "md"]) == 0
    assert "PQC inventory" in capsys.readouterr().out

    assert main(["scan", str(tmp_path), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    result = sarif["runs"][0]["results"][0]
    assert result["ruleId"] == "py.rsa_encrypt"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] == 1
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "a.py"


def test_adapters_match_skill() -> None:
    from btq_pqc_migrate.adapters import drift, render_all

    assert drift(ROOT) == []
    rendered = render_all(ROOT)
    for rel, content in rendered.items():
        assert (ROOT / rel).read_text(encoding="utf-8") == content
        assert "Do not push, deploy, or change cloud resources." in content
    windsurf = rendered[".windsurf/rules/btq-pqc-migrate.md"]
    assert windsurf.startswith("---\ntrigger: always_on\n")
    assert len(windsurf) <= 12000
    cursor = rendered[".cursor/rules/btq-pqc-migrate.mdc"]
    assert "alwaysApply: true" in cursor
    scoped = rendered[".github/instructions/btq-pqc-migrate.instructions.md"]
    assert "applyTo: '**'" in scoped


def test_skill_frontmatter_matches_directory() -> None:
    from btq_pqc_migrate.adapters import split_skill

    text = (ROOT / "skills" / "btq-pqc-migrate" / "SKILL.md").read_text(encoding="utf-8")
    description, body = split_skill(text)
    assert "name: btq-pqc-migrate" in text
    assert 1 <= len(description) <= 1024
    assert "Binding rules" in body
    assert "license: Apache-2.0" in text


def test_mcp_tools_and_no_sockets(tmp_path: Path, monkeypatch) -> None:
    from btq_pqc_migrate.mcp_server import serve_lines

    def boom(*_args, **_kwargs):
        raise AssertionError("socket")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    monkeypatch.setattr(socket, "create_server", boom)

    (tmp_path / "a.py").write_text(
        "public_key.encrypt(message, padding.OAEP(mgf=None, algorithm=None, label=None))\n",
        encoding="utf-8",
    )
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "explain", "arguments": {"rule_id": "py.rsa_sign"}},
        },
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "scan",
                "arguments": {"path": str(tmp_path), "format": "json"},
            },
        },
    ]
    replies = serve_lines([json.dumps(item) for item in requests])
    assert len(replies) == 4
    init = json.loads(replies[0])
    assert init["result"]["protocolVersion"] == "2025-11-25"
    assert init["result"]["capabilities"]["tools"] == {}
    listed = json.loads(replies[1])
    names = {tool["name"] for tool in listed["result"]["tools"]}
    assert names == {"scan", "explain"}
    explained = json.loads(replies[2])
    assert "py.rsa_sign" in explained["result"]["content"][0]["text"]
    assert '"hndl": false' in explained["result"]["content"][0]["text"]
    scanned = json.loads(replies[3])
    body = json.loads(scanned["result"]["content"][0]["text"])
    assert body["findings"][0]["rule_id"] == "py.rsa_encrypt"
    assert body["findings"][0]["hndl"] is True
    assert "\n" not in replies[0]


def test_mcp_source_has_no_listener() -> None:
    from btq_pqc_migrate.inventory import render_sarif

    source = (ROOT / "btq_pqc_migrate" / "mcp_server.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in {"socket", "http", "asyncio"}
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            assert node.func.attr not in {"bind", "listen", "create_server"}
    rendered = render_sarif(INV.scan(ROOT / "tests" / "corpus" / "python"))
    parsed = json.loads(rendered)
    assert parsed["version"] == "2.1.0"
