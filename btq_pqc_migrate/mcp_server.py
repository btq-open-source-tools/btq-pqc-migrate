# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Stdio MCP server for a local inventory. It does not open a socket."""

from __future__ import annotations

import json
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import TextIO

from btq_pqc_migrate.inventory import (
    RULES,
    render_json,
    render_markdown,
    render_sarif,
    scan,
)

PROTOCOL = "2025-11-25"
SERVER = {"name": "btq-pqc-migrate", "version": "0.1.0"}


def tool_specs() -> list[dict[str, object]]:
    return [
        {
            "name": "scan",
            "description": (
                "Inventory a local directory for quantum-vulnerable public-key "
                "cryptography. Reads files only. Does not use the network."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "format": {
                        "type": "string",
                        "enum": ["json", "markdown", "sarif"],
                    },
                },
                "required": ["path"],
                "additionalProperties": False,
            },
        },
        {
            "name": "explain",
            "description": "Explain one inventory rule id. Does not read a repository.",
            "inputSchema": {
                "type": "object",
                "properties": {"rule_id": {"type": "string"}},
                "required": ["rule_id"],
                "additionalProperties": False,
            },
        },
    ]


def _result(text: str, is_error: bool = False) -> dict[str, object]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def explain_rule(rule_id: str) -> dict[str, object]:
    for rule in RULES:
        if rule.id == rule_id:
            payload = {
                "rule_id": rule.id,
                "title": rule.title,
                "category": rule.category,
                "severity": rule.severity,
                "hndl": rule.hndl,
                "detail": rule.detail,
            }
            return _result(json.dumps(payload, indent=2))
    return _result("Unknown rule_id: " + rule_id, True)


def run_scan(arguments: Mapping[str, object]) -> dict[str, object]:
    raw_path = arguments.get("path")
    if not isinstance(raw_path, str) or not raw_path:
        return _result("path is required", True)
    fmt = arguments.get("format", "json")
    if fmt not in {"json", "markdown", "sarif"}:
        return _result("format must be json, markdown, or sarif", True)
    root = Path(raw_path)
    if not root.is_dir():
        return _result("path is not a directory", True)
    result = scan(root)
    if fmt == "markdown":
        text = render_markdown(result)
    elif fmt == "sarif":
        text = render_sarif(result)
    else:
        text = render_json(result, root)
    return _result(text)


def handle_message(message: Mapping[str, object]) -> dict[str, object] | None:
    method = message.get("method")
    if not isinstance(method, str):
        return _error(message.get("id"), -32600, "Invalid request")
    if method.startswith("notifications/"):
        return None
    msg_id = message.get("id")
    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": SERVER,
            },
        }
    if method == "server/discover":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersions": [PROTOCOL, "2026-07-28"],
                "capabilities": {"tools": {}},
                "serverInfo": SERVER,
            },
        }
    if method == "ping":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": tool_specs()}}
    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            return _error(msg_id, -32602, "Invalid params")
        name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(arguments, dict):
            return _error(msg_id, -32602, "Invalid params")
        if name == "scan":
            result = run_scan(arguments)
        elif name == "explain":
            rule_id = arguments.get("rule_id")
            if not isinstance(rule_id, str):
                result = _result("rule_id is required", True)
            else:
                result = explain_rule(rule_id)
        else:
            return _error(msg_id, -32602, "Unknown tool")
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}
    return _error(msg_id, -32601, "Method not found")


def _error(msg_id: object, code: int, message: str) -> dict[str, object]:
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def serve_lines(lines: Sequence[str]) -> list[str]:
    """Handle already-split JSON-RPC lines. Used by tests and by stdin."""
    out: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            out.append(json.dumps(_error(None, -32700, "Parse error")))
            continue
        if not isinstance(message, dict):
            out.append(json.dumps(_error(None, -32600, "Invalid request")))
            continue
        response = handle_message(message)
        if response is not None:
            out.append(json.dumps(response, separators=(",", ":")))
    return out


def serve(stdin: TextIO, stdout: TextIO) -> None:
    for line in stdin:
        for encoded in serve_lines([line]):
            stdout.write(encoded + "\n")
            stdout.flush()


def main() -> int:
    serve(sys.stdin, sys.stdout)
    return 0
