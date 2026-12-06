# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Write a local migration report from an inventory JSON file.

Does not open network connections and does not read private-key bodies.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

FIXTURE_NEEDLES = (
    "THIS_IS_SECRET_KEY_MATERIAL_DO_NOT_PRINT",
    "ghp_ThisIsAFakeTokenDoNotPrint000000",
    "AKIAFAKEKEYMATERIAL0000",
)


def _clean(text: object) -> str:
    cleaned = str(text)
    for needle in FIXTURE_NEEDLES:
        cleaned = cleaned.replace(needle, "[redacted]")
    if "PRIVATE KEY-----" in cleaned:
        return "[redacted]"
    return cleaned


def build_report(document: dict[str, object], changes: list[dict[str, object]]) -> str:
    findings = document.get("findings", [])
    if not isinstance(findings, list):
        findings = []
    lines = [
        "# PQC migration report",
        "",
        "This is not a certification.",
        "",
        "The inventory was produced on this machine. This file does not contain private-key bodies.",
        "",
        "## Priority",
        "",
        ("Harvest-now-decrypt-later findings on long-lived data come first. "
        "Signature findings are a different risk. Legacy hashes and ciphers are not that risk. "
        "Production paths come before test paths."),
        "",
    ]
    grouped: dict[str, list[dict[str, object]]] = {}
    for item in findings:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path", ""))
        top = path.split("/", 1)[0] if path else "(root)"
        grouped.setdefault(top, []).append(item)
    for top in sorted(grouped):
        lines.append(f"### {top}")
        lines.append("")
        for item in grouped[top]:
            lines.append(
                f"- `{_clean(item.get('path'))}:{item.get('line')}` "
                f"`{_clean(item.get('rule_id'))}` severity={_clean(item.get('severity'))} "
                f"lifetime={_clean(item.get('lifetime'))}"
            )
            lines.append(f"  {_clean(item.get('detail'))}")
        lines.append("")
    lines.extend(["## Recorded changes", ""])
    if not changes:
        lines.append("No edits were recorded.")
        lines.append("")
    for change in changes:
        lines.append(
            f"- `{_clean(change.get('path'))}:{change.get('line')}` {_clean(change.get('summary'))}"
        )
    if changes:
        lines.append("")
    lines.extend(["## Still classical", ""])
    if not findings:
        lines.append("The current inventory has no findings.")
        lines.append("")
    for item in findings:
        if not isinstance(item, dict):
            continue
        lines.append(
            f"- `{_clean(item.get('path'))}:{item.get('line')}` remains. {_clean(item.get('detail'))}"
        )
    lines.extend(["", "## Out of repository", ""])
    deps = [
        item
        for item in findings
        if isinstance(item, dict) and item.get("category") == "dependency"
    ]
    if not deps:
        lines.append("No dependency manifests were flagged.")
    for item in deps:
        if isinstance(item, dict):
            lines.append(
                f"- `{_clean(item.get('path'))}:{item.get('line')}` {_clean(item.get('detail'))}"
            )
    lines.extend(
        [
            "",
            "## Private key material",
            "",
            "Paths and types only.",
            "",
        ]
    )
    keys = [
        item
        for item in findings
        if isinstance(item, dict) and item.get("category") == "private_key"
    ]
    if not keys:
        lines.append("None reported.")
    for item in keys:
        if isinstance(item, dict):
            lines.append(
                f"- `{_clean(item.get('path'))}:{item.get('line')}` {_clean(item.get('evidence'))}"
            )
    lines.extend(
        [
            "",
            "## Limits",
            "",
            ("The scanner does not execute repository code and does not decrypt or parse key bytes. "
            "A clean result is not a proof that the system is free of quantum-vulnerable cryptography."),
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a migration report from inventory JSON.")
    parser.add_argument("inventory")
    parser.add_argument("--changes", default="")
    parser.add_argument("--output", required=True)
    args = parser.parse_args(list(argv) if argv is not None else None)
    loaded_doc = json.loads(Path(args.inventory).read_text(encoding="utf-8"))
    if not isinstance(loaded_doc, dict):
        print("inventory must be a JSON object", file=sys.stderr)
        return 2
    document = {str(key): value for key, value in loaded_doc.items()}
    changes: list[dict[str, object]] = []
    if args.changes:
        loaded_changes = json.loads(Path(args.changes).read_text(encoding="utf-8"))
        if isinstance(loaded_changes, list):
            changes = [item for item in loaded_changes if isinstance(item, dict)]
    report = build_report(document, changes)
    if any(needle in report for needle in FIXTURE_NEEDLES):
        print("refusing to write secret material", file=sys.stderr)
        return 2
    Path(args.output).write_text(report, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
