# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Generate per-agent instruction files from the canonical SKILL.md."""

from __future__ import annotations

import json
from pathlib import Path

CANONICAL = Path("skills/btq-pqc-migrate/SKILL.md")
NOTICE = (
    "<!-- SPDX-License-Identifier: Apache-2.0 -->\n"
    "<!-- Copyright 2026 BTQ Technologies Corp. -->\n"
    "<!-- Generated from skills/btq-pqc-migrate/SKILL.md. Do not edit. -->\n"
)


def split_skill(text: str) -> tuple[str, str]:
    if not text.startswith("---\n"):
        raise ValueError("SKILL.md must start with YAML frontmatter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise ValueError("SKILL.md frontmatter is not closed")
    front = text[4:end]
    body = text[end + len("\n---\n") :].strip() + "\n"
    return _description(front), body


def _description(front: str) -> str:
    lines = front.splitlines()
    collecting = False
    parts: list[str] = []
    for line in lines:
        if line.startswith("description:"):
            rest = line.split(":", 1)[1].strip()
            if rest in {">", ">-", "|", "|-"}:
                collecting = True
                continue
            return rest.strip("\"'")
        if collecting:
            if line.startswith((" ", "\t")):
                parts.append(line.strip())
                continue
            break
    return " ".join(parts)


def _wrap(description: str, body: str, kind: str) -> str:
    if kind == "cursor":
        short = json.dumps(description.split(".")[0].strip())
        return (
            "---\n"
            f"description: {short}\n"
            "alwaysApply: true\n"
            "---\n\n"
            f"{NOTICE}\n{body}"
        )
    if kind == "copilot-scoped":
        return (
            "---\n"
            "name: btq-pqc-migrate\n"
            "description: Inventory quantum-vulnerable public-key cryptography.\n"
            "applyTo: '**'\n"
            "---\n\n"
            f"{NOTICE}\n{body}"
        )
    if kind == "windsurf":
        return (
            "---\n"
            "trigger: always_on\n"
            "description: Inventory quantum-vulnerable public-key cryptography and plan a migration that uses vetted libraries.\n"
            "---\n\n"
            f"{NOTICE}\n{body}"
        )
    return f"{NOTICE}\n{body}"


def render_all(root: Path) -> dict[str, str]:
    description, body = split_skill((root / CANONICAL).read_text(encoding="utf-8"))
    files = {
        "AGENTS.md": _wrap(description, body, "plain"),
        ".cursor/rules/btq-pqc-migrate.mdc": _wrap(description, body, "cursor"),
        ".github/copilot-instructions.md": _wrap(description, body, "plain"),
        ".github/instructions/btq-pqc-migrate.instructions.md": _wrap(
            description, body, "copilot-scoped"
        ),
        "GEMINI.md": _wrap(description, body, "plain"),
        ".windsurf/rules/btq-pqc-migrate.md": _wrap(description, body, "windsurf"),
        ".clinerules/btq-pqc-migrate.md": _wrap(description, body, "plain"),
    }
    return files


def write_all(root: Path) -> list[str]:
    written: list[str] = []
    for rel, content in render_all(root).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
        written.append(rel)
    return written


def drift(root: Path) -> list[str]:
    stale: list[str] = []
    for rel, content in render_all(root).items():
        path = root / rel
        if not path.is_file() or path.read_text(encoding="utf-8") != content:
            stale.append(rel)
    return stale
