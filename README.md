# btq-pqc-migrate

Local tools and an agent skill for inventorying quantum-vulnerable public-key cryptography and planning a migration that uses existing vetted libraries.

This repository is a procedure and a scanner. It does not implement cryptographic algorithms. It does not certify a deployment.

## What you can run

The inventory scanner reads a local tree and writes Markdown or JSON. It reports algorithm use, transport settings, dependency manifests, and private-key files by type and path.

```bash
python3 scripts/pqc_inventory.py /path/to/repo --format both --output /tmp/pqc-out --fail-on high
python3 scripts/pqc_tls_check.py example.com --port 443
python3 scripts/pqc_report.py /tmp/pqc-out/pqc-inventory.json --output /tmp/PQC-MIGRATION-REPORT.md
python3 -m pytest
```

The TLS check needs OpenSSL 3.5 or later. It reports the group OpenSSL negotiated. Exit 0 means a hybrid group from RFC 10024. Exit 1 means the handshake completed with a different group. Exit 2 means OpenSSL is missing or older than 3.5. Exit 3 means the connection failed or timed out. Exit 4 means the host or port was rejected.

## Install

The canonical instructions are `skills/btq-pqc-migrate/SKILL.md`, in the Agent Skills format. Agent-specific copies are generated from that file. Do not edit the copies. `python -m btq_pqc_migrate adapters --check` fails if they drift.

```bash
npx skills add btq-open-source-tools/btq-pqc-migrate
claude plugin install btq-pqc-migrate --marketplace btq-open-source-tools/btq-pqc-migrate
pipx install git+https://github.com/btq-open-source-tools/btq-pqc-migrate
python -m btq_pqc_migrate scan .
```

In a Claude Code session:

```text
/plugin marketplace add btq-open-source-tools/btq-pqc-migrate
/plugin install btq-pqc-migrate@btq-pqc-migrate
```

The shell command `claude plugin install` with `--marketplace` is the form on the Claude Code install page for Claude Code v2.1.292 or later. The session command `/plugin install btq-pqc-migrate --marketplace btq-open-source-tools/btq-pqc-migrate` is the form for v2.1.275 or later. The repository includes `.claude-plugin/marketplace.json` so that marketplace add has a catalog to read. `npx skills add` installs `skills/btq-pqc-migrate/SKILL.md`.

| Agent | File |
| --- | --- |
| Codex, Cursor, Amp, Jules, and other AGENTS.md readers | `AGENTS.md` |
| Cursor project rules | `.cursor/rules/btq-pqc-migrate.mdc` |
| GitHub Copilot | `.github/copilot-instructions.md` and `.github/instructions/btq-pqc-migrate.instructions.md` |
| Gemini CLI | `GEMINI.md` |
| Windsurf | `.windsurf/rules/btq-pqc-migrate.md` |
| Cline | `.clinerules/btq-pqc-migrate.md` |
| Claude Code | `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, and `skills/btq-pqc-migrate/SKILL.md` |

The page checked for each format is in `docs/COMPATIBILITY.md`. Roo is not included. Its file format was not checked against an official Roo document.

## Disclaimer

This software is provided as is, without warranty.

It is informational only. It is not legal advice, compliance advice, or security advice. It is not an audit or a certification.

It may produce false positives or false negatives.

You are responsible for reviewing changes before applying them.

BTQ Technologies Corp. is not affiliated with NIST, NSA, CISA, or any standards body, and nothing here is an endorsement by those bodies.

Trademarks belong to their owners.

## Privacy

The inventory scanner and the report writer run on the machine where you start them. They read the tree you point them at and write a report on that machine. They do not open network connections. They do not send source code, scan results, or telemetry to BTQ Technologies Corp. or to anyone else.

The TLS check is separate. When you run it, it asks OpenSSL to connect to the host and port you name. That connection is a TLS handshake with that host. It does not attach the repository, the inventory, or telemetry.

Tests in this repository fail if the inventory scanner or the report writer import a network library or open a socket.

## License

Licensed under the Apache License, Version 2.0. The full text is in LICENSE. NOTICE carries the copyright line.

## Tests

`python3 scripts/run-checks.sh` runs ruff, mypy, pytest, and shellcheck. Continuous integration runs the same lint and type check, shellcheck, and pytest on Python 3.9 through 3.13.
