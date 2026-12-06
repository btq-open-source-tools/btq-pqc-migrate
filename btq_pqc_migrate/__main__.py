# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Command line: python -m btq_pqc_migrate scan <path>."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from btq_pqc_migrate.adapters import drift, write_all
from btq_pqc_migrate.inventory import main as inventory_main
from btq_pqc_migrate.mcp_server import main as mcp_main
from btq_pqc_migrate.report import main as report_main
from btq_pqc_migrate.tls_check import main as tls_main


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="btq-pqc-migrate")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Inventory a local directory")
    scan.add_argument("path")
    scan.add_argument("--format", choices=("md", "json", "sarif", "both"), default="md")
    scan.add_argument("--output", default="")
    scan.add_argument(
        "--fail-on",
        choices=("none", "info", "low", "medium", "high", "critical"),
        default="none",
    )
    scan.add_argument("--ignore", default="")
    scan.add_argument("--lifetime", default="")
    scan.add_argument("--max-bytes", type=int, default=1_048_576)
    scan.add_argument("--max-seconds", type=float, default=120.0)
    scan.add_argument("--max-depth", type=int, default=40)
    scan.add_argument("--max-findings", type=int, default=10000)

    tls = sub.add_parser("tls", help="Check one TLS host with the local OpenSSL")
    tls.add_argument("host")
    tls.add_argument("--port", default="443")
    tls.add_argument("--openssl", default="openssl")
    tls.add_argument("--timeout", type=float, default=20.0)

    report = sub.add_parser("report", help="Write a migration report from inventory JSON")
    report.add_argument("inventory")
    report.add_argument("--changes", default="")
    report.add_argument("--output", required=True)

    sub.add_parser("mcp", help="Serve scan and explain on stdio")

    adapters = sub.add_parser("adapters", help="Regenerate or check agent instruction files")
    adapters.add_argument("--check", action="store_true")
    adapters.add_argument("--root", default=".")

    args = parser.parse_args(argv)
    if args.command == "scan":
        forwarded = [args.path, "--format", args.format, "--fail-on", args.fail_on]
        if args.output:
            forwarded.extend(["--output", args.output])
        if args.ignore:
            forwarded.extend(["--ignore", args.ignore])
        if args.lifetime:
            forwarded.extend(["--lifetime", args.lifetime])
        forwarded.extend(
            [
                "--max-bytes",
                str(args.max_bytes),
                "--max-seconds",
                str(args.max_seconds),
                "--max-depth",
                str(args.max_depth),
                "--max-findings",
                str(args.max_findings),
            ]
        )
        return inventory_main(forwarded)
    if args.command == "tls":
        return tls_main([args.host, "--port", str(args.port), "--openssl", args.openssl, "--timeout", str(args.timeout)])
    if args.command == "report":
        forwarded = [args.inventory, "--output", args.output]
        if args.changes:
            forwarded.extend(["--changes", args.changes])
        return report_main(forwarded)
    if args.command == "mcp":
        return mcp_main()
    root = Path(args.root)
    if args.check:
        stale = drift(root)
        if stale:
            print("adapter drift: " + ", ".join(stale), file=sys.stderr)
            return 1
        return 0
    for rel in write_all(root):
        print(rel)
    return 0


if __name__ == "__main__":
    sys.exit(main())
