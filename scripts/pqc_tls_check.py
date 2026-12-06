# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Compatibility wrapper. The implementation lives in btq_pqc_migrate.tls_check."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from btq_pqc_migrate.tls_check import (
    EXIT_CLASSICAL,
    EXIT_CONNECT,
    EXIT_HYBRID,
    EXIT_OPENSSL,
    EXIT_USAGE,
    build_command,
    main,
    run_check,
)

__all__ = [
    "EXIT_CLASSICAL",
    "EXIT_CONNECT",
    "EXIT_HYBRID",
    "EXIT_OPENSSL",
    "EXIT_USAGE",
    "build_command",
    "main",
    "run_check",
]

if __name__ == "__main__":
    sys.exit(main())
