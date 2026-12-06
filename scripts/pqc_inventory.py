# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Compatibility wrapper. The implementation lives in btq_pqc_migrate.inventory."""

from __future__ import annotations

import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from btq_pqc_migrate.inventory import (
    load_ignore,
    main,
    mask_source,
    render_json,
    render_markdown,
    rule_ids,
    scan,
)

__all__ = [
    "load_ignore",
    "main",
    "mask_source",
    "render_json",
    "render_markdown",
    "rule_ids",
    "scan",
]

if __name__ == "__main__":
    sys.exit(main())
