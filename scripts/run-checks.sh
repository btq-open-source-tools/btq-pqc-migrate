#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
python3 -m ruff check .
python3 -m mypy scripts/pqc_inventory.py scripts/pqc_tls_check.py scripts/pqc_report.py
python3 -m pytest
shellcheck scripts/*.sh
