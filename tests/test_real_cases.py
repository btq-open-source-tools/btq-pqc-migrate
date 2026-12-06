# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Hand-labeled lines taken from public repositories, plus a live re-scan.

The snippets are the real source lines, copied here so the suite does not
depend on those clones. When the clones are present, the same rules are
checked at the upstream paths.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import ROOT, load_script

INV = load_script("pqc_inventory")
CASES = ROOT / "tests" / "real_cases"
CLONES = Path("/tmp/pqc-review")


def _by_rule(root: Path) -> dict[tuple[str, str], object]:
    result = INV.scan(root)
    return {(item.path, item.rule_id): item for item in result.findings}


def test_hand_labeled_real_lines() -> None:
    found = _by_rule(CASES)
    expect = {
        ("jwt_rsa.go", "go.rsa_import"): False,
        ("jwt_rsa.go", "go.rsa_sign"): False,
        ("forge_rsa.js", "js.rsa_keygen"): False,
        ("forge_rsa.js", "js.rsa_sign"): False,
        ("nacl_public.py", "py.nacl_box"): True,
        ("nacl_signing.py", "py.nacl_sign"): False,
        ("nacl_bindings.py", "py.nacl_box"): True,
        ("nacl_bindings.py", "py.nacl_sign"): False,
    }
    for key, hndl in expect.items():
        assert key in found, key
        assert found[key].hndl is hndl
    assert not any(path.endswith("package.json") and rule == "dep.node" for path, rule in found)
    blocked = [item for item in found.values() if item.rule_id == "go.tls_block"]
    assert len(blocked) == 1
    assert blocked[0].path == "go/curves.go"
    assert not any(
        item.rule_id == "go.xdh" and item.path == "go/curves.go" and item.line < blocked[0].line
        for item in found.values()
    )


def test_live_clones_when_present() -> None:
    if not (CLONES / "jwt" / "rsa.go").is_file():
        pytest.skip("review clones are not on this machine")
    jwt = { (item.path, item.line, item.rule_id): item.hndl for item in INV.scan(CLONES / "jwt").findings }
    assert jwt[("rsa.go", 6, "go.rsa_import")] is False
    assert jwt[("rsa.go", 88, "go.rsa_sign")] is False
    forge_hits = INV.scan(CLONES / "forge").findings
    forge = {(item.path, item.line, item.rule_id): item.hndl for item in forge_hits}
    assert forge[("lib/rsa.js", 910, "js.rsa_keygen")] is False
    assert forge[("lib/rsa.js", 988, "js.rsa_sign")] is False
    assert not any(item.rule_id == "dep.node" and item.path == "package.json" for item in forge_hits)
    nacl = {(item.path, item.rule_id) for item in INV.scan(CLONES / "pynacl").findings}
    assert ("src/nacl/public.py", "py.nacl_box") in nacl
    assert ("src/nacl/signing.py", "py.nacl_sign") in nacl
    assert ("tests/test_bindings.py", "py.nacl_box") in nacl
    assert ("tests/test_bindings.py", "py.nacl_sign") in nacl
