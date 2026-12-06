# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BTQ Technologies Corp.

"""Corpus precision and recall, plus the scanner's local safety guards."""

from __future__ import annotations

import ast
import socket
from pathlib import Path

from conftest import load_script
from corpus_spec import files, materialize

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "tests" / "corpus"
NEEDLES = (
    "THIS_IS_SECRET_KEY_MATERIAL_DO_NOT_PRINT",
    "ghp_ThisIsAFakeTokenDoNotPrint000000",
    "AKIAFAKEKEYMATERIAL0000",
)
INV = load_script("pqc_inventory")


def expected_from(tree: dict[str, str]) -> set[tuple[str, int, str]]:
    import re

    marker = re.compile(r"btq-expect:\s*([A-Za-z0-9_.,]+)")
    expected: set[tuple[str, int, str]] = set()
    for rel, text in tree.items():
        if rel.endswith(".btq-expect"):
            target = rel[: -len(".btq-expect")]
            for line in text.splitlines():
                parts = line.split()
                if len(parts) == 2:
                    expected.add((target, int(parts[0]), parts[1]))
            continue
        for number, line in enumerate(text.splitlines(), start=1):
            found = marker.search(line)
            if found:
                for rule in found.group(1).split(","):
                    expected.add((rel, number, rule.strip()))
    return expected


def predicted_from(root: Path) -> set[tuple[str, int, str]]:
    result = INV.scan(root)
    return {(item.path, item.line, item.rule_id) for item in result.findings}


def metrics(expected: set[tuple[str, int, str]], predicted: set[tuple[str, int, str]]) -> list[dict[str, float]]:
    rows = []
    extra = sorted({item[2] for item in expected} | {item[2] for item in predicted})
    ordered = INV.rule_ids() + [rule for rule in extra if rule not in INV.rule_ids()]
    for rule in ordered:
        exp = {item for item in expected if item[2] == rule}
        pred = {item for item in predicted if item[2] == rule}
        tp = len(exp & pred)
        fp = len(pred - exp)
        fn = len(exp - pred)
        precision = 1.0 if tp + fp == 0 else tp / (tp + fp)
        recall = 1.0 if tp + fn == 0 else tp / (tp + fn)
        rows.append(
            {
                "rule": rule,
                "support": float(len(exp)),
                "tp": float(tp),
                "fp": float(fp),
                "fn": float(fn),
                "precision": precision,
                "recall": recall,
            }
        )
    return rows


def test_corpus_precision_and_recall(tmp_path: Path) -> None:
    tree = files()
    materialize(tmp_path)
    expected = expected_from(tree)
    predicted = predicted_from(tmp_path)
    missing = sorted(expected - predicted)
    extra = sorted(predicted - expected)
    assert not missing, "false negatives: " + ", ".join(map(str, missing[:12]))
    assert not extra, "false positives: " + ", ".join(map(str, extra[:12]))
    rows = metrics(expected, predicted)
    assert rows
    for row in rows:
        assert row["support"] >= 1, row["rule"]
        assert row["recall"] == 1.0, row
        assert row["precision"] == 1.0, row
        assert row["fn"] == 0


def test_committed_corpus_matches_spec() -> None:
    materialize(CORPUS)
    for rel, content in files().items():
        assert (CORPUS / rel).read_text(encoding="utf-8") == content


def test_mask_hides_comments_docstrings_and_prose() -> None:
    masked = INV.mask_source(
        '"""\nrsa.generate_private_key(public_exponent=65537, key_size=2048)\n"""\n'
        "# rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        'print("The RSA conference is in the city")\n'
        'snippet = "hashlib.sha1(b\'nope\')"\n'
        'group = "X25519MLKEM768"\n',
        "py",
    )
    assert "generate_private_key" not in "\n".join(masked)
    assert "conference" not in "\n".join(masked)
    assert "hashlib.sha1" not in "\n".join(masked)
    assert "X25519MLKEM768" in "\n".join(masked)


def test_output_has_no_secret_material(tmp_path: Path) -> None:
    materialize(tmp_path)
    result = INV.scan(tmp_path)
    markdown = INV.render_markdown(result)
    payload = INV.render_json(result, tmp_path)
    for needle in NEEDLES:
        assert needle not in markdown
        assert needle not in payload
    assert "PEM header: BEGIN RSA PRIVATE KEY" in payload
    assert "BEGIN RSA PRIVATE KEY-----" not in payload


def test_fail_on_and_lifetime(tmp_path: Path) -> None:
    source = tmp_path / "a.py"
    source.write_text(
        "public_key.encrypt(message, padding.OAEP(mgf=None, algorithm=None, label=None))\n",
        encoding="utf-8",
    )
    out = tmp_path / "out.json"
    assert INV.main([str(tmp_path), "--format", "json", "--fail-on", "high", "--output", str(out)]) == 1
    assert INV.main([str(tmp_path), "--format", "json", "--fail-on", "critical", "--output", str(out)]) == 0
    life = tmp_path / "pqc-lifetime.txt"
    life.write_text("long *.py\n", encoding="utf-8")
    bumped = INV.scan(tmp_path)
    assert bumped.findings[0].severity == "critical"
    assert bumped.findings[0].lifetime == "long"
    life.write_text("short *.py\n", encoding="utf-8")
    short = INV.scan(tmp_path)
    assert short.findings[0].severity == "high"
    assert short.findings[0].lifetime == "short"


def test_ignore_file(tmp_path: Path) -> None:
    kept = tmp_path / "kept.py"
    kept.write_text("rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", encoding="utf-8")
    skipped = tmp_path / "skip.py"
    skipped.write_text("hashlib.md5(b'data')\n", encoding="utf-8")
    ignore = tmp_path / "ignore.txt"
    ignore.write_text("py.md5:skip.py\n", encoding="utf-8")
    result = INV.scan(tmp_path, ignore_rows=INV.load_ignore(ignore))
    ids = {item.rule_id for item in result.findings}
    assert "py.rsa_keygen" in ids
    assert "py.md5" not in ids


def test_guards_do_not_crash(tmp_path: Path) -> None:
    real = tmp_path / "real.py"
    real.write_text("rsa.generate_private_key(public_exponent=65537, key_size=2048)\n", encoding="utf-8")
    link = tmp_path / "link.py"
    link.symlink_to(real)
    (tmp_path / "binary.py").write_bytes(b"rsa.generate_private_key\x00nope")
    (tmp_path / "huge.py").write_bytes(b"rsa.generate_private_key\n" + b"x" * 100)
    (tmp_path / "bad.py").write_bytes(
        b"rsa.generate_private_key(public_exponent=65537, key_size=2048)\n\xff\n"
    )
    (tmp_path / "caf\u00e9.py").write_text(
        "x25519.X25519PrivateKey.generate()\n",
        encoding="utf-8",
    )
    deep = tmp_path
    for index in range(12):
        deep = deep / f"d{index}"
    deep.mkdir(parents=True)
    (deep / "hidden.py").write_text(
        "rsa.generate_private_key(public_exponent=65537, key_size=2048)\n",
        encoding="utf-8",
    )
    result = INV.scan(tmp_path, max_bytes=120, max_depth=6)
    paths = {item.path for item in result.findings}
    assert "real.py" in paths
    assert "link.py" not in paths
    assert "binary.py" not in paths
    assert "huge.py" not in paths
    assert "bad.py" in paths
    assert "caf\u00e9.py" in paths
    assert not any(path.startswith("d0/") for path in paths)
    assert result.skipped_binary >= 1
    assert result.skipped_large >= 1
    assert result.skipped_symlink >= 1
    state = {"n": 0}

    def clock() -> float:
        state["n"] += 1
        return 0.0 if state["n"] == 1 else 1000.0

    stopped = INV.scan(tmp_path, max_seconds=1, monotonic=clock)
    assert stopped.incomplete is True


def test_scanner_does_not_open_sockets(tmp_path: Path, monkeypatch) -> None:
    materialize(tmp_path)

    def boom(*_args, **_kwargs):
        raise AssertionError("network")

    monkeypatch.setattr(socket, "socket", boom)
    monkeypatch.setattr(socket, "create_connection", boom)
    result = INV.scan(tmp_path)
    assert result.findings


def test_scanner_source_has_no_network_imports() -> None:
    paths = [
        ROOT / "scripts" / "pqc_inventory.py",
        ROOT / "scripts" / "pqc_report.py",
        ROOT / "btq_pqc_migrate" / "inventory.py",
        ROOT / "btq_pqc_migrate" / "report.py",
        ROOT / "btq_pqc_migrate" / "mcp_server.py",
    ]
    for path in paths:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source)
        forbidden = {"socket", "urllib", "http", "ftplib", "smtplib", "ssl", "subprocess", "ctypes", "pickle"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden
            if isinstance(node, ast.ImportFrom) and node.module:
                assert node.module.split(".")[0] not in forbidden
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                assert node.func.id not in {"eval", "exec", "__import__"}
        assert "https://" not in source
        assert "http://" not in source
