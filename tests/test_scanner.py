"""Scanner tests: each rule fires on its fixture, none fires on clean code."""

from pathlib import Path

import pytest

from myansec.rules import load_rules
from myansec.scanner import scan_file, scan_path

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_vulnerable"
RULES = load_rules()

PY_RULES = [
    "MS-SQLI-001", "MS-SECRET-001", "MS-CRYPTO-001", "MS-HASH-001",
    "MS-DESER-001", "MS-EVAL-001", "MS-PATH-001", "MS-CMDI-001",
    "MS-TLS-001", "MS-SSRF-001", "MS-RAND-001", "MS-DEBUG-001",
]
JS_RULES = [
    "MS-XSS-001", "MS-SECRET-001", "MS-SQLI-001", "MS-CRYPTO-001",
    "MS-EVAL-001", "MS-PATH-001", "MS-CMDI-001", "MS-SSRF-001", "MS-RAND-001",
]


@pytest.mark.parametrize("rule_id", PY_RULES)
def test_python_rule_fires_on_fixture(rule_id):
    found = scan_file(DATA / "vulnerable.py", RULES)
    assert rule_id in {f["rule_id"] for f in found}, rule_id


@pytest.mark.parametrize("rule_id", JS_RULES)
def test_js_rule_fires_on_fixture(rule_id):
    found = scan_file(DATA / "vulnerable.js", RULES)
    assert rule_id in {f["rule_id"] for f in found}, rule_id


@pytest.mark.parametrize("rule_id", PY_RULES + JS_RULES)
def test_no_rule_fires_on_clean_fixtures(rule_id):
    found = scan_file(DATA / "clean.py", RULES) + scan_file(DATA / "clean.js", RULES)
    assert rule_id not in {f["rule_id"] for f in found}, rule_id


def test_scan_path_counts_files_and_findings():
    result = scan_path(DATA, RULES)
    assert result["files_scanned"] == 4
    assert result["total"] >= 21
    assert result["counts"]["high"] >= 10


def test_finding_shape_has_proof():
    found = scan_file(DATA / "vulnerable.py", RULES)
    sql = [f for f in found if f["rule_id"] == "MS-SQLI-001"][0]
    assert sql["file"].endswith("vulnerable.py")
    assert sql["line"] > 0
    assert "SELECT" in sql["snippet"]
    assert sql["cwe"] == "CWE-89"
    assert sql["severity"] == "high"
    assert sql["status"] == "open"


def test_unknown_extension_is_ignored(tmp_path):
    p = tmp_path / "notes.txt"
    p.write_text("eval(x)\n")
    assert scan_file(p, RULES) == []


def test_scan_single_file(tmp_path):
    p = tmp_path / "a.py"
    p.write_text("import os\nos.system('id')\n")
    found = scan_file(p, RULES)
    assert [f["rule_id"] for f in found] == ["MS-CMDI-001"]
