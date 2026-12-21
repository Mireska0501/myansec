"""Rule data tests: every rule must carry Burmese text, a CWE and a severity."""

import pytest

from myansec.rules import load_rules

RULES = load_rules()


def test_at_least_twelve_rules():
    assert len(RULES) >= 12


def test_every_rule_has_burmese_text():
    for rule in RULES:
        assert rule.title_my.strip(), rule.id
        assert rule.risk_my.strip(), rule.id
        assert rule.remediation_my.strip(), rule.id
        assert rule.fix_en.strip(), rule.id
        # Burmese text must actually contain Myanmar script.
        assert any("\u1000" <= ch <= "\u109f" for ch in rule.title_my), rule.id
        assert any("\u1000" <= ch <= "\u109f" for ch in rule.risk_my), rule.id
        assert any("\u1000" <= ch <= "\u109f" for ch in rule.remediation_my), rule.id


def test_every_rule_has_cwe_and_severity():
    for rule in RULES:
        assert rule.cwe.startswith("CWE-"), rule.id
        assert rule.severity in ("critical", "high", "medium", "low"), rule.id
        assert rule.patterns, rule.id


def test_rule_ids_unique():
    ids = [r.id for r in RULES]
    assert len(ids) == len(set(ids))
