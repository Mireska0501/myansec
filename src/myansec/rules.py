"""Rule loading for MyanSec.

Rules live in data/rules.json so the Burmese text and the regex patterns
can be reviewed and edited without touching code.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent.parent / "data" / "rules.json"


@dataclass
class Rule:
    id: str
    name_en: str
    cwe: str
    severity: str
    confidence: str
    languages: list
    patterns: list
    title_my: str
    risk_my: str
    remediation_my: str
    fix_en: str
    _compiled: list = field(default_factory=list, repr=False)

    def compile(self) -> None:
        self._compiled = [re.compile(p) for p in self.patterns]

    def matches(self, line: str) -> str | None:
        """Return the matched snippet, or None. yaml.load is skipped when
        SafeLoader is explicitly used on the same line."""
        if self.id == "MS-DESER-001" and "SafeLoader" in line:
            return None
        for rx in self._compiled:
            m = rx.search(line)
            if m:
                return m.group(0)
        return None


def load_rules(path: str | Path | None = None) -> list[Rule]:
    path = Path(path) if path else DEFAULT_RULES_PATH
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    rules = []
    for item in raw:
        rule = Rule(
            id=item["id"],
            name_en=item["name_en"],
            cwe=item["cwe"],
            severity=item["severity"],
            confidence=item["confidence"],
            languages=item.get("languages", []),
            patterns=item["patterns"],
            title_my=item["title_my"],
            risk_my=item["risk_my"],
            remediation_my=item["remediation_my"],
            fix_en=item["fix_en"],
        )
        rule.compile()
        rules.append(rule)
    return rules


def rules_by_id(rules: list[Rule]) -> dict[str, Rule]:
    return {r.id: r for r in rules}
