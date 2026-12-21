"""Rule-based source scanner. No network access, no parsing beyond
line-by-line regex matching against the rules in data/rules.json.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from .rules import Rule, load_rules

SCAN_EXTENSIONS = {".py": "python", ".js": "javascript", ".ts": "javascript", ".tsx": "javascript", ".jsx": "javascript"}
SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}


def _finding_id(rule_id: str, path: str, line_no: int) -> str:
    digest = hashlib.sha256(f"{rule_id}:{path}:{line_no}".encode()).hexdigest()[:10]
    return f"F-{digest}"


def scan_file(path: str | Path, rules: list[Rule] | None = None) -> list[dict]:
    """Scan one file. Returns a list of finding dicts."""
    path = Path(path)
    rules = rules or load_rules()
    ext = path.suffix.lower()
    language = SCAN_EXTENSIONS.get(ext)
    if language is None:
        return []
    findings: list[dict] = []
    try:
        text = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue
        for rule in rules:
            if language not in rule.languages:
                continue
            matched = rule.matches(line)
            if matched is None:
                continue
            findings.append(
                {
                    "id": _finding_id(rule.id, str(path), line_no),
                    "rule_id": rule.id,
                    "cwe": rule.cwe,
                    "severity": rule.severity,
                    "confidence": rule.confidence,
                    "title_en": rule.name_en,
                    "title_my": rule.title_my,
                    "risk_my": rule.risk_my,
                    "remediation_my": rule.remediation_my,
                    "fix_en": rule.fix_en,
                    "file": str(path),
                    "line": line_no,
                    "snippet": stripped[:300],
                    "matched": matched,
                    "status": "open",
                    "kind": "source",
                }
            )
    return findings


def scan_path(target: str | Path, rules: list[Rule] | None = None) -> dict:
    """Scan a file or a directory tree. Returns a scan summary dict."""
    target = Path(target)
    rules = rules or load_rules()
    files: list[Path] = []
    if target.is_file():
        files = [target]
    elif target.is_dir():
        for p in sorted(target.rglob("*")):
            if p.is_file() and p.suffix.lower() in SCAN_EXTENSIONS:
                if any(part in SKIP_DIRS for part in p.parts):
                    continue
                files.append(p)
    findings: list[dict] = []
    for f in files:
        findings.extend(scan_file(f, rules))
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        if f["severity"] in counts:
            counts[f["severity"]] += 1
    return {
        "target": str(target),
        "kind": "source",
        "files_scanned": len(files),
        "findings": findings,
        "counts": counts,
        "total": len(findings),
    }
