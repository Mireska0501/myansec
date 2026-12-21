"""SQLite store for scans and findings (stdlib sqlite3)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parent.parent.parent / "myansec.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target TEXT NOT NULL,
    kind TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    total INTEGER NOT NULL DEFAULT 0,
    files_scanned INTEGER,
    status_code INTEGER
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    scan_id INTEGER NOT NULL REFERENCES scans(id),
    rule_id TEXT NOT NULL,
    cwe TEXT,
    severity TEXT,
    confidence TEXT,
    title_en TEXT,
    title_my TEXT,
    risk_my TEXT,
    remediation_my TEXT,
    fix_en TEXT,
    file TEXT,
    line INTEGER,
    snippet TEXT,
    matched TEXT,
    status TEXT NOT NULL DEFAULT 'open',
    kind TEXT NOT NULL DEFAULT 'source',
    ai_explanation TEXT,
    ai_provider TEXT
);
"""


def connect(db_path: str | Path | None = None) -> sqlite3.Connection:
    path = Path(db_path) if db_path else DEFAULT_DB
    conn = sqlite3.connect(str(path))
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def save_scan(conn: sqlite3.Connection, result: dict) -> int:
    cur = conn.execute(
        "INSERT INTO scans (target, kind, total, files_scanned, status_code) VALUES (?, ?, ?, ?, ?)",
        (
            result["target"],
            result["kind"],
            result["total"],
            result.get("files_scanned"),
            result.get("status_code"),
        ),
    )
    scan_id = cur.lastrowid
    for f in result["findings"]:
        fid = f.get("id")
        if not fid:
            digest = hashlib.sha256(
                f"{f['rule_id']}|{f.get('title_my', '')}|{f.get('file', '')}|{f.get('snippet', '')}".encode()
            ).hexdigest()[:10]
            fid = f"F-{digest}"
        f["id"] = fid
        conn.execute(
            """INSERT OR REPLACE INTO findings
               (id, scan_id, rule_id, cwe, severity, confidence, title_en, title_my,
                risk_my, remediation_my, fix_en, file, line, snippet, matched, status, kind)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                fid,
                scan_id,
                f["rule_id"],
                f.get("cwe"),
                f.get("severity"),
                f.get("confidence"),
                f.get("title_en"),
                f.get("title_my"),
                f.get("risk_my"),
                f.get("remediation_my"),
                f.get("fix_en"),
                f.get("file"),
                f.get("line"),
                f.get("snippet"),
                f.get("matched"),
                f.get("status", "open"),
                f.get("kind", "source"),
            ),
        )
    conn.commit()
    return scan_id


def _row_to_finding(row: sqlite3.Row) -> dict:
    return dict(row)


def list_scans(conn: sqlite3.Connection, limit: int = 20) -> list[dict]:
    rows = conn.execute(
        "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    return [dict(r) for r in rows]


def list_findings(conn: sqlite3.Connection, severity: str | None = None, status: str | None = None, limit: int = 200) -> list[dict]:
    sql = "SELECT * FROM findings WHERE 1=1"
    params: list = []
    if severity:
        sql += " AND severity = ?"
        params.append(severity)
    if status:
        sql += " AND status = ?"
        params.append(status)
    sql += " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    return [_row_to_finding(r) for r in conn.execute(sql, params).fetchall()]


def get_finding(conn: sqlite3.Connection, finding_id: str) -> dict | None:
    row = conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
    return _row_to_finding(row) if row else None


def set_finding_status(conn: sqlite3.Connection, finding_id: str, status: str) -> bool:
    cur = conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
    conn.commit()
    return cur.rowcount > 0


def set_ai_explanation(conn: sqlite3.Connection, finding_id: str, text: str, provider: str | None) -> bool:
    cur = conn.execute(
        "UPDATE findings SET ai_explanation = ?, ai_provider = ? WHERE id = ?",
        (text, provider, finding_id),
    )
    conn.commit()
    return cur.rowcount > 0


def stats(conn: sqlite3.Connection) -> dict:
    total_scans = conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
    total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
    by_sev = {
        row["severity"]: row["n"]
        for row in conn.execute("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity").fetchall()
    }
    by_status = {
        row["status"]: row["n"]
        for row in conn.execute("SELECT status, COUNT(*) AS n FROM findings GROUP BY status").fetchall()
    }
    return {
        "total_scans": total_scans,
        "total_findings": total_findings,
        "by_severity": by_sev,
        "by_status": by_status,
    }


def export_findings(conn: sqlite3.Connection, fmt: str) -> str:
    findings = list_findings(conn, limit=10000)
    if fmt == "json":
        return json.dumps(findings, ensure_ascii=False, indent=2)
    import csv
    import io

    buf = io.StringIO()
    fields = ["id", "rule_id", "cwe", "severity", "title_en", "title_my", "file", "line", "snippet", "status", "kind"]
    writer = csv.DictWriter(buf, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    for f in findings:
        writer.writerow(f)
    return buf.getvalue()
