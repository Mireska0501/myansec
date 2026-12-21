"""CLI end-to-end and API tests (mocked HTTP only, temp DBs)."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from myansec import cli, webcheck
from myansec.api import create_app

DATA = Path(__file__).resolve().parent.parent / "data" / "sample_vulnerable"


@pytest.fixture()
def db_path(tmp_path):
    return str(tmp_path / "test.db")


def test_cli_scan_list_show_export(tmp_path, db_path, capsys):
    assert cli.main(["--db", db_path, "scan", str(DATA)]) == 0
    out = capsys.readouterr().out
    assert "findings" in out
    assert "MS-SQLI-001" in out

    assert cli.main(["--db", db_path, "list", "--severity", "high"]) == 0
    out = capsys.readouterr().out
    assert "MS-SQLI-001" in out

    # show the first high finding id from list output
    first_id = out.split()[0]
    assert cli.main(["--db", db_path, "show", first_id]) == 0
    out = capsys.readouterr().out
    assert "အန္တရာယ်" in out

    assert cli.main(["--db", db_path, "show", "F-doesnotexist"]) == 1

    out_file = tmp_path / "out.json"
    assert cli.main(["--db", db_path, "export", "--format", "json", "--output", str(out_file)]) == 0
    assert "MS-SQLI-001" in out_file.read_text(encoding="utf-8")
    csv_file = tmp_path / "out.csv"
    assert cli.main(["--db", db_path, "export", "--format", "csv", "--output", str(csv_file)]) == 0
    assert csv_file.read_text(encoding="utf-8").startswith("id,rule_id")


def test_cli_scan_with_generate_and_no_key(tmp_path, db_path, capsys, monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    assert cli.main(["--db", db_path, "scan", str(DATA / "clean.py"), "--generate"]) == 0
    out = capsys.readouterr().out
    assert "no API key" in out


def test_cli_webcheck_mocked(db_path, monkeypatch, capsys):
    def fake_check(url, client=None, timeout=15.0):
        findings = webcheck.analyze_response(url, 200, {}, [], [])
        return {
            "target": url, "kind": "web", "status_code": 200,
            "final_url": url, "findings": findings,
            "counts": {"high": 1, "medium": 2, "low": 3, "critical": 0}, "total": len(findings),
        }

    monkeypatch.setattr(webcheck, "check_url", fake_check)
    assert cli.main(["--db", db_path, "webcheck", "https://example.com"]) == 0
    out = capsys.readouterr().out
    assert "Web check" in out


@pytest.fixture()
def client(tmp_path):
    app = create_app(str(tmp_path / "api.db"))
    with TestClient(app) as c:
        yield c


def test_api_stats_empty(client):
    r = client.get("/api/stats")
    assert r.status_code == 200
    assert r.json()["total_scans"] == 0


def test_api_scan_and_findings_filter(client):
    r = client.post("/api/scan", json={"path": str(DATA)})
    assert r.status_code == 200
    assert r.json()["total"] >= 21

    r = client.get("/api/findings", params={"severity": "high"})
    assert r.status_code == 200
    assert len(r.json()) >= 10
    assert all(f["severity"] == "high" for f in r.json())

    fid = r.json()[0]["id"]
    r = client.get(f"/api/findings/{fid}")
    assert r.status_code == 200
    assert r.json()["id"] == fid

    r = client.post(f"/api/findings/{fid}/status", json={"status": "fixed"})
    assert r.status_code == 200 and r.json()["status"] == "fixed"
    r = client.get("/api/findings", params={"status": "fixed"})
    assert any(f["id"] == fid for f in r.json())

    r = client.post(f"/api/findings/{fid}/status", json={"status": "bogus"})
    assert r.status_code == 400


def test_api_webcheck_mocked(client, monkeypatch):
    monkeypatch.setattr(
        webcheck, "check_url",
        lambda url, client=None, timeout=15.0: {
            "target": url, "kind": "web", "status_code": 200, "final_url": url,
            "findings": [], "counts": {}, "total": 0,
        },
    )
    r = client.post("/api/webcheck", json={"url": "https://example.com"})
    assert r.status_code == 200
    assert r.json()["total"] == 0


def test_api_settings_never_shows_key(client, monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "secret-should-never-appear")
    monkeypatch.delenv("DEEPSEEK_API_KEY", raising=False)
    r = client.get("/api/settings")
    assert r.status_code == 200
    body = r.json()
    assert body["providers"]["gemini"]["key_set"] is True
    assert body["providers"]["deepseek"]["key_set"] is False
    assert "secret-should-never-appear" not in r.text


def test_api_dashboard_serves(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "MyanSec" in r.text
    assert "ဒက်ရှ်ဘုတ်" in r.text


def test_api_rules(client):
    r = client.get("/api/rules")
    assert r.status_code == 200
    assert len(r.json()) >= 12
    assert all("title_my" in rule for rule in r.json())
