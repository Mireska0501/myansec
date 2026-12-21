"""FastAPI app for the MyanSec dashboard (vanilla JS, Burmese UI)."""

from __future__ import annotations

import os
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import ai, scanner, store, webcheck

DASHBOARD_DIR = Path(__file__).resolve().parent / "dashboard"


class ScanRequest(BaseModel):
    path: str
    generate: bool = False
    provider: str | None = None


class WebcheckRequest(BaseModel):
    url: str


class StatusRequest(BaseModel):
    status: str


def create_app(db_path: str | None = None) -> FastAPI:
    app = FastAPI(title="MyanSec", version="0.1.0")

    def conn():
        return store.connect(db_path)

    @app.get("/api/stats")
    def stats():
        with conn() as c:
            return store.stats(c)

    @app.get("/api/scans")
    def scans(limit: int = 20):
        with conn() as c:
            return store.list_scans(c, limit=limit)

    @app.get("/api/findings")
    def findings(severity: str | None = None, status: str | None = None):
        with conn() as c:
            return store.list_findings(c, severity=severity, status=status)

    @app.get("/api/findings/{finding_id}")
    def finding(finding_id: str):
        with conn() as c:
            f = store.get_finding(c, finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="finding not found")
        return f

    @app.post("/api/findings/{finding_id}/status")
    def set_status(finding_id: str, body: StatusRequest):
        if body.status not in ("open", "fixed", "ignored"):
            raise HTTPException(status_code=400, detail="status must be open, fixed or ignored")
        with conn() as c:
            ok = store.set_finding_status(c, finding_id, body.status)
        if not ok:
            raise HTTPException(status_code=404, detail="finding not found")
        return {"id": finding_id, "status": body.status}

    @app.post("/api/scan")
    def run_scan(body: ScanRequest):
        result = scanner.scan_path(body.path)
        with conn() as c:
            scan_id = store.save_scan(c, result)
            if body.generate:
                for f in result["findings"]:
                    expl = ai.generate_explanation(f, provider=body.provider)
                    store.set_ai_explanation(c, f["id"], expl["text"], expl["provider"])
        return {"scan_id": scan_id, **result}

    @app.post("/api/webcheck")
    def run_webcheck(body: WebcheckRequest):
        try:
            result = webcheck.check_url(body.url)
        except Exception as exc:  # network errors are reported, not hidden
            raise HTTPException(status_code=502, detail=f"web check failed: {exc}")
        with conn() as c:
            scan_id = store.save_scan(c, result)
        return {"scan_id": scan_id, **result}

    @app.get("/api/settings")
    def settings():
        resolved = ai.resolve_provider(None)
        return {
            "providers": {
                name: {"model": cfg["model"], "key_set": bool(os.environ.get(cfg["env_key"]))}
                for name, cfg in ai.PROVIDERS.items()
            },
            "default_provider": resolved[0] if resolved else None,
        }

    @app.get("/api/rules")
    def rules():
        from .rules import load_rules

        return [
            {
                "id": r.id,
                "name_en": r.name_en,
                "cwe": r.cwe,
                "severity": r.severity,
                "title_my": r.title_my,
                "risk_my": r.risk_my,
                "remediation_my": r.remediation_my,
                "fix_en": r.fix_en,
            }
            for r in load_rules()
        ]

    @app.get("/")
    def index():
        return FileResponse(DASHBOARD_DIR / "index.html")

    app.mount("/static", StaticFiles(directory=DASHBOARD_DIR), name="static")
    return app


app = create_app()
