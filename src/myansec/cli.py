"""MyanSec command-line interface.

    myansec scan <path> [--provider gemini|deepseek|none] [--generate] [--db PATH]
    myansec webcheck <url> [--db PATH]
    myansec list [--severity high] [--status open] [--db PATH]
    myansec show <finding-id> [--db PATH]
    myansec export --format csv|json [--output FILE] [--db PATH]
    myansec serve [--host 127.0.0.1] [--port 8000] [--db PATH]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, ai, scanner, store, webcheck


def _db(args) -> store.sqlite3.Connection:
    return store.connect(args.db)


def _print_finding(f: dict) -> None:
    print(f"[{f['severity'].upper()}] {f['id']}  {f['rule_id']}  {f.get('cwe', '')}")
    print(f"  {f['title_my']}")
    print(f"  {f.get('file', '')}:{f.get('line', '')}  status={f.get('status', 'open')}")
    print(f"  {f.get('snippet', '')}")
    print(f"  အန္တရာယ်: {f.get('risk_my', '')}")
    print(f"  ပြင်ဆင်နည်း: {f.get('remediation_my', '')}")
    print(f"  Fix: {f.get('fix_en', '')}")
    if f.get("ai_explanation"):
        print(f"  AI ({f.get('ai_provider') or 'template'}): {f['ai_explanation']}")


def cmd_scan(args) -> int:
    result = scanner.scan_path(args.path)
    conn = _db(args)
    scan_id = store.save_scan(conn, result)
    print(f"Scan #{scan_id}: {result['target']} — {result['files_scanned']} files, "
          f"{result['total']} findings "
          f"(high={result['counts']['high']}, medium={result['counts']['medium']}, low={result['counts']['low']})")
    if args.generate:
        resolved = ai.resolve_provider(args.provider)
        if resolved is None:
            print("AI explanation: no API key set (GEMINI_API_KEY / DEEPSEEK_API_KEY) — "
                  "template Burmese remediation used instead.")
        else:
            print(f"AI explanation: provider={resolved[0]}, model={resolved[2]}")
        for f in result["findings"]:
            expl = ai.generate_explanation(f, provider=args.provider)
            store.set_ai_explanation(conn, f["id"], expl["text"], expl["provider"])
            f["ai_explanation"] = expl["text"]
            f["ai_provider"] = expl["provider"]
    for f in result["findings"]:
        _print_finding(f)
    return 0


def cmd_webcheck(args) -> int:
    try:
        result = webcheck.check_url(args.url)
    except Exception as exc:
        print(f"Web check failed: {exc}", file=sys.stderr)
        return 1
    conn = _db(args)
    scan_id = store.save_scan(conn, result)
    print(f"Web check #{scan_id}: {args.url} — HTTP {result['status_code']} "
          f"-> {result['final_url']}, {result['total']} findings")
    for f in result["findings"]:
        _print_finding(f)
    return 0


def cmd_list(args) -> int:
    conn = _db(args)
    findings = store.list_findings(conn, severity=args.severity, status=args.status)
    if not findings:
        print("No findings yet. Run `myansec scan <path>` first.")
        return 0
    for f in findings:
        print(f"{f['id']}  [{f['severity']}] {f['rule_id']}  {f['title_my']}  "
              f"{f.get('file', '')}:{f.get('line', '')}  ({f['status']})")
    return 0


def cmd_show(args) -> int:
    conn = _db(args)
    f = store.get_finding(conn, args.finding_id)
    if f is None:
        print(f"Finding not found: {args.finding_id}", file=sys.stderr)
        return 1
    _print_finding(f)
    return 0


def cmd_export(args) -> int:
    conn = _db(args)
    text = store.export_findings(conn, args.format)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Wrote {args.output}")
    else:
        print(text)
    return 0


def cmd_serve(args) -> int:
    from .api import create_app

    import uvicorn

    app = create_app(args.db)
    print(f"MyanSec dashboard: http://{args.host}:{args.port}")
    uvicorn.run(app, host=args.host, port=args.port)
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="myansec", description="MyanSec — Burmese-language security scanner")
    p.add_argument("--version", action="version", version=f"myansec {__version__}")
    p.add_argument("--db", default=None, help="SQLite database path (default: ./myansec.db)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser("scan", help="Scan a directory or file of Python/JS/TS source code")
    s.add_argument("path")
    s.add_argument("--provider", choices=["gemini", "deepseek", "none"], default=None)
    s.add_argument("--generate", action="store_true", help="Generate Burmese AI explanations for findings")
    s.set_defaults(func=cmd_scan)

    w = sub.add_parser("webcheck", help="Check a URL's security headers, HTTPS and cookies")
    w.add_argument("url")
    w.set_defaults(func=cmd_webcheck)

    li = sub.add_parser("list", help="List stored findings")
    li.add_argument("--severity", choices=["critical", "high", "medium", "low"], default=None)
    li.add_argument("--status", choices=["open", "fixed", "ignored"], default=None)
    li.set_defaults(func=cmd_list)

    sh = sub.add_parser("show", help="Show one finding in detail")
    sh.add_argument("finding_id")
    sh.set_defaults(func=cmd_show)

    e = sub.add_parser("export", help="Export findings as CSV or JSON")
    e.add_argument("--format", choices=["csv", "json"], default="json")
    e.add_argument("--output", default=None)
    e.set_defaults(func=cmd_export)

    sv = sub.add_parser("serve", help="Start the dashboard web UI")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
