# MyanSec — မြန်မာဘာသာ လုံခြုံရေး စကင်နာ

MyanSec is a **Burmese-language, rule-based AI security scanner** for source
code and websites. It scans Python and JavaScript/TypeScript code for common
vulnerabilities, checks a website's security headers, and explains each
finding in Burmese — with a code fix you can copy straight into your editor.

Built as a portfolio project for an AI Evaluator / SME Task Creator: the same
skills used to design evaluation tasks (clear ground truth, unambiguous
scoring, honest limits) applied to a security tool.

## ⚠️ Honesty — read this first

- **MyanSec is a rule-based scanner, not a full penetration test, and not a
  replacement for one.** It matches known-bad patterns in code and checks
  HTTP headers. It cannot find logic flaws, business-logic abuse, or
  vulnerabilities that need a running application and a human tester.
- **It has false positives and false negatives.** A flagged line is a lead to
  review, not a proven exploit. A clean scan does not mean the code is secure.
- **Only scan code and targets you own or are authorised to test.** Scanning
  someone else's system without permission may be illegal.
- **AI explanations are optional and grounded.** The AI is only given the
  finding (severity, CWE, code snippet) and is told to say "finding ထဲမှာ
  မဖော်ပြထားပါ" instead of inventing details. Without an API key, the
  template Burmese remediation from the rule is used instead.
- **Gemini free tier has limits** (around ~20 requests/day for Flash models —
  check Google AI Studio for the current limit). **DeepSeek's API is a paid
  service.** MyanSec makes one short API call per finding, only with
  `--generate`.
- **No API keys in the repo, ever.** Keys come only from the environment
  (`GEMINI_API_KEY` / `DEEPSEEK_API_KEY`). The dashboard shows only whether a
  key is set — never the key itself.
- **Web check connects directly (no proxy support in v0.1).** If you are
  behind a proxy, `webcheck` of external sites will not go through it yet.
- **Sample data is labelled SAMPLE.** `data/sample_vulnerable/` contains
  intentionally vulnerable code for testing only. Do not use it in a real
  application.

## What it does

| Feature | How |
|---|---|
| Source scanner | Regex rules over Python + JS/TS files — no internet needed |
| Web check | One GET request: security headers, HTTPS redirect, `Server` header disclosure, cookie flags |
| Burmese AI explanation | Optional `--generate`; Gemini or DeepSeek via one OpenAI-compatible client (stdlib `urllib`) |
| Dashboard | Vanilla JS, no libraries, Burmese UI at http://127.0.0.1:8000 |
| Store | SQLite (`myansec.db`): scans + findings, filterable by severity/status |

## Rules (13)

| Rule | CWE | Severity | What it catches |
|---|---|---|---|
| MS-SQLI-001 | CWE-89 | high | SQL injection — string-built queries |
| MS-XSS-001 | CWE-79 | high | XSS — `innerHTML` / `document.write` |
| MS-SECRET-001 | CWE-798 | high | Hardcoded API key / password / token |
| MS-CRYPTO-001 | CWE-327 | medium | Weak crypto — MD5 / SHA1 / DES |
| MS-DESER-001 | CWE-502 | high | Unsafe deserialization — `pickle` / `yaml.load` |
| MS-EVAL-001 | CWE-94 | high | Code execution — `eval` / `exec` |
| MS-PATH-001 | CWE-22 | medium | Path traversal — user-controlled file path |
| MS-CMDI-001 | CWE-78 | high | Command injection — `os.system` / `shell=True` |
| MS-TLS-001 | CWE-295 | medium | Insecure TLS — `verify=False` |
| MS-DEBUG-001 | CWE-489 | medium | Debug mode enabled |
| MS-HASH-001 | CWE-916 | medium | Weak password hashing — MD5 / SHA1 |
| MS-RAND-001 | CWE-338 | medium | Weak random for secrets — `random` module |
| MS-SSRF-001 | CWE-918 | high | SSRF — user-controlled URL in a server request |

Every rule carries a Burmese title, Burmese risk explanation, Burmese
remediation, and an English code-fix example. Rules live in
`data/rules.json` — edit the text or patterns there without touching code.

Web checks add four more finding types: `MS-WEB-HEADER` (missing security
header), `MS-WEB-HTTPS` (no HTTPS redirect), `MS-WEB-SERVER` (server header
disclosure), `MS-WEB-COOKIE` (cookie missing Secure/HttpOnly/SameSite).

## Install

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

Python 3.10+. Dependencies: `fastapi`, `uvicorn`, `httpx`, `pytest`.

## Usage

```bash
# Scan code (try the bundled SAMPLE fixtures first)
myansec scan data/sample_vulnerable
myansec scan /path/to/your/project

# Scan + Burmese AI explanation for each finding
export GEMINI_API_KEY="..."        # or DEEPSEEK_API_KEY="..."
myansec scan /path/to/project --generate --provider gemini
# No key set? The CLI says so and uses the template Burmese remediation.

# Check a website you own / are authorised to test
myansec webcheck https://example.com

# Findings inbox
myansec list
myansec list --severity high --status open
myansec show F-xxxxxxxxxx

# Export
myansec export --format json --output findings.json
myansec export --format csv --output findings.csv

# Dashboard
myansec serve   # http://127.0.0.1:8000
```

Provider resolution: `--provider gemini|deepseek|none`. With no flag, Gemini
is used if `GEMINI_API_KEY` is set, else DeepSeek if `DEEPSEEK_API_KEY` is
set, else no AI (template only).

## API

| Method | Endpoint | Description |
|---|---|---|
| GET | `/` | Dashboard (vanilla JS, Burmese UI) |
| GET | `/api/stats` | Scan/finding counts by severity and status |
| GET | `/api/scans` | Latest scans |
| GET | `/api/findings?severity=&status=` | Findings inbox, filterable |
| GET | `/api/findings/{id}` | One finding in detail |
| POST | `/api/findings/{id}/status` | Set status: `open` / `fixed` / `ignored` |
| POST | `/api/scan` | `{"path": "...", "generate": false}` |
| POST | `/api/webcheck` | `{"url": "https://..."}` |
| GET | `/api/settings` | Provider, model, key-set status (never the key) |
| GET | `/api/rules` | All rules with Burmese text |

## Layout

```
myansec/
├── pyproject.toml / requirements.txt
├── data/
│   ├── rules.json                 # 13 rules, Burmese text included
│   ├── sample_vulnerable/         # SAMPLE fixtures (vulnerable.py/.js, clean.py/.js)
│   └── sample_findings.json       # SAMPLE output of scanning the fixtures
├── src/myansec/
│   ├── cli.py                     # scan / webcheck / list / show / export / serve
│   ├── scanner.py                 # rule-based source scanner
│   ├── webcheck.py                # header / HTTPS / cookie check
│   ├── ai.py                      # OpenAI-compatible client (Gemini + DeepSeek)
│   ├── store.py                   # SQLite store
│   ├── api.py                     # FastAPI app
│   └── dashboard/                 # index.html, app.js, style.css (vanilla JS)
└── tests/                         # 75 pytest tests, mocked HTTP only
```

## Tests

```bash
pytest -q
```

75 tests, no network in tests: every rule fires on its fixture and does not
fire on the clean fixture, Burmese text present for every rule, web-check
header parsing from saved responses, AI fallback without a key, CLI
end-to-end on a temp DB, API via `TestClient`.

## License

MIT — Copyright 2026 Ye Khaung.
