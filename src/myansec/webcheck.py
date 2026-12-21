"""Lightweight web security-header check.

Makes one GET request (no crawling, no payloads, no exploitation) and
reports on security headers, HTTPS redirect behaviour, server-header
information disclosure and cookie flags. Only test URLs you own or are
authorised to test.
"""

from __future__ import annotations

import httpx

REQUIRED_HEADERS = {
    "content-security-policy": (
        "Content-Security-Policy မရှိပါ",
        "CSP မရှိရင် XSS တိုက်ခိုက်မှုကို browser က တားဆီးပေးနိုင်မှာ မဟုတ်ပါဘူး။",
        "Content-Security-Policy: default-src 'self' header ထည့်ပါ။",
    ),
    "strict-transport-security": (
        "Strict-Transport-Security (HSTS) မရှိပါ",
        "HSTS မရှိရင် browser ဟာ HTTP နဲ့ ချိတ်ဆက်မှုကို လက်ခံနိုင်ပြီး man-in-the-middle တိုက်ခိုက်မှု ခံနိုင်ရည်ရှိပါတယ်။",
        "Strict-Transport-Security: max-age=31536000; includeSubDomains header ထည့်ပါ။",
    ),
    "x-frame-options": (
        "X-Frame-Options မရှိပါ",
        "X-Frame-Options မရှိရင် တိုက်ခိုက်သူဟာ သင့်စာမျက်နှာကို iframe ထဲထည့်ပြီး clickjacking လုပ်နိုင်ပါတယ်။",
        "X-Frame-Options: DENY (သို့မဟုတ် SAMEORIGIN) header ထည့်ပါ။",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options မရှိပါ",
        "ဒီ header မရှိရင် browser ဟာ ဖိုင်အမျိုးအစားကို ခန့်မှန်းပြီး MIME sniffing လုပ်နိုင်ပါတယ်။",
        "X-Content-Type-Options: nosniff header ထည့်ပါ။",
    ),
    "referrer-policy": (
        "Referrer-Policy မရှိပါ",
        "Referrer-Policy မရှိရင် browser ဟာ URL အပြည့်အစုံကို အခြားဆိုက်တွေဆီ ပို့နိုင်ပါတယ်။",
        "Referrer-Policy: no-referrer-when-downgrade (သို့မဟုတ် strict-origin-when-cross-origin) ထည့်ပါ။",
    ),
    "permissions-policy": (
        "Permissions-Policy မရှိပါ",
        "Permissions-Policy မရှိရင် browser ရဲ့ အင်္ဂါရပ် (ကင်မရာ၊ မိုက်ခရိုဖုန်း၊ geolocation) တွေကို ထိန်းချုပ်နိုင်မှာ မဟုတ်ပါဘူး။",
        "Permissions-Policy: camera=(), microphone=(), geolocation=() header ထည့်ပါ။",
    ),
}

# Findings produced by the web check use these stable rule ids.
RULE_WEB_HEADER = "MS-WEB-HEADER"
RULE_WEB_HTTPS = "MS-WEB-HTTPS"
RULE_WEB_SERVER = "MS-WEB-SERVER"
RULE_WEB_COOKIE = "MS-WEB-COOKIE"


def _finding(rule_id: str, severity: str, title_my: str, risk_my: str, remediation_my: str, url: str, detail: str = "") -> dict:
    return {
        "rule_id": rule_id,
        "cwe": "CWE-693" if rule_id == RULE_WEB_HEADER else ("CWE-319" if rule_id == RULE_WEB_HTTPS else ("CWE-200" if rule_id == RULE_WEB_SERVER else "CWE-614")),
        "severity": severity,
        "confidence": "high",
        "title_en": {
            RULE_WEB_HEADER: "Missing security header",
            RULE_WEB_HTTPS: "No HTTPS redirect",
            RULE_WEB_SERVER: "Server header information disclosure",
            RULE_WEB_COOKIE: "Cookie missing security flags",
        }[rule_id],
        "title_my": title_my,
        "risk_my": risk_my,
        "remediation_my": remediation_my,
        "fix_en": {
            RULE_WEB_HEADER: "Add the missing security header in your web server / framework config.",
            RULE_WEB_HTTPS: "Redirect all HTTP traffic to HTTPS (301) and enable HSTS.",
            RULE_WEB_SERVER: "Remove or minimise the Server header (e.g. server_tokens off; in Nginx).",
            RULE_WEB_COOKIE: "Set-Cookie: ...; Secure; HttpOnly; SameSite=Lax",
        }[rule_id],
        "file": url,
        "line": 0,
        "snippet": detail[:300],
        "matched": detail[:120],
        "status": "open",
        "kind": "web",
    }


def analyze_response(url: str, status_code: int, headers: dict, cookies: list, history: list) -> list[dict]:
    """Pure analysis of one HTTP response. `headers` is a case-insensitive
    mapping (lower-cased keys expected). `cookies` is a list of
    set-cookie header values. `history` is the redirect chain."""
    lower = {k.lower(): v for k, v in headers.items()}
    findings: list[dict] = []
    is_https = url.lower().startswith("https://")

    for name, (title, risk, fix) in REQUIRED_HEADERS.items():
        if name == "strict-transport-security" and not is_https:
            continue
        if name not in lower:
            findings.append(
                _finding(
                    RULE_WEB_HEADER,
                    "medium" if name in ("content-security-policy", "strict-transport-security") else "low",
                    title,
                    risk,
                    fix,
                    url,
                    detail=f"Missing header: {name}",
                )
            )

    if not is_https:
        redirected_to_https = any(
            str(h).lower().startswith("https://") for h in history
        ) or status_code in (301, 302, 307, 308)
        if not redirected_to_https:
            findings.append(
                _finding(
                    RULE_WEB_HTTPS,
                    "high",
                    "HTTP မှ HTTPS သို့ redirect မလုပ်ပါ",
                    "ချိတ်ဆက်မှုကို HTTP နဲ့ လုပ်နေရင် အချက်အလက်တွေကို ကြားဖြတ်ဖတ်နိုင်ပါတယ်။",
                    "HTTP တောင်းဆိုမှုအားလုံးကို HTTPS သို့ 301 redirect လုပ်ပါ။",
                    url,
                    detail=f"URL uses http://, status {status_code}, no HTTPS redirect seen",
                )
            )

    server = lower.get("server", "")
    if server:
        findings.append(
            _finding(
                RULE_WEB_SERVER,
                "low",
                "Server header က ဆာဗာအချက်အလက် ဖော်ပြနေပါတယ်",
                f"Server header ({server}) က ဆာဗာဆော့ဖ်ဝဲနဲ့ ဗားရှင်းကို ဖော်ပြနေတဲ့အတွက် တိုက်ခိုက်သူဟာ သိပြီးသား အားနည်းချက်ကို ရှာနိုင်ပါတယ်။",
                "Server header ကို ဖျောက်ပါ (သို့မဟုတ် အနည်းဆုံးသာ ထားပါ)။ Nginx မှာ server_tokens off; သုံးပါ။",
                url,
                detail=f"Server: {server}",
            )
        )

    for cookie in cookies:
        parts = [p.strip().lower() for p in cookie.split(";")]
        name = parts[0].split("=")[0] if parts else "cookie"
        missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in " ".join(parts)]
        if missing:
            findings.append(
                _finding(
                    RULE_WEB_COOKIE,
                    "medium",
                    f"Cookie '{name}' မှာ လုံခြုံရေး flag တွေ မပါပါ",
                    f"Cookie မှာ {', '.join(missing)} flag တွေ မပါတဲ့အတွက် session hijacking ဒါမှမဟုတ် XSS ကနေ cookie ခိုးယူခံရနိုင်ပါတယ်။",
                    "Set-Cookie မှာ Secure; HttpOnly; SameSite=Lax ထည့်ပါ။",
                    url,
                    detail=f"Set-Cookie: {cookie}",
                )
            )
    return findings


def check_url(url: str, client: httpx.Client | None = None, timeout: float = 15.0) -> dict:
    """Fetch `url` once (following redirects) and analyse the response.

    Uses trust_env=False: the scanner connects directly and does not pick
    up proxy settings from the environment (some environments export a
    NO_PROXY list that httpx cannot parse, e.g. bracketed IPv6 entries).
    Proxy support is a known v0.1 limitation.
    """
    own_client = client is None
    client = client or httpx.Client(follow_redirects=True, timeout=timeout, trust_env=False)
    try:
        resp = client.get(url)
    finally:
        if own_client:
            client.close()
    history = [str(r.url) for r in resp.history]
    cookies = resp.headers.get_list("set-cookie", split_commas=False)
    findings = analyze_response(
        url=str(resp.url),
        status_code=resp.status_code,
        headers=dict(resp.headers),
        cookies=cookies,
        history=history,
    )
    return {
        "target": url,
        "kind": "web",
        "status_code": resp.status_code,
        "final_url": str(resp.url),
        "findings": findings,
        "counts": {
            sev: sum(1 for f in findings if f["severity"] == sev)
            for sev in ("critical", "high", "medium", "low")
        },
        "total": len(findings),
    }
