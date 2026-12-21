"""Web-check tests: header parsing from saved responses only, no network."""

import httpx

from myansec.webcheck import analyze_response, check_url


def _headers(**extra):
    base = {
        "content-security-policy": "default-src 'self'",
        "strict-transport-security": "max-age=31536000",
        "x-frame-options": "DENY",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        "permissions-policy": "camera=()",
    }
    base.update({k.lower(): v for k, v in extra.items()})
    return base


def test_all_headers_present_no_header_findings():
    findings = analyze_response("https://example.com", 200, _headers(), [], [])
    assert [f for f in findings if f["rule_id"] == "MS-WEB-HEADER"] == []


def test_missing_headers_each_produce_a_finding():
    findings = analyze_response("https://example.com", 200, {}, [], [])
    header_findings = [f for f in findings if f["rule_id"] == "MS-WEB-HEADER"]
    assert len(header_findings) == 6
    assert all("မရှိပါ" in f["title_my"] for f in header_findings)


def test_http_without_redirect_is_high():
    findings = analyze_response("http://example.com", 200, _headers(), [], [])
    https = [f for f in findings if f["rule_id"] == "MS-WEB-HTTPS"]
    assert len(https) == 1 and https[0]["severity"] == "high"


def test_http_with_https_redirect_is_clean():
    findings = analyze_response(
        "http://example.com", 200, _headers(), [], ["https://example.com/"]
    )
    assert [f for f in findings if f["rule_id"] == "MS-WEB-HTTPS"] == []


def test_server_header_disclosure():
    findings = analyze_response(
        "https://example.com", 200, _headers(server="nginx/1.18.0"), [], []
    )
    srv = [f for f in findings if f["rule_id"] == "MS-WEB-SERVER"]
    assert len(srv) == 1
    assert "nginx/1.18.0" in srv[0]["snippet"]


def test_cookie_missing_flags():
    findings = analyze_response(
        "https://example.com", 200, _headers(), ["session=abc; Path=/"], []
    )
    cookies = [f for f in findings if f["rule_id"] == "MS-WEB-COOKIE"]
    assert len(cookies) == 1
    assert "secure" in cookies[0]["risk_my"]


def test_cookie_with_all_flags_is_clean():
    findings = analyze_response(
        "https://example.com", 200, _headers(),
        ["session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"], [],
    )
    assert [f for f in findings if f["rule_id"] == "MS-WEB-COOKIE"] == []


def test_check_url_with_mock_transport():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers=[("server", "Apache/2.4"), ("set-cookie", "id=1; Path=/")],
            request=request,
        )

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)
    result = check_url("https://example.com", client=client)
    assert result["status_code"] == 200
    assert result["total"] >= 3  # missing headers + server + cookie
    assert any(f["rule_id"] == "MS-WEB-SERVER" for f in result["findings"])
