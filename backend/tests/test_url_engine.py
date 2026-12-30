import asyncio

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest

from app.api.urls import router as urls_router
from app.scanners.url_analyzer import analyze_single_url, extract_urls_from_sources
from app.scanners.url_reputation import SafeBrowsingAdapter, VirusTotalAdapter
from app.schemas.urls import UrlAnalyzeRequest
from app.services.url_scan import analyze_urls, url_scan_store


def _make_client() -> TestClient:
    app = FastAPI()
    app.include_router(urls_router, prefix="/api/v1")
    return TestClient(app)


def test_normal_official_company_url_is_low_risk() -> None:
    item = asyncio.run(
        analyze_single_url(
            "https://careers.google.com/jobs/results/?q=software",
            claimed_company="Google",
            sender_domain="google.com",
        )
    )
    assert item.is_malformed is False
    assert item.is_shortener is False
    assert item.is_ip_based is False
    assert item.is_http is False
    assert item.verified_company_match == "Google"
    assert item.company_mismatch is False
    assert item.risk_level == "low"
    assert item.risk_score == 0


def test_html_and_plain_text_extraction_with_anchor_mismatch() -> None:
    html = (
        '<p>Verify at <a href="https://evil-login.xyz/signin">https://google.com/account</a> '
        'or <a href="https://careers.google.com/apply">Google Careers</a></p>'
    )
    text = "Also check www.microsoft.com/en-us and https://bit.ly/3fakeOffer."
    urls, mismatches = extract_urls_from_sources(html_content=html, text_content=text)
    assert "https://evil-login.xyz/signin" in urls
    assert "https://careers.google.com/apply" in urls
    assert "www.microsoft.com/en-us" in urls
    assert "https://bit.ly/3fakeOffer" in urls
    assert "https://evil-login.xyz/signin" in mismatches

    item = asyncio.run(
        analyze_single_url(
            "https://evil-login.xyz/signin",
            anchor_mismatches=mismatches["https://evil-login.xyz/signin"],
        )
    )
    assert "html_anchor_text_mismatch" in item.risk_indicators
    assert "suspicious_page_intent" in item.risk_indicators
    assert item.risk_level in {"high", "critical"}


def test_shortened_url_detected_without_expanding() -> None:
    item = asyncio.run(analyze_single_url("https://bit.ly/offer-2026"))
    assert item.is_shortener is True
    assert item.detected_domain == "bit.ly"
    assert "url_shortener_detected" in item.risk_indicators
    assert item.risk_level in {"low", "medium"} or item.risk_score >= 15


def test_lookalike_and_homoglyph_domains() -> None:
    item_sub = asyncio.run(analyze_single_url("https://paypa1.com/login", claimed_company="PayPal"))
    assert item_sub.company_mismatch is True
    assert "lookalike_domain_detected" in item_sub.risk_indicators
    assert "company_domain_mismatch" in item_sub.risk_indicators
    assert item_sub.risk_level in {"high", "critical"}

    item_homo = asyncio.run(analyze_single_url("https://\u0430pple.com/verify", claimed_company="Apple"))
    assert "unicode_homoglyph_detected" in item_homo.risk_indicators
    assert item_homo.risk_level in {"high", "critical"}


def test_ip_based_and_ssrf_sensitive_urls() -> None:
    item_public_ip = asyncio.run(analyze_single_url("http://203.0.113.45/payment/checkout"))
    assert item_public_ip.is_ip_based is True
    assert item_public_ip.is_http is True
    assert "ip_based_url" in item_public_ip.risk_indicators
    assert "insecure_http_scheme" in item_public_ip.risk_indicators

    item_ssrf = asyncio.run(analyze_single_url("http://169.254.169.254/latest/meta-data/", check_reputation=True))
    assert "ssrf_sensitive_target" in item_ssrf.risk_indicators
    assert item_ssrf.reputation_checks == []  # Blocked before contacting external adapters

    item_obf = asyncio.run(analyze_single_url("http://2130706433/login"))
    assert item_obf.is_ip_based is True
    assert "ssrf_sensitive_target" in item_obf.risk_indicators


def test_malformed_urls_and_dangerous_schemes() -> None:
    bad_port = asyncio.run(analyze_single_url("http://example.com:99999/test"))
    assert bad_port.is_malformed is True
    assert "malformed_url" in bad_port.risk_indicators

    ws = asyncio.run(analyze_single_url("https://evil.com/foo bar"))
    assert ws.is_malformed is True
    assert "malformed_url_characters" in ws.risk_indicators

    js = asyncio.run(analyze_single_url("javascript:alert(document.cookie)"))
    assert js.scheme == "javascript"
    assert js.risk_level == "critical"
    assert "dangerous_uri_scheme" in js.risk_indicators


def test_malicious_redirect_scenarios() -> None:
    # Open redirect to external domain
    redir_ext = asyncio.run(
        analyze_single_url("https://portal.example.org/auth?next=https://evil-phish.xyz/login&token=abc")
    )
    assert "open_redirect_external_domain" in redir_ext.risk_indicators
    assert "suspicious_query_parameters" in redir_ext.risk_indicators

    # Open redirect to IP address
    redir_ip = asyncio.run(analyze_single_url("https://example.org/out?url=http://198.51.100.20/pay"))
    assert "open_redirect_to_ip" in redir_ip.risk_indicators

    # Open redirect to javascript: URI
    redir_js = asyncio.run(analyze_single_url("https://example.org/go?redirect=javascript:alert(1)"))
    assert "malicious_redirect_scheme" in redir_js.risk_indicators
    assert redir_js.risk_level == "critical"

    # '@' userinfo spoofing
    at_spoof = asyncio.run(analyze_single_url("https://google.com@evil-login.xyz/signin"))
    assert "authority_spoofing_at_sign" in at_spoof.risk_indicators
    assert at_spoof.detected_domain == "evil-login.xyz"

    # Double-slash path trick + double extension
    path_trick = asyncio.run(analyze_single_url("https://example.org//evil.com/offer.pdf.exe"))
    assert "unusual_url_path" in path_trick.risk_indicators


def test_reputation_adapters_mocked_and_key_never_exposed(monkeypatch: pytest.MonkeyPatch) -> None:
    secret_key = "SUPER-SECRET-TEST-API-KEY"

    class FakeResp:
        def __init__(self, status_code: int, payload: dict):
            self.status_code = status_code
            self._payload = payload

        def json(self):
            return self._payload

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            assert kwargs["headers"]["x-apikey"] == secret_key
            return FakeResp(
                200,
                {
                    "data": {
                        "attributes": {
                            "last_analysis_stats": {"malicious": 5, "suspicious": 1, "harmless": 50}
                        }
                    }
                },
            )

        async def post(self, url, **kwargs):
            assert kwargs["params"]["key"] == secret_key
            return FakeResp(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]})

    monkeypatch.setattr(httpx, "AsyncClient", FakeClient)

    vt = VirusTotalAdapter(secret_key)
    sb = SafeBrowsingAdapter(secret_key)
    resp = asyncio.run(
        analyze_urls(
            UrlAnalyzeRequest(urls=["https://example-phish.xyz/login"], check_reputation=True),
            reputation_adapters=[vt, sb],
        )
    )
    serialized = resp.model_dump_json()
    assert secret_key not in serialized
    item = resp.results[0]
    assert item.risk_level == "critical"
    assert any(r.provider == "virustotal" and r.status == "malicious" for r in item.reputation_checks)
    assert any(r.provider == "google_safe_browsing" and r.status == "malicious" for r in item.reputation_checks)


def test_reputation_adapter_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    class TimeoutClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            raise httpx.ReadTimeout("timed out")

    monkeypatch.setattr(httpx, "AsyncClient", TimeoutClient)
    vt = VirusTotalAdapter("secret", timeout=0.1)
    res = asyncio.run(vt.check("https://slow.example"))
    assert res.status == "timeout"


def test_url_api_endpoints() -> None:
    url_scan_store.clear()
    client = _make_client()

    post_resp = client.post(
        "/api/v1/urls/analyze",
        json={
            "html_content": '<a href="http://g00gle-careers.xyz/login">https://google.com</a>',
            "claimed_company": "Google",
            "sender_domain": "google.com",
        },
    )
    assert post_resp.status_code == 200
    body = post_resp.json()
    scan_id = body["scan_id"]
    assert body["total_urls"] == 1
    assert body["highest_risk_level"] in {"high", "critical"}
    assert body["results"][0]["detected_domain"] == "g00gle-careers.xyz"

    get_resp = client.get(f"/api/v1/urls/{scan_id}/result")
    assert get_resp.status_code == 200
    assert get_resp.json()["scan_id"] == scan_id

    missing_resp = client.get("/api/v1/urls/nonexistent-id/result")
    assert missing_resp.status_code == 404
