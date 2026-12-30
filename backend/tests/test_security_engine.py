import asyncio
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest

from app.api.security import router as security_router
from app.schemas.security import EmailSecurityAnalysisRequest
from app.security import dns_verifier, rdap_client
from app.security.company_registry import CompanyRecord, CompanyRegistry, verify_company_domain
from app.security.domain_intelligence import analyze_domain_intelligence, levenshtein_distance
from app.security.email_auth import parse_authentication_results
from app.services import security_verification


# ---------------------------------------------------------------------------
# 1. Email authentication tests
# ---------------------------------------------------------------------------


def test_parse_auth_results_pass_and_alignment() -> None:
    header = (
        "mx.google.com; "
        "spf=pass (google.com: domain of jobs@mail.google.com designates 1.2.3.4) smtp.mailfrom=jobs@mail.google.com; "
        "dkim=pass header.i=@google.com header.s=20230601 header.d=google.com; "
        "dmarc=pass (p=REJECT) header.from=google.com"
    )
    result, findings = parse_authentication_results("Google Careers <recruiter@google.com>", header)
    assert result.header_present is True
    assert result.source == "authentication_results_header"
    assert result.spf.status == "pass"
    assert result.dkim.status == "pass"
    assert result.dmarc.status == "pass"
    assert result.dkim.selector == "20230601"
    assert result.spf_aligned is True
    assert result.dkim_aligned is True
    assert result.dmarc_aligned is True
    assert any(f.code == "auth_passed_not_proof" for f in findings)
    assert "not prove" in result.note.lower()


def test_parse_auth_results_fail_softfail_neutral_missing() -> None:
    header = "mx.example.org; spf=softfail smtp.mailfrom=user@evil.example; dkim=neutral header.d=evil.example"
    result, findings = parse_authentication_results("Alice <alice@company.com>", header)
    assert result.spf.status == "softfail"
    assert result.dkim.status == "neutral"
    assert result.dmarc.status == "missing"
    codes = {f.code for f in findings}
    assert "spf_softfail" in codes
    assert "dkim_neutral" in codes
    assert "dmarc_missing" in codes

    fail_res, fail_findings = parse_authentication_results(
        "Alice <alice@company.com>",
        "mx.example.org; spf=fail smtp.mailfrom=bad@other.org; dkim=fail header.d=other.org; dmarc=fail header.from=company.com",
    )
    assert fail_res.spf.status == "fail"
    assert fail_res.dkim.status == "fail"
    assert fail_res.dmarc.status == "fail"
    assert {f.code for f in fail_findings} >= {"spf_fail", "dkim_fail", "dmarc_fail"}


def test_parse_auth_results_misalignment_and_folded_headers() -> None:
    header = (
        "mx.example.com;\r\n"
        " spf=pass smtp.mailfrom=bounce@unrelated.net;\r\n"
        " dkim=pass header.d=unrelated.net;\r\n"
        " dmarc=pass header.from=google.com"
    )
    result, findings = parse_authentication_results("hr@google.com", header)
    assert result.spf.status == "pass"
    assert result.spf_aligned is False
    assert result.dkim_aligned is False
    assert result.dmarc_aligned is True
    codes = {f.code for f in findings}
    assert "spf_misaligned" in codes
    assert "dkim_misaligned" in codes


def test_parse_auth_results_missing_header() -> None:
    result, findings = parse_authentication_results("hr@example.com", None)
    assert result.header_present is False
    assert result.spf.status == "missing"
    assert result.dkim.status == "missing"
    assert result.dmarc.status == "missing"
    assert any(f.code == "auth_header_missing" for f in findings)


# ---------------------------------------------------------------------------
# 2. Domain intelligence tests
# ---------------------------------------------------------------------------


def test_levenshtein_distance_basic() -> None:
    assert levenshtein_distance("google", "google") == 0
    assert levenshtein_distance("google", "g00gle") == 2
    assert levenshtein_distance("microsoft", "rnicrosoft") == 2


def test_lookalike_character_substitutions() -> None:
    # 0 -> o
    res_zero, findings_zero = analyze_domain_intelligence("g00gle.com")
    assert res_zero.lookalike_matches
    assert res_zero.lookalike_matches[0].target_domain == "google.com"
    assert "character_substitution" in res_zero.lookalike_matches[0].techniques
    assert any(f.code == "lookalike_domain_detected" for f in findings_zero)

    # 1 -> l
    res_one, _ = analyze_domain_intelligence("paypa1.com")
    assert res_one.lookalike_matches
    assert res_one.lookalike_matches[0].target_domain == "paypal.com"

    # rn -> m
    res_rn, _ = analyze_domain_intelligence("rnicrosoft.com")
    assert res_rn.lookalike_matches
    assert res_rn.lookalike_matches[0].target_domain == "microsoft.com"
    assert "substitution_rn_to_m" in res_rn.lookalike_matches[0].techniques


def test_unicode_homoglyph_and_punycode_detection() -> None:
    # Cyrillic 'а' (U+0430) replacing Latin 'a' in apple.com
    homoglyph_domain = "\u0430pple.com"
    res, findings = analyze_domain_intelligence(homoglyph_domain)
    assert res.is_idn is True
    assert res.punycode_domain.startswith("xn--")
    assert res.has_mixed_scripts is True
    assert res.homoglyphs_detected
    assert res.lookalike_matches
    assert res.lookalike_matches[0].target_domain == "apple.com"
    assert any(f.code == "unicode_homoglyph_detected" for f in findings)

    # Direct punycode input
    res_puny, _ = analyze_domain_intelligence(res.punycode_domain)
    assert res_puny.unicode_domain == homoglyph_domain
    assert res_puny.has_mixed_scripts is True


def test_suspicious_affixes_and_unusual_structures() -> None:
    res, findings = analyze_domain_intelligence("careers.hr.google-recruitment-portal123.xyz")
    assert "careers" in res.suspicious_affixes
    assert "hr" in res.suspicious_affixes
    assert "recruitment" in res.suspicious_affixes
    assert "excessive_hyphens" in res.unusual_structures
    assert "high_risk_tld:xyz" in res.unusual_structures
    codes = {f.code for f in findings}
    assert "suspicious_domain_affix" in codes
    assert "unusual_domain_structure" in codes


def test_official_domain_not_flagged_as_lookalike() -> None:
    res, findings = analyze_domain_intelligence("careers.google.com")
    assert res.lookalike_matches == []
    assert not any(f.code == "lookalike_domain_detected" for f in findings)
    assert not any(f.code == "suspicious_domain_affix" for f in findings)


# ---------------------------------------------------------------------------
# 3. DNS verification tests (mocked checkdmarc)
# ---------------------------------------------------------------------------


def test_dns_verifier_valid_records(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_output = {
        "domain": "example.com",
        "spf": {"record": "v=spf1 include:_spf.example.com -all", "valid": True, "warnings": []},
        "dmarc": {
            "record": "v=DMARC1; p=reject",
            "valid": True,
            "tags": {"p": {"value": "reject"}},
            "warnings": [],
        },
        "mx": {"hosts": [{"hostname": "mail1.example.com"}], "warnings": []},
    }
    monkeypatch.setattr(dns_verifier.checkdmarc, "check_domains", lambda domains, **kwargs: fake_output)
    result, findings = asyncio.run(dns_verifier.verify_dns("example.com"))
    assert result.source == "dns_configuration"
    assert result.status == "ok"
    assert result.spf_valid is True
    assert result.dmarc_valid is True
    assert result.dmarc_policy == "reject"
    assert result.mx_records == ["mail1.example.com"]
    assert findings == []


def test_dns_verifier_issues_and_missing_records(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_output = {
        "spf": {"record": None, "valid": False, "error": "No SPF record found"},
        "dmarc": {
            "record": "v=DMARC1; p=none",
            "valid": True,
            "tags": {"p": {"value": "none"}},
            "warnings": ["Policy is none"],
        },
        "mx": {"hosts": [], "warnings": []},
    }
    monkeypatch.setattr(dns_verifier.checkdmarc, "check_domains", lambda domains, **kwargs: [fake_output])
    result, findings = asyncio.run(dns_verifier.verify_dns("weak.example"))
    assert result.status == "partial"
    codes = {f.code for f in findings}
    assert "dns_spf_missing_or_invalid" in codes
    assert "dns_dmarc_policy_none" in codes
    assert "dns_mx_missing" in codes
    assert "dns_configuration_issues" in codes


def test_dns_verifier_timeout_and_error(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_wait_for(coro, timeout):
        coro.close()
        raise TimeoutError()

    monkeypatch.setattr(dns_verifier.asyncio, "wait_for", fake_wait_for)
    res_to, f_to = asyncio.run(dns_verifier.verify_dns("slow.example", timeout=0.1))
    assert res_to.status == "timeout"
    assert f_to[0].code == "dns_check_timeout"

    def raise_err(domains, **kwargs):
        raise RuntimeError("resolver down")

    monkeypatch.undo()
    monkeypatch.setattr(dns_verifier.checkdmarc, "check_domains", raise_err)
    res_err, f_err = asyncio.run(dns_verifier.verify_dns("err.example"))
    assert res_err.status == "error"
    assert f_err[0].code == "dns_check_error"


# ---------------------------------------------------------------------------
# 4. RDAP intelligence tests (mocked httpx)
# ---------------------------------------------------------------------------


def _make_fake_async_client(response_or_exc):
    class FakeAsyncClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            if isinstance(response_or_exc, Exception):
                raise response_or_exc
            return response_or_exc

    return FakeAsyncClient


class _FakeResponse:
    def __init__(self, status_code: int, payload=None):
        self.status_code = status_code
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_rdap_recent_domain_flagged_as_risk_signal(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 29, tzinfo=timezone.utc)
    reg_date = (now - timedelta(days=10)).isoformat().replace("+00:00", "Z")
    payload = {
        "events": [{"eventAction": "registration", "eventDate": reg_date}],
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar Inc."]]],
            }
        ],
    }
    monkeypatch.setattr(rdap_client.httpx, "AsyncClient", _make_fake_async_client(_FakeResponse(200, payload)))
    result, findings = asyncio.run(rdap_client.lookup_rdap("fresh-jobs.example", now=now))
    assert result.status == "ok"
    assert result.domain_age_days == 10
    assert result.registrar == "Example Registrar Inc."
    assert result.recently_registered is True
    assert result.data_availability == "full"
    assert findings[0].code == "domain_very_recently_registered"
    assert "not automatic proof of fraud" in findings[0].explanation.lower()


def test_rdap_old_domain_and_partial_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 29, tzinfo=timezone.utc)
    old_payload = {
        "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"}],
        "entities": [],
    }
    monkeypatch.setattr(rdap_client.httpx, "AsyncClient", _make_fake_async_client(_FakeResponse(200, old_payload)))
    res_old, f_old = asyncio.run(rdap_client.lookup_rdap("old.example", now=now))
    assert res_old.status == "ok"
    assert res_old.recently_registered is False
    assert res_old.data_availability == "partial"
    assert res_old.registrar is None
    assert f_old == []

    monkeypatch.setattr(rdap_client.httpx, "AsyncClient", _make_fake_async_client(_FakeResponse(404)))
    res_404, f_404 = asyncio.run(rdap_client.lookup_rdap("missing.example"))
    assert res_404.status == "not_found"
    assert res_404.data_availability == "unavailable"
    assert f_404[0].code == "rdap_unavailable"

    monkeypatch.setattr(
        rdap_client.httpx,
        "AsyncClient",
        _make_fake_async_client(httpx.ReadTimeout("timed out")),
    )
    res_to, f_to = asyncio.run(rdap_client.lookup_rdap("slow.example"))
    assert res_to.status == "timeout"
    assert f_to[0].code == "rdap_timeout"


# ---------------------------------------------------------------------------
# 5. Company verification tests
# ---------------------------------------------------------------------------


def test_company_verification_official_and_mismatch() -> None:
    custom = CompanyRegistry([CompanyRecord("acme", "Acme Corp", ("acme.com",), ("Acme",))])
    ok_res, ok_f = verify_company_domain("careers.acme.com", claimed_company="Acme", registry=custom)
    assert ok_res.is_verified_domain is True
    assert ok_res.mismatch_detected is False
    assert ok_f[0].code == "company_domain_verified"

    bad_res, bad_f = verify_company_domain(
        "acme-hiring-portal.xyz",
        display_name="Acme Talent Team",
        registry=custom,
    )
    assert bad_res.is_verified_domain is False
    assert bad_res.mismatch_detected is True
    assert bad_f[0].code == "company_domain_mismatch"
    assert bad_f[0].severity == "high"


# ---------------------------------------------------------------------------
# 6. Critical rule: passing SPF/DKIM/DMARC does NOT make scam domain legitimate
# ---------------------------------------------------------------------------


def test_passing_auth_on_fraudulent_domain_is_still_high_risk(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_dns(domain, **kwargs):
        return (
            dns_verifier.DnsVerificationResult(
                domain=domain,
                status="ok",
                spf_record="v=spf1 -all",
                spf_valid=True,
                dmarc_record="v=DMARC1; p=reject",
                dmarc_valid=True,
                dmarc_policy="reject",
                mx_records=["mail.g00gle-careers.xyz"],
            ),
            [],
        )

    async def fake_rdap(domain, **kwargs):
        return (
            rdap_client.RdapIntelligenceResult(
                domain=domain,
                status="ok",
                domain_age_days=5,
                registrar="Sketchy Registrar",
                recently_registered=True,
                data_availability="full",
            ),
            [
                dns_verifier.Finding(
                    code="domain_very_recently_registered",
                    category="rdap",
                    severity="high",
                    title="Very recently registered domain",
                    explanation="Risk signal, not automatic proof of fraud.",
                )
            ],
        )

    monkeypatch.setattr(security_verification, "verify_dns", fake_dns)
    monkeypatch.setattr(security_verification, "lookup_rdap", fake_rdap)

    req = EmailSecurityAnalysisRequest(
        from_address="Google HR <hr@g00gle-careers.xyz>",
        authentication_results=(
            "mx.example; spf=pass smtp.mailfrom=hr@g00gle-careers.xyz; "
            "dkim=pass header.d=g00gle-careers.xyz; "
            "dmarc=pass header.from=g00gle-careers.xyz"
        ),
        claimed_company="Google",
    )
    resp = asyncio.run(security_verification.analyze_email_security(req))
    assert resp.authentication is not None
    assert resp.authentication.spf.status == "pass"
    assert resp.authentication.dkim.status == "pass"
    assert resp.authentication.dmarc.status == "pass"
    assert resp.verdict == "high_risk"
    assert resp.risk_level in {"high", "critical"}
    assert any("does not prove" in lim.lower() for lim in resp.limitations)


# ---------------------------------------------------------------------------
# 7. API endpoint tests
# ---------------------------------------------------------------------------


def test_security_api_endpoints(monkeypatch: pytest.MonkeyPatch) -> None:
    async def fake_dns(domain, **kwargs):
        return (
            dns_verifier.DnsVerificationResult(
                domain=domain,
                status="ok",
                spf_record="v=spf1 -all",
                spf_valid=True,
                dmarc_record="v=DMARC1; p=reject",
                dmarc_valid=True,
                dmarc_policy="reject",
                mx_records=["aspmx.l.google.com"],
            ),
            [],
        )

    async def fake_rdap(domain, **kwargs):
        return (
            rdap_client.RdapIntelligenceResult(
                domain=domain,
                status="ok",
                domain_age_days=9000,
                registrar="MarkMonitor Inc.",
                recently_registered=False,
                data_availability="full",
            ),
            [],
        )

    monkeypatch.setattr(security_verification, "verify_dns", fake_dns)
    monkeypatch.setattr(security_verification, "lookup_rdap", fake_rdap)

    test_app = FastAPI()
    test_app.include_router(security_router, prefix="/api/v1")
    client = TestClient(test_app)

    r1 = client.post(
        "/api/v1/security/analyze-email",
        json={
            "from_address": "Google Careers <noreply@google.com>",
            "authentication_results": (
                "mx.google.com; spf=pass smtp.mailfrom=google.com; "
                "dkim=pass header.d=google.com; dmarc=pass header.from=google.com"
            ),
        },
    )
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["verdict"] == "verified_company_domain"
    assert body1["authentication"]["source"] == "authentication_results_header"
    assert body1["dns_verification"]["source"] == "dns_configuration"

    r2 = client.post(
        "/api/v1/security/check-domain",
        json={"domain": "paypa1.com", "claimed_company": "PayPal"},
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["verdict"] == "high_risk"
    assert body2["company_verification"]["mismatch_detected"] is True

    r3 = client.get("/api/v1/security/domain/google.com")
    assert r3.status_code == 200
    assert r3.json()["company_verification"]["is_verified_domain"] is True

    r_bad = client.get("/api/v1/security/domain/not-a-domain")
    assert r_bad.status_code == 422
