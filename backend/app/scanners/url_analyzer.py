from html.parser import HTMLParser
import re
from urllib.parse import parse_qs, unquote, urlparse

from app.scanners.url_reputation import UrlReputationAdapter, run_reputation_checks
from app.scanners.url_safety import (
    has_authority_spoofing,
    is_dangerous_scheme,
    is_ssrf_sensitive_host,
    parse_ip_literal,
)
from app.schemas.urls import RiskLevel, UrlAnalysisItem, UrlFinding
from app.security.company_registry import (
    CompanyRegistry,
    default_company_registry,
    get_registrable_domain,
    verify_company_domain,
)
from app.security.domain_intelligence import analyze_domain_intelligence

_URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "ow.ly",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "buff.ly",
    "goo.gl",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "s.id",
    "bl.ink",
}

_REDIRECT_PARAM_KEYS = {
    "redirect",
    "redirect_uri",
    "redirect_url",
    "url",
    "next",
    "return",
    "return_to",
    "return_url",
    "goto",
    "target",
    "dest",
    "destination",
    "continue",
    "callback",
    "out",
    "r",
    "u",
    "redir",
    "forward",
}

_SENSITIVE_QUERY_KEYS = {
    "password",
    "pwd",
    "pass",
    "otp",
    "pin",
    "cvv",
    "ssn",
    "aadhaar",
    "pan",
    "bank",
    "account",
    "upi",
    "token",
    "session",
    "auth",
}

_LOGIN_KEYWORDS = re.compile(
    r"(?:^|[/._-])(?:login|log-in|signin|sign-in|auth|sso|account|verify|verification|recover|reset-password|webmail)(?:$|[/._-])",
    flags=re.IGNORECASE,
)
_PAYMENT_KEYWORDS = re.compile(
    r"(?:^|[/._-])(?:pay|payment|checkout|billing|invoice|deposit|fee|fees|upi|transfer|wallet|card)(?:$|[/._-])",
    flags=re.IGNORECASE,
)
_REGISTRATION_KEYWORDS = re.compile(
    r"(?:^|[/._-])(?:register|registration|signup|sign-up|onboard|onboarding|apply|application|candidate|offer-confirm)(?:$|[/._-])",
    flags=re.IGNORECASE,
)
_DOUBLE_EXT_RE = re.compile(r"\.(?:pdf|doc|docx|png|jpg|txt)\.(?:exe|scr|js|bat|cmd|ps1|zip|msi|apk)$", flags=re.IGNORECASE)

_PLAIN_URL_RE = re.compile(
    r"(?:(?:https?|javascript|data|vbscript|file):[^\s<>()\[\]\"']+|(?<!@)\bwww\.[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?:/[^\s<>()\[\]\"']*)?)",
    flags=re.IGNORECASE,
)

_SEVERITY_WEIGHTS = {
    "critical": 45,
    "high": 25,
    "medium": 15,
    "low": 5,
    "info": 0,
}


class _HtmlLinkExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[str, str]] = []  # (href, anchor_text)
        self._current_href: str | None = None
        self._current_text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {k.lower(): (v or "").strip() for k, v in attrs}
        if tag.lower() == "a" and attr_map.get("href"):
            self._current_href = attr_map["href"]
            self._current_text = []
        elif tag.lower() == "form" and attr_map.get("action"):
            self.links.append((attr_map["action"], ""))

    def handle_data(self, data: str) -> None:
        if self._current_href is not None:
            self._current_text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "a" and self._current_href is not None:
            self.links.append((self._current_href, "".join(self._current_text).strip()))
            self._current_href = None
            self._current_text = []


def _clean_extracted_url(raw: str) -> str:
    return raw.strip().rstrip(".,;:!?")


def extract_urls_from_sources(
    *,
    explicit_urls: list[str] | None = None,
    html_content: str | None = None,
    text_content: str | None = None,
) -> tuple[list[str], dict[str, list[str]]]:
    """Return deduplicated URLs and any anchor display-text mismatches detected in HTML."""
    ordered: list[str] = []
    seen: set[str] = set()
    anchor_mismatches: dict[str, list[str]] = {}

    def _add(url: str) -> None:
        cleaned = _clean_extracted_url(url)
        if not cleaned or cleaned.startswith("#") or cleaned.lower().startswith("mailto:") or cleaned.lower().startswith("tel:"):
            return
        if cleaned not in seen:
            seen.add(cleaned)
            ordered.append(cleaned)

    for u in explicit_urls or []:
        _add(u)

    if html_content:
        parser = _HtmlLinkExtractor()
        try:
            parser.feed(html_content)
        except Exception:
            pass
        for href, anchor_text in parser.links:
            cleaned_href = _clean_extracted_url(href)
            _add(cleaned_href)
            # Detect misleading anchor text that looks like a different URL/domain
            if anchor_text and re.match(r"^(?:https?://|www\.)", anchor_text, flags=re.IGNORECASE):
                shown_parsed = urlparse(anchor_text if "://" in anchor_text else f"https://{anchor_text}")
                href_parsed = urlparse(cleaned_href if "://" in cleaned_href else f"https://{cleaned_href}")
                shown_host = (shown_parsed.hostname or "").lower()
                href_host = (href_parsed.hostname or "").lower()
                if shown_host and href_host and get_registrable_domain(shown_host) != get_registrable_domain(href_host):
                    anchor_mismatches.setdefault(cleaned_href, []).append(anchor_text)

    if text_content:
        for match in _PLAIN_URL_RE.findall(text_content):
            _add(match)

    return ordered, anchor_mismatches


def _compute_risk(findings: list[UrlFinding]) -> tuple[int, RiskLevel]:
    score = sum(_SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = min(100, score)
    if any(f.severity == "critical" for f in findings) or score >= 75:
        return score, "critical"
    if score >= 45:
        return score, "high"
    if score >= 20:
        return score, "medium"
    return score, "low"


def _analyze_redirect_target(target_value: str, parent_registrable: str) -> UrlFinding | None:
    decoded = unquote(target_value).strip()
    if not decoded:
        return None
    lowered = decoded.lower()
    if lowered.startswith(("javascript:", "data:", "vbscript:")):
        return UrlFinding(
            code="malicious_redirect_scheme",
            category="redirect_risk",
            severity="critical",
            title="Redirect parameter uses dangerous URI scheme",
            explanation=(
                f"A redirect parameter targets a '{lowered.split(':', 1)[0]}:' URI, which can execute "
                "code or render deceptive content in a browser."
            ),
            evidence={"redirect_target": decoded[:200]},
        )

    candidate = decoded
    if decoded.startswith("//"):
        candidate = f"https:{decoded}"
    elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", decoded):
        return None

    parsed = urlparse(candidate)
    target_host = (parsed.hostname or "").lower()
    if not target_host:
        return None
    is_ip, ip_label, is_private = parse_ip_literal(target_host)
    if is_ip:
        return UrlFinding(
            code="open_redirect_to_ip",
            category="redirect_risk",
            severity="high",
            title="Open redirect targets an IP address",
            explanation=f"A redirect query parameter points directly to IP address '{ip_label}'.",
            evidence={"redirect_target": decoded[:200], "ip": ip_label, "non_public": is_private},
        )

    target_reg = get_registrable_domain(target_host)
    if parent_registrable and target_reg and target_reg != parent_registrable:
        return UrlFinding(
            code="open_redirect_external_domain",
            category="redirect_risk",
            severity="medium",
            title="Open redirect points to an external domain",
            explanation=(
                f"The URL includes a redirect parameter targeting '{target_host}', which differs from "
                f"the primary domain '{parent_registrable}'."
            ),
            evidence={
                "primary_domain": parent_registrable,
                "redirect_domain": target_host,
                "redirect_target": decoded[:200],
            },
        )
    return None


async def analyze_single_url(
    raw_url: str,
    *,
    claimed_company: str | None = None,
    sender_domain: str | None = None,
    anchor_mismatches: list[str] | None = None,
    check_reputation: bool = False,
    reputation_adapters: list[UrlReputationAdapter] | None = None,
    registry: CompanyRegistry | None = None,
) -> UrlAnalysisItem:
    reg = registry or default_company_registry
    findings: list[UrlFinding] = []
    candidate = raw_url.strip()

    # Check control characters / whitespace inside URL
    if any(ord(ch) < 32 or ch in {" ", "\t", "\r", "\n"} for ch in candidate):
        findings.append(
            UrlFinding(
                code="malformed_url_characters",
                category="malformed_url",
                severity="medium",
                title="Malformed URL contains whitespace or control characters",
                explanation="The URL contains unexpected whitespace or control characters.",
                evidence={"url": candidate[:200]},
            )
        )
        score, level = _compute_risk(findings)
        return UrlAnalysisItem(
            url=raw_url,
            is_malformed=True,
            risk_level=level,
            risk_score=score,
            risk_indicators=[f.code for f in findings],
            findings=findings,
        )

    # Normalize scheme-less www.* links
    normalized = candidate
    if re.match(r"^www\.", candidate, flags=re.IGNORECASE):
        normalized = f"https://{candidate}"

    try:
        parsed = urlparse(normalized)
        _ = parsed.port  # Validate port syntax
    except ValueError as exc:
        findings.append(
            UrlFinding(
                code="malformed_url",
                category="malformed_url",
                severity="medium",
                title="Malformed URL syntax",
                explanation=f"The URL could not be parsed safely: {exc}",
                evidence={"url": candidate[:200], "error": str(exc)},
            )
        )
        score, level = _compute_risk(findings)
        return UrlAnalysisItem(
            url=raw_url,
            is_malformed=True,
            risk_level=level,
            risk_score=score,
            risk_indicators=[f.code for f in findings],
            findings=findings,
        )

    scheme = (parsed.scheme or "").lower()
    if is_dangerous_scheme(scheme):
        findings.append(
            UrlFinding(
                code="dangerous_uri_scheme",
                category="dangerous_scheme",
                severity="critical",
                title=f"Dangerous URI scheme '{scheme}:'",
                explanation=(
                    f"The URL uses the '{scheme}:' scheme, which can execute scripts or embed deceptive content "
                    "without navigating to a verifiable domain."
                ),
                evidence={"scheme": scheme, "url": candidate[:200]},
            )
        )
        score, level = _compute_risk(findings)
        return UrlAnalysisItem(
            url=raw_url,
            normalized_url=normalized,
            scheme=scheme,
            risk_level=level,
            risk_score=score,
            risk_indicators=[f.code for f in findings],
            findings=findings,
        )

    if scheme not in {"http", "https"} or not parsed.netloc:
        findings.append(
            UrlFinding(
                code="malformed_url",
                category="malformed_url",
                severity="medium",
                title="Malformed or incomplete URL",
                explanation="The URL is missing a valid HTTP/HTTPS scheme or host.",
                evidence={"url": candidate[:200], "scheme": scheme or None},
            )
        )
        score, level = _compute_risk(findings)
        return UrlAnalysisItem(
            url=raw_url,
            normalized_url=normalized,
            scheme=scheme or None,
            is_malformed=True,
            risk_level=level,
            risk_score=score,
            risk_indicators=[f.code for f in findings],
            findings=findings,
        )

    # Authority '@' spoofing check
    spoofed_auth, userinfo = has_authority_spoofing(parsed.netloc)
    if spoofed_auth:
        findings.append(
            UrlFinding(
                code="authority_spoofing_at_sign",
                category="redirect_risk",
                severity="high",
                title="URL uses '@' userinfo spoofing",
                explanation=(
                    f"The URL contains '{userinfo}@' before the real host '{parsed.hostname}'. "
                    "Attackers use this pattern to make a malicious destination look like a trusted brand."
                ),
                evidence={"userinfo": userinfo, "actual_host": parsed.hostname},
            )
        )

    hostname = (parsed.hostname or "").strip().strip(".").lower()
    if not hostname:
        findings.append(
            UrlFinding(
                code="malformed_url",
                category="malformed_url",
                severity="medium",
                title="Missing hostname in URL",
                explanation="No hostname could be extracted from the URL.",
                evidence={"url": candidate[:200]},
            )
        )
        score, level = _compute_risk(findings)
        return UrlAnalysisItem(
            url=raw_url,
            normalized_url=normalized,
            scheme=scheme,
            is_malformed=True,
            risk_level=level,
            risk_score=score,
            risk_indicators=[f.code for f in findings],
            findings=findings,
        )

    # Anchor display text mismatch
    if anchor_mismatches:
        findings.append(
            UrlFinding(
                code="html_anchor_text_mismatch",
                category="redirect_risk",
                severity="high",
                title="Displayed link text does not match actual destination",
                explanation=(
                    f"The HTML link displays '{anchor_mismatches[0]}' but actually points to '{hostname}'."
                ),
                evidence={"displayed_text": anchor_mismatches, "actual_domain": hostname},
            )
        )

    # SSRF guard check (never fetch or pass private/metadata targets to external lookups)
    is_ssrf, ssrf_reason = is_ssrf_sensitive_host(hostname)
    if is_ssrf:
        findings.append(
            UrlFinding(
                code="ssrf_sensitive_target",
                category="ssrf_guard",
                severity="high",
                title="Internal, loopback, or metadata host detected",
                explanation=(
                    f"Host '{hostname}' resolves structurally to a non-public or sensitive internal address "
                    f"({ssrf_reason}). External lookups were blocked for SSRF safety."
                ),
                evidence={"hostname": hostname, "reason": ssrf_reason},
            )
        )

    # IP-based URL detection
    is_ip, ip_label, _ = parse_ip_literal(hostname)
    if is_ip:
        findings.append(
            UrlFinding(
                code="ip_based_url",
                category="ip_url",
                severity="high",
                title="IP-address-based URL",
                explanation=(
                    f"The URL uses a raw or obfuscated IP address ({ip_label}) instead of a registered domain name."
                ),
                evidence={"hostname": hostname, "resolved_ip_literal": ip_label},
            )
        )

    # Domain intelligence & company verification (skip for raw IP literals)
    registrable_domain = hostname if is_ip else get_registrable_domain(hostname)
    is_shortener = False
    verified_company_match: str | None = None
    company_mismatch = False

    if not is_ip:
        is_shortener = registrable_domain in _URL_SHORTENERS or hostname in _URL_SHORTENERS
        if is_shortener:
            findings.append(
                UrlFinding(
                    code="url_shortener_detected",
                    category="shortener",
                    severity="medium",
                    title="Shortened URL hides true destination",
                    explanation=(
                        f"'{hostname}' is a URL shortening service. Shortened links mask the final destination "
                        "and are not automatically expanded for safety."
                    ),
                    evidence={"shortener_domain": hostname},
                )
            )
        else:
            dom_intel, dom_findings = analyze_domain_intelligence(hostname, registry=reg)
            registrable_domain = dom_intel.registrable_domain
            for df in dom_findings:
                findings.append(
                    UrlFinding(
                        code=df.code,
                        category="domain_intelligence",
                        severity=df.severity,
                        title=df.title,
                        explanation=df.explanation,
                        evidence=df.evidence,
                    )
                )

            comp_ver, comp_findings = verify_company_domain(
                dom_intel.punycode_domain,
                claimed_company=claimed_company,
                registry=reg,
            )
            if comp_ver.is_verified_domain:
                verified_company_match = comp_ver.matched_company
            if comp_ver.mismatch_detected:
                company_mismatch = True
            for cf in comp_findings:
                if cf.severity == "info":
                    continue
                findings.append(
                    UrlFinding(
                        code=cf.code,
                        category="company_verification",
                        severity=cf.severity,
                        title=cf.title,
                        explanation=cf.explanation,
                        evidence=cf.evidence,
                    )
                )

            if sender_domain:
                sender_reg = get_registrable_domain(sender_domain)
                if sender_reg and registrable_domain and sender_reg != registrable_domain and not verified_company_match:
                    findings.append(
                        UrlFinding(
                            code="url_sender_domain_mismatch",
                            category="company_verification",
                            severity="low",
                            title="Link domain differs from email sender domain",
                            explanation=(
                                f"The link points to '{registrable_domain}', which differs from the email sender's "
                                f"domain '{sender_reg}'."
                            ),
                            evidence={"sender_domain": sender_reg, "url_domain": registrable_domain},
                        )
                    )

    # Path & page intent inspection
    path = parsed.path or ""
    decoded_path = unquote(path)
    full_path_and_host = f"{hostname}{decoded_path}"
    query_map = parse_qs(parsed.query, keep_blank_values=True)
    query_keys = list(query_map.keys())

    page_intents: list[str] = []
    if _LOGIN_KEYWORDS.search(full_path_and_host):
        page_intents.append("login")
    if _PAYMENT_KEYWORDS.search(full_path_and_host):
        page_intents.append("payment")
    if _REGISTRATION_KEYWORDS.search(full_path_and_host):
        page_intents.append("registration")

    if page_intents and not verified_company_match:
        intent_str = ", ".join(page_intents)
        severity = "high" if (is_ip or company_mismatch or any(f.code == "lookalike_domain_detected" for f in findings)) else "medium"
        findings.append(
            UrlFinding(
                code="suspicious_page_intent",
                category="page_intent",
                severity=severity,  # type: ignore[arg-type]
                title=f"Suspicious {intent_str} page characteristics",
                explanation=(
                    f"The URL targets a {intent_str} flow on an unverified domain ('{hostname}'). "
                    "Verify the domain independently before entering credentials or payment details."
                ),
                evidence={"intents": page_intents, "domain": hostname, "path": decoded_path[:200]},
            )
        )

    # Double-slash redirect trick in path (e.g., https://example.com//evil.com)
    if "//" in decoded_path[1:] or len(decoded_path) > 120 or _DOUBLE_EXT_RE.search(decoded_path):
        unusual_reasons: list[str] = []
        if "//" in decoded_path[1:]:
            unusual_reasons.append("double_slash_in_path")
        if len(decoded_path) > 120:
            unusual_reasons.append("excessively_long_path")
        if _DOUBLE_EXT_RE.search(decoded_path):
            unusual_reasons.append("double_file_extension")
        findings.append(
            UrlFinding(
                code="unusual_url_path",
                category="path_query",
                severity="high" if "double_file_extension" in unusual_reasons else "medium",
                title="Unusual URL path structure",
                explanation=f"The URL path exhibits unusual pattern(s): {', '.join(unusual_reasons)}.",
                evidence={"reasons": unusual_reasons, "path": decoded_path[:200]},
            )
        )

    # Query parameters: open redirects & sensitive keys
    sensitive_hits = [k for k in query_keys if k.lower() in _SENSITIVE_QUERY_KEYS]
    if sensitive_hits:
        findings.append(
            UrlFinding(
                code="suspicious_query_parameters",
                category="path_query",
                severity="medium",
                title="Sensitive query parameters in URL",
                explanation=(
                    f"The URL includes sensitive parameter name(s): {', '.join(sensitive_hits)}. "
                    "Legitimate services typically avoid passing credentials or payment identifiers in URLs."
                ),
                evidence={"parameters": sensitive_hits},
            )
        )

    for key, values in query_map.items():
        if key.lower() in _REDIRECT_PARAM_KEYS:
            for val in values:
                redir_finding = _analyze_redirect_target(val, registrable_domain)
                if redir_finding is not None:
                    findings.append(redir_finding)

    # HTTP where HTTPS is expected
    is_http = scheme == "http"
    if is_http:
        severity = "high" if page_intents else "medium"
        findings.append(
            UrlFinding(
                code="insecure_http_scheme",
                category="insecure_http",
                severity=severity,  # type: ignore[arg-type]
                title="Insecure HTTP link detected",
                explanation=(
                    "The URL uses unencrypted HTTP instead of HTTPS. Traffic over HTTP can be intercepted "
                    "or modified, especially on login, registration, or payment pages."
                ),
                evidence={"scheme": scheme, "page_intents": page_intents},
            )
        )

    # Optional controlled reputation lookups (skipped for SSRF-sensitive hosts)
    reputation_checks = []
    if check_reputation and not is_ssrf:
        reputation_checks = await run_reputation_checks(normalized, adapters=reputation_adapters)
        for rep in reputation_checks:
            if rep.status == "malicious":
                findings.append(
                    UrlFinding(
                        code="reputation_provider_malicious",
                        category="reputation",
                        severity="critical",
                        title=f"Reputation provider '{rep.provider}' flagged URL",
                        explanation=rep.summary,
                        evidence={"provider": rep.provider, "status": rep.status, "details": rep.details},
                    )
                )
            elif rep.status == "suspicious":
                findings.append(
                    UrlFinding(
                        code="reputation_provider_suspicious",
                        category="reputation",
                        severity="high",
                        title=f"Reputation provider '{rep.provider}' reported suspicious signals",
                        explanation=rep.summary,
                        evidence={"provider": rep.provider, "status": rep.status, "details": rep.details},
                    )
                )

    score, level = _compute_risk(findings)
    risk_indicators = []
    for f in findings:
        if f.severity != "info" and f.code not in risk_indicators:
            risk_indicators.append(f.code)

    return UrlAnalysisItem(
        url=raw_url,
        normalized_url=normalized,
        scheme=scheme,
        detected_domain=hostname,
        registrable_domain=registrable_domain,
        path=decoded_path,
        query_params=query_keys,
        is_malformed=False,
        is_shortener=is_shortener,
        is_ip_based=is_ip,
        is_http=is_http,
        verified_company_match=verified_company_match,
        company_mismatch=company_mismatch,
        risk_level=level,
        risk_score=score,
        risk_indicators=risk_indicators,
        findings=findings,
        reputation_checks=reputation_checks,
    )
