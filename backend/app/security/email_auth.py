from email.utils import parseaddr
import re

from app.schemas.security import AuthMethodResult, AuthStatus, EmailAuthenticationResult, Finding
from app.security.company_registry import extract_domain, get_registrable_domain

_VALID_STATUSES = {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}
_METHOD_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z]+)\b([^;]*)",
    flags=re.IGNORECASE,
)
_KV_PATTERNS = {
    "smtp.mailfrom": re.compile(r"\bsmtp\.mailfrom\s*=\s*([^\s;()]+)", flags=re.IGNORECASE),
    "smtp.helo": re.compile(r"\bsmtp\.helo\s*=\s*([^\s;()]+)", flags=re.IGNORECASE),
    "header.d": re.compile(r"\bheader\.d\s*=\s*([^\s;()]+)", flags=re.IGNORECASE),
    "header.s": re.compile(r"\bheader\.s\s*=\s*([^\s;()]+)", flags=re.IGNORECASE),
    "header.from": re.compile(r"\bheader\.from\s*=\s*([^\s;()]+)", flags=re.IGNORECASE),
}


def _normalize_status(value: str | None) -> AuthStatus:
    if not value:
        return "missing"
    lowered = value.strip().lower()
    if lowered in _VALID_STATUSES:
        return lowered  # type: ignore[return-value]
    return "missing"


def _unfold_header(value: str) -> str:
    return re.sub(r"\r?\n[ \t]+", " ", value).strip()


def _domains_aligned(from_domain: str | None, auth_domain: str | None) -> bool | None:
    if not from_domain or not auth_domain:
        return None
    f_dom = from_domain.strip().strip(".").lower()
    a_dom = auth_domain.strip().strip(".").lower()
    if not f_dom or not a_dom:
        return None
    if f_dom == a_dom:
        return True
    f_reg = get_registrable_domain(f_dom)
    a_reg = get_registrable_domain(a_dom)
    return bool(f_reg and a_reg and f_reg == a_reg)


def _extract_param(details: str, key: str) -> str | None:
    match = _KV_PATTERNS[key].search(details)
    if not match:
        return None
    return match.group(1).strip().strip('"<>').rstrip(",")


def parse_authentication_results(
    from_address: str | None,
    authentication_results: str | list[str] | None,
) -> tuple[EmailAuthenticationResult, list[Finding]]:
    """Parse one or more Authentication-Results headers and verify alignment with From."""
    display_name, parsed_email = parseaddr(from_address or "")
    _ = display_name
    from_domain = extract_domain(parsed_email or from_address)

    if isinstance(authentication_results, list):
        headers = [_unfold_header(h) for h in authentication_results if h and h.strip()]
        combined_raw = " ; ".join(headers) if headers else None
    elif isinstance(authentication_results, str) and authentication_results.strip():
        combined_raw = _unfold_header(authentication_results)
        headers = [combined_raw]
    else:
        combined_raw = None
        headers = []

    methods: dict[str, AuthMethodResult] = {
        "spf": AuthMethodResult(method="spf", status="missing"),
        "dkim": AuthMethodResult(method="dkim", status="missing"),
        "dmarc": AuthMethodResult(method="dmarc", status="missing"),
    }

    # Prefer the first matching occurrence per method (receiving MTA typically prepends its header),
    # while allowing a later header to fill in a method that was missing or upgraded to pass.
    for header in headers:
        for match in _METHOD_PATTERN.finditer(header):
            method = match.group(1).lower()
            status = _normalize_status(match.group(2))
            details = match.group(3).strip()

            domain: str | None = None
            selector: str | None = None
            if method == "spf":
                raw_mf = _extract_param(details, "smtp.mailfrom") or _extract_param(details, "smtp.helo")
                domain = extract_domain(raw_mf)
            elif method == "dkim":
                domain = extract_domain(_extract_param(details, "header.d"))
                selector = _extract_param(details, "header.s")
            elif method == "dmarc":
                domain = extract_domain(_extract_param(details, "header.from"))

            aligned = _domains_aligned(from_domain, domain)
            existing = methods[method]
            if existing.status == "missing" or (existing.status != "pass" and status == "pass"):
                methods[method] = AuthMethodResult(
                    method=method,  # type: ignore[arg-type]
                    status=status,
                    domain=domain,
                    selector=selector,
                    aligned=aligned,
                    raw_details=f"{method}={status} {details}".strip(),
                )

    result = EmailAuthenticationResult(
        header_present=bool(headers),
        raw_header=combined_raw,
        from_address=parsed_email or from_address,
        from_domain=from_domain,
        spf=methods["spf"],
        dkim=methods["dkim"],
        dmarc=methods["dmarc"],
        spf_aligned=methods["spf"].aligned,
        dkim_aligned=methods["dkim"].aligned,
        dmarc_aligned=methods["dmarc"].aligned,
    )

    findings = _build_auth_findings(result)
    return result, findings


def _build_auth_findings(result: EmailAuthenticationResult) -> list[Finding]:
    findings: list[Finding] = []
    if not result.header_present:
        findings.append(
            Finding(
                code="auth_header_missing",
                category="email_auth",
                severity="medium",
                title="Authentication-Results header missing",
                explanation=(
                    "No Authentication-Results header was provided, so message-level SPF, DKIM, and "
                    "DMARC verification could not be confirmed."
                ),
                evidence={"source": "authentication_results_header"},
            )
        )
        return findings

    all_passed = True
    for method_name, method_res in (("SPF", result.spf), ("DKIM", result.dkim), ("DMARC", result.dmarc)):
        status = method_res.status
        if status != "pass":
            all_passed = False

        if status == "fail":
            severity = "high" if method_name == "DMARC" else "high"
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_fail",
                    category="email_auth",
                    severity=severity,
                    title=f"{method_name} authentication failed",
                    explanation=(
                        f"The message's {method_name} check reported 'fail' in Authentication-Results. "
                        "This indicates the sending server or signature did not verify for this message."
                    ),
                    evidence={
                        "source": "authentication_results_header",
                        "method": method_name.lower(),
                        "status": status,
                        "domain": method_res.domain,
                        "raw_details": method_res.raw_details,
                    },
                )
            )
        elif status == "softfail":
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_softfail",
                    category="email_auth",
                    severity="medium",
                    title=f"{method_name} softfail",
                    explanation=(
                        f"The message's {method_name} check reported 'softfail', meaning the sending host "
                        "is not explicitly authorized."
                    ),
                    evidence={
                        "source": "authentication_results_header",
                        "method": method_name.lower(),
                        "status": status,
                        "domain": method_res.domain,
                    },
                )
            )
        elif status in {"neutral", "none"}:
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_{status}",
                    category="email_auth",
                    severity="low",
                    title=f"{method_name} result is {status}",
                    explanation=(
                        f"The message's {method_name} check returned '{status}', providing no strong "
                        "authentication assurance."
                    ),
                    evidence={
                        "source": "authentication_results_header",
                        "method": method_name.lower(),
                        "status": status,
                    },
                )
            )
        elif status in {"temperror", "permerror"}:
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_{status}",
                    category="email_auth",
                    severity="medium",
                    title=f"{method_name} encountered {status}",
                    explanation=(
                        f"The receiving server encountered a '{status}' while evaluating {method_name}."
                    ),
                    evidence={
                        "source": "authentication_results_header",
                        "method": method_name.lower(),
                        "status": status,
                    },
                )
            )
        elif status == "missing":
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_missing",
                    category="email_auth",
                    severity="low",
                    title=f"{method_name} result missing from header",
                    explanation=(
                        f"No {method_name} result was present in the Authentication-Results header."
                    ),
                    evidence={"source": "authentication_results_header", "method": method_name.lower()},
                )
            )

        if status == "pass" and method_res.aligned is False:
            findings.append(
                Finding(
                    code=f"{method_name.lower()}_misaligned",
                    category="email_auth",
                    severity="high",
                    title=f"{method_name} domain is not aligned with From address",
                    explanation=(
                        f"{method_name} passed for '{method_res.domain}', which does not align with the "
                        f"visible From domain '{result.from_domain}'."
                    ),
                    evidence={
                        "source": "authentication_results_header",
                        "method": method_name.lower(),
                        "from_domain": result.from_domain,
                        "authenticated_domain": method_res.domain,
                    },
                )
            )

    if all_passed:
        findings.append(
            Finding(
                code="auth_passed_not_proof",
                category="email_auth",
                severity="info",
                title="Message authentication passed (not proof of legitimacy)",
                explanation=(
                    "SPF, DKIM, and DMARC all reported 'pass' in Authentication-Results. "
                    "However, this alone does not prove the email is legitimate—attackers can "
                    "configure valid authentication on fraudulent or lookalike domains."
                ),
                evidence={
                    "source": "authentication_results_header",
                    "spf": result.spf.status,
                    "dkim": result.dkim.status,
                    "dmarc": result.dmarc.status,
                    "from_domain": result.from_domain,
                },
            )
        )

    return findings
