from collections import OrderedDict
from datetime import datetime, timezone
from email.utils import parseaddr
import re
import time
from typing import Any
from uuid import uuid4

from fastapi import HTTPException

from app.core.config import settings
from app.scanners.url_analyzer import analyze_single_url, extract_urls_from_sources
from app.schemas.gmail import AuthenticationInfo, EmailPreview
from app.schemas.unified_scan import (
    AsyncScanStatusResponse,
    CampaignDetectionResponse,
    OpportunityProtectionResponse,
    RiskCategory,
    RiskFinding,
    ScanExplanationResponse,
    SignalScore,
    UnifiedScanRequest,
    UnifiedScanResponse,
)
from app.services.opportunity_protection import campaign_tracker, classify_opportunity, detect_subject_content_mismatch
from app.security.company_registry import extract_domain, get_registrable_domain, verify_company_domain
from app.security.dns_verifier import verify_dns
from app.security.domain_intelligence import analyze_domain_intelligence
from app.security.email_auth import parse_authentication_results
from app.security.rdap_client import lookup_rdap
from app.services.email_scan import scan_email
from app.services.scan_cache import domain_cache, idempotency_cache, latency_tracker

_LIMITATIONS = [
    "Risk thresholds (0-29 Low Risk, 30-59 Suspicious, 60-100 High Risk) are initial configurable heuristics, not validated probabilities.",
    "A LOW RISK result is NOT proof that an email is legitimate; always verify unexpected job offers, payment requests, or links independently.",
    "Passing SPF, DKIM, or DMARC does not prove legitimacy because attackers can configure valid authentication on fraudulent domains.",
]

_PAYMENT_PHRASE_RE = re.compile(
    r"\b(?:registration\s+fee|training\s+fee|joining\s+fee|processing\s+fee|security\s+deposit|refundable\s+deposit|equipment\s+fee|wire\s+transfer|gift\s+card|pay\s+via\s+upi|@[a-z]*upi|@okaxis|@okhdfcbank|@okicici|@oksbi|@ybl|@paytm)\b",
    flags=re.IGNORECASE,
)

_SUSPICIOUS_PHRASE_RE = re.compile(
    r"\b(?:without\s+(?:any\s+)?interview|direct\s+selection|act\s+immediately|within\s+\d+\s+hours?|offer\s+expires\s+today|whatsapp\s+only|send\s+(?:your\s+)?(?:otp|password|pin|cvv)|guaranteed\s+(?:job|placement)|earn\s+₹?\d+[,\d]*\s+per\s+day|limited\s+seats?|seat\s+confirmation|shortlisted\s+for|congratulations[!,\s]+you\s+(?:have\s+been\s+)?(?:selected|shortlisted)|enroll\s+(?:now|today)|pay\s+now\s+to\s+(?:confirm|enroll)|certification\s+program\s+fee|workshop\s+fee|course\s+fee)\b",
    flags=re.IGNORECASE,
)

_INSTITUTION_CLAIM_RE = re.compile(
    r"\b(?:iit\s+[a-z]+|indian\s+institute\s+of\s+technology|nit\s+[a-z]+|iim\s+[a-z]+|iisc|university\s+admissions?|national\s+institute\s+of\s+technology)\b",
    flags=re.IGNORECASE,
)

_COURSE_OR_SHORTLIST_RE = re.compile(
    r"\b(?:shortlisted|selected\s+for|internship\s+program|training\s+program|certification\s+course|executive\s+program|online\s+course|workshop|cohort|batch\s+starting|scholarship|admission\s+offer)\b",
    flags=re.IGNORECASE,
)

_OFFICIAL_ACADEMIC_SUFFIXES = (".ac.in", ".edu", ".edu.in", ".gov", ".gov.in", ".org")

_FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "yahoo.in",
    "hotmail.com",
    "outlook.com",
    "live.com",
    "rediffmail.com",
    "protonmail.com",
    "proton.me",
}

# Initial configurable signal weights (sum = 1.00)
_DEFAULT_WEIGHTS: dict[str, float] = {
    "ai_classifier": 0.14,
    "sender_domain": 0.10,
    "email_auth": 0.10,
    "domain_age": 0.08,
    "company_impersonation": 0.14,
    "url_analysis": 0.12,
    "attachment_analysis": 0.08,
    "shared_intelligence": 0.10,
    "payment_requests": 0.08,
    "recruiter_identity": 0.06,
}


class UnifiedScanStore:
    def __init__(self, max_items: int = 500) -> None:
        self._max_items = max_items
        self._results: OrderedDict[str, UnifiedScanResponse] = OrderedDict()
        self._statuses: OrderedDict[str, AsyncScanStatusResponse] = OrderedDict()

    def save_result(self, response: UnifiedScanResponse) -> None:
        if response.scan_id in self._results:
            self._results.move_to_end(response.scan_id)
        self._results[response.scan_id] = response
        while len(self._results) > self._max_items:
            self._results.popitem(last=False)

    def get_result(self, scan_id: str) -> UnifiedScanResponse | None:
        return self._results.get(scan_id)

    def save_status(self, status_obj: AsyncScanStatusResponse) -> None:
        if status_obj.scan_id in self._statuses:
            self._statuses.move_to_end(status_obj.scan_id)
        self._statuses[status_obj.scan_id] = status_obj
        while len(self._statuses) > self._max_items:
            self._statuses.popitem(last=False)

    def get_status(self, scan_id: str) -> AsyncScanStatusResponse | None:
        return self._statuses.get(scan_id)

    def clear(self) -> None:
        self._results.clear()
        self._statuses.clear()


unified_scan_store = UnifiedScanStore()


def classify_risk(score: int) -> RiskCategory:
    clamped = max(0, min(100, int(score)))
    if clamped <= settings.risk_low_max:
        return "LOW RISK"
    if clamped <= settings.risk_suspicious_max:
        return "SUSPICIOUS"
    return "HIGH RISK"


def _recommended_action(category: RiskCategory) -> str:
    if category == "HIGH RISK":
        return (
            "Do not click links, share personal/banking details, or send any payment. "
            "Verify independently through the company's official website and consider reporting the message."
        )
    if category == "SUSPICIOUS":
        return (
            "Proceed with caution. Verify the sender's identity and domain independently before "
            "opening attachments, sharing documents, or responding."
        )
    return (
        "No strong scam indicators were detected by automated checks. This is not proof of legitimacy—"
        "still verify unexpected job offers or payment requests independently."
    )


async def run_unified_scan(
    request: UnifiedScanRequest,
    *,
    scan_id: str | None = None,
    store: UnifiedScanStore | None = None,
    use_cache: bool = True,
) -> UnifiedScanResponse:
    started = time.perf_counter()
    target_store = store if store is not None else unified_scan_store

    # Enforce email size limit
    email_size = len(request.body.encode("utf-8")) + len((request.html_body or "").encode("utf-8"))
    if email_size > settings.scan_max_email_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Email content exceeds maximum allowed size of {settings.scan_max_email_bytes} bytes.",
        )

    # Idempotency check
    if request.idempotency_key:
        cached_scan_id = idempotency_cache.get(f"idem:{request.idempotency_key}")
        if cached_scan_id:
            existing = target_store.get_result(str(cached_scan_id))
            if existing is not None:
                return existing.model_copy(update={"cached": True})

    assigned_scan_id = scan_id or uuid4().hex
    display_name, parsed_email = parseaddr(request.from_address)
    sender_domain = extract_domain(parsed_email or request.from_address) or ""
    combined_text = f"{request.subject or ''}\n{request.body}".strip()

    all_findings: list[RiskFinding] = []
    url_findings: list[RiskFinding] = []
    attachment_findings_out: list[RiskFinding] = []
    suspicious_phrases: list[str] = []

    # 1. Suspicious phrases & payment requests
    for match in _SUSPICIOUS_PHRASE_RE.finditer(combined_text):
        phrase = match.group(0)
        if phrase.lower() not in {p.lower() for p in suspicious_phrases}:
            suspicious_phrases.append(phrase)

    payment_hits: list[str] = []
    for match in _PAYMENT_PHRASE_RE.finditer(combined_text):
        hit = match.group(0)
        if hit.lower() not in {p.lower() for p in payment_hits}:
            payment_hits.append(hit)
        if hit.lower() not in {p.lower() for p in suspicious_phrases}:
            suspicious_phrases.append(hit)

    payment_score = 0
    if payment_hits:
        payment_score = min(100, 65 + 15 * (len(payment_hits) - 1))
        all_findings.append(
            RiskFinding(
                code="suspicious_payment_request",
                category="payment_requests",
                severity="high",
                score_contribution=payment_score,
                what_detected=f"Payment/fee language detected: {', '.join(payment_hits[:5])}.",
                why_it_matters="Legitimate employers do not ask candidates to pay registration, training, or deposit fees.",
                supporting_evidence={"matched_phrases": payment_hits[:10]},
            )
        )

    # 2. Extract URLs (plain text + HTML + explicit) and run URL analysis
    extracted_urls, anchor_mismatches = extract_urls_from_sources(
        explicit_urls=request.urls,
        html_content=request.html_body,
        text_content=request.body,
    )
    url_score = 0
    for u in extracted_urls[:25]:
        u_item = await analyze_single_url(
            u,
            claimed_company=request.claimed_company,
            sender_domain=sender_domain or None,
            anchor_mismatches=anchor_mismatches.get(u),
            check_reputation=request.check_reputation,
        )
        url_score = max(url_score, u_item.risk_score)
        for uf in u_item.findings:
            rf = RiskFinding(
                code=uf.code,
                category="url_analysis",
                severity=uf.severity,
                score_contribution=min(100, u_item.risk_score),
                what_detected=uf.title,
                why_it_matters=uf.explanation,
                supporting_evidence={"url": u, **uf.evidence},
            )
            url_findings.append(rf)
            if uf.severity in {"medium", "high", "critical"}:
                all_findings.append(rf)

    # 3. AI email scam classifier (use real trained model artifact if installed; otherwise heuristic fallback)
    ai_score = 0
    ml_model_status = "unavailable_heuristic_fallback"
    if combined_text:
        try:
            from app.ml.inference import ModelUnavailableError, get_default_model_manager

            ml_result = get_default_model_manager().analyze(
                combined_text,
                sender_email=parsed_email or request.from_address,
                reply_to=request.reply_to,
                claimed_company=request.claimed_company,
            )
            ml_model_status = f"trained_model:{ml_result.model_version}"
            ai_score = int(round(ml_result.suspicious_probability * 100))
            if ml_result.prediction == "suspicious":
                all_findings.append(
                    RiskFinding(
                        code="ml_classifier_suspicious",
                        category="ai_classifier",
                        severity="high" if ai_score >= 75 else "medium",
                        score_contribution=ai_score,
                        what_detected=f"Trained ML model flagged email as suspicious ({ml_result.suspicious_probability:.0%}).",
                        why_it_matters=ml_result.explanation,
                        supporting_evidence={
                            "model_version": ml_result.model_version,
                            "probability": round(ml_result.suspicious_probability, 4),
                            "phrases": ml_result.suspicious_phrases[:5],
                        },
                    )
                )
        except Exception:
            ai_res = scan_email(
                EmailPreview(
                    message_id=request.message_id or assigned_scan_id,
                    sender=parsed_email or request.from_address,
                    reply_to=request.reply_to,
                    subject=request.subject,
                    body=request.body,
                    authentication=AuthenticationInfo(),
                    sender_domain=sender_domain or None,
                    urls=extracted_urls,
                )
            )
            ai_score = ai_res.risk_score
            for sig in ai_res.signals:
                all_findings.append(
                    RiskFinding(
                        code=f"ai_{sig.code}",
                        category="ai_classifier",
                        severity=sig.severity,
                        score_contribution=min(100, ai_res.risk_score),
                        what_detected=sig.message,
                        why_it_matters="The heuristic scam detector flagged this pattern (no trained ML artifact is installed).",
                        supporting_evidence={"signal_code": sig.code, "ai_risk_score": ai_res.risk_score},
                    )
                )

    # 4. SPF, DKIM, and DMARC authentication header parsing
    auth_res, auth_findings = parse_authentication_results(request.from_address, request.authentication_results)
    email_auth_score = 0
    if not auth_res.header_present:
        sender_verification_status = "unverified_missing_header"
        email_auth_score = 25
    elif any(f.code.endswith("_fail") or f.code.endswith("_misaligned") for f in auth_findings):
        sender_verification_status = "failed_or_misaligned"
        email_auth_score = 80
    elif auth_res.spf.status == "pass" and auth_res.dkim.status == "pass" and auth_res.dmarc.status == "pass":
        sender_verification_status = "auth_passed_not_proof"
        email_auth_score = 0
    else:
        sender_verification_status = "partial_authentication"
        email_auth_score = 35

    for af in auth_findings:
        if af.severity != "info":
            all_findings.append(
                RiskFinding(
                    code=af.code,
                    category="email_auth",
                    severity=af.severity,
                    score_contribution=email_auth_score,
                    what_detected=af.title,
                    why_it_matters=af.explanation,
                    supporting_evidence=af.evidence,
                )
            )

    # 5. Domain intelligence, company impersonation, DNS & RDAP (with Redis/memory caching)
    sender_domain_score = 0
    company_impersonation_score = 0
    domain_age_score = 0
    domain_verification_status = "unknown"
    cached_domain_used = False

    if sender_domain:
        cache_key = f"domain:{sender_domain.lower()}:{(request.claimed_company or '').lower()}:{request.check_dns}:{request.check_rdap}"
        cached_payload = domain_cache.get(cache_key) if use_cache else None

        if cached_payload is not None:
            cached_domain_used = True
            sender_domain_score = int(cached_payload["sender_domain_score"])
            company_impersonation_score = int(cached_payload["company_impersonation_score"])
            domain_age_score = int(cached_payload["domain_age_score"])
            domain_verification_status = str(cached_payload["domain_verification_status"])
            for raw_f in cached_payload.get("findings", []):
                all_findings.append(RiskFinding(**raw_f))
        else:
            dom_local_findings: list[RiskFinding] = []
            dom_intel, dom_findings = analyze_domain_intelligence(sender_domain)
            for df in dom_findings:
                contrib = 90 if df.severity == "critical" else 70 if df.severity == "high" else 40 if df.severity == "medium" else 15
                if df.code == "lookalike_domain_detected":
                    company_impersonation_score = max(company_impersonation_score, contrib)
                else:
                    sender_domain_score = max(sender_domain_score, contrib)
                dom_local_findings.append(
                    RiskFinding(
                        code=df.code,
                        category="domain_intelligence",
                        severity=df.severity,
                        score_contribution=contrib,
                        what_detected=df.title,
                        why_it_matters=df.explanation,
                        supporting_evidence=df.evidence,
                    )
                )

            comp_ver, comp_findings = verify_company_domain(
                dom_intel.punycode_domain,
                claimed_company=request.claimed_company,
                display_name=display_name or None,
                subject=f"{request.subject or ''} {request.body[:400]}".strip(),
            )
            if comp_ver.is_verified_domain:
                domain_verification_status = f"verified_company_domain:{comp_ver.matched_company}"
            elif comp_ver.mismatch_detected:
                domain_verification_status = "company_mismatch"
                company_impersonation_score = max(company_impersonation_score, 85)
            else:
                domain_verification_status = "unverified_domain"

            # Generic academic/institution claim sent from a non-academic, non-verified domain
            if (
                not comp_ver.is_verified_domain
                and not comp_ver.mismatch_detected
                and _INSTITUTION_CLAIM_RE.search(combined_text)
                and not dom_intel.punycode_domain.endswith(_OFFICIAL_ACADEMIC_SUFFIXES)
            ):
                domain_verification_status = "institution_unverified_domain"
                company_impersonation_score = max(company_impersonation_score, 70)
                dom_local_findings.append(
                    RiskFinding(
                        code="institution_domain_unverified",
                        category="company_impersonation",
                        severity="medium",
                        score_contribution=70,
                        what_detected=f"Message references an academic/institutional body but was sent from unverified domain '{dom_intel.punycode_domain}'.",
                        why_it_matters="Universities and institutes typically communicate from official .ac.in / .edu domains. This is a warning signal, not proof of fraud.",
                        supporting_evidence={"sender_domain": dom_intel.punycode_domain},
                    )
                )

            for cf in comp_findings:
                if cf.severity != "info":
                    dom_local_findings.append(
                        RiskFinding(
                            code=cf.code,
                            category="company_impersonation",
                            severity=cf.severity,
                            score_contribution=85 if cf.severity == "high" else 45,
                            what_detected=cf.title,
                            why_it_matters=cf.explanation,
                            supporting_evidence=cf.evidence,
                        )
                    )

            if request.check_dns:
                _, dns_findings = await verify_dns(dom_intel.registrable_domain)
                for dns_f in dns_findings:
                    if dns_f.severity in {"medium", "high", "critical"}:
                        sender_domain_score = max(sender_domain_score, 40)
                    dom_local_findings.append(
                        RiskFinding(
                            code=dns_f.code,
                            category="sender_domain",
                            severity=dns_f.severity,
                            score_contribution=40 if dns_f.severity == "medium" else 15,
                            what_detected=dns_f.title,
                            why_it_matters=dns_f.explanation,
                            supporting_evidence=dns_f.evidence,
                        )
                    )

            if request.check_rdap:
                rdap_res, rdap_findings = await lookup_rdap(dom_intel.registrable_domain)
                if rdap_res.domain_age_days is not None:
                    if rdap_res.domain_age_days <= settings.security_very_new_domain_days:
                        domain_age_score = 85
                    elif rdap_res.domain_age_days <= settings.security_new_domain_days:
                        domain_age_score = 50
                for rf_rdap in rdap_findings:
                    dom_local_findings.append(
                        RiskFinding(
                            code=rf_rdap.code,
                            category="domain_age",
                            severity=rf_rdap.severity,
                            score_contribution=domain_age_score,
                            what_detected=rf_rdap.title,
                            why_it_matters=rf_rdap.explanation,
                            supporting_evidence=rf_rdap.evidence,
                        )
                    )

            all_findings.extend(dom_local_findings)
            if use_cache:
                domain_cache.set(
                    cache_key,
                    {
                        "sender_domain_score": sender_domain_score,
                        "company_impersonation_score": company_impersonation_score,
                        "domain_age_score": domain_age_score,
                        "domain_verification_status": domain_verification_status,
                        "findings": [f.model_dump() for f in dom_local_findings],
                    },
                )

    # 6. Attachment findings
    attachment_score = 0
    for att in request.attachment_findings:
        contrib = 90 if att.severity == "critical" else 70 if att.severity == "high" else 40 if att.severity == "medium" else 15
        attachment_score = max(attachment_score, contrib)
        rf = RiskFinding(
            code=att.code,
            category="attachment_analysis",
            severity=att.severity,
            score_contribution=contrib,
            what_detected=att.title,
            why_it_matters=att.explanation,
            supporting_evidence=att.evidence,
        )
        attachment_findings_out.append(rf)
        all_findings.append(rf)

    # 7. Shared scam intelligence hits
    shared_intel_score = 0
    for hit in request.shared_intelligence_hits:
        if hit.verification_status == "confirmed_fraud":
            hit_score = 100
            sev = "critical"
        elif hit.verification_status == "suspicious":
            hit_score = 70
            sev = "high"
        elif hit.verification_status == "unverified":
            # Never treat a single unverified report as confirmed fraud
            hit_score = 25
            sev = "low"
        else:
            hit_score = 0
            sev = "info"
        shared_intel_score = max(shared_intel_score, hit_score)
        if hit_score > 0:
            all_findings.append(
                RiskFinding(
                    code=f"shared_intel_{hit.indicator_type}_{hit.verification_status}",
                    category="shared_intelligence",
                    severity=sev,  # type: ignore[arg-type]
                    score_contribution=hit_score,
                    what_detected=f"Shared registry match for {hit.indicator_type} '{hit.value}' ({hit.verification_status}).",
                    why_it_matters="This identifier was previously reported in VeriMail's shared scam intelligence registry.",
                    supporting_evidence={
                        "indicator_type": hit.indicator_type,
                        "value": hit.value,
                        "verification_status": hit.verification_status,
                        "report_count": hit.report_count,
                        "confidence_score": hit.confidence_score,
                    },
                )
            )

    # 8. Recruiter identity inconsistencies
    recruiter_score = 0
    if request.reply_to and sender_domain:
        reply_dom = extract_domain(request.reply_to)
        if reply_dom and get_registrable_domain(reply_dom) != get_registrable_domain(sender_domain):
            recruiter_score = max(recruiter_score, 75)
            all_findings.append(
                RiskFinding(
                    code="reply_to_mismatch",
                    category="recruiter_identity",
                    severity="high",
                    score_contribution=75,
                    what_detected="Reply-To domain differs from sender domain.",
                    why_it_matters="Attackers often spoof a From address while directing replies to an account they control.",
                    supporting_evidence={"from_domain": sender_domain, "reply_to_domain": reply_dom},
                )
            )
    if sender_domain in _FREE_EMAIL_DOMAINS and request.claimed_company:
        recruiter_score = max(recruiter_score, 65)
        all_findings.append(
            RiskFinding(
                code="free_email_for_company_recruiter",
                category="recruiter_identity",
                severity="medium",
                score_contribution=65,
                what_detected=f"Personal webmail domain '{sender_domain}' used while claiming to represent {request.claimed_company}.",
                why_it_matters="Established companies typically send hiring communications from corporate domains.",
                supporting_evidence={"sender_domain": sender_domain, "claimed_company": request.claimed_company},
            )
        )

    # Check subject-content mismatch (misleading status/approval subject with promotional body)
    mismatch_res = detect_subject_content_mismatch(request.subject, request.body)
    if mismatch_res.is_mismatch and not domain_verification_status.startswith("verified_company_domain:"):
        recruiter_score = max(recruiter_score, 65)
        all_findings.append(
            RiskFinding(
                code="subject_content_mismatch",
                category="recruiter_identity",
                severity="medium",
                score_contribution=65,
                what_detected=f"Subject-content mismatch: subject claims '{mismatch_res.subject_claim}' but body is promotional.",
                why_it_matters=mismatch_res.explanation,
                supporting_evidence={
                    "subject_claim": mismatch_res.subject_claim,
                    "promo_signals": mismatch_res.promo_signals,
                },
            )
        )

    # Check course/shortlisting offer language from unverified sender
    has_course_or_shortlist = bool(_COURSE_OR_SHORTLIST_RE.search(combined_text))
    is_unverified_sender = domain_verification_status in {
        "unverified_domain",
        "company_mismatch",
        "institution_unverified_domain",
    }
    if has_course_or_shortlist and is_unverified_sender:
        recruiter_score = max(recruiter_score, 55)
        all_findings.append(
            RiskFinding(
                code="unverified_course_or_shortlist_offer",
                category="recruiter_identity",
                severity="medium",
                score_contribution=55,
                what_detected="Shortlisting, course, or program offer language from an unverified sender domain.",
                why_it_matters="Course-marketing and fake shortlisting emails often imitate reputable institutions or employers. Verify directly on the official website.",
                supporting_evidence={"domain_status": domain_verification_status, "sender_domain": sender_domain},
            )
        )

    # Build weighted signal breakdown
    raw_signals = {
        "ai_classifier": ai_score,
        "sender_domain": sender_domain_score,
        "email_auth": email_auth_score,
        "domain_age": domain_age_score,
        "company_impersonation": company_impersonation_score,
        "url_analysis": url_score,
        "attachment_analysis": attachment_score,
        "shared_intelligence": shared_intel_score,
        "payment_requests": payment_score,
        "recruiter_identity": recruiter_score,
    }
    signal_scores: list[SignalScore] = []
    weighted_sum = 0.0
    for name, raw_val in raw_signals.items():
        w = _DEFAULT_WEIGHTS[name]
        contrib = round(raw_val * w, 2)
        weighted_sum += contrib
        sig_status = "high" if raw_val >= 60 else "elevated" if raw_val >= 30 else "clear"
        signal_scores.append(
            SignalScore(signal=name, score=raw_val, weight=w, weighted_contribution=contrib, status=sig_status)
        )

    # Floor boost when decisive high-severity evidence is present (so a confirmed fraud
    # indicator or direct fee + impersonation combo isn't diluted below SUSPICIOUS/HIGH RISK)
    overall_score = int(round(weighted_sum))
    if shared_intel_score >= 100 or (company_impersonation_score >= 85 and (payment_score >= 65 or url_score >= 60)):
        overall_score = max(overall_score, 85)
    elif payment_score >= 65 and (recruiter_score >= 65 or ai_score >= 45):
        overall_score = max(overall_score, 72)
    elif company_impersonation_score >= 80 or (url_score >= 70 and email_auth_score >= 60):
        overall_score = max(overall_score, 65)
    elif company_impersonation_score >= 70 and (not auth_res.header_present or has_course_or_shortlist or url_score >= 20):
        # Prevent unverified institutional/company impersonation + missing auth/offer claims from scoring 2/100 LOW RISK
        overall_score = max(overall_score, 42)
    elif mismatch_res.is_mismatch and not domain_verification_status.startswith("verified_company_domain:"):
        # Misleading promotional subject/body mismatch scores SUSPICIOUS, not LOW RISK 2/100 and not automatic fraud
        overall_score = max(overall_score, 38)
    elif is_unverified_sender and not auth_res.header_present and (has_course_or_shortlist or suspicious_phrases):
        overall_score = max(overall_score, 36)
    elif any(val >= 65 for val in raw_signals.values()):
        overall_score = max(overall_score, 35)
    overall_score = max(0, min(100, overall_score))

    risk_category = classify_risk(overall_score)
    signals_with_evidence = sum(1 for v in raw_signals.values() if v > 0)
    confidence_score = round(min(1.0, 0.35 + (0.1 * signals_with_evidence) + (0.15 if auth_res.header_present else 0.0)), 2)

    latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
    latency_tracker.record(latency_ms)

    # Privacy-safe repetitive campaign detection & Opportunity Protection classification
    campaign_res = campaign_tracker.record_and_check(sender_domain, request.subject)
    opp_res = classify_opportunity(
        subject=request.subject,
        body=request.body,
        risk_category=risk_category,
        risk_score=overall_score,
        domain_verification_status=domain_verification_status,
        has_payment_request=payment_score >= 65,
        has_confirmed_fraud_intel=shared_intel_score >= 100,
        has_impersonation=company_impersonation_score >= 70,
        is_repetitive_campaign=campaign_res.is_repetitive_campaign,
        subject_content_mismatch=mismatch_res.is_mismatch,
    )

    response = UnifiedScanResponse(
        scan_id=assigned_scan_id,
        risk_score=overall_score,
        risk_category=risk_category,
        confidence_score=confidence_score,
        confidence_note=(
            f"ML engine status: {ml_model_status}. "
            "Confidence reflects evidence coverage across available detectors, not a calibrated probability of fraud."
        ),
        signal_scores=signal_scores,
        important_evidence=all_findings,
        suspicious_phrases=suspicious_phrases,
        sender_verification_status=sender_verification_status,
        domain_verification_status=domain_verification_status,
        url_findings=url_findings,
        attachment_findings=attachment_findings_out,
        recommended_action=_recommended_action(risk_category),
        opportunity_protection=OpportunityProtectionResponse(
            is_career_related=opp_res.is_career_related,
            detected_career_types=opp_res.detected_career_types,
            classification=opp_res.classification,
            protected_opportunity=opp_res.protected_opportunity,
            guidance=opp_res.guidance,
            never_auto_action=True,
        ),
        campaign_detection=CampaignDetectionResponse(
            is_repetitive_campaign=campaign_res.is_repetitive_campaign,
            similar_message_count=campaign_res.similar_message_count,
            domain_message_count=campaign_res.domain_message_count,
            campaign_note=campaign_res.campaign_note,
        ),
        limitations=list(_LIMITATIONS),
        latency_ms=latency_ms,
        cached=cached_domain_used,
        scanned_at=datetime.now(timezone.utc),
    )

    target_store.save_result(response)
    target_store.save_status(
        AsyncScanStatusResponse(
            scan_id=assigned_scan_id,
            status="completed",
            progress_percent=100,
            current_stage="completed",
            completed_stages=["ai_analysis", "domain_verification", "url_scan", "attachment_scan", "risk_scoring"],
            updated_at=response.scanned_at,
        )
    )
    if request.idempotency_key:
        idempotency_cache.set(f"idem:{request.idempotency_key}", assigned_scan_id)

    return response


def get_unified_scan(scan_id: str, *, store: UnifiedScanStore | None = None) -> UnifiedScanResponse:
    target_store = store if store is not None else unified_scan_store
    result = target_store.get_result(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' was not found.")
    return result


def get_unified_scan_explanation(scan_id: str, *, store: UnifiedScanStore | None = None) -> ScanExplanationResponse:
    res = get_unified_scan(scan_id, store=store)
    if res.risk_category == "HIGH RISK":
        summary = f"Classified as HIGH RISK (score {res.risk_score}/100) based on {len(res.important_evidence)} finding(s)."
    elif res.risk_category == "SUSPICIOUS":
        summary = f"Classified as SUSPICIOUS (score {res.risk_score}/100) based on {len(res.important_evidence)} finding(s)."
    else:
        summary = (
            f"Classified as LOW RISK (score {res.risk_score}/100). "
            "No strong scam indicators were found, though this does not prove legitimacy."
        )
    return ScanExplanationResponse(
        scan_id=res.scan_id,
        risk_score=res.risk_score,
        risk_category=res.risk_category,
        summary=summary,
        explanations=res.important_evidence,
        recommended_action=res.recommended_action,
        limitations=res.limitations,
    )
