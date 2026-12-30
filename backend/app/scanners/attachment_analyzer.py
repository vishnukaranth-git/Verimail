import re
from urllib.parse import urlparse

from app.schemas.attachments import AiAssessment, AiSignalSummary, AttachmentFinding, ExtractedEntities
from app.schemas.gmail import AuthenticationInfo, EmailPreview
from app.security.company_registry import default_company_registry, extract_domain, get_registrable_domain
from app.services.email_scan import scan_email

_FEE_PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    ("registration_fee", "high", "Registration fee requested", r"\bregistration\s+fee[s]?\b|\bapplication\s+fee[s]?\b"),
    ("training_fee", "high", "Training fee requested", r"\btraining\s+fee[s]?\b|\bonboarding\s+fee[s]?\b"),
    ("joining_fee", "high", "Joining fee requested", r"\bjoining\s+fee[s]?\b|\bprocessing\s+fee[s]?\b"),
    (
        "security_deposit",
        "high",
        "Security or refundable deposit requested",
        r"\bsecurity\s+deposit[s]?\b|\brefundable\s+deposit[s]?\b|\bcaution\s+money\b",
    ),
    (
        "equipment_or_kit_fee",
        "high",
        "Laptop, equipment, or verification fee requested",
        r"\b(?:laptop|equipment|kit|uniform|background\s+check|id\s+card|verification)\s+fee[s]?\b",
    ),
    (
        "payment_request",
        "high",
        "Direct payment transfer requested",
        r"\b(?:pay\s+(?:immediately|now|via|through|before|to\s+confirm)|transfer\s+(?:rs\.?|inr|usd|\$|\₹)?\s*\d+|wire\s+transfer|gift\s+card[s]?|cryptocurrency|bitcoin|usdt)\b",
    ),
)

_SUSPICIOUS_PHRASE_PATTERNS: tuple[tuple[str, str, str, str], ...] = (
    (
        "no_interview_selection",
        "high",
        "Selection without interview",
        r"\b(?:without\s+(?:any\s+)?interview|direct\s+selection|no\s+interview\s+required|selected\s+directly)\b",
    ),
    (
        "urgency_pressure",
        "medium",
        "High-pressure urgency language",
        r"\b(?:act\s+immediately|within\s+\d+\s+hours?|offer\s+expires\s+today|last\s+chance|urgent\s+response|immediate\s+payment)\b",
    ),
    (
        "sensitive_id_or_credential_request",
        "high",
        "Sensitive identity or banking credential request",
        r"\b(?:send\s+(?:your\s+)?(?:otp|password|pin|cvv)|aadhaar\s+(?:number|copy)|pan\s+card\s+number|bank\s+account\s+password|login\s+credentials)\b",
    ),
    (
        "whatsapp_only_contact",
        "medium",
        "WhatsApp or Telegram recruitment channel",
        r"\b(?:whatsapp\s+(?:only|number|hr|us|on)|telegram\s+(?:only|id|channel|@))\b",
    ),
    (
        "guaranteed_placement",
        "medium",
        "Unrealistic guaranteed placement/income claim",
        r"\b(?:100%\s+(?:placement|job)\s+guarantee|guaranteed\s+(?:job|salary|income)|earn\s+₹?\d+[,\d]*\s+per\s+day)\b",
    ),
)

_UPI_HANDLES = (
    "ybl",
    "okaxis",
    "okhdfcbank",
    "okicici",
    "oksbi",
    "paytm",
    "ibl",
    "axl",
    "upi",
    "apl",
    "fbl",
    "sbi",
    "icici",
    "hdfcbank",
    "axisbank",
    "kotak",
    "pingpay",
    "freecharge",
    "mobikwik",
)
_UPI_REGEX = re.compile(
    rf"\b[a-zA-Z0-9._-]{{2,64}}@(?:{'|'.join(_UPI_HANDLES)})\b",
    flags=re.IGNORECASE,
)
_EMAIL_REGEX = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_URL_REGEX = re.compile(r"\bhttps?://[^\s<>()\[\]\"']+", flags=re.IGNORECASE)
_PHONE_REGEX = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,5}[\s.-]?\d{3,5}(?:[\s.-]?\d{2,4})?(?!\w)"
)
_MONEY_REGEX = re.compile(
    r"(?:₹|Rs\.?|INR|USD|\$|EUR|€|GBP|£)\s?\d{1,3}(?:[,\s]\d{2,3})*(?:\.\d{1,2})?",
    flags=re.IGNORECASE,
)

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
    "icloud.com",
    "aol.com",
    "zoho.com",
}

_URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "rb.gy", "cutt.ly", "shorturl.at"}
_OFFER_KEYWORDS = re.compile(
    r"\b(?:offer\s+letter|internship\s+letter|appointment\s+letter|congratulations|stipend|ctc|joining\s+date|position|role|dear\s+[a-z]+)\b",
    flags=re.IGNORECASE,
)
_ADDRESS_KEYWORDS = re.compile(
    r"\b(?:street|st\.|road|rd\.|avenue|ave\.|boulevard|blvd|floor|building|tower|park|city|sector|pin\s*code|zip|bengaluru|bangalore|mumbai|delhi|hyderabad|chennai|pune|india|usa|uk)\b",
    flags=re.IGNORECASE,
)
_LEGAL_KEYWORDS = re.compile(
    r"\b(?:cin\s*:|gst\s*:|gstin|llp|pvt\.?\s*ltd|private\s+limited|incorporated|inc\.|llc|registered\s+office|registration\s+no)\b",
    flags=re.IGNORECASE,
)
_SIGNATORY_KEYWORDS = re.compile(
    r"\b(?:sincerely|regards|best\s+regards|authorized\s+signatory|human\s+resources|hr\s+manager|talent\s+acquisition|head\s+of\s+hr)\b",
    flags=re.IGNORECASE,
)


def _snippet(text: str, start: int, end: int, radius: int = 60) -> str:
    s = max(0, start - radius)
    e = min(len(text), end + radius)
    return re.sub(r"\s+", " ", text[s:e]).strip()


def _dedupe_preserve_order(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        key = item.lower()
        if key not in seen:
            seen.add(key)
            out.append(item)
    return out


def extract_entities(text: str) -> ExtractedEntities:
    upi_ids = _dedupe_preserve_order(_UPI_REGEX.findall(text))
    upi_lower = {u.lower() for u in upi_ids}

    raw_emails = _EMAIL_REGEX.findall(text)
    emails = _dedupe_preserve_order([e for e in raw_emails if e.lower() not in upi_lower])

    raw_urls = [u.rstrip(".,;:!?") for u in _URL_REGEX.findall(text)]
    urls = _dedupe_preserve_order(raw_urls)

    phone_candidates: list[str] = []
    for match in _PHONE_REGEX.finditer(text):
        candidate = match.group(0).strip()
        digits = re.sub(r"\D", "", candidate)
        # Keep realistic phone numbers (10-15 digits) and avoid matching pure dates/years
        if 10 <= len(digits) <= 15:
            phone_candidates.append(candidate)
    phones = _dedupe_preserve_order(phone_candidates)

    money_amounts = _dedupe_preserve_order([m.strip() for m in _MONEY_REGEX.findall(text)])

    return ExtractedEntities(
        upi_ids=upi_ids,
        phone_numbers=phones,
        emails=emails,
        urls=urls,
        money_amounts=money_amounts,
    )


def analyze_extracted_text(
    text: str,
    *,
    filename: str,
    sender_email: str | None = None,
    claimed_company: str | None = None,
    subject: str | None = None,
) -> tuple[ExtractedEntities, list[AttachmentFinding], AiAssessment]:
    entities = extract_entities(text)
    findings: list[AttachmentFinding] = []

    if not text.strip():
        ai = AiAssessment(
            risk_level="low",
            risk_score=0,
            signals=[],
            summary="No text could be extracted from the attachment for AI scam analysis.",
        )
        return entities, findings, ai

    # 1. Payment & fee detection
    for code, severity, title, pattern in _FEE_PATTERNS:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            findings.append(
                AttachmentFinding(
                    code=code,
                    category="payment_request",
                    severity=severity,  # type: ignore[arg-type]
                    title=title,
                    explanation=(
                        f"The attachment mentions '{match.group(0)}'. Legitimate employers do not charge "
                        "candidates registration, training, joining, or security deposit fees."
                    ),
                    evidence={
                        "matched_phrase": match.group(0),
                        "snippet": _snippet(text, match.start(), match.end()),
                        "amounts_found": entities.money_amounts[:5],
                    },
                )
            )

    # 2. Suspicious phrases
    for code, severity, title, pattern in _SUSPICIOUS_PHRASE_PATTERNS:
        match = re.search(pattern, text, flags=re.IGNORECASE)
        if match:
            findings.append(
                AttachmentFinding(
                    code=code,
                    category="suspicious_phrase",
                    severity=severity,  # type: ignore[arg-type]
                    title=title,
                    explanation=f"The attachment contains suspicious offer-letter phrasing: '{match.group(0)}'.",
                    evidence={
                        "matched_phrase": match.group(0),
                        "snippet": _snippet(text, match.start(), match.end()),
                    },
                )
            )

    # 3. Suspicious UPI IDs
    if entities.upi_ids:
        findings.append(
            AttachmentFinding(
                code="upi_id_detected",
                category="entity_risk",
                severity="high",
                title="UPI payment ID found in attachment",
                explanation=(
                    "The document lists personal/direct UPI handle(s). Offer letters requesting payments "
                    "via UPI are a strong indicator of recruitment fraud."
                ),
                evidence={"upi_ids": entities.upi_ids},
            )
        )

    # 4. Suspicious recruiter contact emails (free webmail)
    free_emails = [
        email for email in entities.emails if (extract_domain(email) or "").lower() in _FREE_EMAIL_DOMAINS
    ]
    if free_emails:
        findings.append(
            AttachmentFinding(
                code="free_webmail_recruiter_contact",
                category="entity_risk",
                severity="medium",
                title="Personal/free email address used as contact",
                explanation=(
                    "The document directs applicants to free webmail address(es) rather than a corporate domain."
                ),
                evidence={"emails": free_emails},
            )
        )

    # 5. Suspicious URLs
    shortened_urls: list[str] = []
    ip_urls: list[str] = []
    insecure_urls: list[str] = []
    for url in entities.urls:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in _URL_SHORTENERS:
            shortened_urls.append(url)
        if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
            ip_urls.append(url)
        if parsed.scheme.lower() == "http":
            insecure_urls.append(url)

    if shortened_urls:
        findings.append(
            AttachmentFinding(
                code="shortened_url_in_attachment",
                category="entity_risk",
                severity="medium",
                title="Shortened URL hides destination",
                explanation="The document contains shortened link(s) that conceal the actual destination website.",
                evidence={"urls": shortened_urls},
            )
        )
    if ip_urls:
        findings.append(
            AttachmentFinding(
                code="ip_literal_url_in_attachment",
                category="entity_risk",
                severity="high",
                title="Direct IP URL found in attachment",
                explanation="The document links directly to an IP address instead of a verified company domain.",
                evidence={"urls": ip_urls},
            )
        )
    if insecure_urls:
        findings.append(
            AttachmentFinding(
                code="insecure_http_url_in_attachment",
                category="entity_risk",
                severity="low",
                title="Insecure HTTP link found in attachment",
                explanation="The document contains unencrypted HTTP URL(s).",
                evidence={"urls": insecure_urls},
            )
        )

    # 6. Phone numbers with WhatsApp/payment context
    if entities.phone_numbers and re.search(r"\b(?:whatsapp|telegram|call\s+hr|pay\s+on)\b", text, flags=re.IGNORECASE):
        findings.append(
            AttachmentFinding(
                code="suspicious_phone_contact",
                category="entity_risk",
                severity="medium",
                title="Suspicious recruiter phone contact pattern",
                explanation="Phone number(s) appear alongside informal chat or payment instructions.",
                evidence={"phone_numbers": entities.phone_numbers[:5]},
            )
        )

    # 7. Sender vs. offer letter consistency checks
    if sender_email:
        sender_domain = extract_domain(sender_email)
        sender_reg = get_registrable_domain(sender_domain) if sender_domain else ""
        doc_domains = _dedupe_preserve_order(
            [get_registrable_domain(d) for e in entities.emails if (d := extract_domain(e))]
        )
        if sender_reg and doc_domains and sender_reg not in doc_domains:
            findings.append(
                AttachmentFinding(
                    code="sender_document_domain_mismatch",
                    category="sender_inconsistency",
                    severity="high",
                    title="Email sender domain differs from contact domain in document",
                    explanation=(
                        f"The email was sent from '{sender_domain}', but the document lists contact email "
                        f"domain(s) {', '.join(doc_domains)}."
                    ),
                    evidence={
                        "sender_email": sender_email,
                        "sender_domain": sender_domain,
                        "document_emails": entities.emails,
                        "document_domains": doc_domains,
                    },
                )
            )

        if claimed_company:
            company_rec = default_company_registry.find_by_name(claimed_company)
            if company_rec and sender_domain:
                official_regs = {get_registrable_domain(d) for d in company_rec.official_domains}
                if sender_reg not in official_regs:
                    findings.append(
                        AttachmentFinding(
                            code="claimed_company_sender_mismatch",
                            category="sender_inconsistency",
                            severity="high",
                            title="Claimed company does not match email sender domain",
                            explanation=(
                                f"The offer claims to represent {company_rec.name}, but the sender domain "
                                f"'{sender_domain}' is not an official registered domain for {company_rec.name}."
                            ),
                            evidence={
                                "claimed_company": company_rec.name,
                                "sender_domain": sender_domain,
                                "official_domains": list(company_rec.official_domains),
                            },
                        )
                    )

    # 8. Missing company details check (when document reads like an offer/internship letter)
    if _OFFER_KEYWORDS.search(text):
        missing: list[str] = []
        if not _ADDRESS_KEYWORDS.search(text):
            missing.append("company_address")
        if not _LEGAL_KEYWORDS.search(text):
            missing.append("legal_registration_details")
        if not _SIGNATORY_KEYWORDS.search(text):
            missing.append("authorized_signatory")
        has_corporate_email_or_url = any(
            (extract_domain(e) or "").lower() not in _FREE_EMAIL_DOMAINS for e in entities.emails
        ) or any(
            (urlparse(u).hostname or "").lower() not in _URL_SHORTENERS for u in entities.urls
        )
        if not has_corporate_email_or_url:
            missing.append("official_domain_or_website")

        if len(missing) >= 2:
            findings.append(
                AttachmentFinding(
                    code="missing_company_details",
                    category="missing_company_details",
                    severity="medium",
                    title="Missing standard company details in offer letter",
                    explanation=(
                        "The document appears to be an offer/internship letter but omits several standard "
                        f"corporate details: {', '.join(missing)}."
                    ),
                    evidence={"missing_fields": missing},
                )
            )

    # 9. Pass extracted text to VeriMail's AI scam detection engine
    preview = EmailPreview(
        message_id=f"attachment:{filename}",
        sender=sender_email,
        subject=subject or filename,
        body=text,
        authentication=AuthenticationInfo(),
        sender_domain=extract_domain(sender_email),
        urls=entities.urls,
    )
    ai_res = scan_email(preview)
    ai_assessment = AiAssessment(
        engine="verimail_email_scan",
        risk_level=ai_res.risk_level,
        risk_score=ai_res.risk_score,
        signals=[AiSignalSummary(code=s.code, message=s.message, severity=s.severity) for s in ai_res.signals],
        summary=ai_res.summary,
    )
    if ai_res.signals:
        findings.append(
            AttachmentFinding(
                code="ai_scam_signals_detected",
                category="ai_detection",
                severity="high" if ai_res.risk_level == "high" else "medium" if ai_res.risk_level == "medium" else "low",
                title="AI scam detection engine flagged extracted content",
                explanation=ai_res.summary,
                evidence={
                    "engine": ai_assessment.engine,
                    "ai_risk_level": ai_res.risk_level,
                    "ai_risk_score": ai_res.risk_score,
                    "signals": [s.code for s in ai_res.signals],
                },
            )
        )

    return entities, findings, ai_assessment
