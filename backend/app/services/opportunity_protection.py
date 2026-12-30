from collections import defaultdict, deque
from dataclasses import dataclass
import hashlib
import re
import time
from typing import Literal

OpportunityClass = Literal[
    "genuine_verified_opportunity",
    "potential_opportunity_unverified",
    "suspicious_opportunity",
    "confirmed_phishing_or_fraudulent_offer",
    "potentially_misleading_promotional_email",
    "unwanted_promotional_email",
    "ordinary_spam",
]

_SUBJECT_MISLEADING_CLAIM_RE = re.compile(
    r"\b(?:application\s+(?:has\s+been\s+)?(?:approved|accepted|shortlisted|selected)|you(?:'ve|\s+have)\s+been\s+(?:approved|shortlisted|selected)|shortlisted|selected\s+for|job\s+offer|offer\s+letter|admission\s+confirmed|seat\s+allotted|congratulations[!,\s]+.*(?:approved|shortlisted|selected))\b",
    flags=re.IGNORECASE,
)

_PROMO_BODY_PATTERNS: tuple[tuple[str, str], ...] = (
    ("online_degree_or_course", r"\bonline\s+(?:bca|bba|mba|mca|b\.?tech|m\.?tech|degree|program|programme|course)\b"),
    ("degree_programme", r"\b(?:degree|diploma|certificate)\s+program(?:me)?\b"),
    ("enroll_cta", r"\b(?:enroll\s+now|register\s+today|apply\s+now|join\s+now|reserve\s+your\s+spot)\b"),
    ("counselor_cta", r"\b(?:talk\s+to\s+(?:our\s+)?counsel+or|speak\s+with\s+(?:an?\s+)?advisor|book\s+(?:a\s+)?free\s+(?:demo|session|consultation)|download\s+brochure)\b"),
    ("marketing_urgency", r"\b(?:limited\s+seats?|batch\s+starting|upcoming\s+batch|admissions?\s+open)\b"),
    ("pricing_promo", r"\b(?:flat\s+\d+%\s+off|discount|no[- ]cost\s+emi|flexible\s+emi|fees?\s+starting|tuition\s+fee|scholarship\s+available)\b"),
    ("promo_footer", r"\b(?:unsubscribe|marketing\s+communication|promotional\s+email|webinar|bootcamp|upskill)\b"),
)

_GENUINE_HIRING_BODY_RE = re.compile(
    r"\b(?:technical\s+interview|panel\s+interview|interview\s+slot|hiring\s+manager|attached\s+(?:is|are)\s+your\s+official\s+offer|base\s+salary|annual\s+ctc|start\s+date\s+is)\b",
    flags=re.IGNORECASE,
)


@dataclass(frozen=True)
class SubjectContentMismatchResult:
    is_mismatch: bool
    subject_claim: str | None
    promo_signals: list[str]
    explanation: str


def detect_subject_content_mismatch(subject: str | None, body: str) -> SubjectContentMismatchResult:
    """Detect misleading transactional/hiring subject lines paired with promotional body content."""
    subj = (subject or "").strip()
    if not subj or not body.strip():
        return SubjectContentMismatchResult(False, None, [], "")

    claim_match = _SUBJECT_MISLEADING_CLAIM_RE.search(subj)
    if not claim_match:
        return SubjectContentMismatchResult(False, None, [], "")

    promo_hits = [name for name, pat in _PROMO_BODY_PATTERNS if re.search(pat, body, flags=re.IGNORECASE)]
    has_genuine_hiring = bool(_GENUINE_HIRING_BODY_RE.search(body))

    # Flag as mismatch when subject claims approval/selection/offer but body is primarily promotional
    if len(promo_hits) >= 2 and not has_genuine_hiring:
        claim_text = claim_match.group(0)
        return SubjectContentMismatchResult(
            is_mismatch=True,
            subject_claim=claim_text,
            promo_signals=promo_hits,
            explanation=(
                f"The subject line claims '{claim_text}', while the email body mainly contains "
                f"promotional/marketing content ({', '.join(promo_hits)}). "
                "A subject-body mismatch is a warning sign for misleading marketing, not automatic proof of fraud."
            ),
        )
    return SubjectContentMismatchResult(False, claim_match.group(0), promo_hits, "")

_CAREER_PATTERNS: tuple[tuple[str, str], ...] = (
    ("job_offer", r"\b(?:job\s+offer|offer\s+letter|appointment\s+letter|offer\s+of\s+employment)\b"),
    ("internship_offer", r"\b(?:internship\s+offer|intern\s+position|summer\s+intern|software\s+engineering\s+intern)\b"),
    ("interview_invitation", r"\b(?:interview\s+invitation|schedule\s+your\s+interview|technical\s+interview|panel\s+interview|interview\s+slot)\b"),
    ("application_acknowledgement", r"\b(?:application\s+(?:received|acknowledgement|submitted)|thank\s+you\s+for\s+applying|we\s+received\s+your\s+resume)\b"),
    ("shortlisting_notification", r"\b(?:shortlisted|shortlisting\s+notification|moved\s+to\s+the\s+next\s+round)\b"),
    ("selection_letter", r"\b(?:selection\s+letter|selected\s+for\s+the\s+role|congratulations[!,\s]+you\s+have\s+been\s+selected)\b"),
    ("onboarding_joining", r"\b(?:joining\s+date|onboarding|welcome\s+to\s+the\s+team|start\s+date)\b"),
)

_PROMO_PATTERNS = re.compile(
    r"\b(?:limited\s+seats?|enroll\s+now|register\s+today|webinar|bootcamp|certification\s+course|executive\s+program|discount|flat\s+\d+%\s+off|unsubscribe|batch\s+starting)\b",
    flags=re.IGNORECASE,
)

_STOP_NUMS = re.compile(r"\b\d+\b")


@dataclass(frozen=True)
class OpportunityProtectionAssessment:
    is_career_related: bool
    detected_career_types: list[str]
    classification: OpportunityClass
    protected_opportunity: bool
    guidance: str
    never_auto_action: bool = True


@dataclass(frozen=True)
class CampaignDetectionAssessment:
    is_repetitive_campaign: bool
    similar_message_count: int
    domain_message_count: int
    campaign_note: str


class PrivacySafeCampaignTracker:
    """Tracks only hashed (domain, normalized_subject_stem) counts — never stores email contents."""

    def __init__(self, *, window_seconds: int = 7 * 24 * 3600, max_keys: int = 2000) -> None:
        self._window = window_seconds
        self._max_keys = max_keys
        self._subject_hits: dict[str, deque[float]] = defaultdict(deque)
        self._domain_hits: dict[str, deque[float]] = defaultdict(deque)

    def _stem(self, subject: str | None) -> str:
        text = (subject or "").lower()
        text = re.sub(r"^(?:re|fwd|fw)\s*:\s*", "", text)
        text = _STOP_NUMS.sub("#", text)
        text = re.sub(r"[^a-z#\s]", " ", text)
        text = re.sub(r"\s+", " ", text).strip()
        return text[:120]

    def _prune(self, dq: deque[float], now: float) -> None:
        cutoff = now - self._window
        while dq and dq[0] < cutoff:
            dq.popleft()

    def record_and_check(self, sender_domain: str | None, subject: str | None) -> CampaignDetectionAssessment:
        dom = (sender_domain or "").strip().lower()
        if not dom:
            return CampaignDetectionAssessment(
                is_repetitive_campaign=False,
                similar_message_count=1,
                domain_message_count=1,
                campaign_note="Insufficient sender domain data for campaign detection.",
            )
        now = time.monotonic()
        stem = self._stem(subject)
        subj_key = hashlib.sha256(f"{dom}:{stem}".encode("utf-8")).hexdigest()[:24]

        if len(self._subject_hits) > self._max_keys:
            self._subject_hits.clear()
        if len(self._domain_hits) > self._max_keys:
            self._domain_hits.clear()

        s_dq = self._subject_hits[subj_key]
        d_dq = self._domain_hits[dom]
        self._prune(s_dq, now)
        self._prune(d_dq, now)

        s_dq.append(now)
        d_dq.append(now)
        s_count = len(s_dq)
        d_count = len(d_dq)

        is_repetitive = s_count >= 3 or d_count >= 5
        if is_repetitive:
            note = (
                f"Detected {s_count} similar message(s) ({d_count} total from '{dom}' recently). "
                "Repetitive messaging alone does not prove fraud, but merits caution for promotional/recruitment blasts."
            )
        else:
            note = "No repetitive bulk campaign pattern observed for this sender."
        return CampaignDetectionAssessment(
            is_repetitive_campaign=is_repetitive,
            similar_message_count=s_count,
            domain_message_count=d_count,
            campaign_note=note,
        )

    def clear(self) -> None:
        self._subject_hits.clear()
        self._domain_hits.clear()


campaign_tracker = PrivacySafeCampaignTracker()


def classify_opportunity(
    *,
    subject: str | None,
    body: str,
    risk_category: str,
    risk_score: int,
    domain_verification_status: str,
    has_payment_request: bool,
    has_confirmed_fraud_intel: bool,
    has_impersonation: bool,
    is_repetitive_campaign: bool,
    subject_content_mismatch: bool = False,
) -> OpportunityProtectionAssessment:
    combined = f"{subject or ''}\n{body}"
    detected_types = [
        code for code, pat in _CAREER_PATTERNS if re.search(pat, combined, flags=re.IGNORECASE)
    ]
    is_career = bool(detected_types)
    is_verified_domain = domain_verification_status.startswith("verified_company_domain:")
    is_promo = bool(_PROMO_PATTERNS.search(combined))

    # Security findings ALWAYS take precedence — opportunity label never overrides fraud evidence
    if has_confirmed_fraud_intel or (is_career and has_payment_request and (has_impersonation or risk_score >= 60)):
        return OpportunityProtectionAssessment(
            is_career_related=is_career,
            detected_career_types=detected_types,
            classification="confirmed_phishing_or_fraudulent_offer",
            protected_opportunity=False,
            guidance=(
                "Strong fraud indicators were detected. Do not pay fees or share credentials. "
                "Verify directly with the organisation's official website before taking action."
            ),
        )

    # Misleading subject claiming approval/selection/offer while body is promotional
    if subject_content_mismatch and not is_verified_domain:
        return OpportunityProtectionAssessment(
            is_career_related=is_career,
            detected_career_types=detected_types,
            classification="potentially_misleading_promotional_email",
            protected_opportunity=False,
            guidance=(
                "Subject line suggests approval, shortlisting, or an offer, but the body advertises a "
                "promotional programme or course. This does not prove fraud on its own—you can unsubscribe, "
                "report as spam, block the sender, or keep the email."
            ),
        )

    if is_career:
        if risk_category == "HIGH RISK" or (risk_category == "SUSPICIOUS" and (has_payment_request or has_impersonation)):
            return OpportunityProtectionAssessment(
                is_career_related=True,
                detected_career_types=detected_types,
                classification="suspicious_opportunity",
                protected_opportunity=True,
                guidance=(
                    "This appears to be a career opportunity but contains suspicious warning signs. "
                    "It is preserved in your inbox—verify independently through the company's official website or recruitment portal."
                ),
            )
        if is_verified_domain and risk_category == "LOW RISK":
            return OpportunityProtectionAssessment(
                is_career_related=True,
                detected_career_types=detected_types,
                classification="genuine_verified_opportunity",
                protected_opportunity=True,
                guidance=(
                    "Protected opportunity: sender matches a verified official domain with no high-risk signals. "
                    "Never auto-deleted or blocked. Still double-check unexpected payment requests."
                ),
            )
        return OpportunityProtectionAssessment(
            is_career_related=True,
            detected_career_types=detected_types,
            classification="potential_opportunity_unverified",
            protected_opportunity=True,
            guidance=(
                "Protected potential opportunity: sender verification is incomplete. "
                "Do not discard automatically—verify independently through the official organisation website."
            ),
        )

    if is_promo and (is_repetitive_campaign or risk_score < 60):
        return OpportunityProtectionAssessment(
            is_career_related=False,
            detected_career_types=[],
            classification="unwanted_promotional_email",
            protected_opportunity=False,
            guidance=(
                "Appears to be promotional or marketing content rather than a confirmed phishing attack. "
                "You may report as Spam if unwanted."
            ),
        )

    if risk_category == "HIGH RISK":
        return OpportunityProtectionAssessment(
            is_career_related=False,
            detected_career_types=[],
            classification="confirmed_phishing_or_fraudulent_offer",
            protected_opportunity=False,
            guidance="High-risk indicators detected. Verify independently before clicking links or responding.",
        )

    return OpportunityProtectionAssessment(
        is_career_related=False,
        detected_career_types=[],
        classification="ordinary_spam" if is_repetitive_campaign else "potential_opportunity_unverified",
        protected_opportunity=False,
        guidance="No verified career opportunity detected. Review sender details before acting.",
    )
