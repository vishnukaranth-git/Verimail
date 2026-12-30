import re
from dataclasses import dataclass
from email.utils import parseaddr
from urllib.parse import urlparse


@dataclass(frozen=True)
class EvidenceMatch:
    category: str
    phrase: str
    explanation: str
    severity: str


_PATTERNS: tuple[tuple[str, tuple[str, ...], str, str], ...] = (
    ("registration_fee", (r"registration\s+(?:charge|fee)", r"pay\s+(?:a\s+)?(?:registration|enrollment)\s+fee"), "The email mentions paying a registration fee.", "high"),
    ("internship_application_fee", (r"internship[^.!?]{0,50}(?:application|processing)\s+fee", r"(?:application|processing)\s+fee[^.!?]{0,50}internship"), "The internship offer mentions an application or processing fee.", "high"),
    ("training_fee", (r"(?:paid\s+)?training\s+fee", r"fee\s+for\s+(?:mandatory\s+)?training"), "The email mentions a fee for training.", "high"),
    ("joining_fee", (r"joining\s+(?:charge|fee)", r"pay\s+(?:a\s+)?fee\s+(?:to\s+)?join"), "The email mentions a fee to join the role.", "high"),
    ("security_deposit", (r"security\s+deposit", r"refundable\s+deposit\s+(?:for|to\s+join)"), "The email asks for a security deposit.", "high"),
    ("fake_salary_promise", (r"guaranteed\s+(?:monthly\s+)?salary", r"earn\s+(?:₹|\$|€|£)?[\d,.]+\s*(?:per\s+)?(?:day|week|month)", r"salary\s+guaranteed\s+before\s+selection"), "The message makes an unusually certain or high salary promise.", "medium"),
    ("unrealistic_job_offer", (r"no\s+experience\s+(?:needed|required).{0,60}(?:salary|earn|\d)", r"work\s+from\s+home.{0,60}earn\s+(?:₹|\$|€|£)?[\d,.]+", r"guaranteed\s+job\s+without\s+(?:an?\s+)?interview"), "The offer combines unusually easy qualification with a strong earnings promise.", "medium"),
    ("urgent_selection", (r"selected\s+(?:immediately|already|without)", r"offer\s+(?:expires|ends)\s+(?:today|tonight|in\s+\d+\s+hours)", r"respond\s+within\s+\d+\s+hours", r"urgent.{0,30}(?:selection|offer|join)"), "The message uses urgency around selection or accepting an offer.", "medium"),
    ("recruitment_without_interview", (r"without\s+(?:an?\s+)?interview", r"no\s+interview\s+(?:required|needed)", r"selected\s+without\s+meeting"), "The message describes selection without an interview.", "medium"),
    ("sensitive_information_request", (r"(?:send|share|provide).{0,50}(?:password|one[- ]time\s+password|otp|bank\s+(?:login|details)|social\s+security\s+number|aadhaar|passport)", r"upload\s+(?:your\s+)?(?:bank|identity)\s+(?:credentials|details)"), "The message requests sensitive identity or account information.", "high"),
    ("whatsapp_only_recruitment", (r"(?:only|exclusively)\s+(?:on\s+)?whatsapp", r"contact\s+(?:our\s+)?recruiter\s+(?:only\s+)?(?:via|on)\s+whatsapp", r"whatsapp\s+(?:number|message).{0,30}(?:interview|recruit|job)"), "Recruitment is directed to WhatsApp as the only or primary contact channel.", "medium"),
    ("suspicious_payment_instructions", (r"(?:pay|send|transfer).{0,60}(?:upi|gift\s+card|cryptocurrency|bitcoin|personal\s+account|wire\s+transfer)", r"payment\s+(?:to|via)\s+(?:upi|gift\s+card|crypto|personal)", r"\b[a-z0-9._-]{2,64}@(?:okaxis|okhdfcbank|okicici|oksbi|ybl|paytm|upi|ibl|axl)\b"), "The message gives payment instructions through a personal or hard-to-reverse channel.", "high"),
    ("course_or_program_fee", (r"(?:course|workshop|certification\s+program|bootcamp)\s+fee", r"pay\s+(?:now\s+)?to\s+(?:confirm|secure|enroll)"), "The message asks for a course, workshop, or program enrollment fee.", "medium"),
    ("misleading_approval_promo", (r"application\s+(?:has\s+been\s+)?approved.{0,120}(?:online\s+(?:bca|bba|mba|mca|degree|course)|enroll\s+now|limited\s+seats|discount|brochure)", r"shortlisted.{0,120}(?:workshop\s+fee|course\s+fee|limited\s+seats|guaranteed\s+placement)"), "An approval or shortlisting claim is paired with promotional course/marketing language.", "medium"),
)
_NEGATION_BEFORE = re.compile(
    r"\b(?:no|not|never|without|doesn.t\s+(?:charge|require)|don.t\s+(?:charge|require)|do\s+not\s+(?:charge|require))\b(?:\s+\w+){0,3}\s*$",
    re.IGNORECASE,
)
_NEGATION_AFTER = re.compile(r"^\s*(?:(?:is|are|was|were|will\s+be)\s+)?(?:not\s+(?:required|needed|charged|requested)|waived|free)\b", re.IGNORECASE)
_FREE_EMAIL_DOMAINS = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "proton.me"}


def find_suspicious_evidence(
    text: str,
    *,
    sender_email: str | None = None,
    reply_to: str | None = None,
    claimed_company: str | None = None,
) -> list[EvidenceMatch]:
    """Find explainable indicators; matches are evidence, not a fraud verdict."""
    normalized = re.sub(r"\s+", " ", text.lower())
    matches: list[EvidenceMatch] = []
    for category, patterns, explanation, severity in _PATTERNS:
        for pattern in patterns:
            match = re.search(pattern, normalized, re.IGNORECASE)
            if match and not _negated(normalized, match.start(), match.end()):
                phrase = match.group(0).strip()
                matches.append(EvidenceMatch(category, phrase, explanation, severity))
                break
    sender = parseaddr(sender_email or "")[1]
    reply = parseaddr(reply_to or "")[1]
    if sender and reply and sender.rsplit("@", 1)[-1].lower() != reply.rsplit("@", 1)[-1].lower():
        matches.append(EvidenceMatch("fake_recruiter_identity", f"Reply-to domain {reply.rsplit('@', 1)[-1]}", "The reply-to address uses a different domain from the sender.", "high"))
    if sender and claimed_company:
        domain = sender.rsplit("@", 1)[-1].lower()
        company_token = re.sub(r"[^a-z0-9]", "", claimed_company.lower())
        domain_label = (urlparse(f"https://{domain}").hostname or "").split(".")[0]
        if domain in _FREE_EMAIL_DOMAINS and company_token and company_token not in re.sub(r"[^a-z0-9]", "", domain_label):
            matches.append(EvidenceMatch("company_impersonation", f"{claimed_company} claim with sender domain {domain}", "The message claims to represent a company but uses a consumer email domain.", "medium"))
        elif company_token and len(company_token) >= 4 and domain_label and company_token not in re.sub(r"[^a-z0-9]", "", domain_label) and domain not in _FREE_EMAIL_DOMAINS:
            matches.append(EvidenceMatch("company_impersonation", f"{claimed_company} claim with sender domain {domain}", "The sender domain does not clearly match the named company; this needs independent verification.", "medium"))
    return matches


def _negated(text: str, start: int, end: int) -> bool:
    prefix = text[max(0, start - 60):start]
    suffix = text[end:end + 100]
    return bool(_NEGATION_BEFORE.search(prefix) or _NEGATION_AFTER.search(suffix))
