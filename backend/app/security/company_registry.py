from dataclasses import dataclass, field
from email.utils import parseaddr
import re

from publicsuffixlist import PublicSuffixList

from app.schemas.security import CompanyVerificationResult, Finding

_PSL = PublicSuffixList()


def extract_domain(value: str | None) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    if not cleaned:
        return None
    _, addr = parseaddr(cleaned)
    candidate = addr if "@" in addr else cleaned
    if "@" in candidate:
        candidate = candidate.rsplit("@", 1)[-1]
    candidate = re.sub(r"^https?://", "", candidate, flags=re.IGNORECASE)
    candidate = candidate.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    candidate = candidate.strip().strip(".").lower()
    if ":" in candidate and not candidate.startswith("["):
        candidate = candidate.split(":", 1)[0]
    return candidate or None


def get_registrable_domain(domain: str) -> str:
    normalized = domain.strip().strip(".").lower()
    if not normalized:
        return ""
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", normalized):
        return normalized
    priv = _PSL.privatesuffix(normalized)
    if priv:
        return priv
    labels = normalized.split(".")
    if len(labels) >= 2:
        return ".".join(labels[-2:])
    return normalized


def is_same_or_subdomain(domain: str, official_domain: str) -> bool:
    d = domain.strip().strip(".").lower()
    o = official_domain.strip().strip(".").lower()
    return d == o or d.endswith(f".{o}")


@dataclass(frozen=True)
class CompanyRecord:
    id: str
    name: str
    official_domains: tuple[str, ...]
    aliases: tuple[str, ...] = field(default_factory=tuple)


class CompanyRegistry:
    """In-memory registry of verified official company domains."""

    def __init__(self, records: list[CompanyRecord] | None = None) -> None:
        self._records: list[CompanyRecord] = list(records if records is not None else _DEFAULT_COMPANIES)

    def list_companies(self) -> list[CompanyRecord]:
        return list(self._records)

    def register(self, record: CompanyRecord) -> None:
        self._records = [r for r in self._records if r.id != record.id]
        self._records.append(record)

    def find_by_domain(self, domain: str) -> CompanyRecord | None:
        normalized = domain.strip().strip(".").lower()
        if not normalized:
            return None
        for record in self._records:
            for official in record.official_domains:
                if is_same_or_subdomain(normalized, official):
                    return record
        return None

    def find_by_name(self, name_or_alias: str | None) -> CompanyRecord | None:
        if not name_or_alias:
            return None
        query = re.sub(r"\s+", " ", name_or_alias.strip().casefold())
        if not query:
            return None
        # Exact match on id, name, or alias first
        for record in self._records:
            names = (record.id.casefold(), record.name.casefold(), *(a.casefold() for a in record.aliases))
            if query in names:
                return record
        # Word-boundary match for phrases like "Google Careers" or "Amazon Recruiting"
        for record in self._records:
            candidates = (record.name, *record.aliases)
            for candidate in candidates:
                pattern = r"\b" + re.escape(candidate.casefold()) + r"\b"
                if len(candidate) >= 3 and re.search(pattern, query):
                    return record
        return None

    def infer_claimed_company(
        self,
        *,
        explicit_claim: str | None = None,
        display_name: str | None = None,
        subject: str | None = None,
    ) -> CompanyRecord | None:
        if explicit_claim:
            matched = self.find_by_name(explicit_claim)
            if matched:
                return matched
        if display_name:
            matched = self.find_by_name(display_name)
            if matched:
                return matched
        if subject:
            matched = self.find_by_name(subject)
            if matched:
                return matched
        return None


_DEFAULT_COMPANIES: tuple[CompanyRecord, ...] = (
    CompanyRecord("google", "Google", ("google.com", "youtube.com"), ("Alphabet", "Google LLC", "Google Careers")),
    CompanyRecord("microsoft", "Microsoft", ("microsoft.com", "live.com", "outlook.com"), ("Microsoft Corp", "MSFT")),
    CompanyRecord("amazon", "Amazon", ("amazon.com", "amazon.jobs", "aboutamazon.com", "aws.amazon.com"), ("AWS", "Amazon Web Services")),
    CompanyRecord("apple", "Apple", ("apple.com",), ("Apple Inc",)),
    CompanyRecord("meta", "Meta", ("meta.com", "facebook.com", "fb.com"), ("Facebook", "Meta Platforms")),
    CompanyRecord("netflix", "Netflix", ("netflix.com",), ("Netflix Inc",)),
    CompanyRecord("stripe", "Stripe", ("stripe.com",), ("Stripe Inc",)),
    CompanyRecord("paypal", "PayPal", ("paypal.com",), ("PayPal Holdings",)),
    CompanyRecord("github", "GitHub", ("github.com",), ("GitHub Inc",)),
    CompanyRecord("linkedin", "LinkedIn", ("linkedin.com",), ("LinkedIn Corp",)),
    CompanyRecord("ibm", "IBM", ("ibm.com",), ("International Business Machines",)),
    CompanyRecord("oracle", "Oracle", ("oracle.com",), ("Oracle Corp",)),
    CompanyRecord("salesforce", "Salesforce", ("salesforce.com",), ("Salesforce Inc",)),
    CompanyRecord("adobe", "Adobe", ("adobe.com",), ("Adobe Inc",)),
    CompanyRecord("infosys", "Infosys", ("infosys.com",), ("Infosys Limited",)),
    CompanyRecord("tcs", "Tata Consultancy Services", ("tcs.com",), ("TCS", "Tata Consultancy")),
    CompanyRecord("wipro", "Wipro", ("wipro.com",), ("Wipro Limited",)),
    CompanyRecord("accenture", "Accenture", ("accenture.com",), ("Accenture plc",)),
    CompanyRecord("deloitte", "Deloitte", ("deloitte.com",), ("Deloitte Touche",)),
    CompanyRecord("pwc", "PwC", ("pwc.com",), ("PricewaterhouseCoopers",)),
    CompanyRecord("jpmorgan", "JPMorgan Chase", ("jpmorgan.com", "jpmorganchase.com", "chase.com"), ("JPMorgan", "JP Morgan", "Chase")),
    CompanyRecord("goldmansachs", "Goldman Sachs", ("gs.com", "goldmansachs.com"), ("Goldman",)),
    CompanyRecord("iitd", "IIT Delhi", ("iitd.ac.in",), ("Indian Institute of Technology Delhi", "IITD")),
    CompanyRecord("iitb", "IIT Bombay", ("iitb.ac.in",), ("Indian Institute of Technology Bombay", "IITB")),
    CompanyRecord("iitm", "IIT Madras", ("iitm.ac.in",), ("Indian Institute of Technology Madras", "IITM")),
    CompanyRecord("iitk", "IIT Kanpur", ("iitk.ac.in",), ("Indian Institute of Technology Kanpur", "IITK")),
    CompanyRecord("iitkgp", "IIT Kharagpur", ("iitkgp.ac.in",), ("Indian Institute of Technology Kharagpur", "IITKGP")),
    CompanyRecord("iisc", "IISc Bengaluru", ("iisc.ac.in",), ("Indian Institute of Science", "IISc")),
)

# Deduplicate default tuple by id while preserving order
_DEDUPED: dict[str, CompanyRecord] = {}
for _rec in _DEFAULT_COMPANIES:
    if _rec.id not in _DEDUPED:
        _DEDUPED[_rec.id] = _rec
_DEFAULT_COMPANIES = tuple(_DEDUPED.values())

default_company_registry = CompanyRegistry()


def verify_company_domain(
    sender_domain: str,
    *,
    claimed_company: str | None = None,
    display_name: str | None = None,
    subject: str | None = None,
    registry: CompanyRegistry | None = None,
) -> tuple[CompanyVerificationResult, list[Finding]]:
    reg = registry or default_company_registry
    findings: list[Finding] = []
    normalized_domain = sender_domain.strip().strip(".").lower()
    domain_owner = reg.find_by_domain(normalized_domain)
    claimed_record = reg.infer_claimed_company(
        explicit_claim=claimed_company,
        display_name=display_name,
        subject=subject,
    )
    resolved_claim_name = claimed_company or (claimed_record.name if claimed_record else None)

    if claimed_record is not None:
        is_official = any(is_same_or_subdomain(normalized_domain, d) for d in claimed_record.official_domains)
        if is_official:
            result = CompanyVerificationResult(
                claimed_company=resolved_claim_name,
                sender_domain=normalized_domain,
                is_verified_domain=True,
                matched_company=claimed_record.name,
                matched_official_domains=list(claimed_record.official_domains),
                mismatch_detected=False,
                explanation=(
                    f"Sender domain '{normalized_domain}' matches an official registered domain "
                    f"for {claimed_record.name}."
                ),
            )
            findings.append(
                Finding(
                    code="company_domain_verified",
                    category="company_verification",
                    severity="info",
                    title="Verified company domain",
                    explanation=result.explanation,
                    evidence={
                        "company": claimed_record.name,
                        "sender_domain": normalized_domain,
                        "official_domains": list(claimed_record.official_domains),
                    },
                )
            )
            return result, findings

        result = CompanyVerificationResult(
            claimed_company=resolved_claim_name,
            sender_domain=normalized_domain,
            is_verified_domain=False,
            matched_company=claimed_record.name,
            matched_official_domains=list(claimed_record.official_domains),
            mismatch_detected=True,
            explanation=(
                f"The message claims to represent {claimed_record.name}, but was sent from "
                f"'{normalized_domain}', which is not an official registered domain for that company."
            ),
        )
        findings.append(
            Finding(
                code="company_domain_mismatch",
                category="company_verification",
                severity="high",
                title="Claimed company does not match sender domain",
                explanation=result.explanation,
                evidence={
                    "claimed_company": claimed_record.name,
                    "sender_domain": normalized_domain,
                    "official_domains": list(claimed_record.official_domains),
                    "domain_owner_in_registry": domain_owner.name if domain_owner else None,
                },
            )
        )
        return result, findings

    if domain_owner is not None:
        result = CompanyVerificationResult(
            claimed_company=resolved_claim_name,
            sender_domain=normalized_domain,
            is_verified_domain=True,
            matched_company=domain_owner.name,
            matched_official_domains=list(domain_owner.official_domains),
            mismatch_detected=False,
            explanation=(
                f"Sender domain '{normalized_domain}' is registered as an official domain "
                f"for {domain_owner.name}."
            ),
        )
        findings.append(
            Finding(
                code="company_domain_verified",
                category="company_verification",
                severity="info",
                title="Verified company domain",
                explanation=result.explanation,
                evidence={
                    "company": domain_owner.name,
                    "sender_domain": normalized_domain,
                    "official_domains": list(domain_owner.official_domains),
                },
            )
        )
        return result, findings

    explanation = (
        f"Sender domain '{normalized_domain}' is not present in the verified company-domain registry"
        + (f" and could not be matched to claimed company '{claimed_company}'." if claimed_company else ".")
    )
    result = CompanyVerificationResult(
        claimed_company=claimed_company,
        sender_domain=normalized_domain,
        is_verified_domain=False,
        matched_company=None,
        matched_official_domains=[],
        mismatch_detected=bool(claimed_company),
        explanation=explanation,
    )
    if claimed_company:
        findings.append(
            Finding(
                code="company_unverified_claim",
                category="company_verification",
                severity="medium",
                title="Claimed company could not be verified",
                explanation=explanation,
                evidence={"claimed_company": claimed_company, "sender_domain": normalized_domain},
            )
        )
    return result, findings
