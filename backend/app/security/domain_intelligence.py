import re
import unicodedata

from app.schemas.security import DomainIntelligenceResult, Finding, LookalikeMatch
from app.security.company_registry import (
    CompanyRegistry,
    default_company_registry,
    extract_domain,
    get_registrable_domain,
    is_same_or_subdomain,
)

# Common Cyrillic, Greek, and Latin-extended confusables -> ASCII equivalents
_HOMOGLYPH_MAP: dict[str, str] = {
    # Cyrillic
    "\u0430": "a",  # а
    "\u0435": "e",  # е
    "\u043e": "o",  # о
    "\u0440": "p",  # р
    "\u0441": "c",  # с
    "\u0443": "y",  # у
    "\u0445": "x",  # х
    "\u0455": "s",  # ѕ
    "\u0456": "i",  # і
    "\u0458": "j",  # ј
    "\u04bb": "h",  # һ
    "\u0501": "d",  # ԁ
    "\u051b": "q",  # ԛ
    "\u051d": "w",  # ԝ
    # Greek
    "\u03b1": "a",  # α
    "\u03b5": "e",  # ε
    "\u03b9": "i",  # ι
    "\u03ba": "k",  # κ
    "\u03bf": "o",  # ο
    "\u03c1": "p",  # ρ
    "\u03c5": "u",  # υ
    "\u03c7": "x",  # χ
    "\u03bd": "v",  # ν
    # Latin Extended / Fullwidth / Other common lookalikes
    "\u0131": "i",  # ı (dotless i)
    "\u0251": "a",  # ɑ
    "\u0261": "g",  # ɡ
    "\u026a": "i",  # ɪ
    "\uff41": "a",
    "\uff45": "e",
    "\uff4f": "o",
}

_MULTI_CHAR_SUBSTITUTIONS: tuple[tuple[str, str], ...] = (
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
)

_SINGLE_CHAR_SUBSTITUTIONS: dict[str, str] = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "!": "i",
    "|": "l",
}

_SUSPICIOUS_AFFIXES: tuple[str, ...] = (
    "careers",
    "career",
    "jobs",
    "job",
    "recruitment",
    "recruiting",
    "recruiter",
    "hiring",
    "talent",
    "onboarding",
    "interview",
    "payroll",
    "hr",
    "humanresources",
    "offer",
    "offers",
    "apply",
    "portal",
    "verify",
    "verification",
    "security",
    "support",
    "account",
    "login",
    "signin",
    "update",
    "billing",
    "alerts",
    "mail",
    "noreply",
)

_SUSPICIOUS_TLDS: set[str] = {
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "link",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "work",
    "support",
    "icu",
    "buzz",
    "rest",
}


def levenshtein_distance(a: str, b: str) -> int:
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, start=1):
        current = [i]
        for j, char_b in enumerate(b, start=1):
            cost = 0 if char_a == char_b else 1
            current.append(
                min(
                    previous[j] + 1,      # deletion
                    current[j - 1] + 1,   # insertion
                    previous[j - 1] + cost,  # substitution
                )
            )
        previous = current
    return previous[-1]


def _to_punycode_and_unicode(domain: str) -> tuple[str, str, bool]:
    cleaned = domain.strip().strip(".").lower()
    punycode = cleaned
    unicode_form = cleaned
    try:
        punycode = cleaned.encode("idna").decode("ascii").lower()
    except UnicodeError:
        pass
    try:
        unicode_form = punycode.encode("ascii").decode("idna").lower()
    except UnicodeError:
        pass
    is_idn = punycode.startswith("xn--") or ".xn--" in punycode or any(ord(ch) > 127 for ch in unicode_form)
    return punycode, unicode_form, is_idn


def _detect_scripts_and_homoglyphs(unicode_domain: str) -> tuple[list[str], bool]:
    homoglyphs: list[str] = []
    scripts: set[str] = set()
    for ch in unicode_domain:
        if ch in {".", "-", "_"} or ch.isdigit():
            continue
        if ch in _HOMOGLYPH_MAP:
            codepoint = f"U+{ord(ch):04X}"
            desc = f"{ch} ({codepoint} -> '{_HOMOGLYPH_MAP[ch]}')"
            if desc not in homoglyphs:
                homoglyphs.append(desc)
        if ord(ch) > 127 or ch.isalpha():
            name = unicodedata.name(ch, "")
            if "CYRILLIC" in name:
                scripts.add("CYRILLIC")
            elif "GREEK" in name:
                scripts.add("GREEK")
            elif "LATIN" in name:
                scripts.add("LATIN")
            elif "CJK" in name or "HAN" in name:
                scripts.add("HAN")
            elif "ARABIC" in name:
                scripts.add("ARABIC")
            elif name:
                scripts.add(name.split(" ", 1)[0])
    has_mixed_scripts = len(scripts) > 1
    return homoglyphs, has_mixed_scripts


def _normalize_confusables(text: str) -> tuple[str, list[str]]:
    techniques: list[str] = []
    result = text.lower()

    # Homoglyphs
    new_chars: list[str] = []
    homoglyph_hit = False
    for ch in result:
        if ch in _HOMOGLYPH_MAP:
            new_chars.append(_HOMOGLYPH_MAP[ch])
            homoglyph_hit = True
        else:
            new_chars.append(ch)
    result = "".join(new_chars)
    if homoglyph_hit:
        techniques.append("unicode_homoglyph")

    # Multi-character substitutions (rn -> m, vv -> w, etc.)
    for src, dst in _MULTI_CHAR_SUBSTITUTIONS:
        if src in result:
            result = result.replace(src, dst)
            techniques.append(f"substitution_{src}_to_{dst}")

    # Single-character leetspeak/digit substitutions
    sub_chars: list[str] = []
    sub_hit = False
    for ch in result:
        if ch in _SINGLE_CHAR_SUBSTITUTIONS:
            sub_chars.append(_SINGLE_CHAR_SUBSTITUTIONS[ch])
            sub_hit = True
        else:
            sub_chars.append(ch)
    result = "".join(sub_chars)
    if sub_hit:
        techniques.append("character_substitution")

    return result, techniques


def _detect_suspicious_affixes(registrable_label: str, subdomains: list[str]) -> list[str]:
    found: list[str] = []
    tokens = re.split(r"[-_.]+", registrable_label.lower())
    sub_tokens: list[str] = []
    for sub in subdomains:
        sub_tokens.extend(re.split(r"[-_.]+", sub.lower()))
    all_tokens = tokens + sub_tokens

    for affix in _SUSPICIOUS_AFFIXES:
        if affix in all_tokens:
            if affix not in found:
                found.append(affix)
        elif len(affix) >= 4 and (registrable_label.startswith(affix) or registrable_label.endswith(affix)):
            if registrable_label != affix and affix not in found:
                found.append(affix)
    return found


def _strip_affixes_and_separators(label: str) -> str:
    cleaned = label.lower()
    # Sort longest first so e.g. 'recruitment' strips before 'hr'
    for affix in sorted(_SUSPICIOUS_AFFIXES, key=len, reverse=True):
        if len(affix) < 3 and affix not in cleaned.split("-"):
            continue
        cleaned = re.sub(rf"(?:^|-){re.escape(affix)}(?=-|$)", "", cleaned)
        if cleaned.startswith(affix) and len(cleaned) > len(affix) + 2:
            cleaned = cleaned[len(affix):]
        if cleaned.endswith(affix) and len(cleaned) > len(affix) + 2:
            cleaned = cleaned[: -len(affix)]
    cleaned = re.sub(r"[^a-z0-9]", "", cleaned)
    return cleaned


def _detect_unusual_structures(domain: str, subdomains: list[str], registrable_domain: str) -> list[str]:
    issues: list[str] = []
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", domain):
        issues.append("ip_literal_domain")
        return issues
    if len(subdomains) >= 3:
        issues.append("excessive_subdomains")
    if domain.count("-") >= 3 or registrable_domain.count("-") >= 2:
        issues.append("excessive_hyphens")
    if len(domain) >= 50:
        issues.append("unusually_long_domain")
    labels = domain.split(".")
    if any(len(lbl) >= 30 for lbl in labels):
        issues.append("unusually_long_label")
    reg_label = registrable_domain.split(".", 1)[0]
    digits = sum(ch.isdigit() for ch in reg_label)
    if len(reg_label) >= 6 and digits >= 3:
        issues.append("heavy_numeric_pattern")
    tld = registrable_domain.rsplit(".", 1)[-1] if "." in registrable_domain else ""
    if tld in _SUSPICIOUS_TLDS:
        issues.append(f"high_risk_tld:{tld}")
    return issues


def _compute_similarity(a: str, b: str) -> tuple[float, int]:
    dist = levenshtein_distance(a, b)
    max_len = max(len(a), len(b), 1)
    return round(max(0.0, 1.0 - (dist / max_len)), 4), dist


def analyze_domain_intelligence(
    raw_domain: str,
    *,
    registry: CompanyRegistry | None = None,
) -> tuple[DomainIntelligenceResult, list[Finding]]:
    reg = registry or default_company_registry
    extracted = extract_domain(raw_domain) or raw_domain.strip().strip(".").lower()
    punycode_domain, unicode_domain, is_idn = _to_punycode_and_unicode(extracted)
    registrable_domain = get_registrable_domain(punycode_domain)
    # Also compute unicode registrable domain for homoglyph matching
    unicode_registrable = get_registrable_domain(unicode_domain)

    subdomains: list[str] = []
    if punycode_domain != registrable_domain and punycode_domain.endswith(f".{registrable_domain}"):
        prefix = punycode_domain[: -(len(registrable_domain) + 1)]
        subdomains = [p for p in prefix.split(".") if p]

    homoglyphs, has_mixed_scripts = _detect_scripts_and_homoglyphs(unicode_domain)
    reg_label_unicode = unicode_registrable.split(".", 1)[0] if unicode_registrable else unicode_domain
    suspicious_affixes = _detect_suspicious_affixes(reg_label_unicode, subdomains)
    unusual_structures = _detect_unusual_structures(punycode_domain, subdomains, registrable_domain)

    # Check if this domain is actually an official registered domain
    owner = reg.find_by_domain(punycode_domain)
    is_official_domain = owner is not None

    # Compare against all verified company domains
    lookalike_matches: list[LookalikeMatch] = []
    highest_similarity = 0.0
    norm_sender_label, norm_techniques = _normalize_confusables(reg_label_unicode)
    stripped_sender_label = _strip_affixes_and_separators(norm_sender_label)

    for record in reg.list_companies():
        for official in record.official_domains:
            if is_same_or_subdomain(punycode_domain, official):
                highest_similarity = max(highest_similarity, 1.0)
                continue

            official_label = official.split(".", 1)[0].lower()
            raw_sim, raw_dist = _compute_similarity(reg_label_unicode, official_label)
            norm_sim, norm_dist = _compute_similarity(norm_sender_label, official_label)

            stripped_sim, stripped_dist = (0.0, len(official_label))
            if stripped_sender_label and stripped_sender_label != norm_sender_label:
                stripped_sim, stripped_dist = _compute_similarity(stripped_sender_label, official_label)

            # Substring brand embedding (e.g., "google-careers" -> contains "google")
            brand_embedded = (
                len(official_label) >= 4
                and official_label in norm_sender_label
                and norm_sender_label != official_label
            )

            best_sim = max(raw_sim, norm_sim, stripped_sim)
            best_dist = norm_dist if norm_sim >= raw_sim else raw_dist
            if stripped_sim > max(raw_sim, norm_sim):
                best_dist = stripped_dist

            techniques: list[str] = []
            if is_idn and norm_sim > raw_sim:
                techniques.append("punycode_idn")
            for tech in norm_techniques:
                if tech not in techniques and norm_sim >= raw_sim:
                    techniques.append(tech)
            if suspicious_affixes and (stripped_sim >= 0.85 or brand_embedded):
                techniques.append("suspicious_affix_combo")
            if raw_dist in (1, 2) and raw_sim >= 0.6:
                techniques.append("levenshtein_typosquat")
            if best_sim >= 0.72 and not techniques:
                techniques.append("domain_similarity")
            if brand_embedded and "brand_keyword_in_domain" not in techniques:
                techniques.append("brand_keyword_in_domain")
                best_sim = max(best_sim, 0.82)

            if best_sim > highest_similarity:
                highest_similarity = best_sim

            # Report lookalike candidates when not already an official domain of that company
            if not is_official_domain and (
                best_sim >= 0.75
                or (norm_dist == 1 and len(official_label) >= 4)
                or (brand_embedded and len(official_label) >= 4)
            ):
                # Avoid duplicate entries for same company with lower score
                existing = next((m for m in lookalike_matches if m.target_domain == official), None)
                if existing is None:
                    lookalike_matches.append(
                        LookalikeMatch(
                            target_company=record.name,
                            target_domain=official,
                            similarity=round(best_sim, 4),
                            levenshtein_distance=best_dist,
                            techniques=techniques,
                            normalized_sender_domain=f"{norm_sender_label}.{registrable_domain.split('.', 1)[1]}"
                            if "." in registrable_domain
                            else norm_sender_label,
                        )
                    )

    lookalike_matches.sort(key=lambda m: (-m.similarity, m.levenshtein_distance, m.target_domain))
    lookalike_matches = lookalike_matches[:5]

    result = DomainIntelligenceResult(
        raw_domain=raw_domain,
        normalized_domain=punycode_domain,
        unicode_domain=unicode_domain,
        punycode_domain=punycode_domain,
        registrable_domain=registrable_domain,
        subdomains=subdomains,
        is_idn=is_idn,
        has_mixed_scripts=has_mixed_scripts,
        homoglyphs_detected=homoglyphs,
        suspicious_affixes=suspicious_affixes,
        unusual_structures=unusual_structures,
        lookalike_matches=lookalike_matches,
        highest_similarity=round(highest_similarity, 4),
    )

    findings = _build_domain_findings(result, is_official_domain=is_official_domain)
    return result, findings


def _build_domain_findings(result: DomainIntelligenceResult, *, is_official_domain: bool) -> list[Finding]:
    findings: list[Finding] = []

    if result.homoglyphs_detected or result.has_mixed_scripts:
        findings.append(
            Finding(
                code="unicode_homoglyph_detected",
                category="domain_intelligence",
                severity="high",
                title="Unicode homoglyph or mixed-script domain detected",
                explanation=(
                    f"The domain '{result.unicode_domain}' (punycode: '{result.punycode_domain}') "
                    "contains non-ASCII lookalike characters or mixed writing scripts, a common "
                    "technique used to impersonate legitimate domains."
                ),
                evidence={
                    "unicode_domain": result.unicode_domain,
                    "punycode_domain": result.punycode_domain,
                    "homoglyphs": result.homoglyphs_detected,
                    "has_mixed_scripts": result.has_mixed_scripts,
                },
            )
        )
    elif result.is_idn:
        findings.append(
            Finding(
                code="punycode_idn_domain",
                category="domain_intelligence",
                severity="low",
                title="Internationalized (Punycode) domain",
                explanation=(
                    f"The domain uses internationalized encoding ('{result.punycode_domain}' -> "
                    f"'{result.unicode_domain}'). Verify characters carefully."
                ),
                evidence={
                    "unicode_domain": result.unicode_domain,
                    "punycode_domain": result.punycode_domain,
                },
            )
        )

    if result.lookalike_matches:
        top = result.lookalike_matches[0]
        severity = "critical" if top.similarity >= 0.9 or "unicode_homoglyph" in top.techniques else "high"
        findings.append(
            Finding(
                code="lookalike_domain_detected",
                category="domain_intelligence",
                severity=severity,
                title=f"Possible lookalike of {top.target_company} ({top.target_domain})",
                explanation=(
                    f"Sender domain '{result.unicode_domain}' closely resembles verified domain "
                    f"'{top.target_domain}' ({top.target_company}) with similarity {top.similarity:.2f} "
                    f"and edit distance {top.levenshtein_distance}."
                ),
                evidence={
                    "target_company": top.target_company,
                    "target_domain": top.target_domain,
                    "similarity": top.similarity,
                    "levenshtein_distance": top.levenshtein_distance,
                    "techniques": top.techniques,
                },
            )
        )

    if result.suspicious_affixes and not is_official_domain:
        findings.append(
            Finding(
                code="suspicious_domain_affix",
                category="domain_intelligence",
                severity="medium",
                title="Suspicious hiring or security keyword in domain",
                explanation=(
                    f"The domain contains keyword(s) {', '.join(result.suspicious_affixes)} frequently "
                    "used by phishing or fake recruitment domains."
                ),
                evidence={"affixes": result.suspicious_affixes, "domain": result.normalized_domain},
            )
        )

    if result.unusual_structures:
        findings.append(
            Finding(
                code="unusual_domain_structure",
                category="domain_intelligence",
                severity="medium",
                title="Unusual domain structure detected",
                explanation=(
                    f"The domain '{result.normalized_domain}' exhibits unusual structural patterns: "
                    f"{', '.join(result.unusual_structures)}."
                ),
                evidence={"patterns": result.unusual_structures, "domain": result.normalized_domain},
            )
        )

    return findings
