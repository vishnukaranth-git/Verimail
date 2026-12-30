from email.utils import parseaddr
from urllib.parse import urlparse

from app.schemas.gmail import EmailPreview, EmailScanResponse, ScanSignal
from app.ml.inference import ModelUnavailableError, get_default_model_manager

_RISKY_LANGUAGE = (
    ("upfront_payment", ("processing fee", "training fee", "equipment fee", "pay to receive", "wire transfer"), "high", 35,
     "The message requests an upfront payment or transfer."),
    ("credential_request", ("password", "sign in to verify", "verify your account", "login credentials"), "high", 30,
     "The message contains language commonly used to solicit account credentials."),
    ("urgency", ("act immediately", "within 24 hours", "urgent response", "offer expires today"), "medium", 15,
     "The message uses time pressure to encourage a quick response."),
)
_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly"}


def scan_email(email: EmailPreview) -> EmailScanResponse:
    signals: list[ScanSignal] = []
    score = 0
    auth = email.authentication
    for method, result in (("SPF", auth.spf), ("DKIM", auth.dkim), ("DMARC", auth.dmarc)):
        if result in {"fail", "softfail", "temperror", "permerror"}:
            signals.append(ScanSignal(code=f"{method.lower()}_{result}", message=f"The {method} authentication result is {result}.", severity="high"))
            score += 20 if method == "DMARC" else 15
    if email.sender and email.reply_to:
        sender_domain = parseaddr(email.sender)[1].rsplit("@", 1)[-1].lower()
        reply_domain = parseaddr(email.reply_to)[1].rsplit("@", 1)[-1].lower()
        if sender_domain and reply_domain and sender_domain != reply_domain:
            signals.append(ScanSignal(code="reply_to_domain_mismatch", message="The reply-to address uses a different domain from the sender.", severity="high"))
            score += 25
    content = f"{email.subject or ''}\n{email.body}".casefold()
    for code, phrases, severity, points, message in _RISKY_LANGUAGE:
        if any(phrase in content for phrase in phrases):
            signals.append(ScanSignal(code=code, message=message, severity=severity))
            score += points
    for url in email.urls:
        host = (urlparse(url).hostname or "").lower()
        if host in _SHORTENERS:
            signals.append(ScanSignal(code="shortened_url", message="The message contains a shortened URL that hides its destination.", severity="medium"))
            score += 10
            break
    model_result = None
    try:
        model_result = get_default_model_manager().analyze(
            f"{email.subject or ''}\n{email.body}",
            sender_email=email.sender,
            reply_to=email.reply_to,
            claimed_company=None,
        )
    except (ModelUnavailableError, ValueError):
        # Rule-based checks remain available until a trained artifact is installed.
        pass
    if model_result and model_result.prediction == "suspicious":
        signals.append(ScanSignal(
            code="ml_suspicious",
            message=f"The trained model classified this email as suspicious ({model_result.confidence:.0%} confidence).",
            severity="high" if model_result.confidence >= 0.85 else "medium",
        ))
        score = max(score, round(model_result.suspicious_probability * 100))
    score = min(score, 100)
    level = "high" if score >= 60 else "medium" if score >= 25 else "low"
    summary = "No strong scam indicators were found by the available checks." if not signals else f"Found {len(signals)} risk indicator(s). Verify the sender and links before responding."
    return EmailScanResponse(message_id=email.message_id, risk_level=level, risk_score=score, signals=signals, summary=summary)
