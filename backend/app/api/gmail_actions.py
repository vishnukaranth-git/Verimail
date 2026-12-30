from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.security.auth_rbac import log_security_event
from app.security.company_registry import extract_domain

router = APIRouter(prefix="/gmail/actions", tags=["gmail-actions"])


class GmailActionRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    message_id: str | None = Field(default=None, max_length=256)
    sender_email: str = Field(min_length=3, max_length=320)
    confirmed: bool = False
    reason: str | None = Field(default=None, max_length=500)


class GmailActionResponse(BaseModel):
    action: Literal["report_spam", "block_sender", "report_phishing"]
    executed_remotely: bool
    sender_email: str
    sender_domain: str | None = None
    requires_oauth_scope: str | None = None
    native_gmail_instruction: str
    message: str


def _require_confirmation(confirmed: bool, action: str) -> None:
    if not confirmed:
        raise HTTPException(
            status_code=422,
            detail=f"Explicit user confirmation (confirmed=true) is required before '{action}'.",
        )


@router.post("/report-spam", response_model=GmailActionResponse)
async def report_spam_action(payload: GmailActionRequest) -> GmailActionResponse:
    _require_confirmation(payload.confirmed, "report_spam")
    domain = extract_domain(payload.sender_email)
    log_security_event("gmail_action_report_spam", sender_domain=domain or "unknown")
    return GmailActionResponse(
        action="report_spam",
        executed_remotely=False,
        sender_email=payload.sender_email,
        sender_domain=domain,
        requires_oauth_scope="https://www.googleapis.com/auth/gmail.modify",
        native_gmail_instruction=(
            "To complete native spam reporting in Gmail, click the 'Report spam' (!) icon in Gmail's top toolbar "
            "(or grant the gmail.modify scope to enable one-click API labelling)."
        ),
        message=(
            "Spam report confirmed and recorded locally. Grant 'gmail.modify' OAuth scope for direct Gmail API labelling."
        ),
    )


@router.post("/block-sender", response_model=GmailActionResponse)
async def block_sender_action(payload: GmailActionRequest) -> GmailActionResponse:
    _require_confirmation(payload.confirmed, "block_sender")
    domain = extract_domain(payload.sender_email)
    log_security_event("gmail_action_block_sender", sender_domain=domain or "unknown")
    return GmailActionResponse(
        action="block_sender",
        executed_remotely=False,
        sender_email=payload.sender_email,
        sender_domain=domain,
        requires_oauth_scope="https://www.googleapis.com/auth/gmail.settings.basic",
        native_gmail_instruction=(
            f"To complete blocking '{payload.sender_email}' in Gmail, open the message's three-dot menu (⋮) → "
            f"click 'Block {payload.sender_email}'."
        ),
        message=(
            f"Block confirmed for '{payload.sender_email}'. Grant 'gmail.settings.basic' OAuth scope for automatic filter creation."
        ),
    )


@router.post("/report-phishing", response_model=GmailActionResponse)
async def report_phishing_action(payload: GmailActionRequest) -> GmailActionResponse:
    _require_confirmation(payload.confirmed, "report_phishing")
    domain = extract_domain(payload.sender_email)
    log_security_event("gmail_action_report_phishing", sender_domain=domain or "unknown")
    return GmailActionResponse(
        action="report_phishing",
        executed_remotely=False,
        sender_email=payload.sender_email,
        sender_domain=domain,
        requires_oauth_scope="https://www.googleapis.com/auth/gmail.modify",
        native_gmail_instruction=(
            "To report phishing natively to Google, open the message's three-dot menu (⋮) → "
            "click 'Report phishing'. Use 'Report as Spam' instead for ordinary marketing emails."
        ),
        message=(
            "Phishing report confirmed. Ordinary promotional emails should use 'Report as Spam' instead."
        ),
    )
