from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class GmailConnectRequest(BaseModel):
    authorization_code: str | None = Field(default=None, min_length=1)
    state: str | None = Field(default=None, min_length=1)


class GmailConnectResponse(BaseModel):
    connected: bool
    authorization_url: str | None = None


class GmailStatusResponse(BaseModel):
    connected: bool
    scopes: list[str] = Field(default_factory=list)
    token_expires_at: datetime | None = None


class AttachmentInfo(BaseModel):
    attachment_id: str | None = None
    name: str
    mime_type: str
    size: int = Field(ge=0)


class AuthenticationInfo(BaseModel):
    authentication_results: str | None = None
    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None


class EmailPreview(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    message_id: str
    sender: str | None = None
    reply_to: str | None = None
    recipient: str | None = None
    subject: str | None = None
    date: datetime | None = None
    body: str
    authentication: AuthenticationInfo
    sender_domain: str | None = None
    urls: list[str] = Field(default_factory=list)
    attachments: list[AttachmentInfo] = Field(default_factory=list)


class MessageRequest(BaseModel):
    message_id: str = Field(min_length=1, max_length=256, pattern=r"^[A-Za-z0-9_-]+$")


class ScanSignal(BaseModel):
    code: str
    message: str
    severity: Literal["low", "medium", "high"]


class EmailScanResponse(BaseModel):
    message_id: str
    risk_level: Literal["low", "medium", "high"]
    risk_score: int = Field(ge=0, le=100)
    signals: list[ScanSignal]
    summary: str
