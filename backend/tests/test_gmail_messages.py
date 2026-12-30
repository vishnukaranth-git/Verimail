import asyncio
import base64
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.services import gmail_messages
from app.services.gmail_messages import access_token, fetch_message, parse_gmail_message


def encoded(value: str) -> str:
    return base64.urlsafe_b64encode(value.encode()).decode().rstrip("=")


def test_normal_email_and_mocked_gmail_api(monkeypatch: pytest.MonkeyPatch) -> None:
    message = {
        "id": "message_123",
        "internalDate": "1735689600000",
        "payload": {"mimeType": "text/plain", "headers": [
            {"name": "From", "value": "Recruiter <jobs@example.com>"},
            {"name": "To", "value": "person@example.net"},
            {"name": "Subject", "value": "Role details"},
            {"name": "Date", "value": "Wed, 01 Jan 2025 00:00:00 +0000"},
            {"name": "Authentication-Results", "value": "mx.example; spf=pass; dkim=pass; dmarc=pass"},
        ], "body": {"data": encoded("Hello https://example.com/job")}},
    }

    class FakeResponse:
        status_code = 200

        @staticmethod
        def json() -> dict:
            return message

    class FakeClient:
        def __init__(self, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        async def get(self, url, **kwargs):
            assert url.endswith("/message_123")
            assert kwargs["params"] == {"format": "full"}
            assert kwargs["headers"]["Authorization"].startswith("Bearer ")
            return FakeResponse()

    connection = SimpleNamespace(
        access_token_encrypted="ciphertext", refresh_token_encrypted=None,
        granted_scopes="https://www.googleapis.com/auth/gmail.readonly",
        token_expires_at=datetime.now(timezone.utc) + timedelta(hours=1),
    )

    async def fake_get(self, user_id):
        assert user_id == "user-123"
        return connection

    monkeypatch.setattr(gmail_messages.GmailConnectionRepository, "get", fake_get)
    monkeypatch.setattr(gmail_messages, "decrypt_token", lambda _: "private-access-token")
    monkeypatch.setattr(gmail_messages.httpx, "AsyncClient", FakeClient)
    preview = asyncio.run(fetch_message("message_123", user_id="user-123", session=object()))
    assert preview.sender == "jobs@example.com"
    assert preview.recipient == "person@example.net"
    assert preview.authentication.spf == "pass"
    assert preview.urls == ["https://example.com/job"]


def test_multipart_email_with_attachment() -> None:
    message = {"id": "m_2", "payload": {"mimeType": "multipart/mixed", "headers": [
        {"name": "From", "value": "sender@example.org"}, {"name": "Reply-To", "value": "elsewhere@example.org"},
    ], "parts": [
        {"mimeType": "multipart/alternative", "parts": [
            {"mimeType": "text/plain", "body": {"data": encoded("Plain body")}},
            {"mimeType": "text/html", "body": {"data": encoded('<p>HTML <a href="https://jobs.example.org">link</a></p>')}},
        ]},
        {"mimeType": "application/pdf", "filename": "offer.pdf", "body": {"attachmentId": "att_9", "size": 321}},
    ]}}
    preview = parse_gmail_message(message)
    assert preview.body == "Plain body"
    assert preview.reply_to == "elsewhere@example.org"
    assert preview.urls == ["https://jobs.example.org"]
    assert preview.attachments[0].model_dump() == {
        "attachment_id": "att_9", "name": "offer.pdf", "mime_type": "application/pdf", "size": 321,
    }


def test_missing_headers_and_incomplete_payload_are_safe() -> None:
    preview = parse_gmail_message({"id": "m_3", "payload": {"headers": [], "body": {"data": "!invalid!"}}})
    assert preview.sender is None
    assert preview.subject is None
    assert preview.authentication.authentication_results is None
    assert preview.body == ""


def test_expired_access_token_uses_refresh(monkeypatch: pytest.MonkeyPatch) -> None:
    called = False

    async def fake_refresh(connection, session):
        nonlocal called
        called = True
        return "refreshed-token"

    monkeypatch.setattr(gmail_messages, "_refresh_access_token", fake_refresh)
    connection = SimpleNamespace(token_expires_at=datetime.now(timezone.utc) - timedelta(seconds=1))
    token = asyncio.run(access_token(connection, object()))
    assert called
    assert token == "refreshed-token"


def test_invalid_message_id_is_rejected_before_gmail_api() -> None:
    with pytest.raises(HTTPException) as error:
        asyncio.run(fetch_message("../other-user", user_id="user-123", session=object()))
    assert error.value.status_code == 422
