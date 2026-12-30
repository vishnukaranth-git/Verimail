import base64
import binascii
import re
from datetime import datetime, timedelta, timezone
from email.header import decode_header
from email.utils import parseaddr, parsedate_to_datetime
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urlparse

import httpx
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.gmail_connection import GmailConnection
from app.repositories.gmail_connections import GmailConnectionRepository
from app.schemas.gmail import AttachmentInfo, AuthenticationInfo, EmailPreview
from app.security.gmail_tokens import decrypt_token, encrypt_token
from app.services.gmail_oauth import GMAIL_READONLY_SCOPE, TOKEN_URL

GMAIL_API = "https://gmail.googleapis.com/gmail/v1/users/me/messages"
URL_PATTERN = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)
AUTH_PATTERN = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-zA-Z0-9_-]+)", re.IGNORECASE)


class _HrefParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.urls.append(value)


class _HTMLTextParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._hidden_depth = 0
        self.parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "head"}:
            self._hidden_depth += 1
        elif tag.lower() in {"p", "div", "br", "li", "tr", "h1", "h2", "h3"} and not self._hidden_depth:
            self.parts.append(" ")

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "head"} and self._hidden_depth:
            self._hidden_depth -= 1
        elif tag.lower() in {"p", "div", "br", "li", "tr", "h1", "h2", "h3"} and not self._hidden_depth:
            self.parts.append(" ")

    def handle_data(self, data: str) -> None:
        if not self._hidden_depth:
            self.parts.append(data)


def _decode_data(value: str | None, charset: str = "utf-8") -> str:
    if not value:
        return ""
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
        try:
            return raw.decode(charset, errors="replace")
        except LookupError:
            return raw.decode("utf-8", errors="replace")
    except (ValueError, TypeError, binascii.Error):
        return ""


def _collect_parts(payload: dict[str, Any]) -> tuple[list[str], list[str], list[AttachmentInfo]]:
    plain: list[str] = []
    html: list[str] = []
    attachments: list[AttachmentInfo] = []

    def walk(part: dict[str, Any]) -> None:
        mime = str(part.get("mimeType") or "application/octet-stream").lower()
        content_type = " ".join(
            str(header.get("value") or "") for header in part.get("headers") or []
            if isinstance(header, dict) and str(header.get("name") or "").lower() == "content-type"
        )
        charset_match = re.search(r"charset\s*=\s*[\"']?([^;\"'\s]+)", content_type, re.IGNORECASE)
        charset = charset_match.group(1) if charset_match else "utf-8"
        filename = str(part.get("filename") or "")
        body = part.get("body") if isinstance(part.get("body"), dict) else {}
        attachment_id = body.get("attachmentId")
        if filename:
            try:
                size = max(0, int(body.get("size") or 0))
            except (TypeError, ValueError, OverflowError):
                size = 0
            attachments.append(AttachmentInfo(
                attachment_id=str(attachment_id) if attachment_id else None,
                name=filename, mime_type=mime, size=size,
            ))
        elif mime == "text/plain":
            plain.append(_decode_data(body.get("data"), charset))
        elif mime == "text/html":
            html.append(_decode_data(body.get("data"), charset))
        for child in part.get("parts") or []:
            if isinstance(child, dict):
                walk(child)

    walk(payload)
    return plain, html, attachments


def _header_map(headers: list[dict[str, Any]]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {}
    for header in headers:
        if not isinstance(header, dict):
            continue
        name = str(header.get("name") or "").lower()
        value = _decode_header(str(header.get("value") or ""))
        if name:
            result.setdefault(name, []).append(value)
    return result


def _html_to_text(raw_html: str) -> str:
    parser = _HTMLTextParser()
    try:
        parser.feed(raw_html)
        parser.close()
        return re.sub(r"\s+", " ", " ".join(parser.parts)).strip()
    except Exception:
        return re.sub(r"<[^>]{0,1000}>", " ", raw_html).strip()


def _decode_header(value: str) -> str:
    decoded: list[str] = []
    try:
        for chunk, charset in decode_header(value):
            if isinstance(chunk, bytes):
                try:
                    decoded.append(chunk.decode(charset or "utf-8", errors="replace"))
                except LookupError:
                    decoded.append(chunk.decode("utf-8", errors="replace"))
            else:
                decoded.append(chunk)
    except (LookupError, ValueError, TypeError):
        return value
    return "".join(decoded)


def _auth_info(value: str | None) -> AuthenticationInfo:
    results: dict[str, str] = {}
    if value:
        for kind, result in AUTH_PATTERN.findall(value):
            results.setdefault(kind.lower(), result.lower())
    return AuthenticationInfo(authentication_results=value, spf=results.get("spf"), dkim=results.get("dkim"), dmarc=results.get("dmarc"))


def _urls(*values: str) -> list[str]:
    found: list[str] = []
    for value in values:
        parser = _HrefParser()
        try:
            parser.feed(value)
            parser.close()
        except Exception:
            pass
        candidates = URL_PATTERN.findall(value) + parser.urls
        for candidate in candidates:
            cleaned = candidate.rstrip(".,;:!?)]}\"'")
            parsed = urlparse(cleaned)
            if parsed.scheme in {"http", "https"} and parsed.netloc and cleaned not in found:
                found.append(cleaned)
    return found


def parse_gmail_message(message: dict[str, Any]) -> EmailPreview:
    payload = message.get("payload") if isinstance(message.get("payload"), dict) else {}
    headers = _header_map(payload.get("headers") if isinstance(payload.get("headers"), list) else [])
    plain, html, attachments = _collect_parts(payload)
    raw_html = "\n".join(html)
    body = "\n".join(plain).strip() or _html_to_text(raw_html)
    body = body[:1_000_000]
    sender = parseaddr(headers.get("from", [""])[0])[1] or None
    reply_to = parseaddr(headers.get("reply-to", [""])[0])[1] or None
    recipient = headers.get("to", [None])[0]
    domain = sender.rsplit("@", 1)[1].lower() if sender and "@" in sender else None
    date: datetime | None = None
    try:
        date = parsedate_to_datetime(headers.get("date", [""])[0])
        if date.tzinfo is None:
            date = date.replace(tzinfo=timezone.utc)
    except (TypeError, ValueError, OverflowError):
        try:
            date = datetime.fromtimestamp(int(message["internalDate"]) / 1000, tz=timezone.utc)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            pass
    auth_values = headers.get("authentication-results", [])
    return EmailPreview(
        message_id=str(message.get("id") or ""), sender=sender, reply_to=reply_to, recipient=recipient,
        subject=headers.get("subject", [None])[0], date=date, body=body,
        authentication=_auth_info("; ".join(auth_values) if auth_values else None),
        sender_domain=domain, urls=_urls(raw_html, body), attachments=attachments,
    )


async def _refresh_access_token(connection: GmailConnection, session: AsyncSession) -> str:
    refresh_token = decrypt_token(connection.refresh_token_encrypted) if connection.refresh_token_encrypted else None
    if not refresh_token or not settings.google_client_id or not settings.google_client_secret:
        raise HTTPException(status_code=401, detail="Gmail authorization expired; reconnect Gmail")
    try:
        async with httpx.AsyncClient(timeout=10) as client:
            response = await client.post(TOKEN_URL, data={
                "client_id": settings.google_client_id,
                "client_secret": settings.google_client_secret.get_secret_value(),
                "refresh_token": refresh_token, "grant_type": "refresh_token",
            })
        tokens = response.json() if response.status_code == 200 else {}
    except (httpx.RequestError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="Google OAuth service is unavailable") from exc
    if not tokens.get("access_token"):
        raise HTTPException(status_code=401, detail="Gmail authorization expired; reconnect Gmail")
    connection.access_token_encrypted = encrypt_token(tokens["access_token"])
    connection.token_expires_at = datetime.now(timezone.utc) + timedelta(seconds=max(1, int(tokens.get("expires_in", 3600))))
    await session.commit()
    return tokens["access_token"]


async def access_token(connection: GmailConnection, session: AsyncSession) -> str:
    expires = connection.token_expires_at
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc) + timedelta(seconds=60):
        return await _refresh_access_token(connection, session)
    return decrypt_token(connection.access_token_encrypted)


async def fetch_message(message_id: str, *, user_id: str, session: AsyncSession) -> EmailPreview:
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,256}", message_id):
        raise HTTPException(status_code=422, detail="Invalid Gmail message ID")
    connection = await GmailConnectionRepository(session).get(user_id)
    if connection is None:
        raise HTTPException(status_code=409, detail="Connect Gmail before requesting messages")
    if GMAIL_READONLY_SCOPE not in connection.granted_scopes.split():
        raise HTTPException(status_code=403, detail="This Gmail connection lacks read-only message access")
    token = await access_token(connection, session)
    url = f"{GMAIL_API}/{message_id}"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(url, params={"format": "full"}, headers={"Authorization": f"Bearer {token}"})
            if response.status_code == 401 and connection.refresh_token_encrypted:
                token = await _refresh_access_token(connection, session)
                response = await client.get(url, params={"format": "full"}, headers={"Authorization": f"Bearer {token}"})
    except httpx.RequestError as exc:
        raise HTTPException(status_code=502, detail="Gmail API is unavailable") from exc
    if response.status_code == 404:
        raise HTTPException(status_code=404, detail="Gmail message not found or not accessible")
    if response.status_code in {401, 403}:
        raise HTTPException(status_code=403, detail="Gmail message is not accessible to this user")
    if response.status_code != 200:
        raise HTTPException(status_code=502, detail="Gmail API request failed")
    try:
        data = response.json()
    except ValueError as exc:
        raise HTTPException(status_code=502, detail="Gmail returned an invalid message") from exc
    if not isinstance(data, dict) or data.get("id") != message_id:
        raise HTTPException(status_code=502, detail="Gmail returned an invalid message")
    return parse_gmail_message(data)
