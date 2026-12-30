import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
from typing import Literal

from fastapi import Depends, Header, HTTPException
import structlog

from app.core.config import settings

logger = structlog.get_logger("verimail.security")

Role = Literal["user", "admin"]
TokenType = Literal["access", "refresh"]


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    user_id: str
    role: Role


def log_security_event(event: str, *, severity: str = "info", **fields: object) -> None:
    """Emit structured security event log without ever logging secrets or email contents."""
    forbidden = {"password", "secret", "token", "access_token", "refresh_token", "api_key", "body", "email_body"}
    safe_fields = {k: v for k, v in fields.items() if k.lower() not in forbidden}
    logger.info("security_event", security_event=event, severity=severity, **safe_fields)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(value: str) -> bytes:
    padding = "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(value + padding)


def _sign(segment: str) -> str:
    key = settings.secret_key.get_secret_value().encode("utf-8")
    digest = hmac.new(key, segment.encode("ascii"), hashlib.sha256).digest()
    return _b64url_encode(digest)


def create_signed_token(
    *,
    user_id: str,
    role: Role = "user",
    token_type: TokenType = "access",
    expires_in_seconds: int | None = None,
) -> str:
    ttl = expires_in_seconds
    if ttl is None:
        ttl = 3600 if token_type == "access" else 7 * 24 * 3600
    now = int(datetime.now(timezone.utc).timestamp())
    payload = {
        "sub": user_id,
        "role": role,
        "typ": token_type,
        "iat": now,
        "exp": now + ttl,
    }
    header_b64 = _b64url_encode(json.dumps({"alg": "HS256", "typ": "VMT"}, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}"
    signature = _sign(signing_input)
    return f"{signing_input}.{signature}"


def verify_signed_token(token: str, *, expected_type: TokenType = "access") -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        log_security_event("token_invalid_format", severity="warning")
        raise HTTPException(status_code=401, detail="Invalid authentication token format.")
    header_b64, payload_b64, sig_b64 = parts
    expected_sig = _sign(f"{header_b64}.{payload_b64}")
    if not hmac.compare_digest(sig_b64, expected_sig):
        log_security_event("token_invalid_signature", severity="warning")
        raise HTTPException(status_code=401, detail="Invalid authentication token signature.")
    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise HTTPException(status_code=401, detail="Malformed authentication token payload.") from exc

    if payload.get("typ") != expected_type:
        log_security_event("token_wrong_type", severity="warning", expected=expected_type, actual=payload.get("typ"))
        raise HTTPException(status_code=401, detail=f"Expected '{expected_type}' token.")

    now = int(datetime.now(timezone.utc).timestamp())
    exp = payload.get("exp")
    if not isinstance(exp, int) or exp <= now:
        log_security_event("token_expired", severity="info", user_id=payload.get("sub"))
        raise HTTPException(status_code=401, detail="Authentication token has expired.")

    sub = payload.get("sub")
    role = payload.get("role")
    if not isinstance(sub, str) or not sub.strip() or role not in {"user", "admin"}:
        raise HTTPException(status_code=401, detail="Authentication token missing required claims.")
    return payload


def _extract_bearer(authorization: str | None) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer authentication token.")
    token = authorization[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Empty Bearer authentication token.")
    return token


def require_authenticated_user(
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> AuthenticatedPrincipal:
    token = _extract_bearer(authorization)
    payload = verify_signed_token(token, expected_type="access")
    return AuthenticatedPrincipal(user_id=payload["sub"], role=payload["role"])


def require_admin(
    principal: AuthenticatedPrincipal = Depends(require_authenticated_user),
) -> AuthenticatedPrincipal:
    if principal.role != "admin":
        log_security_event("rbac_access_denied", severity="warning", user_id=principal.user_id, required_role="admin")
        raise HTTPException(status_code=403, detail="Administrator role is required.")
    return principal
