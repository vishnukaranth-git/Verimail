import ipaddress
import re
from urllib.parse import unquote

_DANGEROUS_SCHEMES = {"javascript", "data", "vbscript", "file", "blob", "about"}

# Cloud metadata hostnames commonly targeted in SSRF attacks
_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
}

_DECIMAL_IP_RE = re.compile(r"^\d{8,10}$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-f]{1,8}$", flags=re.IGNORECASE)
_OCTAL_IP_RE = re.compile(r"^0[0-7]+(?:\.0[0-7]+){3}$")


def is_dangerous_scheme(scheme: str | None) -> bool:
    return bool(scheme and scheme.lower() in _DANGEROUS_SCHEMES)


def parse_ip_literal(hostname: str | None) -> tuple[bool, str | None, bool]:
    """Return (is_ip, normalized_ip_or_kind, is_private_or_reserved)."""
    if not hostname:
        return False, None, False
    cleaned = hostname.strip().strip("[]").lower()
    if not cleaned:
        return False, None, False

    try:
        ip = ipaddress.ip_address(cleaned)
        is_unsafe = (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
        return True, str(ip), is_unsafe
    except ValueError:
        pass

    # Obfuscated IPv4 notations (decimal, hex, octal)
    if _DECIMAL_IP_RE.match(cleaned):
        try:
            val = int(cleaned)
            if 0 <= val <= 0xFFFFFFFF:
                ip = ipaddress.IPv4Address(val)
                is_unsafe = (
                    ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
                )
                return True, f"{ip} (decimal:{cleaned})", is_unsafe
        except ValueError:
            pass

    if _HEX_IP_RE.match(cleaned):
        try:
            val = int(cleaned, 16)
            if 0 <= val <= 0xFFFFFFFF:
                ip = ipaddress.IPv4Address(val)
                is_unsafe = (
                    ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
                )
                return True, f"{ip} (hex:{cleaned})", is_unsafe
        except ValueError:
            pass

    if _OCTAL_IP_RE.match(cleaned):
        try:
            octets = [int(part, 8) for part in cleaned.split(".")]
            if all(0 <= o <= 255 for o in octets):
                ip = ipaddress.IPv4Address(".".join(str(o) for o in octets))
                is_unsafe = (
                    ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified
                )
                return True, f"{ip} (octal:{cleaned})", is_unsafe
        except ValueError:
            pass

    return False, None, False


def is_ssrf_sensitive_host(hostname: str | None) -> tuple[bool, str | None]:
    """Check whether a hostname resolves structurally to a loopback, private, or metadata target."""
    if not hostname:
        return False, None
    cleaned = hostname.strip().strip(".").strip("[]").lower()
    if cleaned in _BLOCKED_HOSTNAMES or cleaned.endswith(".localhost") or cleaned.endswith(".local"):
        return True, f"blocked_hostname:{cleaned}"
    is_ip, label, is_unsafe = parse_ip_literal(cleaned)
    if is_ip and is_unsafe:
        return True, f"non_public_ip:{label}"
    return False, None


def has_authority_spoofing(netloc: str) -> tuple[bool, str | None]:
    """Detect userinfo '@' tricks such as https://google.com@evil.example/login."""
    decoded = unquote(netloc or "")
    if "@" in decoded:
        prefix = decoded.split("@", 1)[0]
        return True, prefix
    return False, None
