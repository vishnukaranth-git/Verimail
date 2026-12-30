import asyncio
import base64
from typing import Protocol

import httpx
import structlog

from app.core.config import settings
from app.schemas.urls import ReputationResult

logger = structlog.get_logger(__name__)


class UrlReputationAdapter(Protocol):
    name: str

    async def check(self, url: str) -> ReputationResult:
        ...


class VirusTotalAdapter:
    name = "virustotal"

    def __init__(self, api_key: str, *, timeout: float = 4.0) -> None:
        self._api_key = api_key
        self._timeout = timeout

    async def check(self, url: str) -> ReputationResult:
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.get(endpoint, headers={"x-apikey": self._api_key})
        except httpx.TimeoutException:
            return ReputationResult(
                provider=self.name,
                status="timeout",
                summary=f"VirusTotal lookup timed out after {self._timeout:.1f}s.",
            )
        except httpx.HTTPError:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary="VirusTotal lookup failed due to a network error.",
            )

        if resp.status_code == 404:
            return ReputationResult(
                provider=self.name,
                status="clean",
                score=0,
                summary="URL has no existing VirusTotal analysis record.",
            )
        if resp.status_code >= 400:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary=f"VirusTotal returned HTTP {resp.status_code}.",
            )

        try:
            stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        except Exception:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary="VirusTotal returned an unreadable response.",
            )

        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        total = max(1, sum(int(v or 0) for v in stats.values()))
        score = min(100, int(((malicious * 1.0 + suspicious * 0.5) / total) * 100))

        if malicious > 0:
            status = "malicious"
        elif suspicious > 0:
            status = "suspicious"
        else:
            status = "clean"

        return ReputationResult(
            provider=self.name,
            status=status,
            score=score,
            summary=f"VirusTotal reported {malicious} malicious and {suspicious} suspicious verdict(s).",
            details={"malicious": malicious, "suspicious": suspicious, "total_engines": total},
        )


class SafeBrowsingAdapter:
    name = "google_safe_browsing"

    def __init__(self, api_key: str, *, timeout: float = 4.0) -> None:
        self._api_key = api_key
        self._timeout = timeout

    async def check(self, url: str) -> ReputationResult:
        endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        payload = {
            "client": {"clientId": "verimail", "clientVersion": "0.1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                # Pass key via query param only on outbound request; never include endpoint/key in errors or logs
                resp = await client.post(endpoint, params={"key": self._api_key}, json=payload)
        except httpx.TimeoutException:
            return ReputationResult(
                provider=self.name,
                status="timeout",
                summary=f"Google Safe Browsing lookup timed out after {self._timeout:.1f}s.",
            )
        except httpx.HTTPError:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary="Google Safe Browsing lookup failed due to a network error.",
            )

        if resp.status_code >= 400:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary=f"Google Safe Browsing returned HTTP {resp.status_code}.",
            )

        try:
            matches = resp.json().get("matches") or []
        except Exception:
            return ReputationResult(
                provider=self.name,
                status="error",
                summary="Google Safe Browsing returned an unreadable response.",
            )

        if matches:
            threat_types = sorted({str(m.get("threatType", "UNKNOWN")) for m in matches})
            return ReputationResult(
                provider=self.name,
                status="malicious",
                score=95,
                summary=f"Safe Browsing flagged threat type(s): {', '.join(threat_types)}.",
                details={"threat_types": threat_types},
            )
        return ReputationResult(
            provider=self.name,
            status="clean",
            score=0,
            summary="No Safe Browsing threats matched this URL.",
        )


def get_configured_adapters() -> list[UrlReputationAdapter]:
    if not settings.url_reputation_enabled:
        return []
    adapters: list[UrlReputationAdapter] = []
    if settings.virustotal_api_key and settings.virustotal_api_key.get_secret_value().strip():
        adapters.append(
            VirusTotalAdapter(
                settings.virustotal_api_key.get_secret_value().strip(),
                timeout=settings.url_reputation_timeout,
            )
        )
    if settings.google_safe_browsing_api_key and settings.google_safe_browsing_api_key.get_secret_value().strip():
        adapters.append(
            SafeBrowsingAdapter(
                settings.google_safe_browsing_api_key.get_secret_value().strip(),
                timeout=settings.url_reputation_timeout,
            )
        )
    return adapters


async def run_reputation_checks(
    url: str,
    *,
    adapters: list[UrlReputationAdapter] | None = None,
) -> list[ReputationResult]:
    active = adapters if adapters is not None else get_configured_adapters()
    if not active:
        return [
            ReputationResult(
                provider="reputation_adapters",
                status="disabled",
                summary="No external reputation provider is enabled or configured.",
            )
        ]

    outcomes = await asyncio.gather(*(a.check(url) for a in active), return_exceptions=True)
    results: list[ReputationResult] = []
    for adapter, outcome in zip(active, outcomes):
        if isinstance(outcome, Exception):
            logger.warning("url_reputation_adapter_error", provider=adapter.name)
            results.append(
                ReputationResult(
                    provider=adapter.name,
                    status="error",
                    summary=f"Reputation lookup failed for provider '{adapter.name}'.",
                )
            )
        else:
            results.append(outcome)
    return results
