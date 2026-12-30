from collections import OrderedDict
from datetime import datetime, timezone
from uuid import uuid4

from fastapi import HTTPException

from app.scanners.url_analyzer import analyze_single_url, extract_urls_from_sources
from app.scanners.url_reputation import UrlReputationAdapter
from app.schemas.urls import RiskLevel, UrlAnalyzeRequest, UrlScanResponse
from app.security.company_registry import CompanyRegistry

_MAX_STORED_RESULTS = 200
_RISK_ORDER: dict[RiskLevel, int] = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class UrlScanStore:
    """Bounded in-memory store for URL scan results."""

    def __init__(self, max_items: int = _MAX_STORED_RESULTS) -> None:
        self._max_items = max_items
        self._results: OrderedDict[str, UrlScanResponse] = OrderedDict()

    def save(self, result: UrlScanResponse) -> None:
        if result.scan_id in self._results:
            self._results.move_to_end(result.scan_id)
        self._results[result.scan_id] = result
        while len(self._results) > self._max_items:
            self._results.popitem(last=False)

    def get(self, scan_id: str) -> UrlScanResponse | None:
        return self._results.get(scan_id)

    def clear(self) -> None:
        self._results.clear()


url_scan_store = UrlScanStore()


async def analyze_urls(
    request: UrlAnalyzeRequest,
    *,
    store: UrlScanStore | None = None,
    reputation_adapters: list[UrlReputationAdapter] | None = None,
    registry: CompanyRegistry | None = None,
) -> UrlScanResponse:
    extracted, anchor_mismatches = extract_urls_from_sources(
        explicit_urls=request.urls,
        html_content=request.html_content,
        text_content=request.text_content,
    )

    results = []
    for url in extracted:
        item = await analyze_single_url(
            url,
            claimed_company=request.claimed_company,
            sender_domain=request.sender_domain,
            anchor_mismatches=anchor_mismatches.get(url),
            check_reputation=request.check_reputation,
            reputation_adapters=reputation_adapters,
            registry=registry,
        )
        results.append(item)

    highest_score = max((r.risk_score for r in results), default=0)
    highest_level: RiskLevel = "low"
    for r in results:
        if _RISK_ORDER[r.risk_level] > _RISK_ORDER[highest_level]:
            highest_level = r.risk_level

    if not results:
        summary = "No URLs were found in the supplied input."
    elif highest_level in {"high", "critical"}:
        summary = f"Inspected {len(results)} URL(s); detected {highest_level} risk phishing/safety indicators."
    elif highest_level == "medium":
        summary = f"Inspected {len(results)} URL(s); found suspicious indicators requiring verification."
    else:
        summary = f"Inspected {len(results)} URL(s); no high-risk phishing indicators were detected."

    response = UrlScanResponse(
        scan_id=uuid4().hex,
        total_urls=len(results),
        highest_risk_level=highest_level,
        highest_risk_score=highest_score,
        summary=summary,
        results=results,
        scanned_at=datetime.now(timezone.utc),
    )
    target_store = store if store is not None else url_scan_store
    target_store.save(response)
    return response


def get_url_scan_result(scan_id: str, *, store: UrlScanStore | None = None) -> UrlScanResponse:
    target_store = store if store is not None else url_scan_store
    result = target_store.get(scan_id)
    if result is None:
        raise HTTPException(status_code=404, detail=f"URL scan '{scan_id}' was not found.")
    return result
