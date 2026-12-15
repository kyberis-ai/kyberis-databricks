from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

CAPABILITIES_ENDPOINT = "/v2/capabilities"
RECHECK_SECONDS = 300
RETRY_SECONDS = 60


@dataclass(frozen=True)
class KnownEnrichment:
    label: str
    operation: str
    method: str
    endpoint: str
    include: str


KNOWN = {
    "infrastructure": KnownEnrichment(
        label="Infrastructure observations",
        operation="ioc_assessment",
        method="POST",
        endpoint="/v2/ioc-assessments",
        include="infrastructure",
    ),
}

REASON_TEXT = {
    "scope_missing": "the app's API credential lacks the scope it needs",
    "plan_not_allowed": "the account's plan doesn't include it",
    "not_subscribed": "the account hasn't connected the feed behind it",
    "subscription_inactive": "the account's feed subscription isn't active",
    "credential_missing": "no credential is saved for the feed behind it",
    "unavailable": "Kyberis can't offer it right now",
}

OBSERVATION_STATUS_TEXT = {
    "ok": "No observations came back.",
    "no_match": "No DNS observations matched. They are only taken when a domain appears in a "
                "certificate-transparency log, so no match doesn't mean the indicator is safe.",
    "not_connected": "The account's infrastructure feed is no longer connected, so no lookup ran.",
    "not_applicable": "This indicator has no domain or address to look up.",
    "timeout": "The provider didn't answer in time. Try again later.",
    "unavailable": "Kyberis couldn't run the lookup right now. Try again later.",
    "credential_rejected": "The provider rejected the account's saved credential. An account admin can "
                           "replace it in Kyberis.",
    "rate_limited": "The provider's rate limit was reached. Try again later.",
}


@dataclass(frozen=True)
class Enrichment:
    name: str
    available: bool
    unavailable_reason: str | None
    description: str
    entity_types: tuple[str, ...]
    batch: bool
    limitations: tuple[str, ...]
    match: KnownEnrichment | None

    @property
    def label(self) -> str:
        return self.match.label if self.match else self.name

    @property
    def offered(self) -> bool:
        return self.available and self.match is not None

    def why_not(self) -> str:
        if self.match is None:
            return "this version of the app can't request it"
        return REASON_TEXT.get(self.unavailable_reason or "", self.unavailable_reason or "Kyberis didn't say why")

    def applies_to(self, operation: str, entity_type: str) -> bool:
        return self.offered and operation == self.match.operation and entity_type in self.entity_types


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _texts(value: Any) -> tuple[str, ...]:
    return tuple(item for item in (_text(entry) for entry in value) if item) if isinstance(value, list) else ()


def read_enrichments(body: Any) -> list[Enrichment]:
    """The ``enrichments`` of a capabilities response; empty for a body without them."""
    entries = body.get("enrichments") if isinstance(body, dict) else None
    if not isinstance(entries, dict):
        return []
    enrichments = []
    for name, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        match = KNOWN.get(str(name))
        described = (entry.get("operation"), entry.get("method"), entry.get("endpoint"), entry.get("request_options"))
        if match and described != (match.operation, match.method, match.endpoint, {"include": [match.include]}):
            match = None
        enrichments.append(
            Enrichment(
                name=str(name),
                available=entry.get("available") is True,
                unavailable_reason=_text(entry.get("unavailable_reason")) or None,
                description=_text(entry.get("description")),
                entity_types=_texts(entry.get("entity_types")),
                batch=entry.get("batch") is True,
                limitations=_texts(entry.get("limitations")),
                match=match,
            )
        )
    return enrichments


def fetch_enrichments(client, auth_header: Callable[[], str]) -> list[Enrichment] | None:
    """This account's enrichments, or None when discovery failed. Never raises."""
    try:
        response = client.request_json(
            endpoint=CAPABILITIES_ENDPOINT, method="GET", payload=None, auth_header=auth_header()
        )
    except Exception:
        return None
    if response.status_code != 200:
        return None
    return read_enrichments(response.body)


@dataclass(frozen=True)
class EnrichmentCheck:
    checked_at: float
    enrichments: list[Enrichment] | None
    failed: bool


def recheck_enrichments(
    last: EnrichmentCheck | None, fetch: Callable[[], list[Enrichment] | None], now: float
) -> EnrichmentCheck:
    """Discovery's answer, fetched again when due. A failed fetch keeps the last enrichments and retries sooner."""
    if last is not None:
        soon = last.failed or any(item.unavailable_reason == "unavailable" for item in last.enrichments or [])
        if now - last.checked_at <= (RETRY_SECONDS if soon else RECHECK_SECONDS):
            return last
    fresh = fetch()
    if fresh is None:
        return EnrichmentCheck(now, last.enrichments if last else None, failed=True)
    return EnrichmentCheck(now, fresh, failed=False)


def infrastructure_rows(observations: Any) -> list[dict[str, Any]]:
    """One table row per ``infrastructure_observations`` item: the host, its records and ASNs, and when."""
    items = observations.get("items") if isinstance(observations, dict) else None
    rows = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        asns = [entry for entry in item.get("asn") or [] if isinstance(entry, dict)]
        rows.append(
            {
                "host": item.get("host"),
                **{record.upper(): ", ".join(_texts(item.get(record))) for record in ("a", "aaaa", "cname", "ns", "mx")},
                "ASN": ", ".join(
                    " ".join(part for part in (_text(entry.get("asn")), _text(entry.get("owner"))) if part)
                    for entry in asns
                ),
                "observed_at": item.get("observed_at"),
            }
        )
    return rows
