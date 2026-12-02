"""Opt-in enrichments, read from ``GET /v2/capabilities``.

An enrichment is a request option that asks Kyberis to add a live lookup from
a feed the account has connected -- today, DNS and ASN infrastructure
observations on an IoC assessment. Accounts differ: one has the feed
connected, another does not, and a newer API may list options this package
has never heard of. So the app asks the API what this account can use, and:

* offers an enrichment only when the API says it is available *and* it is in
  ``KNOWN`` with exactly the request this package sends. The app sends its own
  ``KNOWN`` option, never one the API described.
* falls back to plain lookups when discovery fails (``None``: no network, a
  rejected credential, a 5xx, a broken response), and offers nothing when the
  API predates enrichments (an empty list).

Discovery is a snapshot. The assessment call rechecks everything and reports
the outcome in the result's own ``status``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

CAPABILITIES_ENDPOINT = "/v2/capabilities"


@dataclass(frozen=True)
class KnownEnrichment:
    """An enrichment this package can request: how it reads, and the ``options.include`` value it sends."""

    label: str
    operation: str
    include: str


# Keyed by the capabilities ``enrichments`` id.
KNOWN = {
    "infrastructure": KnownEnrichment(
        label="Infrastructure observations", operation="ioc_assessment", include="infrastructure"
    ),
}

# The API's unavailable_reason codes, worded for an analyst.
REASON_TEXT = {
    "scope_missing": "the app's API credential lacks the scope it needs",
    "plan_not_allowed": "the account's plan doesn't include it",
    "not_subscribed": "the account hasn't connected the feed behind it",
    "subscription_inactive": "the account's feed subscription isn't active",
    "credential_missing": "no credential is saved for the feed behind it",
    "unavailable": "Kyberis can't offer it right now",
}

# infrastructure_observations.status, for every outcome that has no table to show.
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
    """One ``enrichments`` entry: what it adds and whether this account can use it."""

    name: str
    available: bool
    unavailable_reason: str | None
    description: str
    entity_types: tuple[str, ...]
    batch: bool
    limitations: tuple[str, ...]
    # Set only when the API describes exactly the request KNOWN holds for this name.
    known: KnownEnrichment | None

    @property
    def label(self) -> str:
        return self.known.label if self.known else self.name

    @property
    def offered(self) -> bool:
        return self.available and self.known is not None

    def why_not(self) -> str:
        if self.known is None:
            return "this version of the app can't request it"
        return REASON_TEXT.get(self.unavailable_reason or "", self.unavailable_reason or "Kyberis didn't say why")

    def applies_to(self, operation: str, entity_type: str) -> bool:
        return self.offered and operation == self.known.operation and entity_type in self.entity_types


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
        known = KNOWN.get(str(name))
        if known and (entry.get("operation"), entry.get("request_options")) != (
            known.operation, {"include": [known.include]}
        ):
            known = None
        enrichments.append(
            Enrichment(
                name=str(name),
                available=entry.get("available") is True,
                unavailable_reason=_text(entry.get("unavailable_reason")) or None,
                description=_text(entry.get("description")),
                entity_types=_texts(entry.get("entity_types")),
                batch=entry.get("batch") is True,
                limitations=_texts(entry.get("limitations")),
                known=known,
            )
        )
    return enrichments


def fetch_enrichments(client, auth_header: Callable[[], str]) -> list[Enrichment] | None:
    """This account's enrichments, or None when discovery failed. Never raises.

    A 404 is an API older than capability discovery, which has no enrichments to offer.
    """
    try:
        response = client.request_json(
            endpoint=CAPABILITIES_ENDPOINT, method="GET", payload=None, auth_header=auth_header()
        )
    except Exception:  # optional: a broken response the client doesn't wrap must not take the page down
        return None
    if response.status_code == 404:
        return []
    if response.status_code != 200:
        return None
    return read_enrichments(response.body)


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
