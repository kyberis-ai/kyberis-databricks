"""Opt-in enrichments, read from ``GET /v2/capabilities``.

An enrichment is a request option that asks Kyberis to add a live lookup from
a feed the account has connected -- today, DNS and ASN infrastructure
observations on an IoC assessment. Accounts differ: one has the feed
connected, another does not, and a newer API may list options this package
has never heard of. So the app asks the API what this account can use, and:

* offers an enrichment only when the API says it is available *and* this
  package knows how to send it (``SUPPORTED``). A discovered endpoint is never
  called just because the API listed it.
* treats every discovery failure -- no network, a rejected credential, an API
  older than enrichments, a 5xx, a malformed body -- as "no enrichments".
  Lookups then run exactly as they did before.

Discovery is a snapshot. The assessment call rechecks everything and reports
the outcome in the result's own ``status``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from kyberis_core import KyberisClientError

from .auth import KyberisAuthError

CAPABILITIES_ENDPOINT = "/v2/capabilities"

# (operation, request option, value) triples this package knows how to send.
SUPPORTED = frozenset({("ioc_assessment", "include", "infrastructure")})

# The API's unavailable_reason codes, worded for an analyst.
REASON_TEXT = {
    "scope_missing": "the app's API credential lacks the scope it needs",
    "plan_not_allowed": "the account's plan doesn't include it",
    "not_subscribed": "the account hasn't connected the feed behind it",
    "subscription_inactive": "the account's feed subscription is paused or has lapsed",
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
    """One ``enrichments`` entry: what it adds, whether this account can use it, and how it is requested."""

    name: str
    available: bool
    unavailable_reason: str | None
    description: str
    operation: str
    request_options: dict[str, tuple[str, ...]]
    entity_types: tuple[str, ...]
    batch: bool
    result_field: str
    limitations: tuple[str, ...]

    @property
    def label(self) -> str:
        """``infrastructure_observations`` reads as "Infrastructure observations"."""
        return (self.result_field or self.name).replace("_", " ").capitalize()

    @property
    def supported(self) -> bool:
        pairs = [(option, value) for option, values in self.request_options.items() for value in values]
        return bool(pairs) and all((self.operation, option, value) in SUPPORTED for option, value in pairs)

    @property
    def offered(self) -> bool:
        return self.available and self.supported

    def why_not(self) -> str:
        if not self.supported:
            return "this version of the app can't request it"
        return REASON_TEXT.get(self.unavailable_reason or "", self.unavailable_reason or "Kyberis didn't say why")

    def applies_to(self, operation: str, entity_type: str) -> bool:
        return self.offered and operation == self.operation and entity_type in self.entity_types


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
        options = entry.get("request_options") if isinstance(entry.get("request_options"), dict) else {}
        enrichments.append(
            Enrichment(
                name=str(name),
                available=entry.get("available") is True,
                unavailable_reason=_text(entry.get("unavailable_reason")) or None,
                description=_text(entry.get("description")),
                operation=_text(entry.get("operation")),
                request_options={str(option): _texts(values) for option, values in options.items()},
                entity_types=_texts(entry.get("entity_types")),
                batch=entry.get("batch") is True,
                result_field=_text(entry.get("result_field")),
                limitations=_texts(entry.get("limitations")),
            )
        )
    return enrichments


def fetch_enrichments(client, auth_header: Callable[[], str]) -> list[Enrichment] | None:
    """This account's enrichments, or None when discovery failed. Never raises for a failed call.

    A 404 is an API older than capability discovery, which has no enrichments to offer.
    """
    try:
        response = client.request_json(
            endpoint=CAPABILITIES_ENDPOINT, method="GET", payload=None, auth_header=auth_header()
        )
    except (KyberisAuthError, KyberisClientError, OSError):
        return None
    if response.status_code == 404:
        return []
    if response.status_code != 200:
        return None
    return read_enrichments(response.body)


def merged_options(enrichments: list[Enrichment]) -> dict[str, list[str]]:
    """One request ``options`` object carrying every given enrichment's options."""
    merged: dict[str, list[str]] = {}
    for enrichment in enrichments:
        for option, values in enrichment.request_options.items():
            chosen = merged.setdefault(option, [])
            chosen += [value for value in values if value not in chosen]
    return merged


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
