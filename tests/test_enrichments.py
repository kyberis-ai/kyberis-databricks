from __future__ import annotations

import http.client

import pytest
from conftest import capabilities_body, infrastructure_enrichment, infrastructure_observations, older_capabilities_body
from kyberis_databricks import (
    OBSERVATION_STATUS_TEXT,
    KyberisAuthError,
    fetch_enrichments,
    infrastructure_rows,
    read_enrichments,
)
from kyberis_databricks.enrichments import (
    REASON_TEXT,
    RECHECK_SECONDS,
    RETRY_SECONDS,
    EnrichmentCheck,
    recheck_enrichments,
)


def _header():
    return "Bearer tok-1"


def test_a_connected_account_is_offered_infrastructure_observations(fake_client):
    fake_client.enqueue(200, capabilities_body())

    [enrichment] = fetch_enrichments(fake_client, _header)

    assert (fake_client.calls[0]["endpoint"], fake_client.calls[0]["method"]) == ("/v2/capabilities", "GET")
    assert fake_client.calls[0]["auth_header"] == "Bearer tok-1"
    assert enrichment.offered
    assert enrichment.label == "Infrastructure observations"
    assert enrichment.applies_to("ioc_assessment", "domain")
    assert enrichment.applies_to("ioc_assessment", "url")
    assert not enrichment.applies_to("ioc_assessment", "hash")
    assert not enrichment.applies_to("cve_assessment", "domain")
    assert enrichment.batch is False
    assert enrichment.match.include == "infrastructure"


@pytest.mark.parametrize(
    "reason", ["not_subscribed", "subscription_inactive", "credential_missing", "scope_missing", "unavailable"]
)
def test_an_unavailable_enrichment_is_explained_and_never_requested(reason):
    body = capabilities_body(infrastructure_enrichment(available=False, unavailable_reason=reason))

    [enrichment] = read_enrichments(body)

    assert not enrichment.offered
    assert enrichment.why_not() == REASON_TEXT[reason]
    assert not enrichment.applies_to("ioc_assessment", "domain")


def test_a_reason_this_app_does_not_know_is_shown_as_sent():
    body = capabilities_body(infrastructure_enrichment(available=False, unavailable_reason="region_blocked"))

    [enrichment] = read_enrichments(body)

    assert enrichment.why_not() == "region_blocked"


@pytest.mark.parametrize(
    "change",
    [
        {"operation": "relationships"},
        {"method": "GET"},
        {"endpoint": "/v2/threat-assessments"},
        {"request_options": {"include": ["passive_dns"]}},
        {"request_options": {"mode": ["infrastructure"]}},
        {"request_options": {}},
    ],
)
def test_an_invocation_pattern_this_app_does_not_know_is_never_offered(change):
    body = capabilities_body(infrastructure_enrichment(**change))

    [enrichment] = read_enrichments(body)

    assert enrichment.available and not enrichment.offered
    assert enrichment.why_not() == "this version of the app can't request it"
    assert not enrichment.applies_to("ioc_assessment", "domain")
    assert not enrichment.applies_to("relationships", "domain")


def test_an_enrichment_this_app_has_never_heard_of_is_listed_but_not_offered():
    body = capabilities_body()
    body["enrichments"]["passive_dns"] = infrastructure_enrichment(request_options={"include": ["passive_dns"]})

    enrichments = {enrichment.name: enrichment for enrichment in read_enrichments(body)}

    assert enrichments["infrastructure"].offered
    assert not enrichments["passive_dns"].offered
    assert enrichments["passive_dns"].label == "passive_dns"


def test_an_api_older_than_enrichments_offers_none(fake_client):
    fake_client.enqueue(200, older_capabilities_body())

    assert fetch_enrichments(fake_client, _header) == []


@pytest.mark.parametrize("status_code", [401, 403, 404, 429, 500, 503])
def test_a_failed_discovery_is_none_so_the_app_asks_again_next_run(fake_client, status_code):
    fake_client.enqueue(status_code, {"detail": {"error": "nope"}})

    assert fetch_enrichments(fake_client, _header) is None


def test_transport_timeout_and_credential_failures_do_not_raise(fake_client):
    fake_client.transport_error()
    assert fetch_enrichments(fake_client, _header) is None

    fake_client.enqueue(TimeoutError("timed out"))
    assert fetch_enrichments(fake_client, _header) is None

    for broken in (http.client.IncompleteRead(b"{"), http.client.BadStatusLine(""),
                   UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte")):
        fake_client.enqueue(broken)
        assert fetch_enrichments(fake_client, _header) is None

    def rejected():
        raise KyberisAuthError("The Kyberis API rejected the app credentials (HTTP 401).")

    assert fetch_enrichments(fake_client, rejected) is None
    assert len(fake_client.calls) == 5


@pytest.mark.parametrize("body", [None, "<html>bad gateway</html>", [], {"enrichments": []}, {"enrichments": {"x": "y"}}])
def test_a_malformed_body_yields_no_enrichments(body):
    assert read_enrichments(body) == []


def test_malformed_fields_never_make_an_enrichment_offered():
    body = {"enrichments": {"infrastructure": {"available": "yes", "operation": 7, "entity_types": "domain"}}}

    [enrichment] = read_enrichments(body)

    assert (enrichment.available, enrichment.entity_types, enrichment.match) == (False, (), None)
    assert not enrichment.offered


def test_every_status_the_api_lists_has_text_for_the_analyst():
    statuses = capabilities_body()["enrichments"]["infrastructure"]["result_statuses"]

    assert statuses and set(statuses) <= set(OBSERVATION_STATUS_TEXT)


def test_observation_rows_carry_the_records_and_asns():
    [row] = infrastructure_rows(infrastructure_observations())

    assert row == {
        "host": "github.com",
        "A": "140.82.114.4",
        "AAAA": "",
        "CNAME": "",
        "NS": "ns-520.awsdns-01.net, dns1.p08.nsone.net, dns2.p08.nsone.net, dns3.p08.nsone.net, "
              "dns4.p08.nsone.net, ns-1283.awsdns-32.org, ns-1707.awsdns-21.co.uk, ns-421.awsdns-52.com",
        "MX": "0 github-com.mail.protection.outlook.com",
        "ASN": "36459 GITHUB - GitHub, Inc.",
        "observed_at": "2026-12-12T05:22:06.766351",
    }


@pytest.mark.parametrize("observations", [None, {}, {"items": "x"}, {"items": [None, "x"]}])
def test_observations_without_items_give_no_rows(observations):
    assert infrastructure_rows(observations) == []


class _Fetch:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return self.answers.pop(0)


def test_a_check_is_reused_until_the_recheck_interval_passes():
    enrichments = read_enrichments(capabilities_body())
    fetch = _Fetch(enrichments)
    first = recheck_enrichments(None, fetch, now=0)

    assert recheck_enrichments(first, fetch, now=RECHECK_SECONDS) is first
    assert fetch.calls == 1


def test_a_failed_recheck_keeps_the_last_enrichments_and_retries_sooner():
    good = read_enrichments(capabilities_body())
    not_subscribed = infrastructure_enrichment(available=False, unavailable_reason="not_subscribed")
    fresh = read_enrichments(capabilities_body(not_subscribed))
    fetch = _Fetch(good, None, fresh)
    first = recheck_enrichments(None, fetch, now=0)

    failed = recheck_enrichments(first, fetch, now=RECHECK_SECONDS + 1)
    assert failed == EnrichmentCheck(RECHECK_SECONDS + 1, good, failed=True)
    assert recheck_enrichments(failed, fetch, now=RECHECK_SECONDS + 1 + RETRY_SECONDS) is failed

    recovered = recheck_enrichments(failed, fetch, now=RECHECK_SECONDS + 2 + RETRY_SECONDS)
    assert recovered.enrichments == fresh and not recovered.failed
    assert fetch.calls == 3


def test_discovery_that_never_succeeded_offers_nothing_and_retries_sooner():
    fetch = _Fetch(None, None)
    failed = recheck_enrichments(None, fetch, now=0)

    assert failed.enrichments is None and failed.failed
    assert recheck_enrichments(failed, fetch, now=RETRY_SECONDS) is failed
    recheck_enrichments(failed, fetch, now=RETRY_SECONDS + 1)
    assert fetch.calls == 2


def test_a_transient_unavailable_reason_is_retried_sooner():
    entry = infrastructure_enrichment(available=False, unavailable_reason="unavailable")
    unavailable = read_enrichments(capabilities_body(entry))
    fetch = _Fetch(unavailable, unavailable)
    first = recheck_enrichments(None, fetch, now=0)

    recheck_enrichments(first, fetch, now=RETRY_SECONDS + 1)
    assert fetch.calls == 2
