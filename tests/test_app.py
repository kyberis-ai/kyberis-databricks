"""The Streamlit app's Indicator lookup and Intel search tabs, run headless through AppTest."""

from __future__ import annotations

from pathlib import Path

import kyberis_core
import pytest
import streamlit as st
from conftest import (
    capabilities_body,
    intel_search_body,
    not_found_resolution_item,
    ok_assessment_item,
    ok_resolution_item,
    token_body,
)
from kyberis_core.client import RequestResult
from kyberis_databricks.auth import TOKEN_ENDPOINT
from streamlit.testing.v1 import AppTest

APP = str(Path(__file__).resolve().parent.parent / "app" / "app.py")
LOOKUP_FIELD = "Indicator, CVE, actor, malware, or campaign"
INTEL_FIELD = "Topic, campaign, or question"

# Error bodies follow the API's error contract: the handler's "error" becomes "message", and error_code is the
# reason when there is one. A 500 is Starlette's plain-text page, not JSON.
BAD_REQUEST = {
    "message": "Invalid request body",
    "error_code": "invalid_request_body",
    "details": [{"type": "string_too_long", "loc": ["body", "query"], "msg": "String should have at most 1024 characters"}],
    "status_code": 400,
}
RATE_LIMITED = {
    "message": "plan_limit_exceeded",
    "reason": "rate_limit_exceeded",
    "error_code": "rate_limit_exceeded",
    "plan_code": "free",
    "limit": 60,
    "window_seconds": 60,
    "retry_after_seconds": 12,
    "status_code": 429,
}
SERVER_ERROR = "Internal Server Error"
CREDITS_EXHAUSTED = {
    "message": "billing_precondition_failed",
    "reason": "credit_exhausted",
    "error_code": "credit_exhausted",
    "requested_credits": 1,
    "available_credits": 0,
    "status_code": 402,
}
PLAN_DENIED = {
    "message": "plan_limit_exceeded",
    "reason": "plan_capability_denied",
    "error_code": "plan_capability_denied",
    "plan_code": "free",
    "capability": "intel_search",
    "status_code": 403,
}
UNAUTHORIZED = {"message": "Unauthorized", "error_code": "unauthorized", "status_code": 401}
NOT_RESOLVED = {"message": "entity_not_resolved", "error_code": "entity_not_resolved", "status_code": 400}
MISSING_SCOPE = {"message": "Forbidden", "error_code": "insufficient_scope", "required_scopes": ["intel:read"], "status_code": 403}

FAILURES = [(400, BAD_REQUEST), (429, RATE_LIMITED), (500, SERVER_ERROR)]


class FakeApi:
    """Stands in for KyberisClient: mints a token, answers discovery, and replies to each tool from ``replies``."""

    def __init__(self):
        self.replies: dict[str, RequestResult] = {}
        self.tools: list[str] = []

    def reply(self, tool: str, status_code: int, body) -> None:
        self.replies[tool] = RequestResult(status_code=status_code, body=body)

    def request_json(self, *, endpoint, method, payload, auth_header=None, extra_headers=None):
        if endpoint == TOKEN_ENDPOINT:
            return RequestResult(status_code=200, body=token_body())
        return RequestResult(status_code=200, body=capabilities_body())

    def call_tool(self, spec, args, *, auth_header):
        self.tools.append(spec.name)
        return self.replies[spec.name]


@pytest.fixture
def api(monkeypatch):
    fake = FakeApi()
    monkeypatch.setattr(kyberis_core, "KyberisClient", lambda config: fake)
    monkeypatch.setenv("KYBERIS_API_KEY_ID", "key-id")
    monkeypatch.setenv("KYBERIS_API_KEY_SECRET", "key-secret")
    monkeypatch.delenv("KYBERIS_API_BASE_URL", raising=False)
    st.cache_resource.clear()  # get_session would otherwise hand the next test this test's fake
    yield fake
    st.cache_resource.clear()


def submit(field: str, value: str, button: str) -> AppTest:
    app = AppTest.from_file(APP, default_timeout=30).run()
    next(element for element in app.text_input if element.label == field).input(value)
    next(element for element in app.button if element.label == button).click()
    app.run()
    assert not app.exception
    return app


def lookup(query: str = "185.220.101.4") -> AppTest:
    return submit(LOOKUP_FIELD, query, "Investigate")


def intel_search(query: str = "ransomware targeting healthcare") -> AppTest:
    return submit(INTEL_FIELD, query, "Search")


def alerts(app: AppTest) -> list[str]:
    return [element.value for element in (*app.error, *app.warning)]


def expanders(app: AppTest) -> list[str]:
    return [element.label for element in app.expander]


@pytest.mark.parametrize(("status", "body"), FAILURES)
def test_lookup_stops_with_the_status_when_resolution_fails(api, status, body):
    api.reply("entity_resolution", status, body)

    app = lookup()

    assert any(f"entity_resolution returned HTTP {status}" in text for text in alerts(app)), alerts(app)
    assert not app.metric
    assert "Resolution response" not in expanders(app)
    assert api.tools == ["entity_resolution"]  # no fallback assessment after a failed resolution


@pytest.mark.parametrize(("status", "body"), FAILURES)
def test_intel_search_shows_the_status_instead_of_no_results(api, status, body):
    api.reply("intel_search", status, body)

    app = intel_search()

    assert any(f"intel_search returned HTTP {status}" in text for text in alerts(app)), alerts(app)
    assert not [element for element in app.info if "No intel capsules matched" in element.value]
    assert not [element for element in app.caption if "capsule" in element.value]
    assert "intel_search response" not in expanders(app)


def test_failed_assessment_keeps_the_resolution_and_draws_no_assessment(api):
    api.reply("entity_resolution", 200, ok_resolution_item(0, canonical_id="ip--185.220.101.4", entity_type="ip")["result"])
    api.reply("ioc_assessment", 500, SERVER_ERROR)

    app = lookup()

    assert [metric.label for metric in app.metric] == ["Resolution", "Entity type", "Canonical", "Confidence"]
    assert alerts(app) == ["**Kyberis API error.** ioc_assessment returned HTTP 500."]
    assert "ioc_assessment response" not in expanders(app)


@pytest.mark.parametrize(
    ("status", "body", "heading"),
    [
        (401, UNAUTHORIZED, "**Credential problem.** The Kyberis API rejected the app credentials (HTTP 401)."),
        (403, MISSING_SCOPE, "**Credential problem.** The Kyberis API rejected the app credentials (HTTP 403)."),
        (402, CREDITS_EXHAUSTED, "**Kyberis plan limit reached.** entity_resolution returned HTTP 402 (credit_exhausted)."),
        (403, PLAN_DENIED, "**Kyberis plan limit reached.** entity_resolution returned HTTP 403 (plan_capability_denied)."),
        (429, RATE_LIMITED, "**Kyberis rate limit reached.** entity_resolution returned HTTP 429 (rate_limit_exceeded)."),
        (
            400,
            BAD_REQUEST,
            "**Kyberis API error.** entity_resolution returned HTTP 400"
            " (invalid_request_body: String should have at most 1024 characters).",
        ),
        (500, SERVER_ERROR, "**Kyberis API error.** entity_resolution returned HTTP 500."),
    ],
)
def test_each_failure_gets_its_own_message(api, status, body, heading):
    api.reply("entity_resolution", status, body)

    [message] = alerts(lookup())

    assert message.startswith(heading), message
    assert "Partial results" not in message  # the batch tab's copy; nothing partial is shown here


@pytest.mark.parametrize("resolution_status", ["not_found", "ambiguous"])
def test_unresolved_query_reads_as_nothing_to_assess(api, resolution_status):
    # The lookup still tries a query-mode assessment, which the API refuses with entity_not_resolved.
    resolved = not_found_resolution_item(0, query="Cozy Bear")["result"]
    resolved["resolution"]["status"] = resolution_status
    api.reply("entity_resolution", 200, resolved)
    api.reply("threat_assessment", 400, NOT_RESOLVED)

    app = lookup("Cozy Bear")

    assert not alerts(app)
    assert any(
        element.value.startswith("**Nothing to assess.** threat_assessment returned HTTP 400 (entity_not_resolved).")
        for element in app.info
    ), [element.value for element in app.info]
    assert [metric.label for metric in app.metric] == ["Resolution", "Entity type", "Canonical", "Confidence"]


def test_successful_lookup_draws_resolution_and_assessment(api):
    api.reply("entity_resolution", 200, ok_resolution_item(0, canonical_id="ip--185.220.101.4", entity_type="ip")["result"])
    api.reply("ioc_assessment", 200, ok_assessment_item(0, ioc="185.220.101.4")["result"])

    app = lookup()

    assert not alerts(app)
    assert {metric.label: metric.value for metric in app.metric} == {
        "Resolution": "resolved",
        "Entity type": "ip",
        "Canonical": "ip--185.220.101.4",
        "Confidence": "1.00",
        "Urgency": "this_week",
        "Score": "0.8",
        "Environment threat": "medium",
        "Action confidence": "medium",
    }
    assert api.tools == ["entity_resolution", "ioc_assessment"]


def test_successful_intel_search_draws_capsules(api):
    api.reply("intel_search", 200, intel_search_body())

    app = intel_search()

    assert not alerts(app)
    assert "2 capsules." in [element.value for element in app.caption]
    assert "intel_search response" in expanders(app)


def test_empty_intel_search_still_says_nothing_matched(api):
    api.reply("intel_search", 200, intel_search_body(items=[]))

    app = intel_search()

    assert not alerts(app)
    assert [element.value for element in app.info] == ["No intel capsules matched. Try a broader topic or a longer window."]
