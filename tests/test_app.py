from __future__ import annotations

from pathlib import Path

import pytest
from kyberis_core import KyberisClient
from kyberis_core.client import RequestResult
from kyberis_databricks.auth import BearerTokenSession
from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "app" / "app.py"


@pytest.fixture
def app_response(monkeypatch):
    monkeypatch.setenv("KYBERIS_API_KEY_ID", "test-key")
    monkeypatch.setenv("KYBERIS_API_KEY_SECRET", "test-secret")
    monkeypatch.setattr(BearerTokenSession, "auth_header", lambda self: "Bearer test-token")
    responses = []
    calls = []

    def call_tool(self, spec, args, *, auth_header):
        calls.append(spec.name)
        return responses.pop(0) if responses else RequestResult(200, {})

    monkeypatch.setattr(KyberisClient, "call_tool", call_tool)
    return responses, calls


def run_tab(tab):
    app = AppTest.from_file(APP).run()
    assert not app.exception
    if tab == "lookup":
        app.text_input[0].set_value("example.org")
        app.button[0].click().run()
        return app, app.tabs[0]
    app.text_input[1].set_value("ransomware")
    app.button[2].click().run()
    return app, app.tabs[2]


@pytest.mark.parametrize("tab", ["lookup", "intel"])
@pytest.mark.parametrize(
    ("status", "body", "heading", "detail"),
    [
        (400, {"error_code": "invalid_query"}, "Kyberis API error", "invalid_query"),
        (429, {"message": "plan_limit_exceeded"}, "rate limit", "plan_limit_exceeded"),
        (500, "upstream failure", "Kyberis API error", ""),
    ],
)
def test_failed_requests_show_error_not_empty_results(app_response, tab, status, body, heading, detail):
    responses, calls = app_response
    responses.append(RequestResult(status_code=status, body=body))

    app, panel = run_tab(tab)

    assert not app.exception
    alerts = [alert.value for alert in (*panel.error, *panel.warning)]
    assert len(alerts) == 1
    assert heading in alerts[0]
    assert f"HTTP {status}" in alerts[0]
    if detail:
        assert detail in alerts[0]
    assert not panel.metric
    assert not panel.info
    assert len(calls) == 1


@pytest.mark.parametrize("tab", ["lookup", "intel"])
@pytest.mark.parametrize(
    ("status", "body", "heading"),
    [
        (401, {"message": "unauthorized"}, "Credential problem"),
        (403, {"error_code": "forbidden"}, "Credential problem"),
        (402, {"error_code": "credit_limit_exceeded"}, "plan limit reached"),
        (403, {"error_code": "plan_limit_exceeded"}, "plan limit reached"),
    ],
)
def test_credentials_and_plan_limits_have_distinct_alerts(app_response, tab, status, body, heading):
    responses, _ = app_response
    responses.append(RequestResult(status_code=status, body=body))

    app, panel = run_tab(tab)

    assert not app.exception
    alerts = [alert.value for alert in (*panel.error, *panel.warning)]
    assert len(alerts) == 1
    assert heading in alerts[0]
    assert f"HTTP {status}" in alerts[0]
    assert "Partial results" not in alerts[0]
    assert not panel.metric
    assert not panel.info


def test_failed_assessment_keeps_resolution_but_not_assessment_metrics(app_response):
    responses, calls = app_response
    responses.extend(
        [
            RequestResult(
                200,
                {
                    "resolution": {
                        "status": "resolved",
                        "entity_type": "domain",
                        "canonical_id": "domain--example.org",
                    }
                },
            ),
            RequestResult(500, {"message": "assessment unavailable", "error_code": "upstream_error"}),
        ]
    )

    app, panel = run_tab("lookup")

    assert not app.exception
    assert len(panel.metric) == 4
    assert len(panel.error) == 1
    assert "HTTP 500" in panel.error[0].value
    assert "upstream_error" in panel.error[0].value
    assert calls == ["entity_resolution", "ioc_assessment"]


def test_successful_lookup_and_empty_intel_still_render(app_response):
    responses, _ = app_response
    responses.extend(
        [
            RequestResult(
                200,
                {
                    "resolution": {
                        "status": "resolved",
                        "entity_type": "domain",
                        "canonical_id": "domain--example.org",
                    }
                },
            ),
            RequestResult(200, {"priority": {"decision_urgency": "this_week", "ranking_score": 0.8}}),
        ]
    )
    app, lookup = run_tab("lookup")
    assert not app.exception
    assert len(lookup.metric) == 8
    assert not lookup.error

    responses.append(RequestResult(200, {"status": "no_results", "items": []}))
    app, intel = run_tab("intel")
    assert not app.exception
    assert any("No intel capsules matched" in message.value for message in intel.info)
    assert not intel.error
