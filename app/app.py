"""Kyberis Threat Intelligence — Databricks App.

Credentials arrive only as environment variables mapped from the app's
secret resources (see app.yaml); they are never rendered, logged, or written
to workspace files.
"""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
for entry in (REPO_ROOT / "src", REPO_ROOT / "vendor"):
    if str(entry) not in sys.path:
        sys.path.insert(0, str(entry))

import pandas as pd
import streamlit as st
from kyberis_core import KyberisClient, KyberisClientConfig, KyberisClientError, tool_by_name
from kyberis_databricks import (
    OBSERVATION_STATUS_TEXT,
    BearerTokenSession,
    IntelCapsule,
    KyberisAuthError,
    KyberisPlanLimitError,
    assess_iocs,
    build_agent_context,
    display_order,
    entity_type_label,
    fetch_enrichments,
    infrastructure_rows,
    load_credentials_from_env,
    new_run_id,
    read_intel_search,
    recheck_enrichments,
)
from kyberis_databricks.auth import base_url_from_env

STATIC = Path(__file__).resolve().parent / "static"

st.set_page_config(page_title="Kyberis Threat Intelligence", page_icon=str(STATIC / "kyberis-shield.png"), layout="wide")
st.logo(str(STATIC / "kyberis-logo.png"), size="large", icon_image=str(STATIC / "kyberis-shield.png"))
# The theme can't set button text colour: dark text on the Kyberis gradient keeps primary buttons readable.
st.html(
    "<style>[data-testid^='stBaseButton-primary']"
    "{background:linear-gradient(135deg,#34e0d4,#5b8cff);color:#060e1a;border:none}</style>"
)

DEFAULT_OBJECTIVE = "Interactive threat investigation from the Kyberis Databricks app"

ENTITY_TYPES = ["ip", "domain", "url", "hash", "email", "cve", "actor", "malware", "campaign"]


def _full_width() -> dict:
    """Kwargs that make a dataframe fill its container, on any allowed Streamlit.

    Streamlit 1.49 replaced ``use_container_width=True`` with
    ``width="stretch"``, and passing the newer form to an older Streamlit
    fails with ``TypeError: 'str' object cannot be interpreted as an
    integer`` — the width goes straight into an int protobuf field.
    requirements.txt allows ``>=1.38``, and a customer's Databricks Apps
    runtime may resolve either side of that change, so ask the installed
    version rather than assuming the newer API.
    """
    try:
        major, minor = (int(part) for part in st.__version__.split(".")[:2])
    except (AttributeError, TypeError, ValueError):
        return {"use_container_width": True}
    return {"width": "stretch"} if (major, minor) >= (1, 49) else {"use_container_width": True}


FULL_WIDTH = _full_width()

ASSESSMENT_TOOL_BY_TYPE = {
    "ip": "ioc_assessment",
    "domain": "ioc_assessment",
    "url": "ioc_assessment",
    "hash": "ioc_assessment",
    "email": "ioc_assessment",
    "cve": "cve_assessment",
    "actor": "actor_assessment",
}


def _count(number: int, noun: str) -> str:
    """``1 capsule`` / ``2 capsules`` -- "capsule(s)" in a shipped UI reads as unfinished."""
    return f"{number} {noun}" if number == 1 else f"{number} {noun}s"


def _capsule_heading(capsule: IntelCapsule) -> str:
    """Expander label: title, plus the date that tells you if it is stale."""
    if capsule.published_date:
        return f"{capsule.title}  ·  {capsule.published_date}"
    return capsule.title


@st.cache_resource
def get_session() -> tuple[KyberisClient, BearerTokenSession, str]:
    base_url = base_url_from_env()
    client = KyberisClient(KyberisClientConfig(base_url=base_url))
    credentials = load_credentials_from_env()
    return client, BearerTokenSession(client, credentials), base_url


class KyberisAPIError(RuntimeError):
    pass


class KyberisRateLimitError(KyberisAPIError):
    pass


class KyberisNotResolvedError(RuntimeError):
    pass


def call(tool_name: str, args: dict, *, stage: str, step_id: str):
    client, session, _ = get_session()
    args = {
        **args,
        "agent_context": build_agent_context(
            st.session_state.get("objective") or DEFAULT_OBJECTIVE,
            "Decision-ready threat context for an analyst",
            workflow_stage=stage,
            run_id=st.session_state["run_id"],
            step_id=step_id,
        ),
    }
    response = client.call_tool(tool_by_name(tool_name), args, auth_header=session.auth_header())
    status = response.status_code
    if 200 <= status < 300:
        return response
    body = response.body if isinstance(response.body, dict) else {}
    said = str(body.get("message") or "").strip()
    code = str(body.get("error_code") or "").strip()
    # The API's codes are snake_case; a message that isn't one is prose the analyst can read.
    summary = said if said and not re.fullmatch(r"[a-z0-9_]+", said) else code or said
    detail = "; ".join(part for part in (summary, *_problems(body)) if part)
    message = f"{tool_name} returned HTTP {status}" + (f" ({detail})." if detail else ".")
    if body.get("request_id"):
        message += f" Request id: {body['request_id']}."
    markers = " ".join(str(body.get(key) or "") for key in ("error_code", "message", "reason"))
    if status == 429:
        raise KyberisRateLimitError(message)
    if status == 402 or (status == 403 and "plan_limit" in markers):
        raise KyberisPlanLimitError(message, [])
    if status in (401, 403):
        raise KyberisAuthError(f"The Kyberis API rejected the app credentials (HTTP {status}).")
    if code == "entity_not_resolved":
        raise KyberisNotResolvedError(f"The assessment couldn't confirm the resolved entity. {message}")
    raise KyberisAPIError(message)


def _problems(body: dict) -> list[str]:
    """What a rejected request has to fix: each invalid field with the reason, then any unknown fields."""
    details = body.get("details") if isinstance(body.get("details"), list) else []
    problems = []
    for item in details:
        if isinstance(item, dict) and item.get("msg"):
            field = ".".join(str(part) for part in item.get("loc") or [] if part != "body")
            problems.append(f"{field}: {item['msg']}" if field else str(item["msg"]))
    unknown = body.get("unknown_fields")
    if isinstance(unknown, list) and unknown:
        problems.append(", ".join(str(name) for name in unknown))
    return problems


def show_error(error: Exception) -> None:
    if isinstance(error, KyberisAuthError):
        st.error(
            f"**Credential problem.** {error}\n\n"
            "A workspace admin can fix the app's secret resources — see docs/credentials.md."
        )
    elif isinstance(error, KyberisRateLimitError):
        st.warning(f"**Kyberis rate limit reached.** {error} Wait a minute, then try again.")
    elif isinstance(error, KyberisNotResolvedError):
        st.info(f"**Nothing to assess.** {error}")
    elif isinstance(error, KyberisAPIError):
        st.error(f"**Kyberis API error.** {error}")
    elif isinstance(error, KyberisPlanLimitError):
        after = "Partial results are shown below." if error.rows else "The account's plan or credits don't cover this call."
        st.warning(f"**Kyberis plan limit reached.** {error} {after}")
    elif isinstance(error, KyberisClientError):
        st.error(
            f"**Kyberis API unreachable.** {error}\n\n"
            "Check outbound HTTPS access to the Kyberis API from this workspace (docs/network.md)."
        )
    else:
        st.error(f"Unexpected error: {error}")


@st.cache_resource
def get_discovery_session() -> tuple[KyberisClient, BearerTokenSession]:
    # Its own token session too: minting through the lookup client could hold the page for about a minute.
    client = KyberisClient(KyberisClientConfig(base_url=base_url_from_env(), timeout_seconds=5, max_retries=0))
    return client, BearerTokenSession(client, load_credentials_from_env())


def get_enrichments():
    client, session = get_discovery_session()
    check = recheck_enrichments(
        st.session_state.get("enrichments"),
        lambda: fetch_enrichments(client, session.auth_header),
        time.monotonic(),
    )
    st.session_state["enrichments"] = check
    return check.enrichments


if "run_id" not in st.session_state:
    st.session_state["run_id"] = new_run_id("app")

st.title("Kyberis Threat Intelligence")

try:
    _, _, active_base_url = get_session()
except KyberisAuthError as error:
    show_error(error)
    st.stop()

with st.sidebar:
    st.caption(f"API: `{active_base_url}`")
    st.caption(f"Session run id: `{st.session_state['run_id']}`")
    st.text_input(
        "Investigation objective",
        key="objective",
        placeholder=DEFAULT_OBJECTIVE,
        help="Sent as agent_context.objective with every API call (8-280 chars).",
    )
    st.markdown("---")
    st.markdown(
        "Docs: [install](https://github.com/kyberis-ai/kyberis-databricks/blob/main/docs/install.md) · "
        "[privacy](https://github.com/kyberis-ai/kyberis-databricks/blob/main/docs/privacy.md)"
    )

lookup_tab, batch_tab, intel_tab = st.tabs(["Indicator lookup", "Batch enrichment", "Intel search"])

with lookup_tab:
    enrichments = get_enrichments()
    with st.form("lookup"):
        column_query, column_types = st.columns([3, 2])
        query = column_query.text_input("Indicator, CVE, actor, malware, or campaign", placeholder="e.g. 185.220.101.4 or CVE-2024-3400 or APT29")
        expected_types = column_types.multiselect("Expected types (narrows resolution)", ENTITY_TYPES)
        chosen = []
        for enrichment in enrichments or []:
            if not enrichment.offered:
                st.caption(f"{enrichment.label}: not available, because {enrichment.why_not()}.")
            elif st.checkbox(
                f"Include {enrichment.label.lower()} ({', '.join(enrichment.entity_types)} lookups)",
                help=" ".join((enrichment.description, *enrichment.limitations)),
            ):
                chosen.append(enrichment)
        if enrichments is None:
            st.caption("Optional enrichments couldn't be checked, so lookups run without them.")
        submitted = st.form_submit_button("Investigate", type="primary")

    if submitted and query.strip():
        try:
            with st.spinner("Resolving entity…"):
                resolution_args: dict = {"query": query.strip()}
                if expected_types:
                    resolution_args["expected_types"] = expected_types
                response = call("entity_resolution", resolution_args, stage="resolve", step_id="lookup-resolve")

            body = response.body if isinstance(response.body, dict) else {}
            resolution = body.get("resolution") if isinstance(body.get("resolution"), dict) else {}
            resolution_status = str(resolution.get("status") or "unknown")
            entity_type = str(resolution.get("entity_type") or "")

            column_a, column_b, column_c, column_d = st.columns(4)
            column_a.metric("Resolution", resolution_status)
            column_b.metric("Entity type", entity_type or "—")
            column_c.metric("Canonical", str(resolution.get("canonical_name") or resolution.get("canonical_id") or "—"))
            # resolution_confidence is the API's name for this; reading
            # "confidence" rendered an em dash on every lookup.
            confidence = resolution.get("resolution_confidence", resolution.get("confidence"))
            column_d.metric("Confidence", f"{confidence:.2f}" if isinstance(confidence, (int, float)) else "—")

            with st.expander("Resolution response"):
                st.json(body)

            canonical_id = str(resolution.get("canonical_id") or "")
            if not (resolution_status == "resolved" and canonical_id and entity_type):
                # Assessing by query would only re-run this resolution, over types the analyst may have ruled out.
                narrow = " Narrow the expected types and retry." if resolution_status == "ambiguous" else ""
                raise KyberisNotResolvedError(
                    f"The query didn't resolve to a single entity (resolution returned {resolution_status}).{narrow}"
                )
            assessment_tool = ASSESSMENT_TOOL_BY_TYPE.get(entity_type, "threat_assessment")
            with st.spinner(f"Running {assessment_tool}…"):
                assessment_args = {"subject": {"entity_type": entity_type, "canonical_id": canonical_id}}
                applied = [enrichment for enrichment in chosen if enrichment.applies_to(assessment_tool, entity_type)]
                if applied:
                    assessment_args["options"] = {"include": [enrichment.match.include for enrichment in applied]}
                assessment = call(assessment_tool, assessment_args, stage="assessment", step_id="lookup-assess")
            for enrichment in chosen:
                if enrichment not in applied:
                    st.caption(f"{enrichment.label} skipped: available for {', '.join(enrichment.entity_types)} lookups only.")

            assessment_body = assessment.body if isinstance(assessment.body, dict) else {}
            priority = assessment_body.get("priority") if isinstance(assessment_body.get("priority"), dict) else {}
            signals = assessment_body.get("signals") if isinstance(assessment_body.get("signals"), dict) else {}
            column_a, column_b, column_c, column_d = st.columns(4)
            column_a.metric("Urgency", str(priority.get("decision_urgency") or "—"))
            score = priority.get("ranking_score", signals.get("ranking_score"))
            column_b.metric("Score", f"{score:.1f}" if isinstance(score, (int, float)) else "—")
            column_c.metric("Environment threat", str(signals.get("environment_threat") or "—"))
            column_d.metric("Action confidence", str(signals.get("action_confidence") or "—"))

            # Attribution and MITRE context live under metadata, not in the
            # scored fields above — without them the panel reads as generic.
            metadata = assessment_body.get("metadata") if isinstance(assessment_body.get("metadata"), dict) else {}
            for label, key in (
                ("Attribution", "attributions"),
                ("MITRE techniques", "ioc_mitre_techniques"),
                ("Target industries", "target_industries"),
            ):
                values = metadata.get(key)
                if isinstance(values, list) and values:
                    st.markdown(f"**{label}:** {', '.join(str(value) for value in values)}")
            ioc_state = str(metadata.get("ioc_state") or "")
            if ioc_state:
                st.markdown(f"**Indicator state:** {ioc_state}")

            for label, key in (("Recommended actions", "recommended_actions"), ("Caveats", "caveats")):
                values = assessment_body.get(key)
                if isinstance(values, list) and values:
                    st.markdown(f"**{label}:**")
                    for value in values:
                        st.markdown(f"- {value}")

            observations = assessment_body.get("infrastructure_observations")
            if isinstance(observations, dict):
                st.markdown("**Infrastructure observations**")
                rows = infrastructure_rows(observations)
                if observations.get("status") == "ok" and rows:
                    st.dataframe(pd.DataFrame(rows), hide_index=True, **FULL_WIDTH)
                    if observations.get("truncated"):
                        st.caption("More observations matched than the response carries; these are the most recent.")
                else:
                    status = str(observations.get("status") or "unknown")
                    st.info(OBSERVATION_STATUS_TEXT.get(status, f"Lookup status: {status}."))
            with st.expander(f"{assessment_tool} response"):
                st.json(assessment_body)
        except Exception as error:  # surfaced to the analyst, never swallowed
            show_error(error)

with batch_tab:
    st.markdown(
        "Paste indicators (IPs, domains, URLs, hashes, emails) — one per line, "
        "up to a few hundred. They are deduplicated and enriched in batches of 50."
    )
    single_only = [enrichment.label for enrichment in enrichments or [] if enrichment.offered and not enrichment.batch]
    if single_only:
        st.caption(f"Not in batch enrichment (Indicator lookup tab only): {', '.join(single_only)}.")
    with st.form("batch"):
        raw = st.text_area("Indicators", height=180, placeholder="185.220.101.4\nbad-domain.example\n…")
        submitted = st.form_submit_button("Enrich", type="primary")

    if submitted:
        iocs = [line.strip() for line in raw.splitlines() if line.strip()]
        if not iocs:
            st.info("Nothing to enrich.")
        else:
            client, session, _ = get_session()
            rows: list[dict] = []
            try:
                with st.spinner(f"Enriching {len(iocs)} indicators…"):
                    rows = assess_iocs(
                        client,
                        session.auth_header,
                        iocs,
                        objective=st.session_state.get("objective") or DEFAULT_OBJECTIVE,
                        run_id=st.session_state["run_id"],
                    )
            except KyberisPlanLimitError as error:
                show_error(error)
                rows = error.rows
            except Exception as error:
                show_error(error)

            if rows:
                frame = pd.DataFrame(rows).drop(columns=["raw"])
                # Reorder once, so the grid and the CSV keep the same header.
                frame = frame[display_order(frame.columns)]
                ok_count = int((frame["status"] == "ok").sum())
                st.caption(f"{ok_count}/{len(frame)} enriched (status != ok rows explain themselves).")
                st.dataframe(frame, hide_index=True, **FULL_WIDTH)
                st.download_button(
                    "Download CSV",
                    frame.to_csv(index=False).encode("utf-8"),
                    file_name="kyberis_enrichment.csv",
                    mime="text/csv",
                )

with intel_tab:
    with st.form("intel"):
        column_query, column_window = st.columns([4, 1])
        intel_query = column_query.text_input("Topic, campaign, or question", placeholder="e.g. ransomware targeting healthcare")
        window_days = column_window.number_input("Window (days)", min_value=1, max_value=365, value=30)
        submitted = st.form_submit_button("Search", type="primary")

    if submitted and intel_query.strip():
        try:
            with st.spinner("Searching intel…"):
                response = call(
                    "intel_search",
                    {"query": intel_query.strip(), "time_window_days": int(window_days), "max_results": 20},
                    stage="other",
                    step_id="intel-search",
                )
            body = response.body if isinstance(response.body, dict) else {}
            results = read_intel_search(body)

            if not results:
                st.info("No intel capsules matched. Try a broader topic or a longer window.")
            else:
                # Only mention pivots when there are some: a capsule need not
                # carry any, and a standing "0 entity pivots" reads as a fault
                # rather than as absence.
                caption = _count(len(results.capsules), "capsule")
                if results.entity_count:
                    caption += f", {_count(results.entity_count, 'entity pivot')}"
                caption += "."
                if results.truncated:
                    caption += " More matched than the result cap allows — raise it or narrow the query."
                st.caption(caption)
                for warning in results.warnings:
                    st.warning(warning)

                for capsule in results.capsules:
                    with st.expander(_capsule_heading(capsule)):
                        # The date is already in the expander label; repeating
                        # it here would just crowd out the match reasons.
                        facts = " · ".join(
                            part
                            for part in (
                                capsule.source,
                                f"match {capsule.match_score:.2f}" if capsule.match_score is not None else None,
                                ", ".join(capsule.match_reasons) or None,
                            )
                            if part
                        )
                        if facts:
                            st.caption(facts)
                        if capsule.abstract:
                            st.markdown(capsule.abstract)

                        # The pivots are the point of a capsule: these
                        # canonical_ids paste straight into the Indicator
                        # lookup tab, which a raw JSON dump did not make
                        # obvious.
                        for entity_type, entities in capsule.entities_by_type().items():
                            names = ", ".join(entity.label for entity in entities)
                            st.markdown(f"**{entity_type_label(entity_type)}:** {names}")
                        if capsule.claim_tags:
                            st.markdown(f"**Claim tags:** {', '.join(capsule.claim_tags)}")
                        pivot_ids = [entity.canonical_id for entity in capsule.entities if entity.canonical_id]
                        if pivot_ids:
                            st.caption(
                                "Pivot on these: `" + "`, `".join(pivot_ids)
                                + "` in the Indicator lookup tab."
                            )

                        if capsule.is_public:
                            st.markdown(f"[Open source report]({capsule.url})")
                        elif capsule.access_hint:
                            st.caption(capsule.access_hint)

            # Nested expanders are a Streamlit error, so the raw envelope
            # sits alongside the capsules rather than inside one.
            with st.expander("intel_search response"):
                st.json(body)
        except Exception as error:
            show_error(error)
