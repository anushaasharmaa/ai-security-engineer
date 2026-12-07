"""Runs dashboard/app.py headlessly (streamlit.testing) against the real API app + test database.
Every button is clicked for real: the dashboard's HTTP calls are routed into the FastAPI app."""
import shutil
from pathlib import Path

import httpx
import pytest
import streamlit as st
from streamlit.testing.v1 import AppTest

from rag.ingestion import ingest

APP = str(Path(__file__).resolve().parent.parent / "dashboard" / "app.py")
SCANNERS = all(shutil.which(b) for b in ("semgrep", "gitleaks"))


@pytest.fixture
def run_dashboard(client, monkeypatch):
    """Route the dashboard's httpx.get / httpx.post calls into the FastAPI test client."""
    def path_of(url):
        return "/" + url.split("/", 3)[3]

    def fake_get(url, params=None, timeout=None):
        return client.get(path_of(url), params=params)

    def fake_post(url, json=None, params=None, headers=None, timeout=None):
        return client.post(path_of(url), json=json, params=params, headers=headers)

    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", fake_post)

    def _run():
        st.cache_data.clear()
        return AppTest.from_file(APP, default_timeout=180).run()
    return _run


@pytest.fixture
def loaded(client, db, all_findings):
    ingest(db)
    client.post("/findings", json=[f.model_dump(mode="json") for f in all_findings])


def _text(app) -> str:
    return "\n".join(str(e.value) for e in list(app.markdown) + list(app.caption) + list(app.success)
                     + list(app.warning) + list(app.info))


def _ok(app):
    assert not app.exception, app.exception
    assert not app.error, [e.value for e in app.error]


def test_overview_metrics_and_charts(run_dashboard, loaded):
    app = run_dashboard()
    _ok(app)
    metrics = {m.label: m.value for m in app.metric}
    assert {k: metrics[k] for k in ("Total findings", "Critical", "High", "Medium", "Low")} == \
        {"Total findings": "29", "Critical": "3", "High": "9", "Medium": "7", "Low": "10"}
    assert metrics["Investigated"] == "0" and metrics["Awaiting approval"] == "0"
    assert len(app.get("vega_lite_chart")) >= 4        # severity, scanner, heatmap, category


def test_findings_table_detail_and_advisory(run_dashboard, loaded):
    app = run_dashboard()
    _ok(app)
    table = app.dataframe[0].value
    assert list(table.columns) == ["Scanner", "Severity", "Finding Type", "File", "Line", "Status", "CWE", "Rule"]
    assert len(table) == 29 and table.iloc[0]["Severity"] == "CRITICAL"
    assert set(table["Scanner"]) == {"Semgrep", "Gitleaks", "Trivy", "Checkov"}
    text = _text(app)
    for heading in ("Description", "Evidence", "Generated WITHOUT an LLM"):
        assert heading in text
    assert "os.system" in app.code[0].value                   # most severe finding selected first
    assert any("exact CWE match" in e.label for e in app.expander)


def test_filters_and_search(run_dashboard, loaded):
    app = run_dashboard()
    app = app.multiselect(key="f_severity").set_value(["CRITICAL"]).run()
    _ok(app)
    assert len(app.dataframe[0].value) == 3
    assert app.metric[0].value == "29"                          # summary stays global
    app = app.multiselect(key="f_severity").set_value(["CRITICAL", "HIGH", "MEDIUM", "LOW"]).run()
    app = app.multiselect(key="f_scanner").set_value(["Checkov"]).run()
    assert set(app.dataframe[0].value["Scanner"]) == {"Checkov"} and len(app.dataframe[0].value) == 13
    app = app.text_input(key="f_search").input("CKV_AWS_24").run()
    assert len(app.dataframe[0].value) == 1


def test_selecting_the_secret_shows_redacted_evidence(run_dashboard, loaded):
    app = run_dashboard()
    box = app.selectbox(key="selected_finding")
    index = next(i for i, option in enumerate(box.options) if "Gitleaks" in option)
    app = box.select_index(index).run()
    _ok(app)
    assert app.code[0].value == "[secret redacted by Gitleaks]"
    assert "CWE-798" in _text(app)


def test_investigate_button_runs_the_agent(run_dashboard, loaded):
    app = run_dashboard()
    app = app.button(key="investigate_one").click().run()
    _ok(app)
    assert any("Investigation finished: P1" in str(s.value) for s in app.success)
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Priority"] == "P1" and metrics["Investigated"] == "1"
    assert "Remediation proposal #1 is ready" in _text(app)
    assert "knowledge-base fallback" in _text(app)            # honest label: no LLM in tests


def test_approve_requires_a_reviewer_then_records_the_decision(run_dashboard, loaded, client):
    app = run_dashboard().button(key="investigate_one").click().run()
    app = app.button(key="approve").click().run()
    assert "Enter a reviewer name" in str(app.error[0].value)
    assert client.get("/remediations/1").json()["approval_status"] == "PENDING"
    app = app.text_input(key="reviewer_name").input("Anusha").run()
    app = app.button(key="approve").click().run()
    _ok(app)
    assert client.get("/remediations/1").json()["approval_status"] == "APPROVED"
    assert app.button(key="approve").disabled and not app.button(key="create_pr").disabled


def test_reject_button(run_dashboard, loaded, client):
    app = run_dashboard().button(key="investigate_one").click().run()
    app = app.text_input(key="reviewer_name").input("Anusha").run()
    app = app.text_area(key="review_comment").input("prefer a different fix").run()
    app = app.button(key="reject").click().run()
    _ok(app)
    body = client.get("/remediations/1").json()
    assert body["approval_status"] == "REJECTED" and body["review_comment"] == "prefer a different fix"
    assert app.button(key="create_pr").disabled and app.button(key="verify").disabled


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed for re-validation")
def test_verify_and_pr_buttons(run_dashboard, loaded, client):
    app = run_dashboard().button(key="investigate_one").click().run()
    app = app.text_input(key="reviewer_name").input("Anusha").run()
    app = app.button(key="approve").click().run()
    app = app.button(key="verify").click().run()
    assert any("Verification verdict: RESOLVED" in str(s.value) for s in app.success)
    metrics = {m.label: m.value for m in app.metric}
    assert metrics["Resolved"] == "1" and metrics["Verified resolved"] == "1"
    app = app.button(key="create_pr").click().run()           # no GitHub token in tests
    assert any("GITHUB_TOKEN" in str(w.value) for w in app.warning)
    assert any("proposal.verified" in str(v) for v in app.dataframe[-1].value["Action"])


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed")
def test_run_scan_button(run_dashboard, client, db):
    ingest(db)
    app = run_dashboard()
    app = app.multiselect(key="scan_scanners").set_value(["semgrep", "gitleaks"]).run()
    app = app.button(key="run_scan").click().run()
    _ok(app)
    assert any("Scan #1 completed: 9 finding(s), 9 new" in str(s.value) for s in app.success)
    assert app.metric[0].value == "9"


def test_batch_investigation_button(run_dashboard, loaded, client):
    app = run_dashboard()
    app = app.multiselect(key="batch_sev").set_value(["CRITICAL"]).run()
    app = app.button(key="investigate_batch").click().run()
    _ok(app)
    assert any("Investigated 3 finding(s)" in str(s.value) for s in app.success)
    assert len(client.get("/investigations").json()) == 3


def test_empty_database_shows_guidance(run_dashboard):
    app = run_dashboard()
    assert not app.exception
    assert app.metric[0].value == "0"
    assert "No findings stored yet" in app.info[0].value


def test_api_down_shows_clear_error(monkeypatch):
    def refuse(*args, **kwargs):
        raise httpx.ConnectError("connection refused")

    monkeypatch.setattr(httpx, "get", refuse)
    st.cache_data.clear()
    app = AppTest.from_file(APP, default_timeout=60).run()
    assert not app.exception
    assert "Cannot reach the API" in app.error[0].value
    assert "uvicorn backend.main:app" in app.error[0].value
