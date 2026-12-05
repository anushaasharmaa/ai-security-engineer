"""Remediation lifecycle through the HTTP API: investigate -> approve/reject -> verify -> draft PR,
with authentication, transition rules and the audit trail."""
import shutil

import pytest

from agent import remediation_graph
from rag.ingestion import ingest
from remediation import github_pr
from tests.fakes import FakeGitHub

SCANNERS = all(shutil.which(b) for b in ("semgrep", "gitleaks"))


@pytest.fixture
def proposal(client, db, normalized_findings):
    ingest(db)
    client.post("/findings", json=[f.model_dump(mode="json") for f in normalized_findings])
    target = next(f for f in normalized_findings if f.cwe == "CWE-89" and f.line_number == 28)
    response = client.post(f"/findings/{target.id}/investigate", params={"actor": "tester"})
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "proposal_ready" and body["proposal_id"]
    return body["proposal_id"], target


def test_investigation_endpoints(client, proposal):
    pid, finding = proposal
    latest = client.get(f"/findings/{finding.id}/investigation").json()
    assert latest["priority"] == "P1" and latest["proposal_id"] == pid
    assert [s["node"] for s in latest["steps"]][0] == "receive_finding"
    worklist = client.get("/investigations").json()
    assert worklist[0]["finding_id"] == finding.id and worklist[0]["risk_score"] > 0
    assert client.get("/findings/missing/investigation").status_code == 404
    assert client.post("/findings/missing/investigate").status_code == 404
    assert client.post(f"/findings/{finding.id}/investigate", params={"strategy": "yolo"}).status_code == 422


def test_proposal_shape_and_patch_download(client, proposal):
    pid, finding = proposal
    body = client.get(f"/remediations/{pid}").json()
    assert body["approval_status"] == "PENDING" and body["generated_by"] == "rule-based"
    assert body["validation"]["passed"] is True
    assert "execute(f\"SELECT" in body["original_code"] and "?" in body["proposed_code"]
    patch = client.get(f"/remediations/{pid}/patch")
    assert patch.status_code == 200 and patch.text.startswith("--- a/test-repo/app.py")
    assert client.get("/remediations/9999").status_code == 404


def test_pr_requires_human_approval_first(client, proposal):
    pid, _ = proposal
    result = client.post(f"/remediations/{pid}/pull-request", json={"actor": "tester"}).json()
    assert result["outcome"] == "blocked" and "approve" in result["blocked"]
    assert [s["node"] for s in result["steps"]] == ["load_proposal", "check_gate", "finalize"]   # no work done


def test_approve_reject_transitions(client, proposal):
    pid, _ = proposal
    assert client.post(f"/remediations/{pid}/approve", json={"reviewer": "<b>x</b>"}).status_code == 400
    approved = client.post(f"/remediations/{pid}/approve", json={"reviewer": "Anusha", "comment": "ok"}).json()
    assert approved["approval_status"] == "APPROVED" and approved["reviewer"] == "Anusha"
    assert client.post(f"/remediations/{pid}/approve", json={"reviewer": "Anusha"}).status_code == 409
    assert client.post(f"/remediations/{pid}/reject", json={"reviewer": "Anusha"}).status_code == 409
    assert client.get("/remediations", params={"approval_status": "APPROVED"}).json()[0]["id"] == pid


def test_rejected_proposals_cannot_be_verified_or_merged(client, proposal):
    pid, _ = proposal
    client.post(f"/remediations/{pid}/reject", json={"reviewer": "Anusha", "comment": "wrong"})
    for path in ("verify", "pull-request"):
        result = client.post(f"/remediations/{pid}/{path}", json={"actor": "tester"}).json()
        assert result["outcome"] == "blocked" and "rejected" in result["blocked"]


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed for re-validation")
def test_verify_then_draft_pr_with_fake_github(client, proposal, monkeypatch):
    pid, finding = proposal
    from pathlib import Path
    original = (Path(__file__).resolve().parent.parent / finding.file_path).read_text()
    fake = FakeGitHub({finding.file_path: original})
    monkeypatch.setenv("GITHUB_TOKEN", "ghp" + "_faketoken000000000000000000000000000")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    real = github_pr.create_draft_pull_request
    monkeypatch.setattr(remediation_graph, "create_draft_pull_request",
                        lambda **kw: real(**{**kw, "transport": fake.transport}))

    client.post(f"/remediations/{pid}/approve", json={"reviewer": "Anusha"})
    verified = client.post(f"/remediations/{pid}/verify", json={"actor": "Anusha"}).json()
    assert verified["verdict"] == "RESOLVED"
    report = client.get(f"/remediations/{pid}/verifications").json()[0]
    assert report["tests"]["newly_passing"] == ["test_security_regression::test_sql_injection_user_lookup"]

    result = client.post(f"/remediations/{pid}/pull-request", json={"actor": "Anusha"}).json()
    assert result["outcome"] == "pr_created" and result["pr"]["url"].endswith("/pull/1")
    pr = fake.pulls[0]
    assert pr["draft"] is True and "human review required" in pr["body"]
    assert "Verdict: RESOLVED" in pr["body"] and "Anusha" in pr["body"]
    assert "?" in fake.commits[0]["content"]
    proposal_now = client.get(f"/remediations/{pid}").json()
    assert proposal_now["pr_status"] == "CREATED" and proposal_now["pr_branch"].startswith("ai-remediation/")
    assert client.get(f"/findings/{finding.id}").json()["status"] == "IN_REMEDIATION"
    again = client.post(f"/remediations/{pid}/pull-request", json={"actor": "Anusha"}).json()
    assert again["outcome"] == "blocked" and "already exists" in again["blocked"]

    actions = [a["action"] for a in client.get("/audit-log").json()]
    for expected in ("investigation.run", "proposal.created", "proposal.approved", "proposal.verified",
                     "pr.requested", "pr.created"):
        assert expected in actions
    stats = client.get("/stats").json()
    assert stats["verifications"] == {"RESOLVED": 1} and stats["pull_requests"] == {"CREATED": 1}


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed for re-validation")
def test_pr_without_github_configuration_is_reported_not_faked(client, proposal):
    pid, _ = proposal
    client.post(f"/remediations/{pid}/approve", json={"reviewer": "Anusha"})
    result = client.post(f"/remediations/{pid}/pull-request", json={"actor": "Anusha"}).json()
    assert result["outcome"] == "blocked" and "GITHUB_TOKEN" in result["blocked"]
    assert client.get(f"/remediations/{pid}").json()["pr_status"] == "NOT_CONFIGURED"


def test_api_token_protects_state_changing_endpoints(client, proposal, monkeypatch):
    pid, finding = proposal
    monkeypatch.setenv("API_AUTH_TOKEN", "test-api-token-123")
    for method, path, body in [("post", f"/remediations/{pid}/approve", {"reviewer": "x"}),
                               ("post", f"/remediations/{pid}/verify", {"actor": "x"}),
                               ("post", f"/remediations/{pid}/pull-request", {"actor": "x"}),
                               ("post", f"/findings/{finding.id}/investigate", None),
                               ("post", "/scans", {"actor": "x"}), ("post", "/findings", [])]:
        assert getattr(client, method)(path, json=body).status_code == 401, path
    assert client.get("/remediations").status_code == 200          # reads stay open
    ok = client.post(f"/remediations/{pid}/approve", json={"reviewer": "Anusha"},
                     headers={"X-API-Key": "test-api-token-123"})
    assert ok.status_code == 200


def test_config_status_never_returns_secrets(client, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "sk" + "-should-not-appear-1234567890")
    monkeypatch.setenv("LLM_MODEL", "gpt-x")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp" + "_shouldnotappear000000000000000000")
    text = client.get("/config/status").text
    assert "should-not-appear" not in text and "shouldnotappear" not in text
    body = client.get("/config/status").json()
    assert body["llm"]["configured"] is True and body["llm"]["api_key_set"] is True
    graph = client.get("/agent/graph").json()
    assert "self_verify" in graph["investigation"]["nodes"] and "create_pull_request" in graph["remediation"]["nodes"]
