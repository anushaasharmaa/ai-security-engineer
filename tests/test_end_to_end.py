"""
Complete midterm flow with the REAL scanners:

    scan test-repo -> parse -> normalize -> POST /findings -> PostgreSQL
    -> GET /findings -> RAG retrieval -> explanation

Skipped (with a reason) if Semgrep or Gitleaks is not installed.
"""
import shutil
from pathlib import Path

import pytest

from normalizer.__main__ import normalize_reports
from rag.ingestion import ingest
from scanners.run_scans import run_all

REPO_ROOT = Path(__file__).resolve().parent.parent

# Every vulnerability planted in test-repo/ : (file, finding type, CWE, scanner)
PLANTED = {
    ("test-repo/app.py", "SQL Injection", "CWE-89", "Semgrep"),
    ("test-repo/app.py", "Command Injection", "CWE-78", "Semgrep"),
    ("test-repo/app.py", "Code Injection", "CWE-95", "Semgrep"),
    ("test-repo/app.py", "Insecure Deserialization", "CWE-502", "Semgrep"),
    ("test-repo/app.py", "Cross-Site Scripting", "CWE-79", "Semgrep"),
    ("test-repo/app.py", "Weak Cryptography", "CWE-327", "Semgrep"),
    ("test-repo/config.py", "Hardcoded Secret", "CWE-798", "Gitleaks"),
}

pytestmark = pytest.mark.skipif(
    not (shutil.which("semgrep") and shutil.which("gitleaks")),
    reason="Semgrep and/or Gitleaks not installed; end-to-end scan test skipped",
)


def test_full_pipeline(client, db, tmp_path, monkeypatch):
    monkeypatch.chdir(REPO_ROOT)

    # 1-4. Scanners run and write JSON reports (the midterm pair; all four are tested below)
    reports = run_all(Path("test-repo"), tmp_path, scanners=["semgrep", "gitleaks"])
    assert reports["semgrep"].exists() and reports["gitleaks"].exists()

    # 5-6. Parse + normalize
    findings = normalize_reports(reports, REPO_ROOT)
    assert {(f.file_path, f.finding_type, f.cwe, f.scanner) for f in findings} == PLANTED
    assert len(findings) == 9      # 2x SQL injection, 2x command injection, 5 others
    assert not any("safe_examples.py" in f.file_path for f in findings), "false positive on secure code"
    assert not any("FAKE_API_KEY" in (f.evidence or "") for f in findings), "secret value leaked into evidence"

    # 7-8. Store in PostgreSQL through the API, read back
    posted = client.post("/findings", json=[f.model_dump(mode="json") for f in findings])
    assert posted.status_code == 201 and posted.json()["created"] == 9
    stored = client.get("/findings").json()
    assert {f["id"] for f in stored} == {f.id for f in findings}
    assert client.get("/summary").json() == {"total": 9, "critical": 2, "high": 5, "medium": 1, "low": 1}

    # 9-10. RAG context + explanation for every finding
    ingest(db)
    for finding in stored:
        analysis = client.get(f"/findings/{finding['id']}/analysis").json()
        context = analysis["retrieved_context"]
        assert context, f"no context for {finding['finding_type']}"
        assert {c["cwe"] for c in context} == {finding["cwe"]}
        assert all(analysis["explanation"].values())
        assert analysis["generated_by"] == "fallback"   # tests never call a real LLM

    # Re-running the scan on unchanged code creates no duplicates
    again = normalize_reports(run_all(Path("test-repo"), tmp_path, scanners=["semgrep", "gitleaks"]), REPO_ROOT)
    assert client.post("/findings", json=[f.model_dump(mode="json") for f in again]).json()["created"] == 0


EXPECTED_CHECKOV = {"CKV_AWS_24", "CKV_AWS_16", "CKV_AWS_17", "CKV_AWS_161", "CKV_AWS_293", "CKV_AWS_353",
                    "CKV_AWS_157", "CKV_AWS_129", "CKV_AWS_226", "CKV_AWS_118", "CKV_DOCKER_2", "CKV_DOCKER_3",
                    "CKV_DOCKER_4"}
ALL_FOUR = all(shutil.which(b) for b in ("semgrep", "gitleaks", "trivy", "checkov"))


@pytest.mark.skipif(not ALL_FOUR, reason="Trivy and/or Checkov not installed")
def test_detect_investigate_remediate_verify(client, db, tmp_path, monkeypatch):
    """Final-phase flow with all four real scanners, through the HTTP API."""
    monkeypatch.chdir(REPO_ROOT)
    reports = run_all(Path("test-repo"), tmp_path)
    assert set(reports) == {"semgrep", "gitleaks", "trivy", "checkov"}
    findings = normalize_reports(reports, REPO_ROOT)
    by_scanner = {}
    for f in findings:
        by_scanner[f.scanner] = by_scanner.get(f.scanner, 0) + 1
    assert by_scanner["Semgrep"] == 8 and by_scanner["Gitleaks"] == 1
    assert by_scanner["Trivy"] >= 7          # the CVE database grows over time
    # Checkov: 13 resource checks everywhere; pip installs also run graph checks (CKV2_*), Homebrew's may not.
    assert by_scanner["Checkov"] >= 13
    assert EXPECTED_CHECKOV <= {f.rule_id for f in findings if f.scanner == "Checkov"}
    assert {"CVE-2020-14343", "CVE-2023-30861"} <= {f.cve for f in findings}

    # DETECT: store
    assert client.post("/findings", json=[f.model_dump(mode="json") for f in findings]).json()["created"] == len(findings)
    ingest(db)

    # INVESTIGATE + REMEDIATE + VERIFY one finding of each scanner
    picks = {"Semgrep": "CWE-78", "Gitleaks": None, "Trivy": "CVE-2023-30861", "Checkov": "CKV_DOCKER_3"}
    for scanner, key in picks.items():
        finding = next(f for f in findings if f.scanner == scanner and key in (None, f.cwe, f.cve, f.rule_id))
        investigation = client.post(f"/findings/{finding.id}/investigate", params={"actor": "e2e"}).json()
        assert investigation["status"] == "proposal_ready", (scanner, investigation["steps"])
        pid = investigation["proposal_id"]
        assert client.post(f"/remediations/{pid}/approve", json={"reviewer": "e2e"}).status_code == 200
        result = client.post(f"/remediations/{pid}/verify", json={"actor": "e2e"}).json()
        assert result["verdict"] == "RESOLVED", (scanner, result)

    # The repository itself was never modified.
    assert "os.system(\"ping -c 1 \" + host)" in (REPO_ROOT / "test-repo/app.py").read_text()
    stats = client.get("/stats").json()
    assert stats["verifications"] == {"RESOLVED": 4} and stats["proposals"] == {"APPROVED": 4}
