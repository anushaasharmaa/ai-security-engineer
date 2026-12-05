"""Checkov JSON -> normalized findings (real report from scanning test-repo/)."""
import json
from pathlib import Path

import pytest

from normalizer import NormalizationError, normalize

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def report():
    return json.loads((FIXTURES / "checkov_report.json").read_text())


def test_failed_checks_from_every_framework(report):
    findings = normalize("checkov", report, ROOT)
    expected = sum(len(r["results"]["failed_checks"]) for r in report)
    assert len(findings) == expected == 13
    assert {f.file_path for f in findings} == {"test-repo/infra/main.tf", "test-repo/Dockerfile"}
    assert {f.category for f in findings} == {"iac"}
    assert all(f.owasp.startswith("A05:2021") for f in findings)


def test_reviewed_checks_get_severity_and_cwe(report):
    by_rule = {f.rule_id: f for f in normalize("checkov", report, ROOT)}
    ssh = by_rule["CKV_AWS_24"]
    assert ssh.severity.value == "HIGH" and ssh.cwe == "CWE-284"
    assert ssh.resource == "aws_security_group.web" and ssh.line_number == 4
    assert "0.0.0.0/0" in ssh.evidence
    assert by_rule["CKV_AWS_16"].cwe == "CWE-311"
    assert by_rule["CKV_DOCKER_3"].severity.value == "MEDIUM" and by_rule["CKV_DOCKER_3"].cwe == "CWE-250"
    assert by_rule["CKV_AWS_293"].severity.value == "LOW"     # keyword rule: deletion protection


def test_single_framework_object_and_empty_summary():
    single = {"check_type": "dockerfile", "results": {"failed_checks": [{
        "check_id": "CKV_DOCKER_7", "check_name": "Ensure the base image uses a non latest version tag",
        "file_path": "/Dockerfile", "file_line_range": [1, 1], "resource": "/Dockerfile.FROM",
        "code_block": [[1, "FROM python:latest\n"]], "severity": None}]}}
    finding = normalize("checkov", single)[0]
    assert finding.file_path == "Dockerfile" and finding.severity.value == "LOW"
    assert finding.evidence == "FROM python:latest"
    assert normalize("checkov", {"passed": 0, "failed": 0, "skipped": 0}) == []


def test_severity_supplied_by_checkov_wins():
    report = {"check_type": "terraform", "results": {"failed_checks": [{
        "check_id": "CKV_X_1", "check_name": "Something", "file_path": "/a.tf", "file_line_range": [2, 3],
        "resource": "r.x", "severity": "CRITICAL"}]}}
    assert normalize("checkov", report)[0].severity.value == "CRITICAL"


def test_ids_survive_line_moves():
    def make(line):
        return {"check_type": "terraform", "results": {"failed_checks": [{
            "check_id": "CKV_AWS_17", "check_name": "public", "file_path": "/m.tf",
            "file_line_range": [line, line + 5], "resource": "aws_db_instance.app"}]}}
    assert normalize("checkov", make(3))[0].id == normalize("checkov", make(40))[0].id


def test_rejects_non_report():
    with pytest.raises(NormalizationError):
        normalize("checkov", "nope")
    with pytest.raises(NormalizationError):
        normalize("checkov", {"unexpected": True})
