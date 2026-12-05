"""Trivy JSON -> normalized findings (real report from scanning test-repo/requirements.txt)."""
import json
from pathlib import Path

import pytest

from normalizer import NormalizationError, normalize

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def report():
    return json.loads((FIXTURES / "trivy_report.json").read_text())


def test_every_cve_becomes_one_dependency_finding(report):
    findings = normalize("trivy", report, ROOT)
    expected = sum(len(r.get("Vulnerabilities") or []) for r in report["Results"])
    assert len(findings) == expected >= 7
    assert {f.scanner for f in findings} == {"Trivy"}
    assert {f.category for f in findings} == {"dependency"}
    assert {f.package_name for f in findings} == {"flask", "requests", "PyYAML"}


def test_fields_are_mapped_for_a_known_cve(report):
    findings = {f.cve: f for f in normalize("trivy", report, ROOT)}
    yaml = findings["CVE-2020-14343"]
    assert yaml.severity.value == "CRITICAL"
    assert yaml.file_path == "test-repo/requirements.txt"       # prefixed with the scanned directory
    assert yaml.line_number == 5 and yaml.evidence == "PyYAML==5.3.1"
    assert yaml.installed_version == "5.3.1" and yaml.fixed_version == "5.4"
    assert yaml.cwe == "CWE-20"
    assert yaml.owasp.startswith("A06:2021")
    assert yaml.references and yaml.references[0].startswith("https://")


def test_ids_are_deterministic(report):
    assert [f.id for f in normalize("trivy", report, ROOT)] == [f.id for f in normalize("trivy", report, ROOT)]


def test_without_source_root_there_is_no_line_but_evidence_remains(report):
    finding = normalize("trivy", report, None)[0]
    assert finding.line_number is None and "==" in finding.evidence


def test_container_image_report():
    report = {"SchemaVersion": 2, "ArtifactName": "python:3.8-slim", "ArtifactType": "container_image",
              "Results": [{"Target": "python:3.8-slim (debian 12.1)", "Class": "os-pkgs", "Type": "debian",
                           "Vulnerabilities": [{"VulnerabilityID": "CVE-2023-0001", "PkgName": "openssl",
                                                "InstalledVersion": "3.0.9", "FixedVersion": "3.0.11",
                                                "Severity": "HIGH", "Title": "demo"}]}]}
    finding = normalize("trivy", report)[0]
    assert finding.category == "container" and finding.finding_type == "Container Image Vulnerability"
    assert finding.file_path is None and finding.resource == "python:3.8-slim"
    assert finding.cwe == "CWE-1395"          # default when Trivy has no CWE


def test_unknown_severity_and_empty_results():
    report = {"SchemaVersion": 2, "ArtifactName": ".", "ArtifactType": "filesystem",
              "Results": [{"Target": "req.txt", "Vulnerabilities": [{"VulnerabilityID": "X-1", "PkgName": "a",
                                                                     "InstalledVersion": "1", "Severity": "UNKNOWN"}]}]}
    assert normalize("trivy", report)[0].severity.value == "MEDIUM"
    assert normalize("trivy", {"SchemaVersion": 2, "Results": None}) == []


def test_malformed_entries_are_skipped_and_bad_reports_rejected():
    report = {"SchemaVersion": 2, "ArtifactType": "filesystem",
              "Results": [{"Target": "r.txt", "Vulnerabilities": [{"oops": 1}]}]}
    assert normalize("trivy", report) == []
    with pytest.raises(NormalizationError):
        normalize("trivy", [])
