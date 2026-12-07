"""Sandbox re-validation with the real scanners and the target's real tests."""
import shutil
from pathlib import Path

import pytest

from remediation.patching import sha256_text
from remediation.rules import generate_rule_based
from remediation.verification import VerificationError, fingerprint, scanners_for, verify_patch

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(not all(shutil.which(b) for b in ("semgrep", "gitleaks")),
                                reason="Semgrep and Gitleaks are needed for re-validation")


def _verify(finding, patched, tmp_path):
    original = (ROOT / finding.file_path).read_text()
    return verify_patch(finding=finding, file_path=finding.file_path, patched_file=patched,
                        original_sha256=sha256_text(original), source_root=ROOT, target="test-repo",
                        workspace=tmp_path, label="test")


def _by(findings, **kw):
    return next(f for f in findings if all(getattr(f, k) == v for k, v in kw.items()))


def test_rule_fix_is_resolved_and_flips_its_security_test(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-89", line_number=28)
    patch = generate_rule_based((ROOT / finding.file_path).read_text(), finding)
    result = _verify(finding, patch.patched_file, tmp_path)
    assert result["verdict"] == "RESOLVED" and result["target_status"] == "RESOLVED"
    assert [r["rule_id"].split(".")[-1] for r in result["resolved"]] == ["python-sql-injection"]
    assert result["introduced"] == [] and result["tests"]["regressions"] == []
    assert result["tests"]["newly_passing"] == ["test_security_regression::test_sql_injection_user_lookup"]
    assert result["tests"]["after"]["passed"] == result["tests"]["before"]["passed"] + 1
    assert result["before_total"] == 9 and result["after_total"] == 8


def test_no_op_patch_is_unresolved(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-95")
    source = (ROOT / finding.file_path).read_text()
    result = _verify(finding, source + "\n# cosmetic change\n", tmp_path)
    assert result["verdict"] == "UNRESOLVED"


def test_patch_that_fixes_but_breaks_behaviour_is_only_partially_resolved(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-79")
    source = (ROOT / finding.file_path).read_text()
    broken = source.replace('return f"<h1>Hello {name}</h1>"', 'return "<h1>Hello</h1>"')
    result = _verify(finding, broken, tmp_path)
    assert result["verdict"] == "PARTIALLY_RESOLVED" and result["target_status"] == "RESOLVED"
    assert "test_functional::test_greet_says_hello" in result["tests"]["regressions"]


def test_patch_that_introduces_a_finding_is_detected(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-327")
    source = (ROOT / finding.file_path).read_text()
    swapped = source.replace("hashlib.md5(password.encode()).hexdigest()",
                             "str(eval(password))")
    result = _verify(finding, swapped, tmp_path)
    assert result["verdict"] == "PARTIALLY_RESOLVED"
    assert any(i["rule_id"].endswith("python-code-injection-eval") for i in result["introduced"])


def test_stale_and_out_of_target_proposals_are_refused(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-89", line_number=28)
    with pytest.raises(VerificationError, match="stale"):
        verify_patch(finding=finding, file_path=finding.file_path, patched_file="x", original_sha256="0" * 64,
                     source_root=ROOT, target="test-repo", workspace=tmp_path, label="t")
    with pytest.raises(VerificationError, match="outside the scan target"):
        verify_patch(finding=finding, file_path="backend/main.py", patched_file="x", original_sha256="0" * 64,
                     source_root=ROOT, target="test-repo", workspace=tmp_path, label="t")


def test_repository_is_never_modified(normalized_findings, tmp_path):
    finding = _by(normalized_findings, cwe="CWE-78", line_number=47)
    before = (ROOT / finding.file_path).read_text()
    _verify(finding, generate_rule_based(before, finding).patched_file, tmp_path)
    assert (ROOT / finding.file_path).read_text() == before


def test_scanner_selection_and_fingerprints(all_findings):
    sast = _by(all_findings, cwe="CWE-89", line_number=28)
    assert scanners_for(sast, "test-repo/app.py") == ["semgrep", "gitleaks"]
    dep = _by(all_findings, cve="CVE-2023-30861")
    assert scanners_for(dep, "test-repo/requirements.txt") == ["gitleaks", "trivy"]
    iac = _by(all_findings, rule_id="CKV_DOCKER_3")
    assert scanners_for(iac, "test-repo/Dockerfile") == ["gitleaks", "checkov"]
    moved = sast.model_copy(update={"line_number": 99})
    assert fingerprint(moved) == fingerprint(sast)                # line-independent


IAC_TEMPLATES = ["CKV_AWS_24", "CKV_AWS_16", "CKV_AWS_17", "CKV_AWS_161", "CKV_AWS_293", "CKV_AWS_157",
                 "CKV_AWS_129", "CKV_AWS_226", "CKV_DOCKER_2", "CKV_DOCKER_3", "CKV_DOCKER_4"]


@pytest.mark.skipif(not shutil.which("checkov"), reason="Checkov is needed for IaC re-validation")
@pytest.mark.parametrize("rule_id", IAC_TEMPLATES)
def test_every_iac_template_is_resolved_by_checkov(all_findings, tmp_path, rule_id):
    """Each IaC fix must resolve its check without raising another one. Regressions found in CI:
    CKV_AWS_24 (unset CIDR variable) and CKV_AWS_353 (introduced CKV_AWS_354, now manual review)."""
    finding = _by(all_findings, rule_id=rule_id)
    patch = generate_rule_based((ROOT / finding.file_path).read_text(), finding)
    result = _verify(finding, patch.patched_file, tmp_path)
    assert result["verdict"] == "RESOLVED", (rule_id, result["summary"], result["introduced"])
