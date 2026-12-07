"""Rule-based fixers on the real planted vulnerabilities (no LLM, no scanners)."""
import ast
from pathlib import Path

import pytest

from agent.code_context import language_for
from remediation.patching import validate_patch
from remediation.rules import NotFixable, choose_fixed_version, generate_rule_based

ROOT = Path(__file__).resolve().parent.parent


def _fix(finding, findings):
    source = (ROOT / finding.file_path).read_text()
    related = [f for f in findings if f.package_name and f.package_name == finding.package_name and f.id != finding.id]
    return generate_rule_based(source, finding, related)


def test_every_planted_finding_gets_a_valid_patch_except_documented_gaps(all_findings):
    not_fixable = []
    for finding in all_findings:
        try:
            proposal = _fix(finding, all_findings)
        except NotFixable:
            not_fixable.append(finding.rule_id)
            continue
        result = validate_patch(proposal, language_for(finding.file_path))
        assert result["passed"], (finding.rule_id, result)
        assert proposal.explanation and proposal.generated_by == "rule-based"
    # Manual review with a reason: enhanced monitoring needs an IAM role; Performance Insights needs a
    # KMS key decision (re-validation showed the naive fix introduces CKV_AWS_354).
    assert sorted(not_fixable) == ["CKV_AWS_118", "CKV_AWS_353"]


def _by(findings, **kw):
    return next(f for f in findings if all(getattr(f, k) == v for k, v in kw.items()))


def test_sql_injection_becomes_parameterized(all_findings):
    inline = _fix(_by(all_findings, cwe="CWE-89", line_number=28), all_findings)
    assert 'cursor.execute("SELECT * FROM users WHERE username = ?", (username,))' in inline.patched_file
    built = _fix(_by(all_findings, cwe="CWE-89", line_number=39), all_findings)
    assert 'query = "SELECT * FROM products WHERE name LIKE ?"' in built.patched_file
    assert 'cursor.execute(query, (f"%{term}%",))' in built.patched_file


def test_command_injection_uses_argument_lists(all_findings):
    ping = _fix(_by(all_findings, cwe="CWE-78", line_number=47), all_findings).patched_file
    assert 'subprocess.run(["ping", "-c", "1", host], check=False).returncode' in ping
    lookup = _fix(_by(all_findings, cwe="CWE-78", line_number=55), all_findings).patched_file
    assert 'subprocess.check_output(["nslookup", domain])' in lookup and "shell=True)" not in lookup


def test_eval_replaced_by_arithmetic_evaluator(all_findings):
    patched = _fix(_by(all_findings, cwe="CWE-95"), all_findings).patched_file
    namespace = {}
    exec(compile(ast.parse(patched.split("app = Flask")[0].replace("from flask import Flask, request", "")),
                 "patched", "exec"), namespace)
    evaluate = namespace["evaluate_arithmetic"]
    assert evaluate("2*(3+4)") == 14 and evaluate("10/4") == 2.5
    for hostile in ("__import__('os').system('id')", "().__class__", "9**999999", "x"):
        with pytest.raises(ValueError):
            evaluate(hostile)


def test_other_python_fixes(all_findings):
    assert "json.loads(request.data)" in _fix(_by(all_findings, cwe="CWE-502"), all_findings).patched_file
    xss = _fix(_by(all_findings, cwe="CWE-79"), all_findings).patched_file
    assert 'return f"<h1>Hello {html.escape(str(name))}</h1>"' in xss and "import html" in xss
    weak = _fix(_by(all_findings, cwe="CWE-327"), all_findings)
    assert "hash_password_pbkdf2(password.encode())" in weak.patched_file and "md5" not in weak.patched_file
    assert "verify_password_pbkdf2" in weak.patched_file and weak.behaviour_change
    secret = _fix(_by(all_findings, scanner="Gitleaks"), all_findings)
    assert 'API_KEY = os.environ.get("API_KEY", "")' in secret.patched_file
    assert "FAKE_API_KEY" not in secret.patched_file and "rotate" in secret.behaviour_change


def test_dependency_upgrade_resolves_every_cve_of_the_package(all_findings):
    flask = _fix(_by(all_findings, cve="CVE-2023-30861"), all_findings)
    assert "flask==3.1.3" in flask.patched_file          # max over 2.2.5 (CVE-2023-30861) and 3.1.3
    assert "MAJOR" in flask.behaviour_change
    assert "PyYAML==5.4" in _fix(_by(all_findings, cve="CVE-2020-14343"), all_findings).patched_file
    assert choose_fixed_version("2.2.2", ["2.3.2, 2.2.5"]) == "2.2.5"
    with pytest.raises(NotFixable):
        choose_fixed_version("1.0", [None, ""])


def test_iac_fixes(all_findings):
    tf = _fix(_by(all_findings, rule_id="CKV_AWS_24"), all_findings).patched_file
    assert "cidr_blocks = var.admin_cidr_blocks" in tf and 'variable "admin_cidr_blocks"' in tf
    assert "storage_encrypted   = true" in _fix(_by(all_findings, rule_id="CKV_AWS_16"), all_findings).patched_file
    assert "deletion_protection = true" in _fix(_by(all_findings, rule_id="CKV_AWS_293"), all_findings).patched_file
    docker = _fix(_by(all_findings, rule_id="CKV_DOCKER_3"), all_findings).patched_file
    assert "USER app" in docker and docker.index("USER app") < docker.index("CMD")
    assert "COPY . /app" in _fix(_by(all_findings, rule_id="CKV_DOCKER_4"), all_findings).patched_file
    assert "HEALTHCHECK" in _fix(_by(all_findings, rule_id="CKV_DOCKER_2"), all_findings).patched_file


def test_refuses_unsafe_automatic_rewrites(all_findings):
    finding = _by(all_findings, cwe="CWE-78", line_number=47)
    piped = 'import os\ndef f(h):\n    os.system("ping " + h + " | grep x")\n'
    with pytest.raises(NotFixable, match="shell syntax"):
        generate_rule_based(piped, finding.model_copy(update={"line_number": 3}))
    with pytest.raises(NotFixable):
        generate_rule_based("x = 1\n", finding.model_copy(update={"line_number": 1}))
