"""Automatic re-validation of a proposed patch, in a sandbox.

    workspace/verifications/<proposal>-<timestamp>/
        before/<target>/   pristine copy of the scan target
        after/<target>/    same copy with the patch applied

1. Refuse stale proposals (the file changed since the patch was generated).
2. Run the relevant scanners on BOTH copies with identical relative paths.
3. Run the target's test suite (functional + security regression) on both.
4. Compare the two finding sets with line-independent fingerprints:
   resolved (gone), remaining (still there), introduced (new).
5. Verdict:
     RESOLVED            target finding gone, nothing introduced, no test regressions
     PARTIALLY_RESOLVED  target gone but something was introduced / tests regressed,
                         or the same rule still fires on the patched lines
     UNRESOLVED          target finding still reported
     ERROR               a scanner or the sandbox failed

The repository itself is never modified; the sandbox can be deleted at any time.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent.code_context import language_for
from backend.security import safe_resolve
from normalizer import NormalizedFinding
from normalizer.__main__ import normalize_reports
from remediation.patching import sha256_text
from scanners.run_scans import ScannerError, run_all, scanner_available

_IGNORE = shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache", "node_modules", ".venv", "venv",
                                 "*.pyc", "demo.db", ".terraform")
TEST_TIMEOUT = int(os.getenv("REVALIDATION_TEST_TIMEOUT", "300"))
# Environment variables never passed to the target's tests (they run untrusted code).
_SENSITIVE_ENV = ("LLM_API_KEY", "GITHUB_TOKEN", "API_AUTH_TOKEN", "DATABASE_URL", "TEST_DATABASE_URL",
                  "GH_TOKEN", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")


class VerificationError(RuntimeError):
    pass


def fingerprint(f: NormalizedFinding) -> tuple:
    """Identity of a finding that survives line shifts caused by the patch."""
    if f.scanner == "Trivy":
        return (f.scanner, f.rule_id, f.file_path or f.resource, f.package_name)
    if f.scanner == "Checkov":
        return (f.scanner, f.rule_id, f.file_path, f.resource)
    if f.scanner == "Gitleaks":
        return (f.scanner, f.rule_id, f.file_path)
    evidence = " ".join((f.evidence or "").split())
    return (f.scanner, f.rule_id, f.file_path, evidence)


def scanners_for(finding: Any, file_path: str) -> list[str]:
    """The finding's own scanner, plus the scanners that understand the patched file
    type (to catch newly introduced issues), plus Gitleaks (new secrets)."""
    language = language_for(file_path)
    chosen = {str(finding.scanner).lower(), "gitleaks"}
    if language == "python":
        chosen.add("semgrep")
    if language == "requirements":
        chosen.add("trivy")
    if language in ("dockerfile", "terraform", "yaml"):
        chosen.add("checkov")
    order = ["semgrep", "gitleaks", "trivy", "checkov"]
    return [s for s in order if s in chosen]


@dataclass
class TestRun:
    ran: bool
    passed: list[str] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)
    error: str | None = None

    def summary(self) -> dict[str, Any]:
        return {"ran": self.ran, "passed": len(self.passed), "failed": len(self.failed),
                "failed_tests": self.failed[:50], "error": self.error}


def _safe_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in _SENSITIVE_ENV}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_target_tests(target_dir: Path) -> TestRun:
    tests_dir = target_dir / "tests"
    if not tests_dir.is_dir():
        return TestRun(ran=False, error="the target has no tests/ directory")
    report = target_dir.parent / f".junit-{target_dir.parent.name}.xml"
    ini = target_dir.parent / ".pytest-sandbox.ini"   # isolates the run from any parent pytest.ini
    ini.write_text("[pytest]\n", encoding="utf-8")
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-c", str(ini),
           "--rootdir", str(target_dir), f"--junitxml={report}", "tests"]
    try:
        subprocess.run(cmd, cwd=target_dir, capture_output=True, text=True, timeout=TEST_TIMEOUT,
                       env=_safe_env())
    except subprocess.TimeoutExpired:
        return TestRun(ran=True, error=f"tests did not finish within {TEST_TIMEOUT}s")
    if not report.exists():
        return TestRun(ran=True, error="pytest produced no report (collection error?)")
    run = TestRun(ran=True)
    for case in ET.parse(report).getroot().iter("testcase"):
        name = f"{case.get('classname', '').split('.')[-1]}::{case.get('name')}"
        if case.find("failure") is not None or case.find("error") is not None:
            run.failed.append(name)
        elif case.find("skipped") is None:
            run.passed.append(name)
    return run


def _brief(f: NormalizedFinding) -> dict[str, Any]:
    return {"id": f.id, "scanner": f.scanner, "rule_id": f.rule_id, "severity": f.severity.value,
            "finding_type": f.finding_type, "file_path": f.file_path, "line_number": f.line_number,
            "title": f.title[:200]}


def _scan(root: Path, target: str, scanners: list[str], reports: Path) -> list[NormalizedFinding]:
    paths = run_all(Path(target), reports, scanners=scanners, cwd=root)
    return normalize_reports(paths, root)


def verify_patch(*, finding: Any, file_path: str, patched_file: str, original_sha256: str,
                 source_root: Path, target: str, workspace: Path, label: str) -> dict[str, Any]:
    started = time.perf_counter()
    target_root = safe_resolve(source_root, target)
    original_path = safe_resolve(source_root, file_path)
    if not original_path.is_relative_to(target_root):
        raise VerificationError(f"{file_path} is outside the scan target '{target}'")
    if sha256_text(original_path.read_text(encoding="utf-8")) != original_sha256:
        raise VerificationError("the file changed since this patch was generated (stale proposal); "
                                "re-run the investigation")

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S")
    sandbox = workspace / "verifications" / f"{label}-{stamp}"
    before_root, after_root = sandbox / "before", sandbox / "after"
    for root in (before_root, after_root):
        shutil.copytree(target_root, root / target, ignore=_IGNORE, symlinks=False)
    patched_path = safe_resolve(after_root, file_path)
    patched_path.write_text(patched_file, encoding="utf-8")

    scanners = [s for s in scanners_for(finding, file_path) if scanner_available(s)]
    if str(finding.scanner).lower() not in scanners:
        raise VerificationError(f"{finding.scanner} is not installed, so the fix cannot be re-validated")
    try:
        before = _scan(before_root, target, scanners, sandbox / "reports-before")
        after = _scan(after_root, target, scanners, sandbox / "reports-after")
    except ScannerError as exc:
        raise VerificationError(f"re-scan failed: {exc}") from exc

    before_fp = Counter(fingerprint(f) for f in before)
    after_fp = Counter(fingerprint(f) for f in after)
    resolved = [f for f in before if after_fp[fingerprint(f)] < before_fp[fingerprint(f)]]
    introduced = [f for f in after if before_fp[fingerprint(f)] < after_fp[fingerprint(f)]]
    remaining = [f for f in after if before_fp[fingerprint(f)] > 0]
    # Dedupe resolved/introduced lists when a fingerprint occurs several times.
    resolved = list({fingerprint(f): f for f in resolved}.values())
    introduced = list({fingerprint(f): f for f in introduced}.values())

    target_fp = fingerprint(NormalizedFinding.model_validate(finding, from_attributes=True))
    if before_fp[target_fp] == 0:
        # Not reproduced on the pristine copy (e.g. evidence differs): match on rule + file instead.
        same_rule = [f for f in before if (f.scanner, f.rule_id, f.file_path) ==
                     (finding.scanner, finding.rule_id, finding.file_path)]
        target_fp = fingerprint(same_rule[0]) if same_rule else target_fp
    target_before, target_after = before_fp[target_fp], after_fp[target_fp]
    same_rule_new = [f for f in introduced if (f.scanner, f.rule_id, f.file_path) ==
                     (finding.scanner, finding.rule_id, finding.file_path)]

    tests_before = run_target_tests(before_root / target)
    tests_after = run_target_tests(after_root / target)
    regressions = sorted(set(tests_before.passed) & set(tests_after.failed))
    fixed_tests = sorted(set(tests_before.failed) & set(tests_after.passed))
    syntax_ok = True
    if language_for(file_path) == "python":
        compiled = subprocess.run([sys.executable, "-m", "py_compile", str(patched_path)],
                                  capture_output=True, text=True, timeout=60, env=_safe_env())
        syntax_ok = compiled.returncode == 0

    if target_before == 0:
        target_status = "NOT_REPRODUCED"
    elif target_after == 0 and not same_rule_new:
        target_status = "RESOLVED"
    elif target_after == 0 or target_after < target_before:
        target_status = "PARTIALLY_RESOLVED"
    else:
        target_status = "UNRESOLVED"

    problems = []
    if introduced:
        problems.append(f"{len(introduced)} new finding(s) introduced")
    if regressions:
        problems.append(f"{len(regressions)} previously passing test(s) now fail")
    if tests_after.error and tests_before.ran and not tests_before.error:
        problems.append(f"tests could not run after the patch: {tests_after.error}")
    if not syntax_ok:
        problems.append("patched file does not compile")

    if target_status == "UNRESOLVED":
        verdict = "UNRESOLVED"
    elif target_status == "NOT_REPRODUCED":
        verdict = "ERROR"
        problems.insert(0, "the original finding was not reproduced on the unpatched copy")
    elif target_status == "RESOLVED" and not problems:
        verdict = "RESOLVED"
    else:
        verdict = "PARTIALLY_RESOLVED"

    summary = {
        "RESOLVED": "The target finding is no longer reported, no new findings appeared and no test regressed.",
        "PARTIALLY_RESOLVED": "The target finding is (partly) gone, but: " + ("; ".join(problems) or
                                                                         "the same rule still fires on the patched code"),
        "UNRESOLVED": "The scanner still reports the target finding on the patched code.",
        "ERROR": "; ".join(problems),
    }[verdict]
    if fixed_tests:
        summary += f" {len(fixed_tests)} security regression test(s) changed from failing to passing."

    return {
        "verdict": verdict,
        "target_status": target_status,
        "scanners": scanners,
        "before_total": len(before),
        "after_total": len(after),
        "resolved": [_brief(f) for f in resolved],
        "remaining": [_brief(f) for f in remaining],
        "introduced": [_brief(f) for f in introduced],
        "tests": {
            "before": tests_before.summary(), "after": tests_after.summary(),
            "regressions": regressions, "newly_passing": fixed_tests, "syntax_ok": syntax_ok,
        },
        "summary": summary,
        "sandbox": str(sandbox),
        "duration_seconds": round(time.perf_counter() - started, 1),
    }
