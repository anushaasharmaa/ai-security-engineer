"""Checkov JSON (`checkov -d DIR -o json`) -> NormalizedFinding.

Checkov prints one report object per framework it ran (terraform, dockerfile,
...). With several frameworks the output is a JSON list of those objects, with
one it is a single object, and when nothing was scanned it is a bare summary.
All three shapes are accepted.

Checkov's open-source edition leaves `severity` empty (severities come from
the commercial platform), so this parser assigns one: first from a small table
of checks we reviewed, then from keywords in the check name. The value Checkov
supplies is used when present.
"""
from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from normalizer.base import NormalizationError, ScannerParser
from normalizer.schema import NormalizedFinding, Severity, make_finding_id

log = logging.getLogger(__name__)

_OWASP_MISCONFIG = "A05:2021 - Security Misconfiguration"
_MAX_EVIDENCE_LINES = 12

# check_id -> (severity, CWE). Reviewed against the check documentation.
_KNOWN_CHECKS: dict[str, tuple[Severity, str | None]] = {
    # network exposure
    "CKV_AWS_24": (Severity.HIGH, "CWE-284"),      # SSH (22) open to 0.0.0.0/0
    "CKV_AWS_25": (Severity.HIGH, "CWE-284"),      # RDP (3389) open to 0.0.0.0/0
    "CKV_AWS_260": (Severity.MEDIUM, "CWE-284"),   # HTTP (80) open to 0.0.0.0/0
    "CKV_AWS_277": (Severity.HIGH, "CWE-284"),     # all ports open to 0.0.0.0/0
    "CKV_AWS_382": (Severity.MEDIUM, "CWE-284"),   # unrestricted egress
    "CKV_AWS_17": (Severity.HIGH, "CWE-284"),      # RDS publicly accessible
    # encryption
    "CKV_AWS_16": (Severity.HIGH, "CWE-311"),      # RDS storage not encrypted
    "CKV_AWS_19": (Severity.HIGH, "CWE-311"),      # S3 not encrypted
    "CKV_AWS_145": (Severity.MEDIUM, "CWE-311"),   # S3 not encrypted with KMS
    # containers
    "CKV_DOCKER_3": (Severity.MEDIUM, "CWE-250"),  # container runs as root
    "CKV_DOCKER_2": (Severity.LOW, None),          # no HEALTHCHECK
    "CKV_DOCKER_4": (Severity.LOW, "CWE-829"),     # ADD instead of COPY
    "CKV_DOCKER_1": (Severity.MEDIUM, "CWE-284"),  # SSH port exposed
    "CKV_DOCKER_7": (Severity.LOW, "CWE-1104"),    # base image uses :latest
}
# Fallback when a check is not in the table above (first keyword wins).
_KEYWORD_SEVERITY: list[tuple[tuple[str, ...], Severity, str | None]] = [
    (("0.0.0.0", "public", "publicly", "anonymous"), Severity.HIGH, "CWE-284"),
    (("password", "secret", "credential", "hardcoded"), Severity.HIGH, "CWE-798"),
    (("encrypt", "kms", "tls", "ssl", "https"), Severity.MEDIUM, "CWE-311"),
    (("authentication", "authoriz", "mfa"), Severity.MEDIUM, "CWE-287"),
    (("root", "privilege", "admin", "least privilege"), Severity.MEDIUM, "CWE-250"),
    # Hardening / availability / observability checks: real, but lower risk.
    (("logging", "logs", "log ", "monitor", "insights", "backup", "deletion protection",
      "versioning", "multi-az", "upgrade", "tag", "healthcheck"), Severity.LOW, None),
]
_CHECKOV_SEVERITY = {s.value: s for s in Severity}


def _classify(check: dict) -> tuple[Severity, str | None]:
    check_id = str(check.get("check_id", ""))
    known = _KNOWN_CHECKS.get(check_id)
    supplied = _CHECKOV_SEVERITY.get(str(check.get("severity") or "").upper())
    if known:
        return supplied or known[0], known[1]
    name = str(check.get("check_name", "")).lower()
    for keywords, severity, cwe in _KEYWORD_SEVERITY:
        if any(k in name for k in keywords):
            return supplied or severity, cwe
    return supplied or Severity.MEDIUM, None


def _relative_path(check: dict, source_root: Path | None) -> str:
    """Path relative to the directory the pipeline runs from (e.g. 'test-repo/infra/main.tf')."""
    absolute = check.get("file_abs_path")
    if absolute and source_root is not None:
        try:
            return Path(absolute).resolve().relative_to(source_root.resolve()).as_posix()
        except (ValueError, OSError):
            pass
    for key in ("repo_file_path", "file_path"):
        value = check.get(key)
        if isinstance(value, str) and value.strip("/"):
            return value.lstrip("/")
    raise KeyError("file_path")


def _evidence(check: dict) -> str | None:
    block = check.get("code_block") or []
    lines = []
    for item in block[:_MAX_EVIDENCE_LINES]:
        if isinstance(item, (list, tuple)) and len(item) == 2:
            lines.append(str(item[1]).rstrip("\n"))
    text = "\n".join(lines).strip("\n")
    return text or None


def _reports(report: Any) -> list[dict]:
    if isinstance(report, list):
        return [r for r in report if isinstance(r, dict)]
    if isinstance(report, dict):
        return [report]
    raise NormalizationError("Checkov report must be a JSON object or a list of objects")


class CheckovParser(ScannerParser):
    key = "checkov"
    scanner_name = "Checkov"

    def parse(self, report: Any, source_root: Path | None = None) -> list[NormalizedFinding]:
        findings: list[NormalizedFinding] = []
        for framework in _reports(report):
            results = framework.get("results")
            if results is None:
                # Bare summary ({"passed": 0, "failed": 0, ...}): nothing was scanned.
                if not {"passed", "failed"} & set(framework):
                    raise NormalizationError("Checkov report object has neither 'results' nor a summary")
                continue
            check_type = str(framework.get("check_type") or "iac")
            for index, check in enumerate(results.get("failed_checks") or []):
                try:
                    findings.append(self._parse_check(check, check_type, source_root))
                except (KeyError, TypeError, ValueError) as exc:
                    log.warning("Skipping malformed Checkov result #%d (%s): %s", index, check_type, exc)
        return findings

    def _parse_check(self, check: dict, check_type: str, source_root: Path | None) -> NormalizedFinding:
        check_id = check["check_id"]
        check_name = str(check.get("check_name") or check_id)
        path = _relative_path(check, source_root)
        line_range = check.get("file_line_range") or [None]
        line = int(line_range[0]) if line_range and line_range[0] else None
        resource = str(check.get("resource") or "") or None
        severity, cwe = _classify(check)
        guideline = check.get("guideline")

        description = (
            f"Checkov policy {check_id} failed for {resource or path} ({check_type}): {check_name}. "
            "This is an infrastructure-as-code misconfiguration; it becomes a vulnerability "
            "once the configuration is deployed."
        )
        return NormalizedFinding(
            # The resource (not the line) identifies an IaC finding, so editing
            # unrelated lines above it does not create a "new" finding.
            id=make_finding_id(self.scanner_name, check_id, path, None, resource),
            scanner=self.scanner_name,
            finding_type="IaC Misconfiguration",
            severity=severity,
            title=check_name[:255],
            description=description,
            file_path=path,
            line_number=line,
            evidence=_evidence(check),
            rule_id=check_id,
            cwe=cwe,
            category="iac",
            owasp=_OWASP_MISCONFIG,
            resource=resource[:255] if resource else None,
            references=[guideline] if isinstance(guideline, str) else [],
        )
