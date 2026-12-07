"""Trivy JSON (`trivy fs|image --format json`) -> NormalizedFinding.

Handles both artifact types used by the pipeline:

* filesystem / repository scans  -> category "dependency"  (e.g. requirements.txt)
* container image scans          -> category "container"   (OS + language packages)

Trivy reports a package, not a line, so for dependency manifests the parser
looks the package up in the manifest (when `source_root` is given) to attach a
line number. Every CVE becomes one finding.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path, PurePosixPath
from typing import Any

from normalizer.base import NormalizationError, ScannerParser
from normalizer.schema import NormalizedFinding, Severity, make_finding_id

log = logging.getLogger(__name__)

_SEVERITY_MAP = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}
# OWASP Top 10 2021: using components with known vulnerabilities.
_OWASP_COMPONENTS = "A06:2021 - Vulnerable and Outdated Components"
# CWE-1395: Dependency on Vulnerable Third-Party Component. Used when Trivy
# gives no CWE, so retrieval still lands on the vulnerable-components document.
_DEFAULT_CWE = "CWE-1395"
_CWE_RE = re.compile(r"^CWE-\d+$", re.IGNORECASE)
_FILESYSTEM_TYPES = {"filesystem", "repository"}
_MAX_DESCRIPTION = 1500


def _find_line(source_root: Path | None, relative: str, package: str) -> tuple[int | None, str | None]:
    """Locate `package` in a manifest such as requirements.txt. Returns (line, text)."""
    if source_root is None:
        return None, None
    path = (source_root / relative)
    try:
        if not path.resolve().is_relative_to(source_root.resolve()):
            return None, None
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return None, None
    wanted = re.compile(rf"^\s*{re.escape(package)}\s*([=<>!~\[;@]|$)", re.IGNORECASE)
    alt = package.replace("-", "_") if "-" in package else package.replace("_", "-")
    wanted_alt = re.compile(rf"^\s*{re.escape(alt)}\s*([=<>!~\[;@]|$)", re.IGNORECASE)
    for number, text in enumerate(lines, 1):
        if wanted.match(text) or wanted_alt.match(text):
            return number, text.strip()
    return None, None


def _first_cwe(vuln: dict) -> str | None:
    for cwe in vuln.get("CweIDs") or []:
        if isinstance(cwe, str) and _CWE_RE.match(cwe.strip()):
            return cwe.strip().upper()
    return None


class TrivyParser(ScannerParser):
    key = "trivy"
    scanner_name = "Trivy"

    def parse(self, report: Any, source_root: Path | None = None) -> list[NormalizedFinding]:
        if not isinstance(report, dict) or "SchemaVersion" not in report:
            raise NormalizationError("Trivy report must be a JSON object produced with --format json")
        results = report.get("Results") or []
        if not isinstance(results, list):
            raise NormalizationError("Trivy report 'Results' must be a list")

        artifact = str(report.get("ArtifactName") or "")
        artifact_type = str(report.get("ArtifactType") or "")
        is_image = artifact_type not in _FILESYSTEM_TYPES

        findings: list[NormalizedFinding] = []
        for result in results:
            target = str(result.get("Target") or "")
            for index, vuln in enumerate(result.get("Vulnerabilities") or []):
                try:
                    findings.append(self._parse_vuln(vuln, target, artifact, is_image, source_root))
                except (KeyError, TypeError, ValueError) as exc:
                    log.warning("Skipping malformed Trivy vulnerability #%d in %s: %s", index, target, exc)
        return findings

    def _parse_vuln(self, vuln: dict, target: str, artifact: str, is_image: bool,
                    source_root: Path | None) -> NormalizedFinding:
        vuln_id = vuln["VulnerabilityID"]
        package = vuln["PkgName"]
        installed = str(vuln.get("InstalledVersion") or "")
        fixed = str(vuln.get("FixedVersion") or "") or None

        raw_severity = str(vuln.get("Severity", "")).upper()
        severity = _SEVERITY_MAP.get(raw_severity)
        if severity is None:
            log.info("Trivy severity %r for %s mapped to MEDIUM", raw_severity, vuln_id)
            severity = Severity.MEDIUM

        if is_image:
            # Image findings have no file in the repository; the image is the location.
            file_path, line, evidence = None, None, f"{package} {installed} in {target}"
            resource, category = artifact, "container"
        else:
            # Trivy reports Target relative to the scanned directory; prefix it with
            # the directory name so paths match the other scanners ("test-repo/...").
            prefix = artifact.strip("./") if artifact not in ("", ".") else ""
            file_path = str(PurePosixPath(prefix) / target) if prefix else target
            line, evidence = _find_line(source_root, file_path, package)
            evidence = evidence or f"{package}=={installed}"
            resource, category = None, "dependency"

        title = vuln.get("Title") or f"{vuln_id} in {package}"
        fix_text = f"Upgrade to {fixed}." if fixed else "No fixed version has been published yet."
        description = " ".join(str(vuln.get("Description") or "").split())[:_MAX_DESCRIPTION]
        description = (f"{package} {installed} is affected by {vuln_id}. {fix_text} {description}").strip()

        references = [vuln["PrimaryURL"]] if vuln.get("PrimaryURL") else []
        references += [r for r in vuln.get("References") or [] if isinstance(r, str)][:5]

        return NormalizedFinding(
            id=make_finding_id(self.scanner_name, vuln_id, file_path or artifact, None, f"{package}@{installed}"),
            scanner=self.scanner_name,
            finding_type="Container Image Vulnerability" if is_image else "Vulnerable Dependency",
            severity=severity,
            title=f"{vuln_id}: {title}"[:255],
            description=description,
            file_path=file_path,
            line_number=line,
            evidence=evidence,
            rule_id=vuln_id,
            cwe=_first_cwe(vuln) or _DEFAULT_CWE,
            category=category,
            owasp=_OWASP_COMPONENTS,
            cve=vuln_id[:50],
            package_name=package,
            installed_version=installed or None,
            fixed_version=fixed,
            resource=resource,
            references=references,
        )
