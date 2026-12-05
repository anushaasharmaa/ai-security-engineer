"""
Run the security scanners against a target directory and write raw JSON reports.

    python -m scanners.run_scans --target test-repo --out reports
    python -m scanners.run_scans --scanners semgrep,trivy          # a subset
    python -m scanners.run_scans --trivy-image python:3.12-slim    # also scan an image

Scanners and what they produce:

    semgrep   static analysis (SAST)              -> semgrep.json
    gitleaks  hardcoded secrets (redacted)         -> gitleaks.json
    trivy     vulnerable dependencies (CVE)        -> trivy.json
              container image CVEs (optional)      -> trivy-image.json
    checkov   IaC misconfiguration (Terraform,     -> checkov.json
              Dockerfile, Kubernetes, ...)

The same commands are used by .github/workflows/security.yml and by the
re-validation step (remediation/verification.py), so all three produce
identical report formats. Every scanner is invoked so that "findings present"
still exits 0: a non-zero exit always means the scan itself failed.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from collections.abc import Callable, Iterable
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SEMGREP_RULES = REPO_ROOT / "scanners" / "semgrep" / "rules"
GITLEAKS_CONFIG = REPO_ROOT / "scanners" / "gitleaks" / "gitleaks.toml"
CHECKOV_CONFIG = REPO_ROOT / "scanners" / "checkov" / "checkov.yaml"

ALL_SCANNERS = ("semgrep", "gitleaks", "trivy", "checkov")
DEFAULT_TIMEOUT = int(os.getenv("SCANNER_TIMEOUT", "900"))


class ScannerError(RuntimeError):
    """A scanner is missing or failed to run (not: 'the scanner found issues')."""


def _require(binary: str, install_hint: str) -> str:
    path = shutil.which(binary)
    if not path:
        raise ScannerError(f"'{binary}' was not found on PATH. {install_hint}")
    return path


def scanner_available(name: str) -> bool:
    binary = {"semgrep": "semgrep", "gitleaks": "gitleaks", "trivy": "trivy", "checkov": "checkov"}[name]
    return shutil.which(binary) is not None


def _run(cmd: list[str], name: str, report: Path, *, cwd: Path | None = None,
         stdout_to_report: bool = False) -> None:
    # Argument lists only, never shell=True: the target path can't become shell syntax.
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd, timeout=DEFAULT_TIMEOUT)
    except subprocess.TimeoutExpired:
        raise ScannerError(f"{name} did not finish within {DEFAULT_TIMEOUT}s") from None
    if proc.returncode != 0:
        detail = (proc.stderr.strip() or proc.stdout.strip())[-2000:]
        raise ScannerError(f"{name} failed (exit {proc.returncode}).\n{detail}")
    if stdout_to_report:
        report.write_text(proc.stdout or "{}", encoding="utf-8")
    if not report.exists():
        raise ScannerError(f"{name} finished but did not write {report}")


def run_semgrep(target: Path, out_dir: Path, *, cwd: Path | None = None) -> Path:
    semgrep = _require("semgrep", "Install it with: pipx install semgrep")
    report = out_dir.resolve() / "semgrep.json"
    _run(
        [
            semgrep, "scan",
            "--config", str(SEMGREP_RULES),
            "--json", "--output", str(report),
            "--metrics=off", "--disable-version-check", "--quiet",
            str(target),
        ],
        "Semgrep", report, cwd=cwd,
    )
    return report


def run_gitleaks(target: Path, out_dir: Path, *, cwd: Path | None = None) -> Path:
    gitleaks = _require(
        "gitleaks", "Install it from https://github.com/gitleaks/gitleaks/releases (v8.19+)"
    )
    report = out_dir.resolve() / "gitleaks.json"
    _run(
        [
            gitleaks, "dir", str(target),
            "--config", str(GITLEAKS_CONFIG),
            "--report-format", "json", "--report-path", str(report),
            "--redact",          # never write secret values into reports
            "--no-banner",
            "--exit-code", "0",  # findings are data, not a scan failure
        ],
        "Gitleaks", report, cwd=cwd,
    )
    return report


def run_trivy(target: Path, out_dir: Path, *, cwd: Path | None = None) -> Path:
    """Dependency (SCA) scan of manifests and lock files in the target directory."""
    trivy = _require("trivy", "Install it: https://trivy.dev/latest/getting-started/installation/")
    report = out_dir.resolve() / "trivy.json"
    cmd = [
        trivy, "fs",
        "--scanners", "vuln",
        "--format", "json", "--output", str(report),
        "--exit-code", "0", "--quiet",
    ]
    if os.getenv("TRIVY_SKIP_DB_UPDATE", "").lower() in ("1", "true", "yes"):
        cmd.append("--skip-db-update")
    _run([*cmd, str(target)], "Trivy", report, cwd=cwd)
    return report


def run_trivy_image(image: str, out_dir: Path, *, severity: str | None = None) -> Path:
    """Container image scan. Only fixable HIGH/CRITICAL CVEs by default, so base-image
    noise (OS packages with no published fix) does not drown the application findings."""
    trivy = _require("trivy", "Install it: https://trivy.dev/latest/getting-started/installation/")
    if not image or image.startswith("-") or any(c.isspace() for c in image):
        raise ScannerError(f"Invalid image reference: {image!r}")
    report = out_dir.resolve() / "trivy-image.json"
    _run(
        [
            trivy, "image",
            "--scanners", "vuln",
            "--severity", severity or os.getenv("TRIVY_IMAGE_SEVERITY", "HIGH,CRITICAL"),
            "--ignore-unfixed",
            "--format", "json", "--output", str(report),
            "--exit-code", "0", "--quiet",
            image,
        ],
        "Trivy image", report,
    )
    return report


def run_checkov(target: Path, out_dir: Path, *, cwd: Path | None = None) -> Path:
    """IaC scan (Terraform, Dockerfile, Kubernetes, ... auto-detected)."""
    checkov = _require("checkov", "Install it with: pipx install checkov  (or brew install checkov)")
    report = out_dir.resolve() / "checkov.json"
    cmd = [
        checkov, "-d", str(target),
        "--output", "json",
        "--quiet",            # failed checks only
        "--soft-fail",        # findings are data, not a scan failure
        "--skip-download",    # never contact the commercial platform
    ]
    if CHECKOV_CONFIG.exists():
        cmd += ["--config-file", str(CHECKOV_CONFIG)]
    _run(cmd, "Checkov", report, cwd=cwd, stdout_to_report=True)
    return report


_RUNNERS: dict[str, Callable[..., Path]] = {
    "semgrep": run_semgrep,
    "gitleaks": run_gitleaks,
    "trivy": run_trivy,
    "checkov": run_checkov,
}


def run_all(target: Path, out_dir: Path, *, scanners: Iterable[str] = ALL_SCANNERS,
            cwd: Path | None = None, image: str | None = None) -> dict[str, Path]:
    """Run the selected scanners. `cwd` lets re-validation scan a sandbox copy while
    keeping report paths identical (e.g. 'test-repo/app.py')."""
    scanners = list(dict.fromkeys(s.lower() for s in scanners))
    unknown = set(scanners) - set(_RUNNERS)
    if unknown:
        raise ScannerError(f"Unknown scanner(s) {sorted(unknown)}. Available: {list(ALL_SCANNERS)}")
    base = cwd or Path.cwd()
    if not (base / target).is_dir():
        raise ScannerError(f"Scan target '{target}' is not a directory")
    out_dir.mkdir(parents=True, exist_ok=True)
    reports = {name: _RUNNERS[name](target, out_dir, cwd=cwd) for name in scanners}
    if image:
        reports["trivy-image"] = run_trivy_image(image, out_dir)
    return reports


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Semgrep, Gitleaks, Trivy and Checkov.")
    parser.add_argument("--target", default="test-repo", help="directory to scan")
    parser.add_argument("--out", default="reports", help="directory for JSON reports")
    parser.add_argument("--scanners", default=",".join(ALL_SCANNERS),
                        help=f"comma-separated subset of {','.join(ALL_SCANNERS)}")
    parser.add_argument("--trivy-image", default=None, help="also scan this container image with Trivy")
    args = parser.parse_args(argv)
    try:
        reports = run_all(Path(args.target), Path(args.out),
                          scanners=[s for s in args.scanners.split(",") if s.strip()],
                          image=args.trivy_image)
    except ScannerError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    for name, path in reports.items():
        print(f"{name}: wrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
