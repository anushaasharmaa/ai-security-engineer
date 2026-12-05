"""Run the scanners from the API/dashboard, store the results and update the
finding lifecycle:

* findings reported again stay OPEN (or are re-opened if they had been RESOLVED)
* findings of a scanner that ran but no longer reports them become RESOLVED
"""
from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.security import safe_resolve
from backend.services import finding_service
from database.models import Finding, ScanRun
from normalizer import NormalizationError
from normalizer.__main__ import normalize_reports
from normalizer.schema import FindingStatus, utc_now
from remediation import audit
from scanners.run_scans import ALL_SCANNERS, ScannerError, run_all, scanner_available

SCANNER_NAMES = {"semgrep": "Semgrep", "gitleaks": "Gitleaks", "trivy": "Trivy", "checkov": "Checkov"}


class ScanRequestError(ValueError):
    pass


def available_scanners() -> dict[str, bool]:
    return {name: scanner_available(name) for name in ALL_SCANNERS}


def run_scan(db: Session, *, target: str | None = None, scanners: list[str] | None = None,
             actor: str = "api", trigger: str = "api") -> ScanRun:
    settings = get_settings()
    target = (target or settings.scan_target).strip().strip("/")
    try:
        target_dir = safe_resolve(settings.source_root, target)
    except ValueError as exc:
        raise ScanRequestError(str(exc)) from exc
    if not target_dir.is_dir():
        raise ScanRequestError(f"scan target '{target}' is not a directory inside the source root")
    wanted = [s.lower() for s in (scanners or ALL_SCANNERS)]
    unknown = set(wanted) - set(ALL_SCANNERS)
    if unknown:
        raise ScanRequestError(f"unknown scanner(s): {sorted(unknown)}")
    missing = [s for s in wanted if not scanner_available(s)]
    if missing:
        raise ScanRequestError(f"scanner(s) not installed: {', '.join(missing)}")

    run = ScanRun(target=target, scanners=wanted, trigger=trigger, status="running")
    db.add(run)
    db.commit()
    reports_dir = Path(tempfile.mkdtemp(prefix="scan-", dir=_scratch()))
    try:
        reports = run_all(Path(target), reports_dir, scanners=wanted, cwd=settings.source_root)
        findings = normalize_reports(reports, settings.source_root)
        created = finding_service.create_findings(db, findings)
        resolved, reopened = _update_lifecycle(db, target, wanted, {f.id for f in findings})
        by_scanner: dict[str, int] = {}
        for f in findings:
            by_scanner[f.scanner] = by_scanner.get(f.scanner, 0) + 1
        run.status, run.total, run.created, run.by_scanner = "completed", len(findings), len(created), by_scanner
        run.resolved_ids, run.reopened_ids = resolved, reopened
    except (ScannerError, NormalizationError, OSError) as exc:
        db.rollback()
        run = db.get(ScanRun, run.id)
        run.status, run.error = "failed", str(exc)[:4000]
    finally:
        shutil.rmtree(reports_dir, ignore_errors=True)
    run.finished_at = utc_now()
    audit.record(db, actor=actor, action="scan.run", entity_type="scan", entity_id=run.id,
                 details={"target": target, "scanners": wanted, "status": run.status, "total": run.total,
                          "created": run.created, "resolved": len(run.resolved_ids or []),
                          "error": run.error})
    db.commit()
    return run


def _scratch() -> Path:
    path = get_settings().workspace_dir / "scans"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _update_lifecycle(db: Session, target: str, scanners: list[str], seen: set[str]) -> tuple[list[str], list[str]]:
    names = [SCANNER_NAMES[s] for s in scanners]
    prefix = f"{target}/"
    rows = db.execute(select(Finding).where(Finding.scanner.in_(names))).scalars().all()
    resolved, reopened = [], []
    for row in rows:
        in_target = (row.file_path or "").startswith(prefix)
        if not in_target:
            continue
        if row.id in seen and row.status == FindingStatus.RESOLVED.value:
            row.status = FindingStatus.OPEN.value
            reopened.append(row.id)
        elif row.id not in seen and row.status in (FindingStatus.OPEN.value, FindingStatus.IN_REMEDIATION.value):
            row.status = FindingStatus.RESOLVED.value
            resolved.append(row.id)
    return resolved, reopened


def list_scans(db: Session, limit: int = 20) -> list[ScanRun]:
    return list(db.execute(select(ScanRun).order_by(ScanRun.id.desc()).limit(limit)).scalars())
