"""Database operations for findings. No HTTP or scanner knowledge in here."""
from __future__ import annotations

from sqlalchemy import case, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from database.models import Finding
from normalizer.schema import NormalizedFinding, Severity

_SEVERITY_RANK = case(
    {s.value: rank for rank, s in enumerate(Severity)},  # CRITICAL=0 ... LOW=3
    value=Finding.severity,
    else_=99,
)


def create_findings(db: Session, findings: list[NormalizedFinding]) -> list[str]:
    """Insert findings, ignoring IDs that already exist.

    Finding IDs are deterministic, so re-running the pipeline on unchanged code
    creates nothing new and keeps the original first-seen timestamp and status.
    Returns the IDs that were actually inserted.
    """
    if not findings:
        return []
    unique = {f.id: f for f in findings}  # duplicates inside one request
    rows = [f.model_dump(mode="python") for f in unique.values()]
    for row in rows:
        row["severity"] = row["severity"].value
        row["status"] = row["status"].value
        row["references"] = row.get("references") or []
    stmt = insert(Finding).values(rows).on_conflict_do_nothing(index_elements=[Finding.id]).returning(Finding.id)
    created = list(db.execute(stmt).scalars())
    # Rows stored by the midterm version lack the final-phase metadata columns:
    # fill them in, never touching status, timestamp or any value already set.
    existing = [r for r in rows if r["id"] not in set(created)]
    for row in existing:
        db.execute(update(Finding).where(Finding.id == row["id"], Finding.category.is_(None))
                   .values({k: row[k] for k in _V2_COLUMNS}))
    db.commit()
    return created


_V2_COLUMNS = ("category", "owasp", "cve", "package_name", "installed_version", "fixed_version", "resource",
               "references")


def list_findings(db: Session, *, severity: Severity | None = None, scanner: str | None = None,
                  limit: int = 200, offset: int = 0, status: str | None = None,
                  category: str | None = None) -> list[Finding]:
    stmt = select(Finding)
    if severity:
        stmt = stmt.where(Finding.severity == severity.value)
    if scanner:
        stmt = stmt.where(func.lower(Finding.scanner) == scanner.lower())
    if status:
        stmt = stmt.where(Finding.status == status.upper())
    if category:
        stmt = stmt.where(Finding.category == category.lower())
    stmt = stmt.order_by(_SEVERITY_RANK, Finding.file_path, Finding.line_number).limit(limit).offset(offset)
    return list(db.execute(stmt).scalars())


def get_finding(db: Session, finding_id: str) -> Finding | None:
    return db.get(Finding, finding_id)


def get_summary(db: Session) -> dict[str, int]:
    counts = dict(db.execute(select(Finding.severity, func.count()).group_by(Finding.severity)).all())
    summary = {s.value.lower(): int(counts.get(s.value, 0)) for s in Severity}
    summary["total"] = sum(summary.values())
    return summary


def get_stats(db: Session) -> dict:
    """Everything the dashboard overview needs in one query round."""
    from database.models import Investigation, RemediationProposal, VerificationReport

    def grouped(*columns):
        return db.execute(select(*columns, func.count()).group_by(*columns)).all()

    by_scanner = {s: c for s, c in grouped(Finding.scanner)}
    by_status = {s: c for s, c in grouped(Finding.status)}
    by_category = {(s or "unknown"): c for s, c in grouped(Finding.category)}
    matrix: dict[str, dict[str, int]] = {}
    for scanner, severity, count in grouped(Finding.scanner, Finding.severity):
        matrix.setdefault(scanner, {})[severity] = count
    proposals = {s: c for s, c in db.execute(
        select(RemediationProposal.approval_status, func.count())
        .where(RemediationProposal.superseded.is_(False)).group_by(RemediationProposal.approval_status)).all()}
    prs = {s or "none": c for s, c in db.execute(
        select(RemediationProposal.pr_status, func.count())
        .where(RemediationProposal.superseded.is_(False)).group_by(RemediationProposal.pr_status)).all()}
    # latest verification per proposal
    latest = select(VerificationReport.proposal_id, func.max(VerificationReport.id).label("max_id")) \
        .group_by(VerificationReport.proposal_id).subquery()
    verdicts = {v: c for v, c in db.execute(
        select(VerificationReport.verdict, func.count())
        .join(latest, VerificationReport.id == latest.c.max_id).group_by(VerificationReport.verdict)).all()}
    investigated = db.execute(select(func.count(func.distinct(Investigation.finding_id)))).scalar_one()
    latest_inv = select(Investigation.finding_id, func.max(Investigation.id).label("max_id")) \
        .group_by(Investigation.finding_id).subquery()
    priorities = {p: c for p, c in db.execute(
        select(Investigation.priority, func.count())
        .join(latest_inv, Investigation.id == latest_inv.c.max_id).group_by(Investigation.priority)).all()}
    return {
        "summary": get_summary(db), "by_scanner": by_scanner, "by_status": by_status,
        "by_category": by_category, "scanner_severity": matrix, "investigated": investigated,
        "priorities": priorities, "proposals": proposals, "pull_requests": prs, "verifications": verdicts,
    }
