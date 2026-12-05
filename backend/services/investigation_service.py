"""Run the LangGraph investigation for findings and persist the results.

Each run stores an Investigation row (analysis, risk, retrieved context, the
graph's step trace) and, when a validated patch was produced, a
RemediationProposal in approval status PENDING. Older pending proposals for
the same finding are marked superseded.
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from agent.graph import run_investigation
from backend.config import get_settings
from backend.models.schemas import FindingOut
from backend.services.llm import get_llm_provider
from database.models import Finding, Investigation, RemediationProposal
from normalizer.schema import FindingStatus
from remediation import audit

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class InvestigationError(RuntimeError):
    pass


def _as_dict(finding: Finding) -> dict:
    return FindingOut.model_validate(finding).model_dump(mode="json")


def investigate(db: Session, finding_id: str, *, actor: str = "api", llm=None,
                use_configured_llm: bool = True, strategy: str = "llm-first") -> tuple[Investigation, RemediationProposal | None]:
    if strategy not in ("llm-first", "rules-only"):
        raise ValueError("strategy must be 'llm-first' or 'rules-only'")
    finding = db.get(Finding, finding_id)
    if finding is None:
        raise LookupError(f"Finding '{finding_id}' not found")
    settings = get_settings()
    if llm is None and use_configured_llm:
        llm = get_llm_provider()
    related = []
    if finding.package_name:
        rows = db.execute(select(Finding).where(Finding.package_name == finding.package_name,
                                                Finding.file_path == finding.file_path,
                                                Finding.id != finding.id)).scalars().all()
        related = [_as_dict(r) for r in rows]

    state = run_investigation(_as_dict(finding), db=db, source_root=settings.source_root, llm=llm,
                              related_findings=related, strategy=strategy)
    risk = state.get("risk", {})
    investigation = Investigation(
        finding_id=finding.id, status=state.get("status", "error"), risk_score=risk.get("score", 0.0),
        priority=risk.get("priority", "P4"), exploitability=risk.get("exploitability", "unknown"),
        analysis={**state.get("analysis", {}), "risk": risk}, code_context=state.get("code_context", {}),
        retrieved_context=state.get("retrieved", []), generated_by=state.get("generated_by", "fallback"),
        provider=state.get("provider", ""), steps=state.get("steps", []),
        note=" ".join(state.get("notes", [])) or None)
    db.add(investigation)
    db.flush()

    proposal = None
    data = state.get("proposal")
    if data:
        for old in db.execute(select(RemediationProposal).where(
                RemediationProposal.finding_id == finding.id, RemediationProposal.superseded.is_(False),
                RemediationProposal.pr_status.is_distinct_from("CREATED"))).scalars():
            old.superseded = True
        proposal = RemediationProposal(
            finding_id=finding.id, investigation_id=investigation.id, file_path=data["file_path"],
            start_line=data["start_line"], end_line=data["end_line"], original_code=data["original_code"],
            proposed_code=data["proposed_code"], diff=data["diff"], patched_file=data["patched_file"],
            original_sha256=data["original_sha256"], explanation=data["explanation"],
            behaviour_change=data.get("behaviour_change"), generated_by=data["generated_by"],
            provider=data["provider"], validation=state.get("validation") or {})
        db.add(proposal)
        db.flush()
    audit.record(db, actor=actor, action="investigation.run", entity_type="finding", entity_id=finding.id,
                 details={"investigation_id": investigation.id, "status": investigation.status,
                          "priority": investigation.priority, "risk_score": investigation.risk_score,
                          "analysis_by": investigation.generated_by,
                          "proposal_id": proposal.id if proposal else None})
    if proposal:
        audit.record(db, actor="ai-agent", action="proposal.created", entity_type="proposal",
                     entity_id=proposal.id, details={"finding_id": finding.id, "generated_by": proposal.generated_by,
                                                     "file": proposal.file_path})
    db.commit()
    return investigation, proposal


def investigate_many(db: Session, *, finding_ids: list[str] | None = None, severities: list[str] | None = None,
                     limit: int = 50, only_uninvestigated: bool = False, actor: str = "api") -> list[dict]:
    stmt = select(Finding).where(Finding.status.in_([FindingStatus.OPEN.value, FindingStatus.IN_REMEDIATION.value]))
    if finding_ids:
        stmt = stmt.where(Finding.id.in_(finding_ids))
    if severities:
        stmt = stmt.where(Finding.severity.in_([s.upper() for s in severities]))
    rows = list(db.execute(stmt).scalars())
    if only_uninvestigated:
        done = set(db.execute(select(Investigation.finding_id).distinct()).scalars())
        rows = [r for r in rows if r.id not in done]
    rows.sort(key=lambda r: (_SEVERITY_ORDER.get(r.severity, 9), r.file_path or "", r.line_number or 0))
    results = []
    llm = get_llm_provider()
    for row in rows[:limit]:
        investigation, proposal = investigate(db, row.id, actor=actor, llm=llm, use_configured_llm=False)
        results.append({"finding_id": row.id, "investigation_id": investigation.id,
                        "priority": investigation.priority, "risk_score": investigation.risk_score,
                        "status": investigation.status, "proposal_id": proposal.id if proposal else None})
    return results


def latest_for_finding(db: Session, finding_id: str) -> Investigation | None:
    return db.execute(select(Investigation).where(Investigation.finding_id == finding_id)
                      .order_by(Investigation.id.desc()).limit(1)).scalar_one_or_none()


def prioritized(db: Session, limit: int = 200) -> list[tuple[Investigation, Finding]]:
    """Latest investigation per finding, highest risk first."""
    latest = (select(Investigation.finding_id, func.max(Investigation.id).label("max_id"))
              .group_by(Investigation.finding_id).subquery())
    rows = db.execute(select(Investigation, Finding)
                      .join(latest, Investigation.id == latest.c.max_id)
                      .join(Finding, Finding.id == Investigation.finding_id)
                      .order_by(Investigation.risk_score.desc(), Finding.severity)
                      .limit(limit)).all()
    return [(inv, finding) for inv, finding in rows]
