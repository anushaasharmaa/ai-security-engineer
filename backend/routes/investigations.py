from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.models import BatchInvestigationRequest, InvestigationOut
from backend.security import clean_actor, require_api_token
from backend.services import investigation_service
from database import get_db

router = APIRouter(tags=["investigations"])


def _out(investigation, proposal_id=None) -> InvestigationOut:
    out = InvestigationOut.model_validate(investigation)
    out.proposal_id = proposal_id
    return out


@router.post("/findings/{finding_id}/investigate", response_model=InvestigationOut,
             dependencies=[Depends(require_api_token)])
def investigate_finding(finding_id: str, actor: str = Query("dashboard", max_length=100),
                        strategy: str = Query("llm-first", pattern="^(llm-first|rules-only)$"),
                        db: Session = Depends(get_db)):
    """Run the LangGraph investigation workflow for one finding.
    strategy=rules-only skips LLM patch generation (the analysis still uses the LLM if configured)."""
    try:
        investigation, proposal = investigation_service.investigate(db, finding_id, actor=clean_actor(actor),
                                                                    strategy=strategy)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return _out(investigation, proposal.id if proposal else None)


@router.post("/investigations/batch", dependencies=[Depends(require_api_token)])
def investigate_batch(request: BatchInvestigationRequest, db: Session = Depends(get_db)):
    """Investigate several open findings (most severe first)."""
    try:
        actor = clean_actor(request.actor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    results = investigation_service.investigate_many(
        db, finding_ids=request.finding_ids, severities=request.severities, limit=request.limit,
        only_uninvestigated=request.only_uninvestigated, actor=actor)
    return {"investigated": len(results), "results": results}


@router.get("/findings/{finding_id}/investigation", response_model=InvestigationOut)
def latest_investigation(finding_id: str, db: Session = Depends(get_db)):
    investigation = investigation_service.latest_for_finding(db, finding_id)
    if investigation is None:
        raise HTTPException(status_code=404, detail=f"No investigation for finding '{finding_id}' yet")
    from backend.services.remediation_service import list_proposals

    proposals = list_proposals(db, finding_id=finding_id)
    return _out(investigation, proposals[0].id if proposals else None)


@router.get("/investigations")
def prioritized(limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)):
    """Latest investigation per finding, ranked by risk score (the prioritised worklist)."""
    rows = investigation_service.prioritized(db, limit)
    return [{"investigation_id": inv.id, "finding_id": f.id, "priority": inv.priority, "risk_score": inv.risk_score,
             "exploitability": inv.exploitability, "status": inv.status, "generated_by": inv.generated_by,
             "severity": f.severity, "scanner": f.scanner, "finding_type": f.finding_type,
             "file_path": f.file_path, "line_number": f.line_number, "cwe": f.cwe,
             "finding_status": f.status, "created_at": inv.created_at} for inv, f in rows]
