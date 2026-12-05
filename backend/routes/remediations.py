from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from sqlalchemy.orm import Session

from backend.models import ActionRequest, ProposalOut, ReviewRequest, VerificationOut, WorkflowResult
from backend.security import require_api_token
from backend.services import remediation_service as service
from database import get_db

router = APIRouter(tags=["remediation"])


def _proposal_or_404(db: Session, proposal_id: int):
    try:
        return service.get_proposal(db, proposal_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


def _result(proposal_id: int, state: dict) -> WorkflowResult:
    return WorkflowResult(proposal_id=proposal_id, outcome=state.get("outcome", "done"),
                          verdict=state.get("verdict"), verification_id=state.get("verification_id"),
                          pr=state.get("pr"), blocked=state.get("blocked"), steps=state.get("steps", []))


@router.get("/remediations", response_model=list[ProposalOut])
def list_remediations(approval_status: str | None = Query(None, pattern="^(PENDING|APPROVED|REJECTED)$"),
                      finding_id: str | None = None, include_superseded: bool = False,
                      limit: int = Query(200, ge=1, le=1000), db: Session = Depends(get_db)):
    return service.list_proposals(db, approval_status=approval_status, finding_id=finding_id,
                                  include_superseded=include_superseded, limit=limit)


@router.get("/remediations/{proposal_id}", response_model=ProposalOut)
def get_remediation(proposal_id: int, db: Session = Depends(get_db)):
    return _proposal_or_404(db, proposal_id)


@router.get("/remediations/{proposal_id}/patch", response_class=PlainTextResponse)
def download_patch(proposal_id: int, db: Session = Depends(get_db)):
    """The proposal as a unified diff (`git apply`-able) for manual review."""
    return _proposal_or_404(db, proposal_id).diff


@router.post("/remediations/{proposal_id}/approve", response_model=ProposalOut,
             dependencies=[Depends(require_api_token)])
def approve(proposal_id: int, review: ReviewRequest, db: Session = Depends(get_db)):
    _proposal_or_404(db, proposal_id)
    try:
        return service.approve(db, proposal_id, reviewer=review.reviewer, comment=review.comment)
    except (service.TransitionError, ValueError) as exc:
        raise HTTPException(status_code=409 if isinstance(exc, service.TransitionError) else 400,
                            detail=str(exc)) from exc


@router.post("/remediations/{proposal_id}/reject", response_model=ProposalOut,
             dependencies=[Depends(require_api_token)])
def reject(proposal_id: int, review: ReviewRequest, db: Session = Depends(get_db)):
    _proposal_or_404(db, proposal_id)
    try:
        return service.reject(db, proposal_id, reviewer=review.reviewer, comment=review.comment)
    except (service.TransitionError, ValueError) as exc:
        raise HTTPException(status_code=409 if isinstance(exc, service.TransitionError) else 400,
                            detail=str(exc)) from exc


@router.post("/remediations/{proposal_id}/verify", response_model=WorkflowResult,
             dependencies=[Depends(require_api_token)])
def verify(proposal_id: int, request: ActionRequest, db: Session = Depends(get_db)):
    """Re-scan and re-test a patched sandbox copy (never the repository itself)."""
    _proposal_or_404(db, proposal_id)
    try:
        return _result(proposal_id, service.verify(db, proposal_id, actor=request.actor))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/remediations/{proposal_id}/pull-request", response_model=WorkflowResult,
             dependencies=[Depends(require_api_token)])
def pull_request(proposal_id: int, request: ActionRequest, db: Session = Depends(get_db)):
    """Open a DRAFT pull request for an APPROVED and verified proposal."""
    _proposal_or_404(db, proposal_id)
    try:
        return _result(proposal_id, service.open_pull_request(db, proposal_id, actor=request.actor,
                                                              allow_partial=request.allow_partial))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/remediations/{proposal_id}/verifications", response_model=list[VerificationOut])
def proposal_verifications(proposal_id: int, db: Session = Depends(get_db)):
    _proposal_or_404(db, proposal_id)
    return service.verifications(db, proposal_id=proposal_id)


@router.get("/verifications", response_model=list[VerificationOut])
def all_verifications(limit: int = Query(100, ge=1, le=1000), db: Session = Depends(get_db)):
    return service.verifications(db, limit=limit)
