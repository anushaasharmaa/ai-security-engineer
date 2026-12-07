"""Human decisions on remediation proposals, and hand-off to the remediation workflow.

    PENDING --approve--> APPROVED --(verify in sandbox)--> verdict --(draft PR)--> pr_status CREATED
            --reject---> REJECTED   (terminal)

Every transition is validated here and written to the audit log.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.remediation_graph import run_remediation
from backend.security import clean_actor
from database.models import RemediationProposal, VerificationReport
from normalizer.schema import utc_now
from remediation import audit


class TransitionError(ValueError):
    pass


def get_proposal(db: Session, proposal_id: int) -> RemediationProposal:
    proposal = db.get(RemediationProposal, proposal_id)
    if proposal is None:
        raise LookupError(f"Remediation proposal {proposal_id} not found")
    return proposal


def list_proposals(db: Session, *, approval_status: str | None = None, finding_id: str | None = None,
                   include_superseded: bool = False, limit: int = 200) -> list[RemediationProposal]:
    stmt = select(RemediationProposal)
    if approval_status:
        stmt = stmt.where(RemediationProposal.approval_status == approval_status.upper())
    if finding_id:
        stmt = stmt.where(RemediationProposal.finding_id == finding_id)
    if not include_superseded:
        stmt = stmt.where(RemediationProposal.superseded.is_(False))
    return list(db.execute(stmt.order_by(RemediationProposal.id.desc()).limit(limit)).scalars())


def _decide(db: Session, proposal_id: int, *, decision: str, reviewer: str, comment: str | None) -> RemediationProposal:
    reviewer = clean_actor(reviewer)
    proposal = get_proposal(db, proposal_id)
    if proposal.superseded:
        raise TransitionError("this proposal was superseded by a newer one")
    if proposal.approval_status != "PENDING":
        raise TransitionError(f"proposal is already {proposal.approval_status}")
    proposal.approval_status = decision
    proposal.reviewer = reviewer
    proposal.review_comment = (comment or "").strip()[:2000] or None
    proposal.reviewed_at = utc_now()
    audit.record(db, actor=reviewer, action=f"proposal.{decision.lower()}", entity_type="proposal",
                 entity_id=proposal.id, details={"finding_id": proposal.finding_id, "comment": proposal.review_comment})
    db.commit()
    return proposal


def approve(db: Session, proposal_id: int, *, reviewer: str, comment: str | None = None) -> RemediationProposal:
    return _decide(db, proposal_id, decision="APPROVED", reviewer=reviewer, comment=comment)


def reject(db: Session, proposal_id: int, *, reviewer: str, comment: str | None = None) -> RemediationProposal:
    return _decide(db, proposal_id, decision="REJECTED", reviewer=reviewer, comment=comment)


def verify(db: Session, proposal_id: int, *, actor: str) -> dict:
    actor = clean_actor(actor)
    get_proposal(db, proposal_id)
    return dict(run_remediation(proposal_id, action="verify", actor=actor, db=db))


def open_pull_request(db: Session, proposal_id: int, *, actor: str, allow_partial: bool = False,
                      github_transport=None) -> dict:
    actor = clean_actor(actor)
    get_proposal(db, proposal_id)
    audit.record(db, actor=actor, action="pr.requested", entity_type="proposal", entity_id=proposal_id,
                 details={"allow_partial": allow_partial})
    db.commit()
    return dict(run_remediation(proposal_id, action="verify_and_pr", actor=actor, db=db,
                                allow_partial=allow_partial, github_transport=github_transport))


def verifications(db: Session, *, proposal_id: int | None = None, limit: int = 100) -> list[VerificationReport]:
    stmt = select(VerificationReport)
    if proposal_id is not None:
        stmt = stmt.where(VerificationReport.proposal_id == proposal_id)
    return list(db.execute(stmt.order_by(VerificationReport.id.desc()).limit(limit)).scalars())
