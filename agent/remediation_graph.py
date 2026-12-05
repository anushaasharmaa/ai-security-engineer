"""LangGraph remediation workflow: what happens to a proposal AFTER a human acts on it.

    START
      -> load_proposal        proposal + finding from the database
      -> check_gate           rejected / superseded / stale -> stop
      -> [route] verification needed?  (always for "verify"; for "verify_and_pr" only
                                        when there is no verification yet)
      -> verify_in_sandbox    re-scan + tests on patched vs unpatched copies
      -> [route] action == "verify_and_pr"?
      -> check_pr_gate        human approval present AND verdict acceptable?
      -> create_pull_request  branch + commit + DRAFT PR through the GitHub API
      -> finalize
    END

Only proposals a human APPROVED can reach create_pull_request: the gate is a
graph node, not a convention, and the GitHub client cannot merge.
"""
from __future__ import annotations

import operator
import time
from functools import lru_cache
from typing import Annotated, Any, TypedDict

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph
from sqlalchemy import select

from backend.config import get_settings
from database.models import Finding, RemediationProposal, VerificationReport
from normalizer.schema import FindingStatus
from remediation import audit
from remediation.github_pr import GitHubError, branch_name, build_pr_body, create_draft_pull_request
from remediation.verification import VerificationError, verify_patch

ACCEPTABLE_FOR_PR = {"RESOLVED"}


class RemediationState(TypedDict, total=False):
    proposal_id: int
    action: str                 # "verify" | "verify_and_pr"
    actor: str
    allow_partial: bool
    blocked: str | None
    verification_id: int | None
    verdict: str | None
    pr: dict[str, Any] | None
    outcome: str
    steps: Annotated[list[dict[str, Any]], operator.add]


def _db(config: RunnableConfig):
    return config["configurable"]["db"]


def _step(node: str, started: float, outcome: str, detail: str = "") -> list[dict[str, Any]]:
    return [{"node": node, "outcome": outcome, "detail": detail[:500],
             "duration_ms": int((time.perf_counter() - started) * 1000)}]


def _load(db, proposal_id: int) -> tuple[RemediationProposal, Finding]:
    proposal = db.get(RemediationProposal, proposal_id)
    if proposal is None:
        raise LookupError(f"proposal {proposal_id} not found")
    return proposal, db.get(Finding, proposal.finding_id)


def _latest_verification(db, proposal_id: int) -> VerificationReport | None:
    return db.execute(select(VerificationReport).where(VerificationReport.proposal_id == proposal_id)
                      .order_by(VerificationReport.id.desc()).limit(1)).scalar_one_or_none()


def load_proposal(state: RemediationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    proposal, finding = _load(_db(config), state["proposal_id"])
    return {"blocked": None, "steps": _step("load_proposal", t, "ok",
                                            f"proposal {proposal.id} for {finding.rule_id} ({proposal.approval_status})")}


def check_gate(state: RemediationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    proposal, _ = _load(_db(config), state["proposal_id"])
    if proposal.approval_status == "REJECTED":
        blocked = "the proposal was rejected by a reviewer"
    elif proposal.superseded:
        blocked = "a newer proposal replaced this one"
    elif state.get("action") == "verify_and_pr" and proposal.approval_status != "APPROVED":
        blocked = "a human must approve the proposal before a pull request can be opened"
    else:
        blocked = None
    return {"blocked": blocked, "steps": _step("check_gate", t, "blocked" if blocked else "ok", blocked or "")}


def verify_in_sandbox(state: RemediationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    db = _db(config)
    settings = get_settings()
    proposal, finding = _load(db, state["proposal_id"])
    try:
        result = verify_patch(finding=finding, file_path=proposal.file_path, patched_file=proposal.patched_file,
                              original_sha256=proposal.original_sha256, source_root=settings.source_root,
                              target=settings.scan_target, workspace=settings.workspace_dir,
                              label=f"p{proposal.id}")
    except (VerificationError, OSError, ValueError) as exc:
        result = {"verdict": "ERROR", "target_status": "ERROR", "scanners": [], "before_total": 0,
                  "after_total": 0, "resolved": [], "remaining": [], "introduced": [], "tests": {},
                  "summary": str(exc), "duration_seconds": round(time.perf_counter() - t, 1)}
    report = VerificationReport(
        proposal_id=proposal.id, finding_id=finding.id, verdict=result["verdict"],
        target_status=result["target_status"], scanners=result["scanners"],
        before_total=result["before_total"], after_total=result["after_total"],
        resolved=result["resolved"], remaining=result["remaining"], introduced=result["introduced"],
        tests=result["tests"], summary=result["summary"], duration_seconds=result["duration_seconds"])
    db.add(report)
    proposal.verification_verdict = result["verdict"]
    db.flush()
    audit.record(db, actor=state.get("actor", "system"), action="proposal.verified", entity_type="proposal",
                 entity_id=proposal.id, details={"verdict": result["verdict"], "summary": result["summary"],
                                                 "verification_id": report.id})
    db.commit()
    return {"verification_id": report.id, "verdict": result["verdict"],
            "steps": _step("verify_in_sandbox", t, result["verdict"], result["summary"])}


def check_pr_gate(state: RemediationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    db = _db(config)
    proposal, _ = _load(db, state["proposal_id"])
    verification = _latest_verification(db, proposal.id)
    verdict = verification.verdict if verification else None
    allowed = ACCEPTABLE_FOR_PR | ({"PARTIALLY_RESOLVED"} if state.get("allow_partial") else set())
    if proposal.approval_status != "APPROVED":
        blocked = "a human must approve the proposal before a pull request can be opened"
    elif proposal.pr_status == "CREATED":
        blocked = f"a pull request already exists: {proposal.pr_url}"
    elif verdict not in allowed:
        blocked = (f"re-validation verdict is {verdict or 'missing'}; a pull request needs "
                   f"{' or '.join(sorted(allowed))}")
    elif not get_settings().github_configured:
        blocked = "GitHub is not configured (set GITHUB_TOKEN and GITHUB_REPOSITORY)"
        proposal.pr_status, proposal.pr_error = "NOT_CONFIGURED", blocked
        db.commit()
    else:
        blocked = None
    return {"blocked": blocked, "verdict": verdict,
            "steps": _step("check_pr_gate", t, "blocked" if blocked else "ok", blocked or "approved and verified")}


def create_pull_request(state: RemediationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    db = _db(config)
    settings = get_settings()
    proposal, finding = _load(db, state["proposal_id"])
    verification = _latest_verification(db, proposal.id)
    branch = branch_name(settings.github_branch_prefix, finding.id, proposal.id)
    title = f"[Security] Fix {finding.finding_type} ({finding.cwe or finding.rule_id}) in {proposal.file_path}"
    try:
        original = (settings.source_root / proposal.file_path).read_text(encoding="utf-8")
        result = create_draft_pull_request(
            settings=settings, file_path=proposal.file_path, original_file=original,
            patched_file=proposal.patched_file, title=title,
            body=build_pr_body(finding=finding, proposal=proposal, verification=verification,
                               reviewer=proposal.reviewer),
            commit_message=f"fix(security): {finding.finding_type} in {proposal.file_path}\n\n"
                           f"{finding.rule_id} / {finding.cwe or 'n/a'}. AI-assisted remediation approved by "
                           f"{proposal.reviewer}; draft PR for human review.",
            branch=branch, transport=(config.get("configurable") or {}).get("github_transport"))
    except (GitHubError, OSError) as exc:
        proposal.pr_status, proposal.pr_error = "FAILED", str(exc)[:1000]
        audit.record(db, actor=state.get("actor", "system"), action="pr.failed", entity_type="proposal",
                     entity_id=proposal.id, details={"error": str(exc)})
        db.commit()
        return {"pr": None, "steps": _step("create_pull_request", t, "failed", str(exc))}
    proposal.pr_status, proposal.pr_url, proposal.pr_number = "CREATED", result.url, result.number
    proposal.pr_branch, proposal.pr_error = result.branch, None
    finding.status = FindingStatus.IN_REMEDIATION.value
    audit.record(db, actor=state.get("actor", "system"), action="pr.created", entity_type="proposal",
                 entity_id=proposal.id, details={"url": result.url, "branch": result.branch,
                                                 "number": result.number, "draft": result.draft})
    db.commit()
    return {"pr": {"number": result.number, "url": result.url, "branch": result.branch},
            "steps": _step("create_pull_request", t, "ok", result.url)}


def finalize(state: RemediationState) -> dict:
    t = time.perf_counter()
    if state.get("pr"):
        outcome = "pr_created"
    elif state.get("blocked"):
        outcome = "blocked"
    elif state.get("verdict"):
        outcome = f"verified:{state['verdict']}"
    else:
        outcome = "done"
    return {"outcome": outcome, "steps": _step("finalize", t, outcome, state.get("blocked") or "")}


def route_after_gate(state: RemediationState, config: RunnableConfig) -> str:
    if state.get("blocked"):
        return "finalize"
    if state.get("action") == "verify":
        return "verify_in_sandbox"
    db = _db(config)
    return "check_pr_gate" if _latest_verification(db, state["proposal_id"]) else "verify_in_sandbox"


def route_after_verify(state: RemediationState) -> str:
    return "check_pr_gate" if state.get("action") == "verify_and_pr" else "finalize"


def route_after_pr_gate(state: RemediationState) -> str:
    return "finalize" if state.get("blocked") else "create_pull_request"


@lru_cache(maxsize=1)
def build_remediation_graph():
    graph = StateGraph(RemediationState)
    for name, fn in [("load_proposal", load_proposal), ("check_gate", check_gate),
                     ("verify_in_sandbox", verify_in_sandbox), ("check_pr_gate", check_pr_gate),
                     ("create_pull_request", create_pull_request), ("finalize", finalize)]:
        graph.add_node(name, fn)
    graph.add_edge(START, "load_proposal")
    graph.add_edge("load_proposal", "check_gate")
    graph.add_conditional_edges("check_gate", route_after_gate, ["verify_in_sandbox", "check_pr_gate", "finalize"])
    graph.add_conditional_edges("verify_in_sandbox", route_after_verify, ["check_pr_gate", "finalize"])
    graph.add_conditional_edges("check_pr_gate", route_after_pr_gate, ["create_pull_request", "finalize"])
    graph.add_edge("create_pull_request", "finalize")
    graph.add_edge("finalize", END)
    return graph.compile()


def run_remediation(proposal_id: int, *, action: str, actor: str, db: Any, allow_partial: bool = False,
                    github_transport: Any = None) -> RemediationState:
    if action not in ("verify", "verify_and_pr"):
        raise ValueError("action must be 'verify' or 'verify_and_pr'")
    return build_remediation_graph().invoke(
        {"proposal_id": proposal_id, "action": action, "actor": actor, "allow_partial": allow_partial,
         "steps": []},
        config={"configurable": {"db": db, "github_transport": github_transport}, "recursion_limit": 20})

