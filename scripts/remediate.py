"""
Human-approved remediation for ONE finding, from the command line or CI:

    scan -> investigate (LangGraph) -> approve (as --reviewer) -> sandbox re-validation -> draft PR

    python -m scripts.remediate --rule python-sql-injection --file test-repo/app.py --line 28 \\
        --reviewer "$GITHUB_ACTOR" --create-pr

The person running it is the approver, and it is recorded as such in the audit log.
In GitHub Actions this runs in the "Remediation (human-approved)" workflow, which is
started manually and protected by the `remediation-approval` environment, so a
required reviewer must approve the job before it can open the draft pull request.
"""
from __future__ import annotations

import argparse
import sys

from sqlalchemy import select

from backend.security import install_log_redaction
from backend.services import investigation_service, remediation_service, scan_service
from database import DatabaseConfigError, Finding, init_db, new_session
from rag.embeddings import get_embedder
from rag.ingestion import ingest


def _select(db, args) -> Finding:
    if args.finding_id:
        finding = db.get(Finding, args.finding_id)
        if finding is None:
            raise SystemExit(f"finding {args.finding_id} not found")
        return finding
    stmt = select(Finding).where(Finding.status == "OPEN")
    if args.rule:
        stmt = stmt.where(Finding.rule_id.endswith(args.rule))
    if args.file:
        stmt = stmt.where(Finding.file_path == args.file)
    if args.line:
        stmt = stmt.where(Finding.line_number == args.line)
    matches = list(db.execute(stmt).scalars())
    if len(matches) != 1:
        raise SystemExit(f"the selector matched {len(matches)} open findings; it must match exactly one: "
                         + ", ".join(f"{m.id} {m.rule_id} {m.file_path}:{m.line_number}" for m in matches[:10]))
    return matches[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Investigate, approve, verify and open a draft PR for one finding")
    parser.add_argument("--finding-id")
    parser.add_argument("--rule", help="rule id or its suffix, e.g. python-sql-injection or CKV_DOCKER_3")
    parser.add_argument("--file")
    parser.add_argument("--line", type=int)
    parser.add_argument("--reviewer", required=True, help="the human approving this fix (audit log, PR body)")
    parser.add_argument("--strategy", choices=["llm-first", "rules-only"], default="llm-first")
    parser.add_argument("--create-pr", action="store_true")
    parser.add_argument("--allow-partial", action="store_true")
    args = parser.parse_args(argv)
    install_log_redaction()
    try:
        init_db()
    except DatabaseConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    with new_session() as db:
        embedder = get_embedder()
        ingest(db, embedder=embedder)
        run = scan_service.run_scan(db, actor=args.reviewer, trigger="cli")
        print(f"Scan #{run.id}: {run.status}, {run.total} findings")
        if run.status != "completed":
            print(run.error, file=sys.stderr)
            return 1
        finding = _select(db, args)
        print(f"Finding {finding.id}: {finding.severity} {finding.finding_type} {finding.file_path}:{finding.line_number}")
        investigation, proposal = investigation_service.investigate(db, finding.id, actor=args.reviewer,
                                                                    strategy=args.strategy)
        print(f"Investigation: {investigation.priority} risk {investigation.risk_score} -> {investigation.status}")
        for step in investigation.steps:
            print(f"  {step['node']:<22} {step['outcome']:<18} {step['detail'][:90]}")
        if proposal is None:
            print("No validated automatic fix: manual remediation required.")
            return 2
        print(f"\nProposed patch ({proposal.generated_by}):\n{proposal.diff}\n{proposal.explanation}")
        remediation_service.approve(db, proposal.id, reviewer=args.reviewer, comment="approved via scripts.remediate")
        print(f"Approved by {args.reviewer}")
        if args.create_pr:
            state = remediation_service.open_pull_request(db, proposal.id, actor=args.reviewer,
                                                          allow_partial=args.allow_partial)
        else:
            state = remediation_service.verify(db, proposal.id, actor=args.reviewer)
        print(f"Re-validation verdict: {state.get('verdict')}")
        if state.get("pr"):
            print(f"Draft pull request: {state['pr']['url']}")
        elif state.get("blocked"):
            print(f"Stopped: {state['blocked']}")
        return 0 if state.get("verdict") == "RESOLVED" and (state.get("pr") or not args.create_pr) else 3


if __name__ == "__main__":
    sys.exit(main())
