"""
Run the AI stages of the pipeline without an API server (used by GitHub Actions):

    normalized findings -> PostgreSQL -> RAG -> LangGraph investigation -> AI analysis
    -> remediation proposals -> sandbox re-scan + tests -> verification report

    python -m scripts.ci_pipeline --findings reports/normalized-findings.json --out reports
    python -m scripts.ci_pipeline ... --limit 10 --severities CRITICAL,HIGH --fail-on CRITICAL

Proposals are only VERIFIED here, never approved: approval and the draft pull
request stay a human decision (dashboard, API, or the remediation workflow).
Writes ai-security-report.json and ai-security-report.md (also appended to the
GitHub job summary when GITHUB_STEP_SUMMARY is set).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from sqlalchemy import func, select

from backend.config import get_settings
from backend.security import install_log_redaction
from backend.services import finding_service, investigation_service, remediation_service
from backend.services.llm import llm_status
from database import DatabaseConfigError, Finding, KnowledgeChunk, init_db, new_session
from normalizer import NormalizedFinding
from rag.embeddings import get_embedder
from rag.ingestion import ingest

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _markdown(report: dict) -> str:
    lines = ["## 🤖 AI security investigation", "",
             f"LLM: **{report['llm']}** · Embeddings: **{report['embedder']}** · "
             f"Findings stored: **{report['stored']}** · Investigated: **{len(report['results'])}**", "",
             "| Priority | Risk | Severity | Finding | Location | Analysis | Proposal | Re-validation |",
             "|---|---|---|---|---|---|---|---|"]
    for r in report["results"]:
        lines.append(f"| {r['priority']} | {r['risk_score']} | {r['severity']} | {r['finding_type']} | "
                     f"`{r['location']}` | {r['analysis_by']} | {r['proposal']} | {r['verdict'] or '—'} |")
    v = report["verdicts"]
    lines += ["", f"**Re-validation:** {v.get('RESOLVED', 0)} resolved · {v.get('PARTIALLY_RESOLVED', 0)} partially "
              f"resolved · {v.get('UNRESOLVED', 0)} unresolved · {v.get('ERROR', 0)} errors", "",
              "> Proposals are verified in a sandbox only. Nothing is merged or committed: a human approves each fix "
              "(dashboard or the *Remediation (human-approved)* workflow), which then opens a **draft** PR."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CI: store -> RAG -> LangGraph -> verify proposals")
    parser.add_argument("--findings", type=Path, default=Path("reports/normalized-findings.json"))
    parser.add_argument("--out", type=Path, default=Path("reports"))
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--severities", default="CRITICAL,HIGH,MEDIUM,LOW")
    parser.add_argument("--no-verify", action="store_true", help="skip sandbox re-validation")
    parser.add_argument("--fail-on", choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"], default=None,
                        help="exit 1 if an OPEN finding at or above this severity remains (merge gating)")
    args = parser.parse_args(argv)
    install_log_redaction()

    try:
        init_db()
    except DatabaseConfigError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    findings = [NormalizedFinding.model_validate(f) for f in json.loads(args.findings.read_text())]
    embedder = get_embedder()
    with new_session() as db:
        stored = finding_service.create_findings(db, findings)
        chunks = db.execute(select(func.count()).select_from(KnowledgeChunk)
                            .where(KnowledgeChunk.embedder == embedder.name)).scalar_one()
        if not chunks:
            print(f"Ingesting the knowledge base with {embedder.name} ...")
            ingest(db, embedder=embedder)
        severities = [s.strip().upper() for s in args.severities.split(",") if s.strip()]
        print(f"Investigating up to {args.limit} finding(s) ({', '.join(severities)}) ...")
        results = investigation_service.investigate_many(db, severities=severities, limit=args.limit,
                                                         actor="ci")
        rows, verdicts = [], {}
        for item in results:
            finding = db.get(Finding, item["finding_id"])
            verdict = None
            if item["proposal_id"] and not args.no_verify:
                state = remediation_service.verify(db, item["proposal_id"], actor="ci")
                verdict = state.get("verdict")
                verdicts[verdict] = verdicts.get(verdict, 0) + 1
            investigation = investigation_service.latest_for_finding(db, finding.id)
            rows.append({"finding_id": finding.id, "priority": item["priority"], "risk_score": item["risk_score"],
                         "severity": finding.severity, "finding_type": finding.finding_type,
                         "scanner": finding.scanner, "rule_id": finding.rule_id,
                         "location": f"{finding.file_path}:{finding.line_number}" if finding.file_path
                         else (finding.resource or "-"),
                         "analysis_by": investigation.generated_by,
                         "proposal": f"#{item['proposal_id']}" if item["proposal_id"] else item["status"],
                         "proposal_id": item["proposal_id"], "verdict": verdict})
            print(f"  {item['priority']} {item['risk_score']:>4} {finding.finding_type:<28} "
                  f"{rows[-1]['location']:<36} {rows[-1]['proposal']:<14} {verdict or ''}")
        rows.sort(key=lambda r: (-r["risk_score"], SEVERITY_RANK.get(r["severity"], 9)))
        open_rows = db.execute(select(Finding.severity, func.count()).where(Finding.status == "OPEN")
                               .group_by(Finding.severity)).all()

    status = llm_status()
    report = {"llm": status["model"] if status["configured"] else "not configured (fallback)",
              "embedder": embedder.name, "stored": len(findings), "new": len(stored),
              "results": rows, "verdicts": verdicts, "open_by_severity": dict(open_rows)}
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "ai-security-report.json").write_text(json.dumps(report, indent=2, default=str))
    markdown = _markdown(report)
    (args.out / "ai-security-report.md").write_text(markdown)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as summary:
            summary.write(markdown + "\n")
    print(f"Report: {args.out / 'ai-security-report.md'}")

    if args.fail_on:
        limit = SEVERITY_RANK[args.fail_on]
        blocking = sum(c for s, c in open_rows if SEVERITY_RANK.get(s, 9) <= limit)
        if blocking:
            print(f"GATE: {blocking} open finding(s) at or above {args.fail_on}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
