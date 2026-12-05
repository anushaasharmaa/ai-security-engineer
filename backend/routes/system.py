from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from agent.graph import mermaid
from backend.config import get_settings
from backend.models import AuditOut
from backend.services import finding_service
from backend.services.llm import llm_status
from backend.services.scan_service import available_scanners
from database import AuditLog, get_db

router = APIRouter(tags=["system"])


@router.get("/stats")
def stats(db: Session = Depends(get_db)):
    """Aggregates for the dashboard: by scanner, severity, status, priority, remediation and verification."""
    return finding_service.get_stats(db)


@router.get("/config/status")
def config_status():
    """Which integrations are configured. Never returns secret values."""
    s = get_settings()
    from rag.embeddings import get_embedder

    try:
        embedder = get_embedder().name
    except Exception as exc:  # noqa: BLE001 - report, don't fail the status page
        embedder = f"unavailable: {type(exc).__name__}"
    return {
        "llm": llm_status(),
        "embedder": embedder,
        "scanners": available_scanners(),
        "github": {"configured": s.github_configured, "repository": s.github_repository or None,
                   "base_branch": s.github_base_branch, "token_set": bool(s.github_token)},
        "scan_target": s.scan_target,
        "api_auth": bool(s.api_auth_token),
    }


def _graph_json(compiled) -> dict:
    g = compiled.get_graph()
    return {"nodes": [n for n in g.nodes],
            "edges": [{"source": e.source, "target": e.target, "conditional": bool(e.conditional)}
                      for e in g.edges]}


@router.get("/agent/graph", response_model=dict)
def agent_graph():
    """Structure of both compiled LangGraph workflows (nodes, edges, Mermaid source)."""
    from agent.graph import build_investigation_graph
    from agent.remediation_graph import build_remediation_graph

    return {"mermaid": mermaid(), "investigation": _graph_json(build_investigation_graph()),
            "remediation": _graph_json(build_remediation_graph())}


@router.get("/audit-log", response_model=list[AuditOut])
def audit_log(limit: int = Query(200, ge=1, le=2000), action: str | None = None, db: Session = Depends(get_db)):
    stmt = select(AuditLog)
    if action:
        stmt = stmt.where(AuditLog.action == action)
    return list(db.execute(stmt.order_by(AuditLog.id.desc()).limit(limit)).scalars())
