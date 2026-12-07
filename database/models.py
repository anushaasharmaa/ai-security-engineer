"""SQLAlchemy ORM models. Columns of `findings` mirror normalizer.schema.NormalizedFinding."""
from __future__ import annotations

from datetime import datetime

from typing import Any

from pgvector.sqlalchemy import Vector
from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

from normalizer.schema import utc_now

# JSONB on PostgreSQL (the only supported database), plain JSON elsewhere.
JSONType = JSON().with_variant(JSONB(), "postgresql")

# Fixed vector size. Both embedders in rag/embeddings.py produce this dimension
# (it is the output size of all-MiniLM-L6-v2), so switching provider needs no migration.
EMBEDDING_DIM = 384


class Base(DeclarativeBase):
    pass


class Finding(Base):
    __tablename__ = "findings"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    scanner: Mapped[str] = mapped_column(String(50), index=True)
    finding_type: Mapped[str] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(10), index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str] = mapped_column(Text, default="")
    file_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    line_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    rule_id: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cwe: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    status: Mapped[str] = mapped_column(String(20), default="OPEN")
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Final-phase columns (nullable; added to existing databases by init_db()).
    category: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    owasp: Mapped[str | None] = mapped_column(String(100), nullable=True)
    cve: Mapped[str | None] = mapped_column(String(50), nullable=True)
    package_name: Mapped[str | None] = mapped_column(String(255), nullable=True)
    installed_version: Mapped[str | None] = mapped_column(String(100), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    resource: Mapped[str | None] = mapped_column(String(255), nullable=True)
    references: Mapped[list[str]] = mapped_column(JSONType, default=list)


class KnowledgeChunk(Base):
    """One chunk of a security knowledge document plus its embedding (RAG store)."""
    __tablename__ = "knowledge_chunks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    doc_id: Mapped[str] = mapped_column(String(100), index=True)
    title: Mapped[str] = mapped_column(String(255))
    section: Mapped[str] = mapped_column(String(255), default="")
    cwe: Mapped[str | None] = mapped_column(String(20), nullable=True, index=True)
    owasp: Mapped[str | None] = mapped_column(String(100), nullable=True)
    source: Mapped[str | None] = mapped_column(Text, nullable=True)
    content: Mapped[str] = mapped_column(Text)
    embedder: Mapped[str] = mapped_column(String(100))
    embedding: Mapped[list[float]] = mapped_column(Vector(EMBEDDING_DIM))


Index("ix_knowledge_chunks_doc_section", KnowledgeChunk.doc_id, KnowledgeChunk.section)


class ScanRun(Base):
    """One execution of the scanners (from the dashboard, the API, the CLI or CI)."""
    __tablename__ = "scan_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    target: Mapped[str] = mapped_column(String(255))
    scanners: Mapped[list[str]] = mapped_column(JSONType, default=list)
    trigger: Mapped[str] = mapped_column(String(30), default="api")
    status: Mapped[str] = mapped_column(String(20), default="running")  # running|completed|failed
    total: Mapped[int] = mapped_column(Integer, default=0)
    created: Mapped[int] = mapped_column(Integer, default=0)
    by_scanner: Mapped[dict[str, int]] = mapped_column(JSONType, default=dict)
    resolved_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    reopened_ids: Mapped[list[str]] = mapped_column(JSONType, default=list)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)


class Investigation(Base):
    """Result of one LangGraph investigation of one finding."""
    __tablename__ = "investigations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"),
                                            index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    status: Mapped[str] = mapped_column(String(30))     # proposal_ready|manual_review|no_fix_needed|error
    risk_score: Mapped[float] = mapped_column(Float, default=0.0)
    priority: Mapped[str] = mapped_column(String(5), default="P4")
    exploitability: Mapped[str] = mapped_column(String(20), default="unknown")
    analysis: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    code_context: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    retrieved_context: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    generated_by: Mapped[str] = mapped_column(String(20), default="fallback")
    provider: Mapped[str] = mapped_column(String(120), default="")
    steps: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    note: Mapped[str | None] = mapped_column(Text, nullable=True)


class RemediationProposal(Base):
    """A suggested patch. Never applied to the repository: it is verified in a
    sandbox copy and, after human approval, offered as a draft pull request."""
    __tablename__ = "remediation_proposals"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    finding_id: Mapped[str] = mapped_column(String(64), ForeignKey("findings.id", ondelete="CASCADE"),
                                            index=True)
    investigation_id: Mapped[int | None] = mapped_column(
        Integer, ForeignKey("investigations.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, onupdate=utc_now)
    file_path: Mapped[str] = mapped_column(Text)
    start_line: Mapped[int] = mapped_column(Integer)
    end_line: Mapped[int] = mapped_column(Integer)
    original_code: Mapped[str] = mapped_column(Text)
    proposed_code: Mapped[str] = mapped_column(Text)
    diff: Mapped[str] = mapped_column(Text)
    patched_file: Mapped[str] = mapped_column(Text)
    original_sha256: Mapped[str] = mapped_column(String(64))
    explanation: Mapped[str] = mapped_column(Text, default="")
    behaviour_change: Mapped[str | None] = mapped_column(Text, nullable=True)
    generated_by: Mapped[str] = mapped_column(String(20))   # llm | rule-based
    provider: Mapped[str] = mapped_column(String(120), default="")
    validation: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    # Lifecycle: approval is a human decision, verification is automatic.
    approval_status: Mapped[str] = mapped_column(String(20), default="PENDING", index=True)
    reviewer: Mapped[str | None] = mapped_column(String(100), nullable=True)
    review_comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    verification_verdict: Mapped[str | None] = mapped_column(String(30), nullable=True)
    pr_status: Mapped[str | None] = mapped_column(String(20), nullable=True)
    pr_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    pr_number: Mapped[int | None] = mapped_column(Integer, nullable=True)
    pr_branch: Mapped[str | None] = mapped_column(String(255), nullable=True)
    pr_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    superseded: Mapped[bool] = mapped_column(Boolean, default=False)


class VerificationReport(Base):
    """Re-scan + tests of a patched sandbox copy, compared with the unpatched copy."""
    __tablename__ = "verification_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    proposal_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("remediation_proposals.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[str] = mapped_column(String(64), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now)
    verdict: Mapped[str] = mapped_column(String(30))   # RESOLVED|PARTIALLY_RESOLVED|UNRESOLVED|ERROR
    target_status: Mapped[str] = mapped_column(String(30))
    scanners: Mapped[list[str]] = mapped_column(JSONType, default=list)
    before_total: Mapped[int] = mapped_column(Integer, default=0)
    after_total: Mapped[int] = mapped_column(Integer, default=0)
    resolved: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    remaining: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    introduced: Mapped[list[dict[str, Any]]] = mapped_column(JSONType, default=list)
    tests: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
    summary: Mapped[str] = mapped_column(Text, default="")
    duration_seconds: Mapped[float] = mapped_column(Float, default=0.0)


class AuditLog(Base):
    """Append-only record of every state-changing remediation action."""
    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utc_now, index=True)
    actor: Mapped[str] = mapped_column(String(100))
    action: Mapped[str] = mapped_column(String(50), index=True)
    entity_type: Mapped[str] = mapped_column(String(30))
    entity_id: Mapped[str] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict)
