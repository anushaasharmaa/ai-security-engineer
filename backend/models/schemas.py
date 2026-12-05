"""Pydantic request/response models for the API."""
from __future__ import annotations

from pydantic import BaseModel, ConfigDict

from normalizer.schema import NormalizedFinding


class FindingIn(NormalizedFinding):
    """Body of POST /findings: exactly the normalized schema."""


class FindingOut(NormalizedFinding):
    model_config = ConfigDict(from_attributes=True)


class IngestResult(BaseModel):
    received: int
    created: int
    duplicates: int
    created_ids: list[str]


class Summary(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int


class Health(BaseModel):
    status: str
    database: str
    knowledge_chunks: int | None = None


# ---------------- final-phase models ----------------

from datetime import datetime  # noqa: E402
from typing import Any  # noqa: E402

from pydantic import Field  # noqa: E402


class ScanRequest(BaseModel):
    target: str | None = Field(default=None, max_length=255,
                               description="Directory inside SOURCE_ROOT (default: SCAN_TARGET)")
    scanners: list[str] | None = Field(default=None, description="Subset of semgrep, gitleaks, trivy, checkov")
    actor: str = Field(default="dashboard", max_length=100)


class ScanRunOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    started_at: datetime
    finished_at: datetime | None
    target: str
    scanners: list[str]
    trigger: str
    status: str
    total: int
    created: int
    by_scanner: dict[str, int]
    resolved_ids: list[str]
    reopened_ids: list[str]
    error: str | None


class InvestigationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    finding_id: str
    created_at: datetime
    status: str
    risk_score: float
    priority: str
    exploitability: str
    analysis: dict[str, Any]
    code_context: dict[str, Any]
    retrieved_context: list[dict[str, Any]]
    generated_by: str
    provider: str
    steps: list[dict[str, Any]]
    note: str | None
    proposal_id: int | None = None


class BatchInvestigationRequest(BaseModel):
    finding_ids: list[str] | None = None
    severities: list[str] | None = None
    limit: int = Field(default=50, ge=1, le=500)
    only_uninvestigated: bool = False
    actor: str = Field(default="dashboard", max_length=100)


class ProposalOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    finding_id: str
    investigation_id: int | None
    created_at: datetime
    updated_at: datetime
    file_path: str
    start_line: int
    end_line: int
    original_code: str
    proposed_code: str
    diff: str
    explanation: str
    behaviour_change: str | None
    generated_by: str
    provider: str
    validation: dict[str, Any]
    approval_status: str
    reviewer: str | None
    review_comment: str | None
    reviewed_at: datetime | None
    verification_verdict: str | None
    pr_status: str | None
    pr_url: str | None
    pr_number: int | None
    pr_branch: str | None
    pr_error: str | None
    superseded: bool


class ReviewRequest(BaseModel):
    reviewer: str = Field(min_length=1, max_length=100)
    comment: str | None = Field(default=None, max_length=2000)


class ActionRequest(BaseModel):
    actor: str = Field(default="dashboard", min_length=1, max_length=100)
    allow_partial: bool = False


class WorkflowResult(BaseModel):
    proposal_id: int
    outcome: str
    verdict: str | None = None
    verification_id: int | None = None
    pr: dict[str, Any] | None = None
    blocked: str | None = None
    steps: list[dict[str, Any]] = []


class VerificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    proposal_id: int
    finding_id: str
    created_at: datetime
    verdict: str
    target_status: str
    scanners: list[str]
    before_total: int
    after_total: int
    resolved: list[dict[str, Any]]
    remaining: list[dict[str, Any]]
    introduced: list[dict[str, Any]]
    tests: dict[str, Any]
    summary: str
    duration_seconds: float


class AuditOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    timestamp: datetime
    actor: str
    action: str
    entity_type: str
    entity_id: str
    details: dict[str, Any]
