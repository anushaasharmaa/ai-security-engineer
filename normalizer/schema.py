"""The single normalized finding schema shared by every scanner, the API and the DB."""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, Field, field_validator


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class FindingStatus(str, Enum):
    OPEN = "OPEN"
    #: a draft pull request with a verified fix exists, waiting for human review/merge
    IN_REMEDIATION = "IN_REMEDIATION"
    #: no longer reported by a later scan of the same target
    RESOLVED = "RESOLVED"
    IGNORED = "IGNORED"


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class NormalizedFinding(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    scanner: str = Field(min_length=1, max_length=50)
    finding_type: str = Field(min_length=1, max_length=100)
    severity: Severity
    title: str = Field(min_length=1, max_length=255)
    description: str = ""
    file_path: str | None = None
    line_number: int | None = Field(default=None, ge=0)
    evidence: str | None = None
    rule_id: str | None = None
    cwe: str | None = None
    status: FindingStatus = FindingStatus.OPEN
    timestamp: datetime = Field(default_factory=utc_now)
    # --- Final-phase fields (all optional, so midterm reports stay valid) ---
    #: sast | secret | dependency | container | iac
    category: str | None = Field(default=None, max_length=20)
    owasp: str | None = Field(default=None, max_length=100)
    #: CVE / GHSA identifier for dependency and container findings
    cve: str | None = Field(default=None, max_length=50)
    package_name: str | None = Field(default=None, max_length=255)
    installed_version: str | None = Field(default=None, max_length=100)
    fixed_version: str | None = Field(default=None, max_length=255)
    #: IaC resource ("aws_s3_bucket.uploads") or container image reference
    resource: str | None = Field(default=None, max_length=255)
    references: list[str] = Field(default_factory=list)

    @field_validator("severity", mode="before")
    @classmethod
    def _upper_severity(cls, value):
        return value.upper() if isinstance(value, str) else value

    @field_validator("cwe")
    @classmethod
    def _cwe_format(cls, value):
        if value is None or value == "":
            return None
        value = value.strip().upper()
        if not value.startswith("CWE-") or not value[4:].isdigit():
            raise ValueError("cwe must look like 'CWE-89'")
        return value

    @field_validator("references")
    @classmethod
    def _limit_references(cls, value):
        # Keep rows small and only store http(s) links (they are rendered as links).
        return [v for v in value if isinstance(v, str) and v.startswith(("http://", "https://"))][:10]


def make_finding_id(scanner: str, rule_id: str | None, file_path: str | None,
                    line_number: int | None, evidence: str | None) -> str:
    """Deterministic ID: the same finding in the same place always gets the same ID,
    so re-running the pipeline does not create duplicates."""
    raw = "|".join(str(part or "") for part in (scanner, rule_id, file_path, line_number, evidence))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
