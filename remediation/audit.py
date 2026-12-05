"""Append-only audit trail for every state-changing action (scans, investigations,
proposal approval/rejection, verification, pull requests).

Rows are written to the `audit_log` table and mirrored to the `audit` logger.
Details are passed through redact() first, so a secret can never be persisted
here by accident. Nothing in the application updates or deletes audit rows.
"""
from __future__ import annotations

import json
import logging
from typing import Any

from sqlalchemy.orm import Session

from backend.security import redact
from database.models import AuditLog

log = logging.getLogger("audit")


def _clean(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)[:2000]
    if isinstance(value, dict):
        return {str(k): _clean(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_clean(v) for v in value][:100]
    return value


def record(db: Session, *, actor: str, action: str, entity_type: str, entity_id: str | int,
           details: dict[str, Any] | None = None) -> AuditLog:
    entry = AuditLog(actor=actor[:100], action=action[:50], entity_type=entity_type[:30],
                     entity_id=str(entity_id)[:64], details=_clean(details or {}))
    db.add(entry)
    log.info("%s %s %s:%s %s", actor, action, entity_type, entity_id,
             json.dumps(entry.details, default=str)[:500])
    return entry
