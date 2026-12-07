from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from backend.models import ScanRequest, ScanRunOut
from backend.security import clean_actor, require_api_token
from backend.services import scan_service
from database import get_db

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("", response_model=ScanRunOut, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(require_api_token)])
def start_scan(request: ScanRequest, db: Session = Depends(get_db)):
    """Run the scanners on a directory inside SOURCE_ROOT, store the findings and
    update their lifecycle (RESOLVED when no longer reported). Synchronous."""
    try:
        actor = clean_actor(request.actor)
        return scan_service.run_scan(db, target=request.target, scanners=request.scanners, actor=actor,
                                     trigger="api")
    except (scan_service.ScanRequestError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("", response_model=list[ScanRunOut])
def list_scans(limit: int = Query(20, ge=1, le=200), db: Session = Depends(get_db)):
    return scan_service.list_scans(db, limit)
