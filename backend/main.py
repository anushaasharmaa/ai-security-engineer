"""FastAPI application.

    uvicorn backend.main:app --reload
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import OperationalError

from backend.routes import analysis, findings, health, investigations, remediations, scans, summary, system
from backend.security import install_log_redaction
from database import init_db

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
install_log_redaction()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()  # raises a clear DatabaseConfigError if PostgreSQL is not reachable
    yield


app = FastAPI(
    title="AI-Powered Security Engineer for CI/CD",
    description="Detect -> Investigate -> Remediate -> Verify. Stores normalized findings from Semgrep, "
                "Gitleaks, Trivy and Checkov; investigates them with a LangGraph workflow grounded in RAG; "
                "proposes patches that a human approves; re-validates them in a sandbox; and opens draft "
                "GitHub pull requests.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.exception_handler(OperationalError)
async def database_unavailable(request: Request, exc: OperationalError):
    return JSONResponse(status_code=503, content={"detail": "Database is unavailable. Is PostgreSQL running?"})


app.include_router(health.router)
app.include_router(findings.router)
app.include_router(analysis.router)
app.include_router(summary.router)
app.include_router(scans.router)
app.include_router(investigations.router)
app.include_router(remediations.router)
app.include_router(system.router)
