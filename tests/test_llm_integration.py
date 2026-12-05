"""OPT-IN test against a REAL OpenAI-compatible LLM (hosted API or local Ollama).

Skipped unless LLM_INTEGRATION=1 and LLM_INTEGRATION_MODEL are set, e.g.

    LLM_INTEGRATION=1 LLM_INTEGRATION_BASE_URL=http://127.0.0.1:11434/v1 \\
    LLM_INTEGRATION_MODEL=qwen2.5-coder:3b python -m pytest tests/test_llm_integration.py -v

(conftest clears LLM_* so the normal suite never calls a model; this test uses its own variables.)
It checks the integration contract - a real model answers, the reply is parsed and
validated, and the workflow completes - not the quality of a particular model.
"""
import os
from pathlib import Path

import pytest

from agent.analysis import llm_analysis
from agent.graph import run_investigation
from backend.services.llm import OpenAICompatibleProvider
from rag.ingestion import ingest

ROOT = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(
    os.getenv("LLM_INTEGRATION") != "1" or not os.getenv("LLM_INTEGRATION_MODEL"),
    reason="real-LLM test is opt-in: set LLM_INTEGRATION=1 and LLM_INTEGRATION_MODEL")


@pytest.fixture(scope="module")
def llm():
    return OpenAICompatibleProvider(os.getenv("LLM_INTEGRATION_API_KEY", ""), os.environ["LLM_INTEGRATION_MODEL"],
                                    os.getenv("LLM_INTEGRATION_BASE_URL", "https://api.openai.com/v1"),
                                    timeout=300, max_retries=1)


def test_real_model_returns_parseable_json(llm):
    reply = llm.complete_json("Reply with one JSON object only.",
                              'Return {"cwe": "<the CWE id of SQL injection, like CWE-123>"}')
    assert "89" in str(reply.get("cwe"))


def test_real_model_structured_analysis(db, normalized_findings, llm):
    ingest(db)
    finding = next(f for f in normalized_findings if f.cwe == "CWE-89")
    state = run_investigation(finding.model_dump(mode="json"), db=db, source_root=ROOT, llm=llm)
    assert state["status"] in ("proposal_ready", "manual_review")
    analysis_step = next(s for s in state["steps"] if s["node"] == "analyze_vulnerability")
    # Either the model produced a schema-valid analysis, or the failure was caught and labelled.
    assert analysis_step["outcome"] in ("ok", "fallback")
    if state["generated_by"] == "llm":
        assert state["analysis"]["root_cause"] and state["analysis"]["severity_assessment"] in \
            ("CRITICAL", "HIGH", "MEDIUM", "LOW")
    # Whatever the model wrote, a proposal only exists if it passed validation (and self-verification).
    if state.get("proposal"):
        assert state["validation"]["passed"]


def test_direct_analysis_call(normalized_findings, llm):
    finding = next(f for f in normalized_findings if f.cwe == "CWE-78")
    analysis = llm_analysis(llm, finding, {"region_code": finding.evidence, "untrusted_sources": ["request.args"],
                                           "internet_facing": True}, [])
    assert analysis.remediation
