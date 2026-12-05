"""LangGraph investigation workflow (one finding per run).

    START
      -> receive_finding          validate the normalized finding
      -> investigate_code         read the file safely, enclosing function/block, taint signals
      -> retrieve_knowledge       RAG: CWE -> OWASP -> semantic (pgvector)
      -> analyze_vulnerability    LLM structured analysis, or deterministic fallback
      -> prioritize               transparent risk score + P1..P4
      -> [route] ------------------------------------------------+
           code available?                                        |
      -> generate_remediation     LLM patch, or rule template     |
      -> validate_remediation     syntax / structure / size / dangerous calls / secrets
      -> [route]                                                  |
           valid rule template    -> finalize (proposal_ready)    |
           valid LLM patch        -> self_verify (sandbox re-scan + tests before a human sees it)
                                       RESOLVED -> finalize, otherwise feedback -> generate_remediation
           LLM patch invalid, retries left -> generate_remediation (with the validator's feedback)
           LLM retries exhausted  -> generate_remediation (rule template)
           nothing valid          -> finalize (manual_review)     |
      -> finalize  <----------------------------------------------+
    END

The graph never applies a patch. Its output is a proposal in status
"PENDING" approval; only a human approval (API / dashboard) passes it on to
the remediation workflow (agent/remediation_graph.py).
"""
from __future__ import annotations

import operator
import time
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, TypedDict

from langchain_core.runnables import RunnableConfig
from langgraph.graph import END, START, StateGraph

from agent.analysis import fallback_analysis, llm_analysis
from agent.code_context import CodeContext, build_code_context, language_for, read_source
from agent.prioritization import score_finding
from backend.services.llm import LLMError
from normalizer.schema import NormalizedFinding
from rag.embeddings import EmbeddingError
from rag.retrieval import RetrievalError, retrieve_for_finding
from remediation.llm_patch import generate_llm_patch
from remediation.patching import validate_patch
from remediation.rules import NotFixable, generate_rule_based
from remediation.verification import VerificationError, verify_patch

MAX_LLM_PATCH_ATTEMPTS = 2


class InvestigationState(TypedDict, total=False):
    finding: dict[str, Any]
    code_context: dict[str, Any]
    retrieved: list[dict[str, Any]]
    analysis: dict[str, Any]
    generated_by: str
    provider: str
    risk: dict[str, Any]
    proposal: dict[str, Any] | None
    validation: dict[str, Any] | None
    llm_patch_attempts: int
    rules_attempted: bool
    patch_feedback: list[str]
    self_check: dict[str, Any] | None
    remediation_error: str | None
    status: str
    steps: Annotated[list[dict[str, Any]], operator.add]
    notes: Annotated[list[str], operator.add]


def _cfg(config: RunnableConfig, key: str, default: Any = None) -> Any:
    return (config.get("configurable") or {}).get(key, default)


def _step(node: str, started: float, outcome: str, detail: str = "") -> list[dict[str, Any]]:
    return [{"node": node, "outcome": outcome, "detail": detail[:500],
             "duration_ms": int((time.perf_counter() - started) * 1000)}]


def _finding(state: InvestigationState) -> NormalizedFinding:
    return NormalizedFinding.model_validate(state["finding"])


# ---------------- nodes ----------------

def receive_finding(state: InvestigationState) -> dict:
    t = time.perf_counter()
    finding = _finding(state)  # raises on an invalid finding: the run fails loudly
    return {"finding": finding.model_dump(mode="json"), "llm_patch_attempts": 0, "rules_attempted": False,
            "patch_feedback": [], "proposal": None, "validation": None,
            "steps": _step("receive_finding", t, "ok", f"{finding.scanner} {finding.rule_id} ({finding.severity.value})")}


def investigate_code(state: InvestigationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    ctx = build_code_context(Path(_cfg(config, "source_root")), _finding(state))
    detail = (f"{ctx.language}; region {ctx.region_name or '-'} lines {ctx.region_start}-{ctx.region_end}; "
              f"untrusted input: {', '.join(ctx.untrusted_sources) or 'none found'}") if ctx.available \
        else "; ".join(ctx.notes)
    return {"code_context": ctx.to_dict(),
            "steps": _step("investigate_code", t, "ok" if ctx.available else "no_source", detail)}


def retrieve_knowledge(state: InvestigationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    db = _cfg(config, "db")
    try:
        chunks = [c.model_dump() for c in retrieve_for_finding(db, _finding(state))]
    except (RetrievalError, EmbeddingError) as exc:
        return {"retrieved": [], "notes": [f"Retrieval unavailable: {exc}"],
                "steps": _step("retrieve_knowledge", t, "failed", str(exc))}
    kinds = sorted({c["match_type"] for c in chunks})
    return {"retrieved": chunks,
            "steps": _step("retrieve_knowledge", t, "ok" if chunks else "empty",
                           f"{len(chunks)} chunk(s) via {', '.join(kinds) or 'nothing'}: "
                           f"{', '.join(sorted({c['doc_id'] for c in chunks}))}")}


def analyze_vulnerability(state: InvestigationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    finding, llm = _finding(state), _cfg(config, "llm")
    notes: list[str] = []
    if llm is not None:
        try:
            analysis = llm_analysis(llm, finding, state.get("code_context", {}), state.get("retrieved", []))
            return {"analysis": analysis.model_dump(), "generated_by": "llm", "provider": llm.name,
                    "steps": _step("analyze_vulnerability", t, "ok", f"LLM analysis by {llm.name}")}
        except LLMError as exc:
            notes.append(f"LLM analysis failed ({exc}); used the knowledge-base fallback.")
    analysis = fallback_analysis(finding, state.get("code_context", {}), state.get("retrieved", []))
    return {"analysis": analysis.model_dump(), "generated_by": "fallback",
            "provider": "knowledge-base fallback (no LLM)", "notes": notes,
            "steps": _step("analyze_vulnerability", t, "fallback", notes[0] if notes else "no LLM configured")}


def prioritize(state: InvestigationState) -> dict:
    t = time.perf_counter()
    analysis = state.get("analysis", {})
    llm_severity = analysis.get("severity_assessment") if state.get("generated_by") == "llm" else None
    risk = score_finding(_finding(state), state.get("code_context", {}), llm_severity,
                         analysis.get("severity_justification"))
    return {"risk": risk,
            "steps": _step("prioritize", t, "ok", f"score {risk['score']} -> {risk['priority']} ({risk['exploitability']})")}


def generate_remediation(state: InvestigationState, config: RunnableConfig) -> dict:
    t = time.perf_counter()
    finding, llm = _finding(state), _cfg(config, "llm")
    try:
        source = read_source(Path(_cfg(config, "source_root")), finding.file_path)
    except Exception as exc:  # unreadable/unsafe path: nothing to patch
        return {"remediation_error": f"source not readable: {exc}", "rules_attempted": True,
                "steps": _step("generate_remediation", t, "failed", str(exc))}

    attempts = state.get("llm_patch_attempts", 0)
    use_llm = (llm is not None and _cfg(config, "strategy", "llm-first") == "llm-first"
               and attempts < MAX_LLM_PATCH_ATTEMPTS and finding.category != "secret")
    if use_llm:
        ctx = CodeContext(**state["code_context"])
        guidance = " ".join(c["content"] for c in state.get("retrieved", [])
                            if c.get("section", "").lower() == "secure coding practice")[:1500]
        guidance = guidance or state.get("analysis", {}).get("remediation", "")
        try:
            proposal = generate_llm_patch(llm, finding, ctx, guidance, source, state.get("patch_feedback"))
            return {"proposal": proposal.to_dict(), "llm_patch_attempts": attempts + 1, "remediation_error": None,
                    "steps": _step("generate_remediation", t, "ok", f"LLM patch attempt {attempts + 1} by {llm.name}")}
        except (LLMError, ValueError, SyntaxError) as exc:
            return {"proposal": None, "llm_patch_attempts": attempts + 1, "remediation_error": str(exc),
                    "patch_feedback": [*state.get("patch_feedback", []), str(exc)],
                    "steps": _step("generate_remediation", t, "failed", f"LLM attempt {attempts + 1}: {exc}")}

    related = [NormalizedFinding.model_validate(r) for r in _cfg(config, "related_findings", [])]
    try:
        proposal = generate_rule_based(source, finding, related)
    except NotFixable as exc:
        return {"proposal": None, "rules_attempted": True, "remediation_error": str(exc),
                "steps": _step("generate_remediation", t, "not_fixable", str(exc))}
    return {"proposal": proposal.to_dict(), "rules_attempted": True, "remediation_error": None,
            "steps": _step("generate_remediation", t, "ok", "rule-based template")}


def validate_remediation(state: InvestigationState) -> dict:
    t = time.perf_counter()
    data = state.get("proposal")
    if not data:
        return {"validation": None, "steps": _step("validate_remediation", t, "skipped", "no proposal to validate")}
    from remediation.patching import PatchProposal

    proposal = PatchProposal(**{k: data[k] for k in ("file_path", "original_file", "patched_file", "explanation",
                                                       "generated_by", "provider", "behaviour_change")})
    result = validate_patch(proposal, language_for(proposal.file_path))
    failed = [f"{c['name']}: {c['detail']}" for c in result["checks"] if not c["passed"]]
    update: dict[str, Any] = {"validation": result,
                              "steps": _step("validate_remediation", t, "passed" if result["passed"] else "rejected",
                                             "all checks passed" if result["passed"] else "; ".join(failed))}
    if not result["passed"]:
        update["proposal"] = None
        update["patch_feedback"] = [*state.get("patch_feedback", []), *failed]
    return update


def self_verify(state: InvestigationState, config: RunnableConfig) -> dict:
    """LLM patches are untrusted until proven: re-scan and test them in a sandbox
    now, so a human is only ever asked to approve a patch that verifiably works."""
    t = time.perf_counter()
    data = state["proposal"]
    finding = _finding(state)
    try:
        result = verify_patch(finding=finding, file_path=data["file_path"], patched_file=data["patched_file"],
                              original_sha256=data["original_sha256"], source_root=Path(_cfg(config, "source_root")),
                              target=_cfg(config, "scan_target"), workspace=Path(_cfg(config, "workspace")),
                              label="agent-selfcheck")
    except (VerificationError, OSError, ValueError) as exc:
        result = {"verdict": "ERROR", "summary": str(exc)}
    check = {"verdict": result["verdict"], "summary": result["summary"]}
    if result["verdict"] == "RESOLVED":
        return {"self_check": check,
                "steps": _step("self_verify", t, "RESOLVED", "sandbox re-scan and tests passed")}
    feedback = f"sandbox re-validation verdict {result['verdict']}: {result['summary']}"
    return {"self_check": check, "proposal": None,
            "patch_feedback": [*state.get("patch_feedback", []), feedback],
            "steps": _step("self_verify", t, result["verdict"], feedback)}


def finalize(state: InvestigationState) -> dict:
    t = time.perf_counter()
    if state.get("proposal"):
        status = "proposal_ready"
        detail = f"{state['proposal']['generated_by']} patch awaiting human approval"
    else:
        status = "manual_review"
        detail = state.get("remediation_error") or "no automatic fix could be validated"
    return {"status": status, "steps": _step("finalize", t, status, detail)}


# ---------------- routing ----------------

def route_after_prioritize(state: InvestigationState) -> str:
    ctx = state.get("code_context", {})
    return "generate_remediation" if ctx.get("available") else "finalize"


def route_after_generate(state: InvestigationState) -> str:
    if state.get("proposal"):
        return "validate_remediation"
    if not state.get("rules_attempted"):
        return "generate_remediation"   # LLM failed: retry (feedback) or fall back to rules
    return "finalize"


def route_after_validate(state: InvestigationState, config: RunnableConfig) -> str:
    proposal = state.get("proposal")
    if proposal:
        if proposal["generated_by"] == "llm" and _cfg(config, "self_verify", True):
            return "self_verify"
        return "finalize"
    if not state.get("rules_attempted"):
        return "generate_remediation"
    return "finalize"


def route_after_self_verify(state: InvestigationState) -> str:
    if state.get("proposal"):
        return "finalize"
    return "finalize" if state.get("rules_attempted") else "generate_remediation"


@lru_cache(maxsize=1)
def build_investigation_graph():
    graph = StateGraph(InvestigationState)
    graph.add_node("receive_finding", receive_finding)
    graph.add_node("investigate_code", investigate_code)
    graph.add_node("retrieve_knowledge", retrieve_knowledge)
    graph.add_node("analyze_vulnerability", analyze_vulnerability)
    graph.add_node("prioritize", prioritize)
    graph.add_node("generate_remediation", generate_remediation)
    graph.add_node("validate_remediation", validate_remediation)
    graph.add_node("self_verify", self_verify)
    graph.add_node("finalize", finalize)

    graph.add_edge(START, "receive_finding")
    graph.add_edge("receive_finding", "investigate_code")
    graph.add_edge("investigate_code", "retrieve_knowledge")
    graph.add_edge("retrieve_knowledge", "analyze_vulnerability")
    graph.add_edge("analyze_vulnerability", "prioritize")
    graph.add_conditional_edges("prioritize", route_after_prioritize,
                                ["generate_remediation", "finalize"])
    graph.add_conditional_edges("generate_remediation", route_after_generate,
                                ["validate_remediation", "generate_remediation", "finalize"])
    graph.add_conditional_edges("validate_remediation", route_after_validate,
                                ["self_verify", "finalize", "generate_remediation"])
    graph.add_conditional_edges("self_verify", route_after_self_verify, ["finalize", "generate_remediation"])
    graph.add_edge("finalize", END)
    return graph.compile()


def run_investigation(finding: dict[str, Any], *, db: Any, source_root: Path, llm: Any = None,
                      related_findings: list[dict[str, Any]] | None = None,
                      strategy: str = "llm-first", scan_target: str | None = None,
                      workspace: Path | None = None, self_verify: bool = True) -> InvestigationState:
    from backend.config import get_settings

    settings = get_settings()
    graph = build_investigation_graph()
    return graph.invoke(
        {"finding": finding, "steps": [], "notes": []},
        config={"configurable": {"db": db, "llm": llm, "source_root": str(source_root),
                                 "related_findings": related_findings or [], "strategy": strategy,
                                 "scan_target": scan_target or settings.scan_target,
                                 "workspace": str(workspace or settings.workspace_dir),
                                 "self_verify": self_verify},
                "recursion_limit": 30},
    )


def mermaid() -> str:
    """Mermaid diagram of the compiled graph (shown in the dashboard and docs)."""
    return build_investigation_graph().get_graph().draw_mermaid()
