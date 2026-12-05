"""LangGraph investigation workflow: real graph, scripted LLM, real RAG store (hash embedder)."""
import json
import shutil
from pathlib import Path

import pytest

from agent.graph import MAX_LLM_PATCH_ATTEMPTS, build_investigation_graph, run_investigation
from backend.services.llm import LLMError
from rag.ingestion import ingest
from tests.fakes import ScriptedLLM

ROOT = Path(__file__).resolve().parent.parent
SCANNERS = all(shutil.which(b) for b in ("semgrep", "gitleaks"))

GOOD_ANALYSIS = {"root_cause": "request.args value concatenated into SQL in search().",
                 "impact": "Read the whole products table.", "attack_scenario": "q=' OR 1=1 --",
                 "exploitability": "high", "severity_assessment": "CRITICAL",
                 "severity_justification": "internet-facing route", "risk_classification": "Injection",
                 "remediation": "Use parameterized queries."}


def _finding(findings, **kw):
    f = next(f for f in findings if all(getattr(f, k) == v for k, v in kw.items()))
    return f.model_dump(mode="json")


def _nodes(state):
    return [s["node"] for s in state["steps"]]


def test_graph_structure_has_conditional_routing_and_a_retry_loop():
    graph = build_investigation_graph().get_graph()
    assert {"receive_finding", "investigate_code", "retrieve_knowledge", "analyze_vulnerability", "prioritize",
            "generate_remediation", "validate_remediation", "self_verify", "finalize"} <= set(graph.nodes)
    conditional = {(e.source, e.target) for e in graph.edges if e.conditional}
    assert ("validate_remediation", "generate_remediation") in conditional          # retry loop
    assert ("generate_remediation", "generate_remediation") in conditional          # LLM -> rules fallback
    assert ("prioritize", "finalize") in conditional                                # no code -> skip patching


def test_without_llm_every_step_runs_and_a_rule_patch_is_proposed(db, normalized_findings):
    ingest(db)
    state = run_investigation(_finding(normalized_findings, cwe="CWE-89", line_number=39), db=db, source_root=ROOT)
    assert _nodes(state) == ["receive_finding", "investigate_code", "retrieve_knowledge", "analyze_vulnerability",
                             "prioritize", "generate_remediation", "validate_remediation", "finalize"]
    assert state["status"] == "proposal_ready" and state["generated_by"] == "fallback"
    assert state["code_context"]["region_name"] == "search"
    assert state["code_context"]["untrusted_sources"] == ["request.args"]
    assert {c["doc_id"] for c in state["retrieved"]} == {"cwe-89-sql-injection"}
    assert state["risk"]["priority"] == "P1" and state["risk"]["exploitability"] == "high"
    assert state["proposal"]["generated_by"] == "rule-based"
    assert "LIKE ?" in state["proposal"]["patched_file"]


def test_llm_analysis_is_used_and_adjusts_risk_within_bounds(db, normalized_findings):
    ingest(db)
    llm = ScriptedLLM([GOOD_ANALYSIS, LLMError("patch step down")] * 3)
    state = run_investigation(_finding(normalized_findings, cwe="CWE-79"), db=db, source_root=ROOT, llm=llm,
                              self_verify=False)
    assert state["generated_by"] == "llm" and state["analysis"]["root_cause"].startswith("request.args")
    factor = next(f for f in state["risk"]["factors"] if f["factor"].startswith("AI severity"))
    assert factor["effect"] == "+1.5"            # MEDIUM -> CRITICAL moves the score one bounded step
    assert "SECURITY CONTEXT" in llm.calls[0][1] and "<code>" in llm.calls[0][1]


def test_invalid_llm_patches_retry_with_feedback_then_fall_back_to_rules(db, normalized_findings):
    ingest(db)
    source_lines = (ROOT / "test-repo/app.py").read_text().splitlines()
    start = next(i for i, l in enumerate(source_lines, 1) if l.startswith("def search"))
    bad_patch = {"start_line": start + 4, "end_line": start + 4, "replacement": "query = (", "explanation": "x"}
    llm = ScriptedLLM([GOOD_ANALYSIS, bad_patch, bad_patch])
    state = run_investigation(_finding(normalized_findings, cwe="CWE-89", line_number=39), db=db, source_root=ROOT,
                              llm=llm)
    outcomes = [(s["node"], s["outcome"]) for s in state["steps"]]
    assert outcomes.count(("validate_remediation", "rejected")) == MAX_LLM_PATCH_ATTEMPTS
    assert "YOUR PREVIOUS ATTEMPT WAS REJECTED" in llm.calls[-1][1]        # feedback reached the model
    assert state["proposal"]["generated_by"] == "rule-based" and state["status"] == "proposal_ready"


def test_llm_patch_outside_the_shown_code_is_refused(db, normalized_findings):
    ingest(db)
    far = {"start_line": 1, "end_line": 2, "replacement": "import os\n", "explanation": "x"}
    llm = ScriptedLLM([GOOD_ANALYSIS, far, far])
    state = run_investigation(_finding(normalized_findings, cwe="CWE-89", line_number=39), db=db, source_root=ROOT,
                              llm=llm)
    assert any("outside the code shown" in s["detail"] for s in state["steps"])
    assert state["proposal"]["generated_by"] == "rule-based"


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed for self-verification")
def test_valid_llm_patch_is_self_verified_in_a_sandbox(db, normalized_findings):
    ingest(db)
    lines = (ROOT / "test-repo/app.py").read_text().splitlines()
    line = next(i for i, l in enumerate(lines, 1) if 'return f"<h1>Hello {name}</h1>"' in l)
    good = {"start_line": line, "end_line": line, "replacement": '    return f"<h1>Hello {html.escape(name)}</h1>"',
            "add_imports": ["import html"], "explanation": "escape output", "behaviour_change": ""}
    state = run_investigation(_finding(normalized_findings, cwe="CWE-79"), db=db, source_root=ROOT,
                              llm=ScriptedLLM([GOOD_ANALYSIS, good]))
    assert ("self_verify", "RESOLVED") in [(s["node"], s["outcome"]) for s in state["steps"]]
    assert state["proposal"]["generated_by"] == "llm"


@pytest.mark.skipif(not SCANNERS, reason="Semgrep/Gitleaks needed for self-verification")
def test_llm_patch_that_breaks_behaviour_is_caught_by_self_verification(db, normalized_findings):
    ingest(db)
    lines = (ROOT / "test-repo/app.py").read_text().splitlines()
    line = next(i for i, l in enumerate(lines, 1) if 'return f"<h1>Hello {name}</h1>"' in l)
    breaks_greeting = {"start_line": line, "end_line": line, "replacement": '    return "<h1>Hello</h1>"',
                       "explanation": "removed the name"}
    state = run_investigation(_finding(normalized_findings, cwe="CWE-79"), db=db, source_root=ROOT,
                              llm=ScriptedLLM([GOOD_ANALYSIS, breaks_greeting, breaks_greeting]))
    verdicts = [s["outcome"] for s in state["steps"] if s["node"] == "self_verify"]
    assert verdicts and all(v != "RESOLVED" for v in verdicts)
    assert state["proposal"]["generated_by"] == "rule-based"    # the human never sees the broken patch


def test_secret_findings_are_never_sent_to_the_llm_for_patching(db, normalized_findings):
    ingest(db)
    llm = ScriptedLLM([GOOD_ANALYSIS])
    state = run_investigation(_finding(normalized_findings, scanner="Gitleaks"), db=db, source_root=ROOT, llm=llm)
    assert len(llm.calls) == 1                                    # analysis only
    assert "FAKE_API_KEY" not in json.dumps(llm.calls)            # literals masked in the prompt
    assert state["proposal"]["generated_by"] == "rule-based"


def test_unreadable_location_goes_to_manual_review(db, normalized_findings):
    finding = _finding(normalized_findings, cwe="CWE-89", line_number=39)
    finding["file_path"] = "../../etc/passwd"
    state = run_investigation(finding, db=db, source_root=ROOT)
    assert state["status"] == "manual_review" and not state["code_context"]["available"]
    assert "generate_remediation" not in _nodes(state)
