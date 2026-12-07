"""Risk scoring and prioritisation.

The score is deliberately transparent: every factor that moved it is returned,
so the dashboard can show WHY a finding is P1. The LLM may argue for a
different severity, but it can only move the score by one bounded step and
its justification is recorded next to the factor.

    score = base(severity) x exploitability x exposure  (+ adjustments), clamped to 0..10
    P1 >= 8.0   fix now        P2 >= 6.0   fix this sprint
    P3 >= 3.5   plan           P4 <  3.5   backlog / accept
"""
from __future__ import annotations

from typing import Any

BASE = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.5}
PRIORITY_THRESHOLDS = [(8.0, "P1"), (6.0, "P2"), (3.5, "P3")]
PRIORITY_LABEL = {"P1": "Fix immediately", "P2": "Fix this sprint", "P3": "Plan remediation", "P4": "Backlog"}


def _priority(score: float) -> str:
    for threshold, label in PRIORITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "P4"


def exploitability(finding: Any, code_context: dict[str, Any]) -> tuple[str, float, str]:
    """(level, multiplier, reason) from what the code investigation found."""
    category = getattr(finding, "category", None) or "sast"
    if category == "secret":
        return "high", 1.1, "A credential in the repository is usable by anyone with read access and stays in git history."
    if category in ("dependency", "container"):
        if getattr(finding, "fixed_version", None):
            return "medium", 1.0, "Publicly known CVE with a published fix; exploitability depends on how the library is used."
        return "medium", 0.9, "Publicly known CVE without a published fix yet."
    if category == "iac":
        if code_context.get("internet_facing"):
            return "high", 1.05, "The resource is reachable from the internet once deployed."
        return "low", 0.85, "Misconfiguration in infrastructure code; it matters once the configuration is deployed."
    # sast
    if code_context.get("untrusted_input") and code_context.get("internet_facing"):
        return "high", 1.1, ("Untrusted request data ("
                             + ", ".join(code_context.get("untrusted_sources", [])[:3])
                             + ") reaches the vulnerable call inside an HTTP route.")
    if code_context.get("untrusted_input"):
        return "medium", 1.0, "Untrusted input reaches the vulnerable call."
    if code_context.get("available"):
        return "low", 0.8, "No untrusted input source was found in the enclosing function."
    return "unknown", 0.9, "Source code was not available to the investigation."


def score_finding(finding: Any, code_context: dict[str, Any],
                  llm_severity: str | None = None, llm_reason: str | None = None) -> dict[str, Any]:
    severity = str(getattr(finding, "severity", "MEDIUM")).split(".")[-1].upper()
    base = BASE.get(severity, 5.0)
    level, multiplier, reason = exploitability(finding, code_context)
    factors = [
        {"factor": f"Scanner severity {severity}", "effect": f"base {base}"},
        {"factor": f"Exploitability: {level}", "effect": f"x{multiplier}", "reason": reason},
    ]
    score = base * multiplier

    if getattr(finding, "category", None) in ("dependency", "container") and not getattr(finding, "fixed_version", None):
        factors.append({"factor": "No fix available", "effect": "-0.5",
                        "reason": "Cannot be resolved by upgrading yet; needs a compensating control."})
        score -= 0.5

    llm_severity = (llm_severity or "").upper()
    if llm_severity in BASE and llm_severity != severity:
        # One bounded step towards the AI's assessment, never a free override.
        step = max(-1.5, min(1.5, (BASE[llm_severity] - base) / 2))
        factors.append({"factor": f"AI severity assessment: {llm_severity}", "effect": f"{step:+.1f}",
                        "reason": (llm_reason or "")[:300]})
        score += step

    score = round(max(0.0, min(10.0, score)), 1)
    priority = _priority(score)
    return {"score": score, "priority": priority, "priority_label": PRIORITY_LABEL[priority],
            "exploitability": level, "factors": factors}
