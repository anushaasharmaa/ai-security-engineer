"""
Security operations dashboard for the AI Security Engineer project.

    streamlit run dashboard/app.py

Talks to the FastAPI backend over HTTP only (no database access). Every button
calls a real API endpoint: scans, LangGraph investigations, approval/rejection,
sandbox re-validation and draft pull requests.
"""
from __future__ import annotations

import html
import os

import altair as alt
import httpx
import pandas as pd
import streamlit as st
from dotenv import load_dotenv

load_dotenv()
API_URL = os.getenv("API_URL", "http://localhost:8000").rstrip("/")
API_TOKEN = os.getenv("API_AUTH_TOKEN", "").strip()
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]
SCANNERS = ["Semgrep", "Gitleaks", "Trivy", "Checkov"]
CATEGORIES = ["sast", "secret", "dependency", "container", "iac"]
STATUSES = ["OPEN", "IN_REMEDIATION", "RESOLVED", "IGNORED"]

st.set_page_config(page_title="Security Dashboard", page_icon="🔐", layout="wide",
                   initial_sidebar_state="expanded")

# ── Styling (same visual identity as the midterm dashboard) ───────────────────
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap');
html, body, [class*="css"] { font-family: 'Inter', sans-serif; }
.stApp { background-color: #111318; color: #d4d8e1; }
section[data-testid="stSidebar"] { background-color: #1a1d24 !important; border-right: 1px solid #2a2d35; }
.block-container { padding-top: 1.5rem !important; }
.pill { display:inline-block; font-size:0.72rem; font-weight:600; padding:2px 9px; border-radius:99px; letter-spacing:0.04em; }
.pill-CRITICAL { background:#3d1212; color:#f87171; border:1px solid #7f1d1d; }
.pill-HIGH     { background:#3a1f08; color:#fb923c; border:1px solid #7c2d12; }
.pill-MEDIUM   { background:#362904; color:#fbbf24; border:1px solid #78350f; }
.pill-LOW      { background:#0d2d17; color:#4ade80; border:1px solid #14532d; }
.pill-neutral  { background:#1e2028; color:#9ca3af; border:1px solid #374151; }
.pill-good     { background:#0c2a1a; color:#4ade80; border:1px solid #166534; }
.pill-warn     { background:#271e08; color:#fbbf24; border:1px solid #854d0e; }
.pill-bad      { background:#3d1212; color:#f87171; border:1px solid #7f1d1d; }
.infobox { background:#1a1d24; border:1px solid #2a2d35; border-radius:8px; padding:14px 16px; margin-bottom:10px;
           font-size:0.85rem; line-height:1.6; color:#c9cdd8; }
.infobox-label { font-size:0.68rem; font-weight:600; text-transform:uppercase; letter-spacing:0.07em; color:#6b7280; margin-bottom:5px; }
div[data-testid="stCodeBlock"] pre { background:#0d1015 !important; border:1px solid #2a2d35 !important; border-radius:6px !important;
    font-family:'JetBrains Mono', monospace !important; font-size:0.78rem !important; }
div[data-testid="stMetric"] { background:#1a1d24; border:1px solid #2a2d35; border-radius:8px; padding:10px 14px; }
div[data-testid="stMetricLabel"] p { font-size:0.72rem !important; color:#6b7280 !important; text-transform:uppercase; letter-spacing:0.06em; }
.chunk { background:#161820; border:1px solid #2a2d35; border-radius:8px; padding:12px 14px; margin-bottom:10px;
         font-size:0.83rem; color:#9ca3af; line-height:1.55; }
.gen-badge { display:inline-block; font-size:0.72rem; padding:3px 10px; border-radius:6px; margin-bottom:12px; font-weight:500; }
.gen-llm      { background:#0c2a1a; color:#4ade80; border:1px solid #166534; }
.gen-fallback { background:#1e2028; color:#9ca3af; border:1px solid #374151; }
.note { background:#271e08; border:1px solid #854d0e; border-radius:6px; padding:10px 14px; font-size:0.82rem; color:#fbbf24; margin-bottom:10px; }
.muted { color:#6b7280; font-size:0.8rem; }
hr { border-color:#2a2d35 !important; margin:1.2rem 0 !important; }
</style>
""", unsafe_allow_html=True)

SEV_ICON = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢"}
VERDICT_PILL = {"RESOLVED": "good", "PARTIALLY_RESOLVED": "warn", "UNRESOLVED": "bad", "ERROR": "bad"}
BAR = "#3987e5"          # categorical slot 1 (dark mode) - single-series bars
SURFACE = "#111318"
INK, INK_MUTED, GRID = "#d4d8e1", "#9ca3af", "#2a2d35"


def esc(value) -> str:
    """Everything shown through unsafe_allow_html is escaped first (scanner output is untrusted)."""
    return html.escape(str(value if value is not None else "—"))


def pill(text: str, kind: str | None = None) -> str:
    return f'<span class="pill pill-{kind or text}">{esc(text)}</span>'


def infobox(label: str, value: str, mono: bool = False) -> None:
    body = f"<code style=\"font-family:'JetBrains Mono',monospace;font-size:0.78rem;color:#93c5fd\">{esc(value)}</code>" \
        if mono else esc(value)
    st.markdown(f'<div class="infobox"><div class="infobox-label">{esc(label)}</div>{body}</div>',
                unsafe_allow_html=True)


# ── API client ────────────────────────────────────────────────────────────────

class ApiError(Exception):
    pass


def _headers() -> dict[str, str]:
    return {"X-API-Key": API_TOKEN} if API_TOKEN else {}


def _handle(response):
    if response.status_code >= 400:
        try:
            detail = response.json().get("detail", response.text)
        except ValueError:
            detail = response.text
        raise ApiError(f"API {response.status_code} — {detail}")
    return response.json()


def _unreachable(exc: Exception) -> ApiError:
    return ApiError(f"Cannot reach the API at {API_URL}. Start it with: uvicorn backend.main:app")


def api_get(path: str, **params):
    try:
        response = httpx.get(f"{API_URL}{path}", params=params or None, timeout=60)
    except httpx.HTTPError as exc:
        raise _unreachable(exc) from exc
    return _handle(response)


def api_post(path: str, json: dict | None = None, params: dict | None = None, timeout: float = 900):
    try:
        response = httpx.post(f"{API_URL}{path}", json=json, params=params, headers=_headers(), timeout=timeout)
    except httpx.HTTPError as exc:
        raise _unreachable(exc) from exc
    return _handle(response)


@st.cache_data(ttl=10, show_spinner=False)
def load_overview():
    return api_get("/summary"), api_get("/findings", limit=1000), api_get("/stats")


@st.cache_data(ttl=30, show_spinner=False)
def load_config():
    return api_get("/config/status")


@st.cache_data(ttl=300, show_spinner="Retrieving security context…")
def load_analysis(finding_id: str):
    return api_get(f"/findings/{finding_id}/analysis")


def load_investigation(finding_id: str):
    try:
        return api_get(f"/findings/{finding_id}/investigation")
    except ApiError as exc:
        if "404" in str(exc):
            return None
        raise


def refresh() -> None:
    # The advisory explanation (an LLM call) stays cached: actions don't change it.
    load_overview.clear()
    load_config.clear()


def run_action(label: str, fn, *args, **kwargs):
    """Run an API action, remember its result for the next rerun, refresh data."""
    try:
        with st.spinner(label):
            result = fn(*args, **kwargs)
    except ApiError as exc:
        st.session_state["flash"] = ("error", str(exc))
        return None
    refresh()
    return result


# ── Charts (single-series bars in one hue; heatmap in one sequential ramp) ────

def _style(chart):
    return (chart.configure(background=SURFACE)
            .configure_view(strokeWidth=0)
            .configure_axis(labelColor=INK_MUTED, titleColor=INK_MUTED, gridColor=GRID, domainColor=GRID,
                            tickColor=GRID, labelFontSize=11, titleFontSize=11)
            .configure_title(color=INK, fontSize=13, anchor="start"))


def bar_chart(data: dict[str, int], title: str, order: list[str] | None = None, label: str = "Category"):
    if not data:
        return None
    frame = pd.DataFrame({label: list(data), "Findings": list(data.values())})
    sort = order if order else "-y"
    base = alt.Chart(frame, title=title, height=220)
    bars = base.mark_bar(color=BAR, cornerRadiusTopLeft=4, cornerRadiusTopRight=4, size=28).encode(
        x=alt.X(f"{label}:N", sort=sort, title=None, axis=alt.Axis(labelAngle=0)),
        y=alt.Y("Findings:Q", title=None, axis=alt.Axis(tickMinStep=1, grid=True)),
        tooltip=[alt.Tooltip(f"{label}:N"), alt.Tooltip("Findings:Q")])
    labels = base.mark_text(dy=-8, color=INK, fontSize=11).encode(
        x=alt.X(f"{label}:N", sort=sort), y="Findings:Q", text="Findings:Q")
    return _style(bars + labels)


def heatmap(matrix: dict[str, dict[str, int]]):
    rows = [{"Scanner": s, "Severity": sev, "Findings": matrix.get(s, {}).get(sev, 0)}
            for s in SCANNERS if s in matrix for sev in SEVERITIES]
    if not rows:
        return None
    frame = pd.DataFrame(rows)
    peak = max(frame["Findings"].max(), 1)
    base = alt.Chart(frame, title="Scanner × severity", height=200)
    cells = base.mark_rect(cornerRadius=4, stroke=SURFACE, strokeWidth=2).encode(
        x=alt.X("Severity:N", sort=SEVERITIES, title=None, axis=alt.Axis(labelAngle=0)),
        y=alt.Y("Scanner:N", sort=SCANNERS, title=None),
        color=alt.Color("Findings:Q", scale=alt.Scale(domain=[0, peak], range=["#1a1d24", "#3987e5"]),
                        legend=None),
        tooltip=["Scanner", "Severity", "Findings"])
    text = base.mark_text(fontSize=12, color=INK).encode(
        x=alt.X("Severity:N", sort=SEVERITIES), y=alt.Y("Scanner:N", sort=SCANNERS), text="Findings:Q")
    return _style(cells + text)


def show_chart(chart, caption: str | None = None):
    if chart is None:
        st.caption(caption or "No data yet.")
    else:
        st.altair_chart(chart, width="stretch")


# ── Header & sidebar ──────────────────────────────────────────────────────────

st.markdown("## 🔐 Security Dashboard")
st.caption("AI-Powered Security Engineer for CI/CD — Detect → Investigate → Remediate → Verify")

flash = st.session_state.pop("flash", None)
if flash:
    getattr(st, flash[0])(flash[1])

with st.sidebar:
    st.markdown("### ⚙️ Filters")
    severity_filter = st.multiselect("Severity", SEVERITIES, default=SEVERITIES, key="f_severity")
    scanner_filter = st.multiselect("Scanner", SCANNERS, default=SCANNERS, key="f_scanner")
    category_filter = st.multiselect("Category", CATEGORIES, default=CATEGORIES, key="f_category")
    status_filter = st.multiselect("Status", STATUSES, default=["OPEN", "IN_REMEDIATION"], key="f_status")
    search = st.text_input("Search (type, file, CWE, rule)", key="f_search")
    st.markdown("---")
    if st.button("↺ Refresh", width="stretch", key="refresh"):
        refresh()
        st.rerun()
    st.markdown("### 🛰️ Scan")
    scan_scanners = st.multiselect("Scanners to run", [s.lower() for s in SCANNERS],
                                   default=[s.lower() for s in SCANNERS], key="scan_scanners")
    if st.button("▶ Run security scan", width="stretch", key="run_scan", type="primary"):
        run = run_action("Running scanners on the target…", api_post, "/scans",
                         {"scanners": scan_scanners or None, "actor": "dashboard"})
        if run:
            if run["status"] == "completed":
                st.session_state["flash"] = (
                    "success", f"Scan #{run['id']} completed: {run['total']} finding(s), {run['created']} new, "
                               f"{len(run['resolved_ids'])} resolved since last scan.")
            else:
                st.session_state["flash"] = ("error", f"Scan #{run['id']} failed: {run['error']}")
        st.rerun()

try:
    summary, findings, stats = load_overview()
except ApiError as exc:
    st.error(str(exc))
    st.stop()

try:
    config = load_config()
except ApiError:
    config = None
with st.sidebar:
    st.markdown("---")
    if config:
        llm = config["llm"]
        st.markdown(f"""
<div style="font-size:0.75rem;color:#9ca3af;line-height:1.8">
<b style="color:#d4d8e1">API</b> {esc(API_URL)}<br>
<b style="color:#d4d8e1">LLM</b> {esc(llm['model']) if llm['configured'] else 'not configured (fallback)'}<br>
<b style="color:#d4d8e1">Embeddings</b> {esc(config['embedder'])}<br>
<b style="color:#d4d8e1">GitHub PRs</b> {esc(config['github']['repository']) if config['github']['configured'] else 'not configured'}<br>
<b style="color:#d4d8e1">Scanners</b> {esc(', '.join(k for k, v in config['scanners'].items() if v) or 'none')}<br>
<b style="color:#d4d8e1">Target</b> {esc(config['scan_target'])}
</div>""", unsafe_allow_html=True)

# ── Summary metrics (always visible) ──────────────────────────────────────────

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Total findings", summary["total"])
c2.metric("Critical", summary["critical"])
c3.metric("High", summary["high"])
c4.metric("Medium", summary["medium"])
c5.metric("Low", summary["low"])

tab_overview, tab_findings, tab_invest, tab_fix, tab_verify, tab_audit = st.tabs(
    ["📊 Overview", "🔎 Findings", "🧠 Investigation", "🛠️ Remediation", "✅ Verification", "📜 Audit log"],
    key="main_tabs")  # stateful: the open tab survives reruns triggered by buttons and inputs

# ── Overview ──────────────────────────────────────────────────────────────────

with tab_overview:
    verifications = stats.get("verifications", {})
    proposals = stats.get("proposals", {})
    d1, d2, d3, d4, d5 = st.columns(5)
    d1.metric("Investigated", stats.get("investigated", 0))
    d2.metric("Awaiting approval", proposals.get("PENDING", 0))
    d3.metric("Approved fixes", proposals.get("APPROVED", 0))
    d4.metric("Verified resolved", verifications.get("RESOLVED", 0))
    d5.metric("Draft PRs", stats.get("pull_requests", {}).get("CREATED", 0))
    if not findings:
        st.info("No findings stored yet. Click **Run security scan** in the sidebar "
                "(or run `python -m scripts.run_pipeline`).")
    else:
        left, right = st.columns(2)
        with left:
            show_chart(bar_chart({s: summary[s.lower()] for s in SEVERITIES}, "Findings by severity",
                                 SEVERITIES, "Severity"))
            show_chart(heatmap(stats.get("scanner_severity", {})))
        with right:
            show_chart(bar_chart(stats.get("by_scanner", {}), "Findings by scanner", label="Scanner"))
            show_chart(bar_chart(stats.get("by_category", {}), "Findings by category", label="Category"))
        left, right = st.columns(2)
        with left:
            show_chart(bar_chart(stats.get("priorities", {}), "Risk priority (investigated findings)",
                                 ["P1", "P2", "P3", "P4"], "Priority"),
                       "No investigations yet — open the Investigation tab.")
        with right:
            outcome = {"Resolved": verifications.get("RESOLVED", 0),
                       "Partially resolved": verifications.get("PARTIALLY_RESOLVED", 0),
                       "Unresolved": verifications.get("UNRESOLVED", 0), "Error": verifications.get("ERROR", 0)}
            show_chart(bar_chart(outcome if any(outcome.values()) else {}, "Re-validation outcomes",
                                 list(outcome), "Outcome"),
                       "No fixes verified yet — verify a proposal in the Remediation tab.")
        status_counts = stats.get("by_status", {})
        st.caption("Finding lifecycle: " + " · ".join(f"{k} {v}" for k, v in sorted(status_counts.items())))
    try:
        scans = api_get("/scans", limit=5)
    except ApiError:
        scans = []
    if scans:
        st.markdown("**Recent scans**")
        st.dataframe(pd.DataFrame([{
            "Scan": s["id"], "Status": s["status"], "Target": s["target"], "Scanners": ", ".join(s["scanners"]),
            "Findings": s["total"], "New": s["created"], "Resolved": len(s["resolved_ids"]),
            "Started": s["started_at"][:19].replace("T", " ")} for s in scans]),
            hide_index=True, width="stretch")

# ── Findings ──────────────────────────────────────────────────────────────────

def _matches(f: dict) -> bool:
    if f["severity"] not in severity_filter or f["scanner"] not in scanner_filter:
        return False
    if (f.get("category") or "sast") not in category_filter or f["status"] not in status_filter:
        return False
    if search:
        hay = " ".join(str(f.get(k) or "") for k in ("finding_type", "file_path", "cwe", "rule_id", "title",
                                                       "package_name", "resource")).lower()
        return search.lower() in hay
    return True


visible = [f for f in findings if _matches(f)]

with tab_findings:
    st.markdown(f"**Findings** — {len(visible)} shown / {len(findings)} total")
    if not findings:
        st.info("No findings stored yet. Click **Run security scan** in the sidebar.")
    elif not visible:
        st.warning("No findings match the current filters.")
    else:
        st.dataframe(pd.DataFrame([{
            "Scanner": f["scanner"], "Severity": f["severity"], "Finding Type": f["finding_type"],
            "File": f["file_path"] or f.get("resource") or "—", "Line": f["line_number"],
            "Status": f["status"], "CWE": f["cwe"] or "—", "Rule": (f["rule_id"] or "").split(".")[-1],
        } for f in visible]), hide_index=True, width="stretch",
            column_config={"Line": st.column_config.NumberColumn(width="small")})

        def _fmt(f: dict) -> str:
            where = f"{f['file_path']}:{f['line_number']}" if f["file_path"] else (f.get("resource") or "?")
            return f"{SEV_ICON.get(f['severity'], '⚪')} {f['finding_type']} — {where} [{f['scanner']}]"

        selected = st.selectbox("Inspect a finding", visible, format_func=_fmt, key="selected_finding")
        st.session_state["current_finding_id"] = selected["id"]
        left, right = st.columns([1, 1], gap="large")
        with left:
            st.markdown(f"##### {SEV_ICON.get(selected['severity'], '')} {esc(selected['title'])}")
            st.markdown(pill(selected["severity"]) + " " + pill(selected["status"], "neutral"),
                        unsafe_allow_html=True)
            a, b = st.columns(2)
            with a:
                infobox("Scanner", selected["scanner"])
                infobox("CWE", selected["cwe"] or "—")
            with b:
                infobox("Rule", (selected["rule_id"] or "—").split(".")[-1], mono=True)
                infobox("OWASP", selected.get("owasp") or "—")
            infobox("Location", f"{selected['file_path']}:{selected['line_number']}" if selected["file_path"]
                    else selected.get("resource") or "—", mono=True)
            if selected.get("package_name"):
                infobox("Package", f"{selected['package_name']} {selected['installed_version']} → "
                                   f"fixed in {selected.get('fixed_version') or 'no fix yet'} ({selected.get('cve')})")
            st.markdown("**Description**")
            st.markdown(f'<div style="font-size:0.85rem;color:#9ca3af;line-height:1.6">'
                        f'{esc(selected["description"] or "No description provided by the scanner.")}</div>',
                        unsafe_allow_html=True)
            st.markdown("**Evidence**")
            st.code(selected["evidence"] or "(no evidence available)",
                    language={"sast": "python", "iac": "hcl"}.get(selected.get("category") or "", "text"))
            if selected.get("references"):
                st.markdown("**References**")
                for ref in selected["references"][:6]:
                    st.markdown(f"- [{esc(ref)}]({ref})")
        with right:
            investigation = load_investigation(selected["id"])
            act1, act2 = st.columns(2)
            if act1.button("🧠 Investigate with AI agent", key="investigate_one", width="stretch",
                           type="primary"):
                result = run_action("Running the LangGraph investigation…", api_post,
                                    f"/findings/{selected['id']}/investigate", params={"actor": "dashboard"})
                if result:
                    st.session_state["flash"] = ("success", f"Investigation finished: {result['priority']} "
                                                            f"(risk {result['risk_score']}), {result['status']}.")
                st.rerun()
            if act2.button("🧩 Re-investigate (rule-based fix)", key="investigate_rules", width="stretch"):
                result = run_action("Running the investigation with the rule-based remediation…", api_post,
                                    f"/findings/{selected['id']}/investigate",
                                    params={"actor": "dashboard", "strategy": "rules-only"})
                if result:
                    st.session_state["flash"] = ("success", f"Investigation finished: {result['status']}.")
                st.rerun()

            sub_ai, sub_rag, sub_trace = st.tabs(["AI analysis", "Retrieved context (RAG)", "Agent trace"],
                                                key="detail_tabs")
            with sub_ai:
                if investigation:
                    analysis = investigation["analysis"]
                    risk = analysis.get("risk", {})
                    badge = (f'<span class="gen-badge gen-llm">✨ AI analysis via {esc(investigation["provider"])}</span>'
                             if investigation["generated_by"] == "llm" else
                             '<span class="gen-badge gen-fallback">📚 Generated WITHOUT an LLM — knowledge-base fallback</span>')
                    st.markdown(badge, unsafe_allow_html=True)
                    p1, p2, p3 = st.columns(3)
                    p1.metric("Priority", investigation["priority"])
                    p2.metric("Risk score", f"{investigation['risk_score']}/10")
                    p3.metric("Exploitability", investigation["exploitability"])
                    if investigation.get("note"):
                        st.markdown(f'<div class="note">⚠️ {esc(investigation["note"])}</div>', unsafe_allow_html=True)
                    for label, key in [("Root cause", "root_cause"), ("Impact", "impact"),
                                       ("Attack scenario", "attack_scenario"),
                                       ("Risk classification", "risk_classification"),
                                       ("Recommended remediation", "remediation")]:
                        if analysis.get(key):
                            with st.expander(label, expanded=key in ("root_cause", "impact", "remediation")):
                                st.markdown(esc(analysis[key]))
                    if analysis.get("severity_assessment"):
                        st.caption(f"Severity assessment: {analysis['severity_assessment']} — "
                                   f"{analysis.get('severity_justification', '')}")
                    if risk.get("factors"):
                        st.dataframe(pd.DataFrame(risk["factors"]), hide_index=True, width="stretch")
                    if investigation.get("proposal_id"):
                        st.success(f"Remediation proposal #{investigation['proposal_id']} is ready — "
                                   "review it in the Remediation tab.")
                    elif investigation["status"] == "manual_review":
                        st.warning("No automatic fix passed validation: this finding needs manual remediation.")
                else:
                    try:
                        advisory = load_analysis(selected["id"])
                    except ApiError as exc:
                        st.error(str(exc))
                        advisory = None
                    if advisory:
                        badge = (f'<span class="gen-badge gen-llm">✨ AI via {esc(advisory["provider"])}</span>'
                                 if advisory["generated_by"] == "llm" else
                                 '<span class="gen-badge gen-fallback">📚 Generated WITHOUT an LLM — extractive fallback</span>')
                        st.markdown(badge, unsafe_allow_html=True)
                        st.caption("Advisory explanation. Run the AI agent for root cause, risk priority and a fix.")
                        exp = advisory["explanation"]
                        for label, key in [("What is the vulnerability?", "what_is_it"),
                                           ("Why is it dangerous?", "why_dangerous"),
                                           ("Relevant CWE / OWASP information", "cwe_owasp"),
                                           ("Recommended secure coding practice", "recommended_practice")]:
                            with st.expander(label, expanded=True):
                                st.markdown(esc(exp[key]))
            with sub_rag:
                context = investigation["retrieved_context"] if investigation else \
                    (load_analysis(selected["id"]).get("retrieved_context", []) if findings else [])
                if not context:
                    st.caption("No relevant entry found in the knowledge base.")
                for chunk in context:
                    tag = {"cwe": "exact CWE match", "owasp": "same OWASP category"}.get(chunk["match_type"],
                                                                                         "similarity match")
                    with st.expander(f"{chunk['title']} — {chunk['section']} · {tag} · {chunk['similarity']:.2f}"):
                        st.markdown(esc(chunk["content"]))
                        st.caption(f"{chunk.get('cwe') or ''} · {chunk.get('owasp') or 'no OWASP tag'} · "
                                   f"Source: {chunk.get('source') or 'n/a'}")
            with sub_trace:
                if investigation:
                    st.dataframe(pd.DataFrame(investigation["steps"]), hide_index=True, width="stretch")
                    ctx = investigation.get("code_context") or {}
                    if ctx.get("excerpt"):
                        st.markdown("**Code context examined by the agent**")
                        st.code(ctx["excerpt"], language="text")
                else:
                    st.caption("Run the AI agent to see each LangGraph step.")

# ── Investigation (prioritised worklist + batch) ──────────────────────────────

with tab_invest:
    st.markdown("**Prioritised worklist** — latest LangGraph investigation per finding, highest risk first")
    b1, b2, b3 = st.columns([2, 1, 1])
    batch_sev = b1.multiselect("Severities to investigate", SEVERITIES, default=["CRITICAL", "HIGH"], key="batch_sev")
    batch_limit = b2.number_input("Max findings", min_value=1, max_value=100, value=10, key="batch_limit")
    only_new = b3.checkbox("Only not yet investigated", value=True, key="batch_only_new")
    if st.button("🧠 Investigate in batch", key="investigate_batch", type="primary"):
        result = run_action("Investigating findings (this can take a while with an LLM)…", api_post,
                            "/investigations/batch", {"severities": batch_sev or None, "limit": int(batch_limit),
                                                      "only_uninvestigated": only_new, "actor": "dashboard"})
        if result is not None:
            st.session_state["flash"] = ("success", f"Investigated {result['investigated']} finding(s).")
        st.rerun()
    try:
        worklist = api_get("/investigations")
    except ApiError as exc:
        st.error(str(exc))
        worklist = []
    if worklist:
        st.dataframe(pd.DataFrame([{
            "Priority": w["priority"], "Risk": w["risk_score"], "Severity": w["severity"],
            "Type": w["finding_type"], "Scanner": w["scanner"],
            "Location": f"{w['file_path']}:{w['line_number']}" if w["file_path"] else "—",
            "Exploitability": w["exploitability"], "Outcome": w["status"], "Analysis": w["generated_by"],
        } for w in worklist]), hide_index=True, width="stretch")
    else:
        st.info("No investigations yet. Investigate a finding from the Findings tab or run a batch above.")
    with st.expander("LangGraph workflows (from the compiled graphs)"):
        try:
            graphs = api_get("/agent/graph")
        except ApiError:
            graphs = None
        if graphs:
            for name in ("investigation", "remediation"):
                g = graphs[name]
                dot = ["digraph G {", 'rankdir=TB; bgcolor="transparent";',
                       'node [shape=box, style="rounded,filled", fillcolor="#1a1d24", color="#3987e5", '
                       'fontcolor="#d4d8e1", fontname="Helvetica", fontsize=10];',
                       'edge [color="#6b7280", fontcolor="#9ca3af"];']
                for e in g["edges"]:
                    style = ' [style=dashed]' if e["conditional"] else ""
                    dot.append(f'"{e["source"]}" -> "{e["target"]}"{style};')
                dot.append("}")
                st.markdown(f"**{name.title()} workflow** (dashed = conditional route)")
                st.graphviz_chart("\n".join(dot))

# ── Remediation ───────────────────────────────────────────────────────────────

with tab_fix:
    try:
        proposals_list = api_get("/remediations")
    except ApiError as exc:
        st.error(str(exc))
        proposals_list = []
    by_id = {f["id"]: f for f in findings}
    if not proposals_list:
        st.info("No remediation proposals yet. Investigate a finding to generate one.")
    else:
        def _pfmt(p: dict) -> str:
            f = by_id.get(p["finding_id"], {})
            return (f"#{p['id']} · {p['approval_status']} · {f.get('finding_type', '?')} — "
                    f"{p['file_path']}:{f.get('line_number', '?')} [{p['generated_by']}]")

        current = st.session_state.get("current_finding_id")
        default_index = next((i for i, p in enumerate(proposals_list) if p["finding_id"] == current), 0)
        proposal = st.selectbox("Proposal", proposals_list, index=default_index, format_func=_pfmt,
                                key="selected_proposal")
        finding = by_id.get(proposal["finding_id"], {})
        verdict = proposal.get("verification_verdict")
        badges = [pill(f"Approval: {proposal['approval_status']}",
                       {"APPROVED": "good", "REJECTED": "bad"}.get(proposal["approval_status"], "warn")),
                  pill(f"Verification: {verdict or 'not run'}", VERDICT_PILL.get(verdict, "neutral")),
                  pill(f"PR: {proposal.get('pr_status') or 'none'}",
                       {"CREATED": "good", "FAILED": "bad"}.get(proposal.get("pr_status") or "", "neutral")),
                  pill(f"Patch: {proposal['generated_by']}", "neutral")]
        st.markdown(" ".join(badges), unsafe_allow_html=True)
        if finding:
            st.markdown(f"**{esc(finding.get('title'))}** {pill(finding['severity'])}", unsafe_allow_html=True)

        st.markdown("**What changed and why**")
        st.markdown(esc(proposal["explanation"]))
        if proposal.get("behaviour_change"):
            st.markdown(f'<div class="note">⚠️ Behaviour change: {esc(proposal["behaviour_change"])}</div>',
                        unsafe_allow_html=True)
        lang = "python" if proposal["file_path"].endswith(".py") else ("hcl" if proposal["file_path"].endswith(".tf")
                                                                       else "docker" if "Dockerfile" in proposal["file_path"] else "text")
        o, n = st.columns(2)
        with o:
            st.markdown(f"**Original** — `{esc(proposal['file_path'])}` from line {proposal['start_line']}")
            st.code(proposal["original_code"], language=lang)
        with n:
            st.markdown("**Proposed**")
            st.code(proposal["proposed_code"], language=lang)
        with st.expander("Unified diff"):
            st.code(proposal["diff"], language="diff")
        checks = (proposal.get("validation") or {}).get("checks", [])
        if checks:
            with st.expander(f"Validation gate ({sum(c['passed'] for c in checks)}/{len(checks)} checks passed)"):
                st.dataframe(pd.DataFrame(checks), hide_index=True, width="stretch")
        st.download_button("⬇ Download .patch", proposal["diff"], file_name=f"remediation-{proposal['id']}.patch",
                           mime="text/x-diff", key=f"download_{proposal['id']}")

        st.markdown("---")
        st.markdown("**Human review**")
        reviewer = st.text_input("Reviewer name", value=st.session_state.get("reviewer_name", ""),
                                 key="reviewer_name", placeholder="e.g. Anusha")
        comment = st.text_area("Review comment (optional)", key="review_comment", height=70)
        pending = proposal["approval_status"] == "PENDING" and not proposal["superseded"]
        r1, r2, r3, r4 = st.columns(4)
        if r1.button("✅ Approve", key="approve", disabled=not pending, width="stretch", type="primary"):
            if not reviewer.strip():
                st.session_state["flash"] = ("error", "Enter a reviewer name before approving.")
            elif run_action("Recording approval…", api_post, f"/remediations/{proposal['id']}/approve",
                            {"reviewer": reviewer.strip(), "comment": comment or None}):
                st.session_state["flash"] = ("success", f"Proposal #{proposal['id']} approved by {reviewer}.")
            st.rerun()
        if r2.button("✖ Reject", key="reject", disabled=not pending, width="stretch"):
            if not reviewer.strip():
                st.session_state["flash"] = ("error", "Enter a reviewer name before rejecting.")
            elif run_action("Recording rejection…", api_post, f"/remediations/{proposal['id']}/reject",
                            {"reviewer": reviewer.strip(), "comment": comment or None}):
                st.session_state["flash"] = ("success", f"Proposal #{proposal['id']} rejected.")
            st.rerun()
        if r3.button("🔁 Verify in sandbox", key="verify", disabled=proposal["approval_status"] == "REJECTED",
                     width="stretch"):
            result = run_action("Re-scanning and testing a patched sandbox copy…", api_post,
                                f"/remediations/{proposal['id']}/verify", {"actor": reviewer.strip() or "dashboard"})
            if result:
                st.session_state["flash"] = ("success" if result.get("verdict") == "RESOLVED" else "warning",
                                             f"Verification verdict: {result.get('verdict') or result['outcome']}. "
                                             "See the Verification tab.")
            st.rerun()
        allow_partial = st.checkbox("Allow a PR for a PARTIALLY_RESOLVED verdict", key="allow_partial")
        if r4.button("🚀 Create draft PR", key="create_pr", disabled=proposal["approval_status"] != "APPROVED",
                     width="stretch"):
            result = run_action("Verifying (if needed) and opening a draft pull request…", api_post,
                                f"/remediations/{proposal['id']}/pull-request",
                                {"actor": reviewer.strip() or "dashboard", "allow_partial": allow_partial})
            if result:
                if result.get("pr"):
                    st.session_state["flash"] = ("success", f"Draft PR created: {result['pr']['url']}")
                else:
                    st.session_state["flash"] = ("warning", f"No pull request: {result.get('blocked')}")
            st.rerun()
        if proposal.get("pr_url"):
            st.success(f"Draft pull request #{proposal['pr_number']} on branch `{proposal['pr_branch']}`: "
                       f"{proposal['pr_url']}")
        elif proposal.get("pr_error"):
            st.warning(f"Pull request: {proposal['pr_error']}")
        if proposal.get("reviewer"):
            st.caption(f"Reviewed by {proposal['reviewer']} at {str(proposal.get('reviewed_at'))[:19]}"
                       + (f" — “{proposal['review_comment']}”" if proposal.get("review_comment") else ""))

# ── Verification ──────────────────────────────────────────────────────────────

with tab_verify:
    try:
        reports = api_get("/verifications")
    except ApiError as exc:
        st.error(str(exc))
        reports = []
    if not reports:
        st.info("No re-validation has run yet. Use **Verify in sandbox** on a proposal.")
    else:
        latest: dict[int, dict] = {}
        for r in reports:
            latest.setdefault(r["proposal_id"], r)
        counts = pd.Series([r["verdict"] for r in latest.values()]).value_counts().to_dict()
        v1, v2, v3, v4 = st.columns(4)
        v1.metric("Resolved", counts.get("RESOLVED", 0))
        v2.metric("Partially resolved", counts.get("PARTIALLY_RESOLVED", 0))
        v3.metric("Unresolved", counts.get("UNRESOLVED", 0))
        v4.metric("Errors", counts.get("ERROR", 0))
        st.dataframe(pd.DataFrame([{
            "Report": r["id"], "Proposal": r["proposal_id"], "Verdict": r["verdict"],
            "Target finding": r["target_status"], "Scanners": ", ".join(r["scanners"]),
            "Before": r["before_total"], "After": r["after_total"], "Resolved": len(r["resolved"]),
            "Introduced": len(r["introduced"]),
            "Tests after": f"{r['tests'].get('after', {}).get('passed', 0)} passed / "
                           f"{r['tests'].get('after', {}).get('failed', 0)} failed" if r["tests"] else "—",
            "Seconds": r["duration_seconds"]} for r in reports]), hide_index=True, width="stretch")
        report = st.selectbox("Report details", reports, key="selected_report",
                              format_func=lambda r: f"#{r['id']} · proposal {r['proposal_id']} · {r['verdict']}")
        st.markdown(pill(report["verdict"], VERDICT_PILL.get(report["verdict"], "neutral")) +
                    f" &nbsp; {esc(report['summary'])}", unsafe_allow_html=True)
        cols = st.columns(3)
        for col, key, label in zip(cols, ("resolved", "remaining", "introduced"),
                                   ("Resolved by the patch", "Still present", "Newly introduced")):
            with col:
                st.markdown(f"**{label}** ({len(report[key])})")
                if report[key]:
                    st.dataframe(pd.DataFrame([{"Severity": x["severity"], "Rule": (x["rule_id"] or "").split(".")[-1],
                                                "Location": f"{x['file_path']}:{x['line_number']}"}
                                               for x in report[key]]), hide_index=True, width="stretch")
        tests = report.get("tests") or {}
        if tests:
            t1, t2 = st.columns(2)
            with t1:
                st.markdown("**Tests on the unpatched copy**")
                st.json(tests.get("before", {}), expanded=False)
            with t2:
                st.markdown("**Tests on the patched copy**")
                st.json(tests.get("after", {}), expanded=False)
            if tests.get("newly_passing"):
                st.success("Security tests now passing: " + ", ".join(tests["newly_passing"]))
            if tests.get("regressions"):
                st.error("Regressions (passed before, fail after): " + ", ".join(tests["regressions"]))

# ── Audit log ─────────────────────────────────────────────────────────────────

with tab_audit:
    try:
        entries = api_get("/audit-log", limit=300)
    except ApiError as exc:
        st.error(str(exc))
        entries = []
    if entries:
        actions = sorted({e["action"] for e in entries})
        # Empty selection = all actions, so action types that appear later are never hidden.
        chosen = st.multiselect("Filter actions (empty = all)", actions, key="audit_actions") or actions
        st.dataframe(pd.DataFrame([{
            "Time": e["timestamp"][:19].replace("T", " "), "Actor": e["actor"], "Action": e["action"],
            "Entity": f"{e['entity_type']}:{e['entity_id']}", "Details": str(e["details"])[:300]}
            for e in entries if e["action"] in chosen]), hide_index=True, width="stretch")
    else:
        st.info("No audited actions yet.")
