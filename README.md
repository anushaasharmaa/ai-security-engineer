# AI-Powered Security Engineer for CI/CD

Academic major project, **final version**. On every push or pull request it runs four security scanners,
converts their outputs into one schema, stores the findings, and then an AI agent built with **LangGraph**
investigates each finding against the code and a RAG knowledge base, prioritises it, and proposes a secure
patch. A human approves the patch, the system **re-validates it in a sandbox** (re-scan + tests), and opens a
**draft GitHub pull request**. Nothing is ever merged or written to the repository without human review.

**DETECT → INVESTIGATE → REMEDIATE → VERIFY**

> Midterm → final: see [docs/midterm-vs-final.md](docs/midterm-vs-final.md) for the detailed comparison and
> the verified test results.

## Architecture

```
Developer push / PR
  └─► GitHub Actions (.github/workflows/security.yml)
        ├─ DETECT ─────── Semgrep (SAST) · Gitleaks (secrets, redacted) · Trivy (dependencies + container image)
        │                 · Checkov (Terraform / Dockerfile IaC)            → raw JSON reports
        ├─ NORMALIZE ──── normalizer/  one NormalizedFinding schema for all four
        ├─ TEST ───────── pytest against PostgreSQL + pgvector
        └─ INVESTIGATE ── scripts/ci_pipeline.py:
              PostgreSQL storage → RAG retrieval (pgvector) → LangGraph investigation → AI analysis
              → risk prioritisation → remediation proposal → sandbox re-scan + tests → report artifact

Human approval (dashboard / API / remediation.yml with a protected environment)
  └─► remediation LangGraph:  gate → sandbox verification → DRAFT pull request (ai-remediation/* branch)
        └─► Security re-scanning results + verification report in the dashboard and the PR body
```

| Folder | Responsibility |
|---|---|
| `scanners/` | Semgrep rules, Gitleaks config, Checkov config, `run_scans.py` (runs any subset of the four scanners) |
| `normalizer/` | One parser per scanner (Semgrep, Gitleaks, Trivy, Checkov), registry, shared schema |
| `database/` | SQLAlchemy models (findings, knowledge chunks, scan runs, investigations, proposals, verification reports, audit log) |
| `rag/` | 12-document CWE/OWASP knowledge base, chunking, embeddings (MiniLM, hash fallback), hybrid retrieval |
| `agent/` | LangGraph workflows: `graph.py` (investigation), `remediation_graph.py` (after approval), code-context investigation, analysis, prioritisation |
| `remediation/` | Patch generation (LLM + rule templates), validation gate, sandbox verification, GitHub draft PRs, audit log |
| `backend/` | FastAPI app: `routes/`, `services/`, `models/`, `security.py` (redaction, auth, safe paths), `config.py` |
| `dashboard/` | Streamlit security-operations dashboard (talks to the API over HTTP only) |
| `test-repo/` | Isolated, intentionally vulnerable demo target (+ its own behaviour tests used by re-validation) |
| `scripts/` | `run_pipeline.py` (scan → store), `ci_pipeline.py` (AI stages in CI), `remediate.py` (one finding → draft PR) |
| `tests/` | 186 tests: parsers, normalization, DB, RAG, LLM, LangGraph, remediation, verification, GitHub, API, dashboard, workflows, end-to-end |

## Technologies

Python 3.12, FastAPI, Pydantic v2, SQLAlchemy 2, PostgreSQL 16 + pgvector, Semgrep, Gitleaks, Trivy, Checkov,
LangGraph, sentence-transformers (all-MiniLM-L6-v2), any OpenAI-compatible LLM (OpenAI, Groq, OpenRouter, or a
local Ollama model), Streamlit + Altair, httpx, pytest, GitHub Actions, Docker Compose.

## Installation

Prerequisites: Python 3.12, Docker, Git.

```bash
python -m venv .venv && source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install --extra-index-url https://download.pytorch.org/whl/cpu -r requirements.txt

# Scanners (standalone tools, deliberately NOT in requirements.txt: their pins conflict with FastAPI's)
pipx install semgrep
pipx install checkov                                         # or: brew install checkov
brew install gitleaks trivy                                  # Linux: see scripts/ci/install_scanners.sh

cp .env.example .env
```

### Optional: a real LLM without an API key

```bash
brew install ollama            # https://ollama.com
ollama serve &                 # listens on 127.0.0.1:11434
ollama pull qwen2.5-coder:3b   # ~2 GB, runs on an 8 GB laptop
# .env:  LLM_BASE_URL=http://127.0.0.1:11434/v1   LLM_MODEL=qwen2.5-coder:3b
```

A hosted API works the same way (`LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY`). Without an LLM every AI step uses
a deterministic fallback that is **labelled** as such in the API and the dashboard.

## Configuration

All configuration comes from environment variables (`.env` supported). See [`.env.example`](.env.example)
for every variable with comments. The important ones:

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` / `TEST_DATABASE_URL` | PostgreSQL (demo / tests) | docker-compose values |
| `EMBEDDING_PROVIDER` | `auto` (MiniLM, falls back to hash), `sentence-transformers`, `hash` | `auto` |
| `LLM_BASE_URL`, `LLM_MODEL`, `LLM_API_KEY` | OpenAI-compatible LLM; empty model = fallback | empty |
| `SOURCE_ROOT`, `SCAN_TARGET` | What the API may scan and patch | repo root, `test-repo` |
| `GITHUB_TOKEN`, `GITHUB_REPOSITORY` | Draft pull requests (fine-grained token: Contents + Pull requests, one repo) | empty |
| `GITHUB_ALLOWED_REPOS`, `GITHUB_BRANCH_PREFIX` | PR allow-list and branch prefix | repository, `ai-remediation/` |
| `API_AUTH_TOKEN` | When set, state-changing endpoints require `X-API-Key` | empty (local dev) |

No credentials are hardcoded; `.env` is git-ignored; secrets are masked in logs, prompts, API responses,
audit entries and PR bodies.

## Running

### Option A — on the host (development)

```bash
docker compose up -d db                     # PostgreSQL 16 + pgvector
python -m rag.ingestion                     # embed the knowledge base (downloads MiniLM once)
uvicorn backend.main:app                    # API      http://localhost:8000/docs
streamlit run dashboard/app.py              # dashboard http://localhost:8501
```

### Option B — everything in Docker

```bash
docker compose up --build                   # db + api + dashboard (scanners and the model are in the image)
```

The containers publish ports on 127.0.0.1 only. A local Ollama on the host is reached as
`host.docker.internal:11434`.

## Demonstration (≈10 minutes)

1. **Detect.** Dashboard → sidebar **Run security scan**. Result: 29 findings (Semgrep 8, Gitleaks 1, Trivy 7,
   Checkov 13 — 16 with the pip-installed Checkov in Docker/CI, which adds graph checks; the Trivy count grows as new CVEs are published). Overview tab: severity, scanner and category
   charts, scanner × severity heatmap. Run it again: `0 new` (deterministic IDs).
2. **Investigate.** Findings tab → select *Command Injection* → **Investigate with AI agent**. Shows priority
   (P1, risk 10/10), root cause, impact, risk classification, the retrieved CWE/OWASP context, and the
   **Agent trace** (every LangGraph node, its outcome and duration).
3. **Remediate.** Remediation tab: original vs proposed code side by side, the explanation, the behaviour-change
   warning, the validation gate. Enter a reviewer name → **Approve** (or **Reject**).
4. **Verify.** **Verify in sandbox** → Verification tab: verdict RESOLVED, resolved / still present / newly
   introduced findings, functional tests before vs after, and the security regression test that now passes.
5. **Pull request.** **Create draft PR**: with `GITHUB_TOKEN`/`GITHUB_REPOSITORY` set it opens a draft PR on an
   `ai-remediation/...` branch with the vulnerability, explanation, verification results and diff; without them
   it stops and says so. **Download .patch** works either way.
6. **Audit log** tab: every scan, investigation, approval, verification and PR request with actor and time.
7. **CI.** Push a commit: the *Security Pipeline* workflow shows the scan summary table, test job, and the
   *Investigate & verify* job summary with priorities, proposals and re-validation verdicts.

CLI equivalents:

```bash
python -m scripts.run_pipeline                                            # scan → normalize → POST /findings
python -m scripts.ci_pipeline --findings reports/normalized-findings.json # AI stages + verification report
python -m scripts.remediate --rule python-sql-injection --line 28 --reviewer "Your Name" [--create-pr]
```

## The AI components

### LangGraph investigation (`agent/graph.py`)

`receive_finding → investigate_code → retrieve_knowledge → analyze_vulnerability → prioritize →
generate_remediation ⇄ validate_remediation → self_verify → finalize`, with conditional routes:

* no readable source → skip patching, `manual_review`;
* LLM patch fails validation → retry with the validator's feedback (max 2), then the rule template;
* a valid **LLM** patch is **self-verified** (sandbox re-scan + tests) before any human sees it; if it does not
  verify, the agent falls back to the rule template;
* nothing valid → `manual_review`.

`investigate_code` reads the file through a path-safe resolver, finds the enclosing function / Terraform block,
and detects untrusted input sources (`request.args`, …) and internet exposure (HTTP routes, `0.0.0.0/0`).
`prioritize` computes a transparent score (severity × exploitability, bounded AI adjustment) with the factors
shown in the dashboard.

### Remediation LangGraph (`agent/remediation_graph.py`)

`load_proposal → check_gate → verify_in_sandbox → check_pr_gate → create_pull_request → finalize`. Only an
**APPROVED** proposal with a **RESOLVED** verification (PARTIALLY_RESOLVED only with an explicit opt-in) can reach
`create_pull_request`.

### RAG (`rag/`)

12 documents (the 7 midterm CWEs + vulnerable components, network exposure, missing encryption, container
privileges, IaC misconfiguration) → 48 section chunks → **all-MiniLM-L6-v2** embeddings in pgvector. Retrieval
is hybrid: exact **CWE** → same **OWASP** category (this grounds Trivy CVEs whose CWE describes a library bug) →
**semantic** similarity above a threshold. Every chunk says which stage matched it. The hashing embedder remains
as the automatic fallback.

### Patch generation and safety

Rule templates (AST-based for Python) cover every planted issue: parameterized SQL, argument-list subprocess,
AST arithmetic evaluator instead of `eval`, JSON instead of pickle, `html.escape`, PBKDF2 for passwords,
environment variables for secrets, minimal dependency upgrades that fix every CVE of the package, Dockerfile
`USER`/`HEALTHCHECK`/`COPY`, Terraform CIDR restriction and RDS hardening (checks needing a human decision, such as a KMS key, go to manual review with the reason). LLM patches are constrained to the code
shown to the model. **Every** patch passes a validation gate: syntax, structure preserved (no de-indented code,
no removed functions), bounded size, no new dangerous calls, no secrets or redaction markers.

## Security of the tool itself

* Human approval required before any PR; drafts only; the GitHub client has an endpoint **allow-list** (it cannot
  merge, review, delete branches or push to the base branch); repository allow-list; branch prefix enforced;
  refuses to commit when the file on GitHub differs from the file that was patched.
* Never modifies the working tree: patches live in the DB, are tested in sandbox copies outside the repo, and are
  written to GitHub only on a new branch.
* Path traversal / symlink protection for every file read; scans limited to `SOURCE_ROOT/SCAN_TARGET`.
* Secret redaction (token formats + configured secret values) in logs, prompts, API output, audit entries and PR
  bodies; secret findings are never sent to an LLM for patching and their literals are masked.
* Target tests run with a scrubbed environment (no API keys, tokens or DB URLs) and a timeout.
* Prompt-injection hygiene: code is passed as delimited untrusted data; LLM output is parsed, schema-validated and
  range-checked; HTML in the dashboard is escaped.
* Optional API token for state-changing endpoints; all state changes audit-logged; least-privilege CI permissions;
  pinned, checksum-verified scanner binaries; workflow inputs passed through env vars (no script injection).

## GitHub Actions

* **`security.yml`** (push, PR, manual): `scan` (all four scanners incl. a Trivy scan of the demo image, normalize,
  summary, artifact) · `test` (full suite on pgvector) · `investigate` (store → RAG → LangGraph → proposals →
  sandbox verification → `ai-security-report` artifact + job summary). Read-only permissions. Optional:
  repository secret `LLM_API_KEY` and variables `LLM_MODEL` / `LLM_BASE_URL`; `FAIL_ON` for merge gating.
* **`remediation.yml`** (manual): one finding → investigate → approve as the person who ran it → verify → draft
  PR, in the `remediation-approval` environment. One-time repository setup: create that environment with
  *Required reviewers*, and enable *Settings → Actions → General → Allow GitHub Actions to create and approve pull
  requests*.

## API

Interactive docs at `/docs`. Midterm endpoints are unchanged (responses gained optional fields only).

| Endpoint | Description |
|---|---|
| `POST /findings` · `GET /findings` · `GET /findings/{id}` | store / list (filters: severity, scanner, status, category) / get |
| `GET /findings/{id}/analysis` · `GET /summary` · `GET /health` | midterm advisory analysis, counts, health |
| `POST /scans` · `GET /scans` | run scanners from the API (lifecycle: RESOLVED when no longer reported) |
| `POST /findings/{id}/investigate` · `POST /investigations/batch` | LangGraph investigation (`strategy=llm-first\|rules-only`) |
| `GET /findings/{id}/investigation` · `GET /investigations` | latest result · prioritised worklist |
| `GET /remediations` · `GET /remediations/{id}` · `GET /remediations/{id}/patch` | proposals, unified diff |
| `POST /remediations/{id}/approve` · `/reject` | human decision (reviewer + comment) |
| `POST /remediations/{id}/verify` · `/pull-request` | sandbox re-validation · draft PR |
| `GET /remediations/{id}/verifications` · `GET /verifications` | verification reports |
| `GET /stats` · `GET /audit-log` · `GET /config/status` · `GET /agent/graph` | dashboard data, audit trail, integration status (no secrets), graph structure |

## Tests

```bash
python -m pytest                       # 186 tests; DB tests need `docker compose up -d db`
LLM_INTEGRATION=1 LLM_INTEGRATION_BASE_URL=http://127.0.0.1:11434/v1 \
LLM_INTEGRATION_MODEL=qwen2.5-coder:3b python -m pytest tests/test_llm_integration.py   # opt-in real LLM
actionlint .github/workflows/*.yml     # workflow lint
```

The normal suite never calls a real LLM or GitHub (scripted LLM and a stateful fake GitHub API instead); scanner
and re-validation tests use the real scanners and skip with a reason when one is missing. Latest local run:
**186 collected, 183 passed, 3 skipped (the opt-in real-LLM tests), 0 failed**; the opt-in real-LLM tests:
**3 passed** with `qwen2.5-coder:3b` via Ollama. Details in [docs/midterm-vs-final.md](docs/midterm-vs-final.md).

## What still requires real credentials

| Integration | Status |
|---|---|
| LLM | Implemented. Tested with a real local model (Ollama). A hosted API needs `LLM_API_KEY` (not tested here: no key was available). |
| GitHub draft PRs | Implemented and tested against a fake GitHub API. **Not yet exercised against github.com**: needs a `GITHUB_TOKEN` with access to the repository. |
| GitHub Actions | `security.yml` ran on GitHub (PR #1): scan, tests and investigate jobs all passed. `remediation.yml` needs the `remediation-approval` environment set up before its first run. |

## Known limitations

* A small local model (3B) often writes patches that fail validation or self-verification; the agent then falls
  back to the rule templates. Larger models produce more usable LLM patches. Rule templates cover the demo's
  patterns, not arbitrary code; anything else goes to manual review.
* Re-validation relies on the scanners and on the target's own tests; it proves the reported issue is gone and
  the tested behaviour is intact, not that the code is free of all vulnerabilities.
* The knowledge base is 12 short, project-written summaries with links to MITRE CWE / OWASP (Top 10 2021).
* Checkov's open-source edition provides no severities; the parser assigns them from a reviewed table and keyword
  rules.
* Finding IDs for Semgrep include the line, so moved code is treated as a new finding.
* The API is intended for local / internal use; enable `API_AUTH_TOKEN` and a reverse proxy with TLS beyond that.
