# Midterm vs final implementation

All numbers below were measured on the development machine (macOS, Apple M2, 8 GB RAM, Python 3.12.1,
PostgreSQL 16 + pgvector in Docker; Semgrep 1.179.0, Gitleaks 8.30.1, Trivy 0.76.2, Checkov 3.4.14). Nothing here
is estimated.

## Starting point (audit of the midterm code)

| Reported in the midterm report | Measured before any change |
|---|---|
| 9 findings (8 Semgrep, 1 Gitleaks) | **Confirmed**: 9 findings, `{critical 2, high 5, medium 1, low 1}` |
| 81 passing tests | **81 tests, 76 passed, 5 failed.** The 5 failures were all in `tests/test_dashboard.py`: the dashboard had been restyled after the tests were written (custom HTML cards instead of `st.metric`, different table columns and headings), so the tests no longer matched it. |

## Feature comparison

| Area | Midterm | Final |
|---|---|---|
| Scanners | Semgrep, Gitleaks | Semgrep, Gitleaks, **Trivy** (dependency CVEs + container image), **Checkov** (Terraform, Dockerfile, Kubernetes …) |
| Normalized schema | 13 fields | Same 13 + 8 optional (`category`, `owasp`, `cve`, `package_name`, `installed_version`, `fixed_version`, `resource`, `references`); midterm reports remain valid; DB columns added in place for existing databases |
| Demo target | Python app with 9 planted issues | + pinned vulnerable `requirements.txt`, insecure `Dockerfile` and Terraform; + behaviour tests (7 functional, 9 security-regression) used by re-validation |
| Embeddings | Hashing bag-of-words (sentence-transformers optional) | **all-MiniLM-L6-v2 by default** (pgvector, 384-d, `trust_remote_code=False`, offline after first download); hashing kept as automatic fallback |
| Knowledge base | 7 documents / 28 chunks | **12 documents / 48 chunks** (vulnerable components, network exposure, missing encryption, container privileges, IaC misconfiguration) |
| Retrieval | CWE match, then similarity | CWE → **OWASP category** → semantic similarity, each result labelled |
| LLM | One optional call, extractive fallback | OpenAI-compatible provider with JSON mode, retries, no-key local servers; used for structured analysis and patch generation; verified with a real local model |
| Agent | None ("not an agent") | **Two LangGraph workflows**: investigation (8 nodes incl. self-verification, conditional routes, bounded retry loop with validator feedback) and remediation (approval gate → verification → PR gate → draft PR) |
| Investigation | Advisory explanation | Code-context investigation (enclosing function, untrusted input sources, internet exposure), root cause, impact, attack scenario, severity assessment, risk classification, transparent risk score and P1–P4 priority |
| Remediation | Not implemented | Validated patch proposals (LLM or AST/rule templates), side-by-side diff, explanation, behaviour-change warnings, human approve/reject |
| Pull requests | Not implemented | Draft PRs via the GitHub REST API on `ai-remediation/*` branches; allow-listed endpoints (cannot merge); conflict detection |
| Re-validation | Not implemented | Sandbox copies before/after, relevant scanners re-run, target tests run, resolved / remaining / introduced findings, RESOLVED / PARTIALLY_RESOLVED / UNRESOLVED verdicts |
| Finding lifecycle | Always `OPEN` | `OPEN`, `IN_REMEDIATION` (draft PR exists), `RESOLVED` (no longer reported by a scan), re-opened if it returns |
| API | 6 endpoints | 23 endpoints; optional API token; audit log |
| Dashboard | Counts, table, one detail panel | 6 tabs: overview charts, filterable findings + AI analysis + RAG + agent trace, prioritised worklist + batch + graph view, remediation review & actions, verification reports, audit log |
| CI | Scan + test jobs, 2 scanners | Scan (4 scanners + image), test, AI investigate/verify job with report artifact; separate human-approved remediation workflow; pinned, checksum-verified scanners; least privilege |
| Docker | Database only | Database + API + dashboard image (scanners and embedding model baked in, non-root, health checks, localhost-only ports) |
| Tests | 81 | **186** |

## Verified results (final)

### Detection — `python -m scanners.run_scans` on `test-repo/`

| Scanner | Findings | Notes |
|---|---|---|
| Semgrep | 8 | unchanged from the midterm (2 SQLi, 2 command injection, eval, pickle, XSS, MD5) |
| Gitleaks | 1 | unchanged, still redacted |
| Trivy | 7 | PyYAML CVE-2020-14343 (CRITICAL), flask ×2, requests ×4; this count grows as the CVE database grows |
| Checkov | 13 (16 in Docker/CI) | 10 Terraform (SSH open to the internet, public & unencrypted RDS, …), 3 Dockerfile. The pip-installed Checkov used in the Docker image and CI also runs 3 graph checks (`CKV2_AWS_5/30/60`); the Homebrew build on the dev Mac does not |
| **Total** | **29** | `{critical 3, high 9, medium 7, low 10}`; a second scan creates 0 new findings |

`safe_examples.py` still produces zero findings.

### Remediation and re-validation (rule templates, real scanners, real target tests)

* 27 of 29 findings receive a patch that passes the validation gate. Two go to manual review with a stated
  reason: `CKV_AWS_118` (RDS enhanced monitoring needs an IAM role that does not exist in the demo) and
  `CKV_AWS_353` (Performance Insights: CI re-validation showed that simply enabling it raises `CKV_AWS_354`,
  which needs a customer-managed KMS key decision).
* All 11 IaC fix templates are re-validated against the real Checkov by the test suite.
* All 8 Semgrep patches verified **RESOLVED** in the sandbox, with 0 new findings and 0 functional-test
  regressions; 7 of them flip their matching security-regression test from failing to passing (pickle → JSON
  as well, after its test was made robust to Flask's testing mode).
* Representative Trivy, Checkov and Gitleaks patches verified **RESOLVED** (the flask upgrade to 3.1.3 resolves
  both flask CVEs).
* The end-to-end test investigates, approves and verifies one finding per scanner through the API: **4/4
  RESOLVED**, and asserts the repository file is unchanged afterwards.

### LangGraph with a real LLM (Ollama, `qwen2.5-coder:3b`, local, no API key)

Observed on the SQL-injection and XSS findings:

* the LLM's structured analysis was accepted and raised the severity assessment to CRITICAL (risk 8.2 → 9.2,
  one bounded step);
* the model's patches were **rejected by the validation gate** (a syntax error; a de-indented line that left its
  function — caught by the structure check) or **failed self-verification** in the sandbox (an XSS patch that
  removed the vulnerability but broke a functional test);
* in every case the graph retried with the validator's feedback and then fell back to the verified rule
  template, so the human was only shown a patch that verifiably works;
* in one dashboard run the model's analysis JSON failed schema validation; the fallback was used and labelled
  (the step now coerces list/object values and retries once with the validation errors).

The opt-in real-LLM test module (`tests/test_llm_integration.py`) passed 3/3 against this model.

### Test suite

| Run | Result |
|---|---|
| Midterm baseline (before changes) | 81 tests: 76 passed, 5 failed |
| Final, full suite (`python -m pytest`) | **186 tests: 183 passed, 3 skipped, 0 failed** (≈2 min) |
| Skipped | the 3 opt-in real-LLM tests (run separately: **3 passed**) |
| Workflows | `actionlint` clean; every pinned scanner release asset and PyPI version confirmed to exist |

Midterm tests that were changed, and why:

* `test_dashboard.py` rewritten for the new dashboard (12 tests, every button exercised through the real API).
* `test_api.py`, `test_normalization.py`: the expected field sets now include the 8 additive optional fields.
* `test_normalization.py::test_unknown_scanner_is_a_clear_error` used `"trivy"` as its example of an unregistered
  scanner; Trivy is registered now, so the example is `"nessus"`.
* `test_rag.py::test_vector_search_alone…` strips the new `owasp` field as well as the CWE, so it still tests
  pure vector search as its docstring says.
* `test_workflow.py` rewritten for the new workflows; `test_end_to_end.py` keeps the midterm assertions on the
  Semgrep + Gitleaks subset and adds the four-scanner Detect → Verify test.

### GitHub Actions (first run, PR #1)

* **Detect** passed: all four scanners plus a Trivy scan of the demo image built in CI.
* **Tests** passed on GitHub's Linux runner: 171 passed, 0 failed, 4 skipped (3 opt-in real-LLM tests, and the
  semantic-embedding test because the runner has no cached model).
* **Investigate & verify** passed: MiniLM ingestion, LangGraph investigation of 40 findings, 23 patch proposals,
  each re-scanned in a sandbox: 22 RESOLVED, 1 UNRESOLVED. The unresolved one was a real defect in the SSH-CIDR
  Terraform template (Checkov fails a security group whose CIDR comes from a variable without a default); it was
  fixed (private `10.0.0.0/8` default) and a Checkov re-validation test was added. Container-image CVEs go to
  manual review (no file in the repository to patch).
* Second run (after that fix): all jobs passed; 23 RESOLVED, 1 PARTIALLY_RESOLVED — the `CKV_AWS_353` template
  introduced `CKV_AWS_354`, so that check now goes to manual review and every IaC template is re-validated with
  Checkov in the test suite.

## Not verified here (needs credentials)

* Draft PR creation against github.com — implemented and tested with a fake GitHub API; needs a `GITHUB_TOKEN`.
* A hosted LLM API — implemented; only a local model was available.

