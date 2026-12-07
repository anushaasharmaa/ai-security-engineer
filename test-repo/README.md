# test-repo — INTENTIONALLY VULNERABLE

This folder is the controlled scan target for the demo. It is isolated from the
application code: nothing in `backend/`, `dashboard/` or the pipeline imports it.

- Every vulnerability here is deliberate. **Never deploy, install or apply this code.**
- `config.py` contains a **fake**, clearly labelled placeholder secret. It is not a real credential.
- `safe_examples.py` shows the secure version of each pattern and must produce **zero** findings.
- `requirements.txt` pins old library versions with published CVEs (Trivy target).
- `Dockerfile` and `infra/main.tf` contain planted misconfigurations (Checkov target).
- `tests/` checks the app's intended behaviour. Re-validation runs it against a
  patched copy to show a fix keeps the application working.

| Scanner  | Planted issues |
|----------|----------------|
| Semgrep  | SQL injection x2, command injection x2, eval, pickle, reflected XSS, MD5 |
| Gitleaks | fake API key in `config.py` |
| Trivy    | vulnerable `flask`, `requests`, `PyYAML` pins |
| Checkov  | root container, no HEALTHCHECK, `ADD`, SSH open to 0.0.0.0/0, public unencrypted RDS |
