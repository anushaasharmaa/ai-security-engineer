"""Static checks on the GitHub Actions workflows (they cannot be executed locally;
`actionlint` is also run on them, see README)."""
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")
REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO_ROOT / ".github" / "workflows"


def _load(name):
    return yaml.safe_load((WORKFLOWS / name).read_text())


@pytest.fixture(scope="module")
def workflow():
    return _load("security.yml")


@pytest.fixture(scope="module")
def remediation():
    return _load("remediation.yml")


def _script(job):
    return "\n".join(step.get("run", "") for step in job["steps"])


def test_triggers_on_push_and_pull_request(workflow):
    triggers = workflow.get("on") or workflow.get(True)   # YAML parses the key `on` as boolean True
    assert {"push", "pull_request"} <= set(triggers)


def test_pipeline_stages(workflow):
    jobs = workflow["jobs"]
    assert set(jobs) == {"scan", "test", "investigate"}
    assert jobs["investigate"]["needs"] == "scan"
    scan = _script(jobs["scan"])
    assert "python -m scanners.run_scans" in scan and "--trivy-image" in scan
    assert "python -m normalizer" in scan
    for report in ("semgrep", "gitleaks", "trivy", "trivy-image", "checkov"):
        assert f"reports/{report}.json" in scan
    assert any("upload-artifact" in step.get("uses", "") for step in jobs["scan"]["steps"])
    assert "python -m pytest" in _script(jobs["test"])
    assert "python -m scripts.ci_pipeline" in _script(jobs["investigate"])
    assert jobs["test"]["services"]["postgres"]["image"].startswith("pgvector/pgvector")


def test_scanners_are_pinned_and_verified(workflow):
    for key in ("GITLEAKS_VERSION", "TRIVY_VERSION", "SEMGREP_VERSION", "CHECKOV_VERSION"):
        assert workflow["env"][key][0].isdigit()
    installer = (REPO_ROOT / "scripts/ci/install_scanners.sh").read_text()
    assert "sha256sum --check" in installer and "set -euo pipefail" in installer


def test_files_referenced_exist(workflow):
    for path in ("scanners/semgrep/rules", "scanners/gitleaks/gitleaks.toml", "scanners/checkov/checkov.yaml",
                 "scripts/ci/install_scanners.sh", "scripts/ci_pipeline.py", "scripts/remediate.py"):
        assert (REPO_ROOT / path).exists(), path
    assert (REPO_ROOT / workflow["env"]["SCAN_TARGET"]).is_dir()
    assert (REPO_ROOT / workflow["env"]["SCAN_TARGET"] / "Dockerfile").exists()


def test_least_privilege(workflow, remediation):
    assert workflow["permissions"] == {"contents": "read"}
    for job in workflow["jobs"].values():
        assert "permissions" not in job                     # nothing in the pipeline can write
    assert remediation["permissions"] == {"contents": "read"}
    job = remediation["jobs"]["remediate"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert job["environment"] == "remediation-approval"     # required reviewers gate the job
    for wf in (workflow, remediation):
        for j in wf["jobs"].values():
            checkout = next(s for s in j["steps"] if "actions/checkout" in s.get("uses", ""))
            assert checkout["with"]["persist-credentials"] is False


def test_remediation_is_manual_and_injection_safe(remediation):
    triggers = remediation.get("on") or remediation.get(True)
    assert set(triggers) == {"workflow_dispatch"}
    script = _script(remediation["jobs"]["remediate"])
    assert "${{" not in script                               # inputs only via environment variables
    assert "--create-pr" in script and '--reviewer "$GITHUB_ACTOR"' in script
    assert "merge" not in script.lower()
