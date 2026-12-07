"""Draft pull requests for approved remediations, through the GitHub REST API.

Flow (no local git, the working tree is never touched):

    GET  /repos/{repo}                              token can push?
    GET  /repos/{repo}/git/ref/heads/{base}         base commit
    GET  /repos/{repo}/contents/{path}?ref={base}   file on GitHub == file we patched?
    POST /repos/{repo}/git/refs                     new branch  ai-remediation/...
    PUT  /repos/{repo}/contents/{path}              one commit with the approved patch
    POST /repos/{repo}/pulls  (draft: true)         draft PR for human review
    POST /repos/{repo}/issues/{n}/labels            best effort

Safety rules enforced here, not just documented:
* Only the endpoints above can be called (an allow-list), so this module
  cannot merge, approve, delete branches or push to the base branch.
* The repository must be in GITHUB_ALLOWED_REPOS (default: GITHUB_REPOSITORY).
* Branch names must start with GITHUB_BRANCH_PREFIX and differ from the base.
* If the file on GitHub differs from the file the patch was generated from,
  nothing is written (the patch would silently undo someone else's change).
* The token is only placed in the Authorization header; errors carry the HTTP
  status and GitHub's short message, never request headers.

Token: a fine-grained personal access token limited to this one repository with
"Contents: read and write" and "Pull requests: read and write", or the Actions
GITHUB_TOKEN with `permissions: contents: write, pull-requests: write`.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any

import httpx

from backend.config import Settings
from backend.security import redact

_REPO_RE = re.compile(r"^[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+$")
_BRANCH_SAFE = re.compile(r"[^A-Za-z0-9._/\-]")
_ALLOWED_CALLS = [
    ("GET", re.compile(r"^/repos/[^/]+/[^/]+$")),
    ("GET", re.compile(r"^/repos/[^/]+/[^/]+/git/ref/heads/.+$")),
    ("GET", re.compile(r"^/repos/[^/]+/[^/]+/contents/.+$")),
    ("POST", re.compile(r"^/repos/[^/]+/[^/]+/git/refs$")),
    ("PUT", re.compile(r"^/repos/[^/]+/[^/]+/contents/.+$")),
    ("POST", re.compile(r"^/repos/[^/]+/[^/]+/pulls$")),
    ("GET", re.compile(r"^/repos/[^/]+/[^/]+/pulls/\d+$")),
    ("POST", re.compile(r"^/repos/[^/]+/[^/]+/issues/\d+/labels$")),
]


class GitHubError(RuntimeError):
    pass


@dataclass
class PullRequestResult:
    number: int
    url: str
    branch: str
    commit_sha: str | None
    state: str = "open"
    draft: bool = True


class GitHubClient:
    def __init__(self, token: str, api_url: str = "https://api.github.com", *,
                 transport: httpx.BaseTransport | None = None, timeout: float = 30.0):
        if not token:
            raise GitHubError("GITHUB_TOKEN is not set")
        self._client = httpx.Client(
            base_url=api_url.rstrip("/"), timeout=timeout, transport=transport,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ai-security-engineer"})

    def __repr__(self) -> str:
        return "GitHubClient(<token hidden>)"

    def close(self) -> None:
        self._client.close()

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        route = path.split("?", 1)[0]
        if not any(method == m and pattern.match(route) for m, pattern in _ALLOWED_CALLS):
            raise GitHubError(f"refusing GitHub call outside the allow-list: {method} {route}")
        try:
            response = self._client.request(method, path, **kwargs)
        except httpx.HTTPError as exc:
            raise GitHubError(f"GitHub request failed: {type(exc).__name__}") from exc
        if response.status_code >= 400:
            try:
                message = str(response.json().get("message", ""))[:200]
            except ValueError:
                message = ""
            raise GitHubError(redact(f"GitHub {method} {route} returned HTTP {response.status_code}"
                                     + (f": {message}" if message else "")))
        return response.json() if response.content else {}


def branch_name(prefix: str, finding_id: str, proposal_id: int) -> str:
    name = f"{prefix}{finding_id[:12]}-p{proposal_id}"
    name = _BRANCH_SAFE.sub("-", name).replace("..", "-").strip("/.")
    if not name.startswith(prefix.strip("/")):
        raise GitHubError("branch name does not start with the required prefix")
    return name


def validate_target(settings: Settings) -> str:
    repo = settings.github_repository
    if not settings.github_token:
        raise GitHubError("GITHUB_TOKEN is not configured")
    if not _REPO_RE.match(repo or ""):
        raise GitHubError("GITHUB_REPOSITORY must look like 'owner/name'")
    if repo.lower() not in settings.github_allowed_repos:
        raise GitHubError(f"repository {repo} is not in GITHUB_ALLOWED_REPOS")
    return repo


def create_draft_pull_request(*, settings: Settings, file_path: str, original_file: str, patched_file: str,
                              title: str, body: str, commit_message: str, branch: str,
                              repo_path_prefix: str = "",
                              transport: httpx.BaseTransport | None = None) -> PullRequestResult:
    repo = validate_target(settings)
    base = settings.github_base_branch
    if branch == base or not branch.startswith(settings.github_branch_prefix.strip("/")):
        raise GitHubError("refusing to write to the base branch or a branch without the remediation prefix")
    repo_path = f"{repo_path_prefix.strip('/')}/{file_path}".lstrip("/")
    if ".." in repo_path.split("/"):
        raise GitHubError("invalid repository path")

    gh = GitHubClient(settings.github_token, settings.github_api_url, transport=transport)
    try:
        info = gh.request("GET", f"/repos/{repo}")
        if info.get("permissions") and not info["permissions"].get("push"):
            raise GitHubError("the token cannot push to this repository")
        base_sha = gh.request("GET", f"/repos/{repo}/git/ref/heads/{base}")["object"]["sha"]
        current = gh.request("GET", f"/repos/{repo}/contents/{repo_path}?ref={base}")
        remote_text = base64.b64decode(current.get("content", "")).decode("utf-8")
        if remote_text != original_file:
            raise GitHubError(f"{repo_path} on '{base}' differs from the file this patch was generated from; "
                              "re-scan and re-investigate before opening a pull request")
        gh.request("POST", f"/repos/{repo}/git/refs", json={"ref": f"refs/heads/{branch}", "sha": base_sha})
        commit = gh.request("PUT", f"/repos/{repo}/contents/{repo_path}", json={
            "message": commit_message, "branch": branch, "sha": current["sha"],
            "content": base64.b64encode(patched_file.encode("utf-8")).decode("ascii")})
        pr = gh.request("POST", f"/repos/{repo}/pulls", json={
            "title": title[:250], "head": branch, "base": base, "body": body[:60000],
            "draft": True, "maintainer_can_modify": False})
        try:
            gh.request("POST", f"/repos/{repo}/issues/{pr['number']}/labels",
                       json={"labels": ["security", "ai-remediation", "needs-human-review"]})
        except GitHubError:
            pass  # labels are cosmetic; missing label permission must not fail the PR
        return PullRequestResult(number=int(pr["number"]), url=str(pr["html_url"]), branch=branch,
                                 commit_sha=(commit.get("commit") or {}).get("sha"),
                                 state=str(pr.get("state", "open")), draft=bool(pr.get("draft", True)))
    except (KeyError, TypeError, ValueError) as exc:
        raise GitHubError(f"unexpected GitHub response: {type(exc).__name__}") from exc
    finally:
        gh.close()


def pull_request_status(settings: Settings, number: int, transport: httpx.BaseTransport | None = None) -> dict:
    repo = validate_target(settings)
    gh = GitHubClient(settings.github_token, settings.github_api_url, transport=transport)
    try:
        pr = gh.request("GET", f"/repos/{repo}/pulls/{int(number)}")
        return {"state": pr.get("state"), "draft": pr.get("draft"), "merged": pr.get("merged", False),
                "url": pr.get("html_url")}
    finally:
        gh.close()


def build_pr_body(*, finding: Any, proposal: Any, verification: Any | None, reviewer: str | None) -> str:
    lines = [
        "## AI-assisted security remediation (draft — human review required)",
        "",
        "> Generated by **AI-Powered Security Engineer for CI/CD**. This pull request is a **draft** and must be "
        "reviewed by a maintainer. The tool never merges pull requests.",
        "",
        "### Vulnerability",
        f"| Field | Value |\n|---|---|\n| Scanner | {finding.scanner} |\n| Rule | `{finding.rule_id}` |\n"
        f"| Severity | **{finding.severity}** |\n| Type | {finding.finding_type} |\n"
        f"| CWE / OWASP | {finding.cwe or '—'} / {getattr(finding, 'owasp', None) or '—'} |\n"
        f"| Location | `{finding.file_path}:{finding.line_number}` |",
        "",
        f"{redact(finding.description or '')[:1500]}",
        "",
        "### What changed and why",
        redact(proposal.explanation),
    ]
    if proposal.behaviour_change:
        lines += ["", "### ⚠️ Behaviour change for reviewers", redact(proposal.behaviour_change)]
    lines += ["", f"Patch generated by: `{proposal.generated_by}` ({proposal.provider})",
              f"Approved for a draft PR by: **{reviewer or 'unknown'}**", ""]
    if verification is not None:
        tests = verification.tests or {}
        lines += [
            "### Automatic re-validation (sandbox)",
            f"**Verdict: {verification.verdict}** — {verification.summary}",
            "",
            f"- Scanners re-run: {', '.join(verification.scanners)}",
            f"- Findings before → after: {verification.before_total} → {verification.after_total}",
            f"- Resolved: {len(verification.resolved)} · Remaining: {len(verification.remaining)} · "
            f"Newly introduced: {len(verification.introduced)}",
            f"- Tests after patch: {tests.get('after', {}).get('passed', 0)} passed, "
            f"{tests.get('after', {}).get('failed', 0)} failed; regressions: {len(tests.get('regressions', []))}",
            "",
        ]
    lines += ["<details><summary>Diff</summary>", "", "```diff", proposal.diff[:20000], "```", "</details>"]
    return "\n".join(lines)
