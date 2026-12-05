"""Draft pull requests through a stateful fake of the GitHub REST API."""
import pytest

from backend.config import get_settings
from remediation.github_pr import (GitHubClient, GitHubError, branch_name, create_draft_pull_request,
                                   pull_request_status)
from tests.fakes import FakeGitHub

ORIGINAL = "x = 1\n"
PATCHED = "x = 2\n"


@pytest.fixture
def settings(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp" + "_testtoken1234567890abcdefghijklmnop")
    monkeypatch.setenv("GITHUB_REPOSITORY", "owner/repo")
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "")
    return get_settings()


def _create(settings, gh, **kw):
    args = dict(settings=settings, file_path="test-repo/app.py", original_file=ORIGINAL, patched_file=PATCHED,
                title="Fix", body="body", commit_message="fix", branch="ai-remediation/abc-p1",
                transport=gh.transport)
    args.update(kw)
    return create_draft_pull_request(**args)


def test_creates_branch_commit_and_draft_pr(settings):
    gh = FakeGitHub({"test-repo/app.py": ORIGINAL})
    result = _create(settings, gh)
    assert result.draft and result.number == 1 and result.url.endswith("/pull/1")
    assert gh.branches["ai-remediation/abc-p1"] == "base-sha"
    assert gh.commits == [{"path": "test-repo/app.py", "branch": "ai-remediation/abc-p1", "content": PATCHED,
                           "message": "fix"}]
    pr = gh.pulls[0]
    assert pr["draft"] is True and pr["base"] == "main" and pr["head"] == "ai-remediation/abc-p1"
    assert pr["maintainer_can_modify"] is False
    assert all(auth == f"Bearer {settings.github_token}" for _, _, auth in gh.calls)
    assert not any("merge" in path for _, path, _ in gh.calls)
    assert "needs-human-review" in gh.labels[0]["labels"]


def test_refuses_when_remote_file_differs(settings):
    gh = FakeGitHub({"test-repo/app.py": "someone else's change\n"})
    with pytest.raises(GitHubError, match="differs"):
        _create(settings, gh)
    assert gh.commits == [] and gh.pulls == [] and len(gh.branches) == 1


def test_refuses_base_branch_and_unprefixed_branches(settings):
    gh = FakeGitHub({"test-repo/app.py": ORIGINAL})
    for branch in ("main", "feature/x"):
        with pytest.raises(GitHubError):
            _create(settings, gh, branch=branch)
    assert gh.calls == []


def test_repository_allow_list_and_missing_token(settings, monkeypatch):
    monkeypatch.setenv("GITHUB_ALLOWED_REPOS", "owner/other")
    with pytest.raises(GitHubError, match="not in GITHUB_ALLOWED_REPOS"):
        _create(get_settings(), FakeGitHub({}))
    monkeypatch.setenv("GITHUB_TOKEN", "")
    with pytest.raises(GitHubError, match="GITHUB_TOKEN"):
        _create(get_settings(), FakeGitHub({}))
    monkeypatch.setenv("GITHUB_TOKEN", "t" * 20)
    monkeypatch.setenv("GITHUB_REPOSITORY", "not a repo")
    with pytest.raises(GitHubError, match="owner/name"):
        _create(get_settings(), FakeGitHub({}))


def test_token_without_push_permission(settings):
    with pytest.raises(GitHubError, match="cannot push"):
        _create(settings, FakeGitHub({"test-repo/app.py": ORIGINAL}, push=False))


def test_client_allow_list_blocks_merging(settings):
    client = GitHubClient("t" * 20, transport=FakeGitHub({}).transport)
    for method, path in [("PUT", "/repos/owner/repo/pulls/1/merge"), ("DELETE", "/repos/owner/repo/git/refs/heads/main"),
                         ("POST", "/repos/owner/repo/pulls/1/reviews"), ("PATCH", "/repos/owner/repo")]:
        with pytest.raises(GitHubError, match="allow-list"):
            client.request(method, path)


def test_errors_never_contain_the_token(settings):
    gh = FakeGitHub({"test-repo/app.py": ORIGINAL}, repo="owner/elsewhere")
    with pytest.raises(GitHubError) as exc:
        _create(settings, gh)
    assert settings.github_token not in str(exc.value) and "404" in str(exc.value)


def test_branch_names_and_status(settings):
    assert branch_name("ai-remediation/", "abcdef1234567890", 7) == "ai-remediation/abcdef123456-p7"
    assert branch_name("ai-remediation/", "a b;c..d", 1) == "ai-remediation/a-b-c-d-p1"
    gh = FakeGitHub({"test-repo/app.py": ORIGINAL})
    number = _create(settings, gh).number

    def status_handler(request):
        import httpx
        return httpx.Response(200, json={"state": "open", "draft": True, "merged": False,
                                         "html_url": f"https://github.com/owner/repo/pull/{number}"})
    import httpx
    assert pull_request_status(settings, number, httpx.MockTransport(status_handler))["draft"] is True
