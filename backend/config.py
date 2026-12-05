"""Central configuration. Everything comes from environment variables (.env supported).

Secrets (LLM_API_KEY, GITHUB_TOKEN, API_AUTH_TOKEN) are read here and nowhere
else is allowed to print them: Settings.__repr__ masks them, and
backend/security.py installs a logging filter that redacts their values.
"""
from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field, fields
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

REPO_ROOT = Path(__file__).resolve().parent.parent
_SECRET_FIELDS = {"llm_api_key", "github_token", "api_auth_token"}


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None or value.strip() == "":
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class Settings:
    database_url: str
    api_url: str
    embedding_provider: str
    embedding_model: str
    llm_api_key: str = field(repr=False)
    llm_model: str
    llm_base_url: str
    llm_timeout: int = 60
    llm_max_retries: int = 2
    llm_json_mode: bool = True
    # --- scanning / remediation workspace ---
    source_root: Path = REPO_ROOT
    scan_target: str = "test-repo"
    # Outside the git checkout on purpose: scanners that honour .gitignore must
    # see sandbox copies exactly like the original files.
    workspace_dir: Path = Path(tempfile.gettempdir()) / "ai-security-engineer"
    # --- GitHub draft pull requests ---
    github_token: str = field(default="", repr=False)
    github_repository: str = ""
    github_base_branch: str = "main"
    github_api_url: str = "https://api.github.com"
    github_allowed_repos: tuple[str, ...] = ()
    github_branch_prefix: str = "ai-remediation/"
    # --- API ---
    api_auth_token: str = field(default="", repr=False)

    def __repr__(self) -> str:  # never print secrets, even by accident
        parts = []
        for f in fields(self):
            value = getattr(self, f.name)
            if f.name in _SECRET_FIELDS:
                value = "***" if value else ""
            parts.append(f"{f.name}={value!r}")
        return f"Settings({', '.join(parts)})"

    @property
    def llm_configured(self) -> bool:
        return bool(self.llm_model and (self.llm_api_key or _is_local(self.llm_base_url)))

    @property
    def github_configured(self) -> bool:
        return bool(self.github_token and self.github_repository)


def _is_local(url: str) -> bool:
    """Local OpenAI-compatible servers (Ollama, llama.cpp, vLLM) need no API key."""
    return url.startswith(("http://localhost", "http://127.0.0.1", "http://[::1]", "http://host.docker.internal"))


def get_settings() -> Settings:
    """Read settings at call time so tests can override environment variables."""
    repository = os.getenv("GITHUB_REPOSITORY", "").strip()
    allowed = tuple(r.strip().lower() for r in os.getenv("GITHUB_ALLOWED_REPOS", "").split(",") if r.strip())
    return Settings(
        database_url=os.getenv("DATABASE_URL", ""),
        api_url=os.getenv("API_URL", "http://localhost:8000").rstrip("/"),
        embedding_provider=os.getenv("EMBEDDING_PROVIDER", "auto").strip().lower(),
        embedding_model=os.getenv("EMBEDDING_MODEL", "sentence-transformers/all-MiniLM-L6-v2").strip(),
        llm_api_key=os.getenv("LLM_API_KEY", "").strip(),
        llm_model=os.getenv("LLM_MODEL", "").strip(),
        llm_base_url=os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/"),
        llm_timeout=_int("LLM_TIMEOUT", 60),
        llm_max_retries=_int("LLM_MAX_RETRIES", 2),
        llm_json_mode=_bool("LLM_JSON_MODE", True),
        source_root=Path(os.getenv("SOURCE_ROOT", str(REPO_ROOT))).resolve(),
        scan_target=os.getenv("SCAN_TARGET", "test-repo").strip() or "test-repo",
        workspace_dir=Path(os.getenv("WORKSPACE_DIR", "") or
                           Path(tempfile.gettempdir()) / "ai-security-engineer").resolve(),
        github_token=os.getenv("GITHUB_TOKEN", "").strip(),
        github_repository=repository,
        github_base_branch=os.getenv("GITHUB_BASE_BRANCH", "main").strip() or "main",
        github_api_url=os.getenv("GITHUB_API_URL", "https://api.github.com").strip().rstrip("/"),
        github_allowed_repos=allowed or ((repository.lower(),) if repository else ()),
        github_branch_prefix=os.getenv("GITHUB_BRANCH_PREFIX", "ai-remediation/").strip() or "ai-remediation/",
        api_auth_token=os.getenv("API_AUTH_TOKEN", "").strip(),
    )
