"""Security helpers shared by the API, the agent and the remediation module.

* redact()            masks secrets in any text before it is logged, stored,
                      sent to an LLM or returned by the API
* SecretRedactingFilter  logging filter applying redact() to every log record
* require_api_token   FastAPI dependency protecting state-changing endpoints
* safe_resolve()      resolves a repository-relative path and refuses anything
                      outside the allowed root (path traversal, symlinks)
"""
from __future__ import annotations

import hmac
import logging
import re
from pathlib import Path

from fastapi import Header, HTTPException, status

from backend.config import get_settings

# Common credential formats. Deliberately broad: a false positive only masks text.
_SECRET_PATTERNS = [
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),                       # GitHub tokens
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),                     # GitHub fine-grained PAT
    re.compile(r"sk-(?:proj-|ant-)?[A-Za-z0-9_\-]{20,}"),            # OpenAI / Anthropic keys
    re.compile(r"gsk_[A-Za-z0-9]{20,}"),                             # Groq
    re.compile(r"AKIA[0-9A-Z]{16}"),                                 # AWS access key id
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),                     # Slack
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(authorization:\s*bearer\s+)[A-Za-z0-9._\-]{8,}"),
]
# "password = 'hunter22'" style assignments. Used for logs and API output only:
# applied to source code it would also mask harmless lines such as
# `password = request.form["password"]` and corrupt code sent for patching.
_ASSIGNMENT_PATTERN = re.compile(
    r"(?i)\b(password|passwd|secret|token|api[_-]?key)(\s*[=:]\s*)['\"][^'\"\s]{6,}['\"]")
REDACTED = "[REDACTED]"


def _configured_secrets() -> list[str]:
    s = get_settings()
    return [v for v in (s.llm_api_key, s.github_token, s.api_auth_token) if v and len(v) >= 6]


def redact(text: str | None, *, assignments: bool = True) -> str:
    """Return `text` with credential-looking values and configured secrets masked.

    assignments=False keeps `name = "literal"` lines (use it for source code that
    must stay syntactically intact); token formats and configured secrets are
    always masked.
    """
    if not text:
        return text or ""
    for secret in _configured_secrets():
        text = text.replace(secret, REDACTED)
    patterns = _SECRET_PATTERNS + ([_ASSIGNMENT_PATTERN] if assignments else [])
    for pattern in patterns:
        if pattern.groups >= 2:
            text = pattern.sub(lambda m: f"{m.group(1)}{m.group(2)}'{REDACTED}'", text)
        elif pattern.groups == 1:
            text = pattern.sub(lambda m: f"{m.group(1)}{REDACTED}", text)
        else:
            text = pattern.sub(REDACTED, text)
    return text


class SecretRedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:  # malformed format args: leave the record alone
            return True
        cleaned = redact(message)
        if cleaned != message:
            record.msg, record.args = cleaned, ()
        return True


def install_log_redaction() -> None:
    root = logging.getLogger()
    if not any(isinstance(f, SecretRedactingFilter) for f in root.filters):
        root.addFilter(SecretRedactingFilter())
    for handler in root.handlers:
        if not any(isinstance(f, SecretRedactingFilter) for f in handler.filters):
            handler.addFilter(SecretRedactingFilter())


def require_api_token(x_api_key: str | None = Header(default=None)) -> None:
    """Protects state-changing endpoints when API_AUTH_TOKEN is set.

    Without API_AUTH_TOKEN the API is in local-development mode (documented):
    it binds to localhost by default and every action is still audit-logged.
    """
    expected = get_settings().api_auth_token
    if not expected:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Missing or invalid X-API-Key header")


class UnsafePathError(ValueError):
    pass


_ACTOR_RE = re.compile(r"^[A-Za-z0-9 ._@\-]{1,100}$")


def clean_actor(actor: str | None) -> str:
    """Reviewer / actor names end up in the audit log and PR bodies: keep them plain."""
    actor = (actor or "").strip()
    if not _ACTOR_RE.match(actor):
        raise ValueError("actor must be 1-100 characters: letters, digits, space, . _ @ -")
    return actor


def safe_resolve(root: Path, relative: str) -> Path:
    """Resolve `relative` inside `root`. Rejects absolute paths, '..' escapes and
    symlinks that point outside the root."""
    if not relative or "\x00" in relative:
        raise UnsafePathError("empty or invalid path")
    candidate = Path(relative)
    if candidate.is_absolute():
        raise UnsafePathError(f"absolute paths are not allowed: {relative}")
    root = root.resolve()
    resolved = (root / candidate).resolve()
    if not resolved.is_relative_to(root):
        raise UnsafePathError(f"path escapes the allowed root: {relative}")
    return resolved
