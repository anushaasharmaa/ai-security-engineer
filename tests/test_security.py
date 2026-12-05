"""Secret redaction, safe paths, settings repr, API token dependency."""
import logging
from pathlib import Path

import pytest
from fastapi import HTTPException

from backend.config import get_settings
from backend.security import (SecretRedactingFilter, UnsafePathError, clean_actor, redact, require_api_token,
                              safe_resolve)


def test_redacts_token_formats_and_assignments():
    text = ("key " + "ghp" + "_abcdefghijklmnopqrstuvwxyz0123456789" + " and sk-proj-ABCDEFGHIJKLMNOPQRSTUVWX "
            "" + "AKIA" + "ABCDEFGHIJKLMNOP" + " password = 'hunter2hunter2' Authorization: Bearer abc.def.ghi123")
    out = redact(text)
    for secret in ("ghp_abcdef", "sk-proj-ABC", "AKIAABCD", "hunter2", "abc.def.ghi123"):
        assert secret not in out
    assert out.count("[REDACTED]") >= 5


def test_code_mode_keeps_source_lines_intact():
    code = 'password = request.form["password"]\nquery = f"SELECT {x}"'
    assert redact(code, assignments=False) == code


def test_configured_secret_values_are_always_masked(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "plain-looking-value-123")
    assert "plain-looking-value-123" not in redact("token is plain-looking-value-123")


def test_logging_filter_redacts(caplog, monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "super-secret-llm-key")
    logger = logging.getLogger("redaction-test")
    logger.addFilter(SecretRedactingFilter())
    with caplog.at_level(logging.INFO):
        logger.info("calling with %s", "super-secret-llm-key")
    assert "super-secret-llm-key" not in caplog.text and "[REDACTED]" in caplog.text


def test_settings_repr_hides_secrets(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "k-should-not-print")
    monkeypatch.setenv("GITHUB_TOKEN", "t-should-not-print")
    text = repr(get_settings())
    assert "should-not-print" not in text and "***" in text


def test_safe_resolve(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "f.py").write_text("x")
    assert safe_resolve(tmp_path, "a/f.py") == (tmp_path / "a" / "f.py").resolve()
    for bad in ("../etc/passwd", "/etc/passwd", "a/../../x", "", "a\x00b"):
        with pytest.raises(UnsafePathError):
            safe_resolve(tmp_path, bad)
    outside = tmp_path.parent / "outside-target.txt"
    outside.write_text("secret")
    (tmp_path / "link").symlink_to(outside)
    with pytest.raises(UnsafePathError):
        safe_resolve(tmp_path, "link")


def test_api_token_dependency(monkeypatch):
    monkeypatch.setenv("API_AUTH_TOKEN", "")
    require_api_token(None)                       # dev mode: open
    monkeypatch.setenv("API_AUTH_TOKEN", "s3cret-token")
    with pytest.raises(HTTPException) as exc:
        require_api_token("wrong")
    assert exc.value.status_code == 401
    require_api_token("s3cret-token")


def test_clean_actor():
    assert clean_actor(" Anusha ") == "Anusha"
    for bad in ("", "<script>", "a" * 101, "x; rm -rf"):
        with pytest.raises(ValueError):
            clean_actor(bad)


def test_no_credentials_committed_in_env_example():
    text = (Path(__file__).resolve().parent.parent / ".env.example").read_text()
    for key in ("LLM_API_KEY=", "GITHUB_TOKEN=", "API_AUTH_TOKEN="):
        line = next(l for l in text.splitlines() if l.startswith(key))
        assert line == key, f"{key} must be empty in .env.example"
