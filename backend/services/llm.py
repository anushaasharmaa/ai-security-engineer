"""LLM provider interface.

One real implementation: any OpenAI-compatible chat-completions endpoint
(OpenAI, Groq, OpenRouter, Together, a local Ollama / llama.cpp / vLLM server),
configured only through environment variables:

    LLM_BASE_URL   e.g. https://api.openai.com/v1  or  http://localhost:11434/v1
    LLM_MODEL      e.g. gpt-4o-mini                or  qwen2.5-coder:3b
    LLM_API_KEY    required for hosted APIs, not for a local server
    LLM_TIMEOUT, LLM_MAX_RETRIES, LLM_JSON_MODE (optional)

If the model is not configured get_llm_provider() returns None and every
caller uses its deterministic fallback, so the system keeps working offline.

The API key is sent only in the Authorization header. It never appears in
exceptions, logs or API responses: errors carry the HTTP status only.
"""
from __future__ import annotations

import json
import logging
import re
import time
from abc import ABC, abstractmethod
from typing import Any

import httpx

from backend.config import get_settings

log = logging.getLogger(__name__)
_RETRY_STATUSES = {408, 409, 425, 429, 500, 502, 503, 504}


class LLMError(RuntimeError):
    pass


class LLMProvider(ABC):
    name: str

    @abstractmethod
    def complete(self, system: str, user: str) -> str:
        """Return the model's text reply. Raise LLMError on any failure."""

    def complete_json(self, system: str, user: str) -> dict[str, Any]:
        """Return the model's reply parsed as one JSON object."""
        return parse_json_object(self.complete(system, user))


def parse_json_object(reply: str) -> dict[str, Any]:
    """Accept a JSON object, optionally wrapped in a ```json fence or surrounding text."""
    match = re.search(r"\{.*\}", reply or "", re.DOTALL)
    if not match:
        raise LLMError("LLM reply contains no JSON object")
    try:
        data = json.loads(match.group(0))
    except json.JSONDecodeError as exc:
        raise LLMError(f"LLM reply is not valid JSON ({exc.msg})") from exc
    if not isinstance(data, dict):
        raise LLMError("LLM reply JSON is not an object")
    return data


class OpenAICompatibleProvider(LLMProvider):
    def __init__(self, api_key: str, model: str, base_url: str, *,
                 timeout: float = 60.0, max_retries: int = 2, json_mode: bool = True,
                 transport: httpx.BaseTransport | None = None):
        self._api_key = api_key
        self._model = model
        self._url = f"{base_url.rstrip('/')}/chat/completions"
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        self._json_mode = json_mode
        self._transport = transport  # injectable for tests
        self.name = f"llm:{model}"

    def __repr__(self) -> str:  # never include the key
        return f"OpenAICompatibleProvider(model={self._model!r}, url={self._url!r})"

    def _post(self, payload: dict) -> httpx.Response:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        with httpx.Client(timeout=self._timeout, transport=self._transport) as client:
            return client.post(self._url, json=payload, headers=headers)

    def complete(self, system: str, user: str) -> str:
        payload: dict[str, Any] = {
            "model": self._model,
            "temperature": 0.1,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        if self._json_mode:
            payload["response_format"] = {"type": "json_object"}

        last_error = "no attempt made"
        for attempt in range(self._max_retries + 1):
            try:
                response = self._post(payload)
                if response.status_code == 400 and "response_format" in payload:
                    # Some servers reject JSON mode; the prompt still asks for JSON.
                    payload.pop("response_format")
                    response = self._post(payload)
                if response.status_code in _RETRY_STATUSES and attempt < self._max_retries:
                    last_error = f"HTTP {response.status_code}"
                    time.sleep(min(2 ** attempt, 8))
                    continue
                response.raise_for_status()
                content = response.json()["choices"][0]["message"]["content"]
                if not isinstance(content, str) or not content.strip():
                    raise LLMError("LLM returned an empty reply")
                return content
            except httpx.HTTPStatusError as exc:
                # Status only: response bodies and headers are not echoed, the key never is.
                raise LLMError(f"LLM endpoint returned HTTP {exc.response.status_code}") from exc
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = type(exc).__name__
                if attempt < self._max_retries:
                    time.sleep(min(2 ** attempt, 8))
                    continue
                raise LLMError(f"LLM request failed: {last_error}") from exc
            except httpx.HTTPError as exc:
                raise LLMError(f"LLM request failed: {type(exc).__name__}") from exc
            except (KeyError, IndexError, TypeError, ValueError) as exc:
                raise LLMError("LLM response did not have the expected chat-completions shape") from exc
        raise LLMError(f"LLM request failed after {self._max_retries + 1} attempts ({last_error})")


def get_llm_provider() -> LLMProvider | None:
    settings = get_settings()
    if not settings.llm_configured:
        return None
    return OpenAICompatibleProvider(
        settings.llm_api_key, settings.llm_model, settings.llm_base_url,
        timeout=settings.llm_timeout, max_retries=settings.llm_max_retries,
        json_mode=settings.llm_json_mode,
    )


def llm_status() -> dict[str, Any]:
    """Safe description of the LLM configuration (no secrets) for /config/status."""
    s = get_settings()
    host = re.sub(r"^(https?://[^/]+).*$", r"\1", s.llm_base_url) if s.llm_base_url else ""
    return {
        "configured": s.llm_configured,
        "model": s.llm_model or None,
        "endpoint": host or None,
        "api_key_set": bool(s.llm_api_key),
    }
