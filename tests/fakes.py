"""Test doubles: a scripted LLM and a stateful fake of the GitHub REST API."""
from __future__ import annotations

import base64
import json
from collections.abc import Callable

import httpx

from backend.services.llm import LLMError, LLMProvider


class ScriptedLLM(LLMProvider):
    """Returns replies from a list (or a function of the prompt); records every call."""
    name = "llm:scripted"

    def __init__(self, replies: list | Callable[[str, str], str]):
        self.replies, self.calls = replies, []

    def complete(self, system, user):
        self.calls.append((system, user))
        if callable(self.replies):
            reply = self.replies(system, user)
        else:
            if not self.replies:
                raise LLMError("script exhausted")
            reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply if isinstance(reply, str) else json.dumps(reply)


class FakeGitHub:
    """Enough of the GitHub REST API for the draft-PR flow, with call recording."""

    def __init__(self, files: dict[str, str], repo: str = "owner/repo", push: bool = True):
        self.repo, self.files, self.push = repo, dict(files), push
        self.branches = {"main": "base-sha"}
        self.commits, self.pulls, self.calls, self.labels = [], [], [], []

    def handler(self, request: httpx.Request) -> httpx.Response:
        method, path = request.method, request.url.path
        self.calls.append((method, path, request.headers.get("authorization")))
        prefix = f"/repos/{self.repo}"
        body = json.loads(request.content) if request.content else {}
        if not path.startswith(prefix):
            return httpx.Response(404, json={"message": "Not Found"})
        rest = path[len(prefix):]
        if method == "GET" and rest == "":
            return httpx.Response(200, json={"full_name": self.repo, "permissions": {"push": self.push}})
        if method == "GET" and rest.startswith("/git/ref/heads/"):
            branch = rest.split("/git/ref/heads/", 1)[1]
            if branch not in self.branches:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"object": {"sha": self.branches[branch]}})
        if method == "GET" and rest.startswith("/contents/"):
            name = rest.split("/contents/", 1)[1]
            if name not in self.files:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"sha": "file-sha", "content": base64.b64encode(
                self.files[name].encode()).decode()})
        if method == "POST" and rest == "/git/refs":
            name = body["ref"].removeprefix("refs/heads/")
            if name in self.branches:
                return httpx.Response(422, json={"message": "Reference already exists"})
            self.branches[name] = body["sha"]
            return httpx.Response(201, json={"ref": body["ref"]})
        if method == "PUT" and rest.startswith("/contents/"):
            self.commits.append({"path": rest.split("/contents/", 1)[1], "branch": body["branch"],
                                 "content": base64.b64decode(body["content"]).decode(), "message": body["message"]})
            return httpx.Response(201, json={"commit": {"sha": f"commit-{len(self.commits)}"}})
        if method == "POST" and rest == "/pulls":
            number = len(self.pulls) + 1
            self.pulls.append({**body, "number": number})
            return httpx.Response(201, json={"number": number, "draft": body.get("draft"), "state": "open",
                                             "html_url": f"https://github.com/{self.repo}/pull/{number}"})
        if method == "POST" and rest.startswith("/issues/"):
            self.labels.append(body)
            return httpx.Response(200, json=[])
        return httpx.Response(405, json={"message": f"unexpected {method} {rest}"})

    @property
    def transport(self) -> httpx.MockTransport:
        return httpx.MockTransport(self.handler)
