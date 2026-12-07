"""Fixtures for the demo app's behaviour tests.

Shell and network calls are replaced by recorders, so these tests never run a
real command, and the SQLite database is a fresh temporary file per test.
"""
import importlib
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

APP_DIR = Path(__file__).resolve().parent.parent
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))


class CommandRecorder:
    def __init__(self):
        self.calls = []

    def record(self, kind):
        def _fake(*args, **kwargs):
            self.calls.append((kind, args, kwargs))
            if kind == "os.system":
                return 0
            if kind == "check_output":
                return b"Name: example.com\nAddress: 192.0.2.10\n"
            return subprocess.CompletedProcess(args[0] if args else kwargs.get("args"), 0,
                                               stdout=b"Name: example.com\nAddress: 192.0.2.10\n",
                                               stderr=b"")
        return _fake


@pytest.fixture
def commands(monkeypatch):
    import os

    recorder = CommandRecorder()
    monkeypatch.setattr(os, "system", recorder.record("os.system"))
    monkeypatch.setattr(os, "popen", recorder.record("os.popen"))
    for name in ("run", "call", "check_call", "Popen"):
        monkeypatch.setattr(subprocess, name, recorder.record(name))
    monkeypatch.setattr(subprocess, "check_output", recorder.record("check_output"))
    return recorder


@pytest.fixture
def app_module(tmp_path, monkeypatch, commands):
    db_file = tmp_path / "demo.db"
    conn = sqlite3.connect(db_file)
    conn.executescript(
        """
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, email TEXT);
        INSERT INTO users (username, email) VALUES ('alice', 'alice@example.com'),
                                                  ('bob', 'bob@example.com');
        CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT);
        INSERT INTO products (name) VALUES ('laptop'), ('desk lamp'), ('keyboard');
        """
    )
    conn.commit()
    conn.close()
    monkeypatch.chdir(tmp_path)          # app.get_db() opens "demo.db" relative to cwd
    sys.modules.pop("app", None)
    module = importlib.import_module("app")
    module.app.config["TESTING"] = True
    return module


@pytest.fixture
def client(app_module):
    return app_module.app.test_client()
