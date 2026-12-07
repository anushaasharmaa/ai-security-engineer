"""Security regression tests: they FAIL on the deliberately vulnerable code and
PASS once the corresponding weakness is fixed. Re-validation reports which of
them changed state after a remediation.
"""
import importlib
import pickle
import sys


class _Probe:
    # Unpickling this calls str.upper("probe-executed"): harmless, but proves that
    # deserialization ran a callable chosen by the sender.
    def __reduce__(self):
        return (str.upper, ("probe-executed",))


def test_sql_injection_user_lookup(client):
    body = client.get("/user", query_string={"username": "x' OR '1'='1"}).get_data(as_text=True)
    assert "alice" not in body and "bob" not in body


def test_sql_injection_search(client):
    body = client.get("/search", query_string={"q": "zzz' OR 1=1 --"}).get_data(as_text=True)
    assert "laptop" not in body


def test_command_injection_ping_uses_no_shell(client, commands):
    client.get("/ping", query_string={"host": "localhost; id"})
    for kind, args, kwargs in commands.calls:
        assert kind not in ("os.system", "os.popen"), "command passed through a shell"
        assert not kwargs.get("shell"), "shell=True used"
        assert isinstance(args[0] if args else kwargs.get("args"), (list, tuple))


def test_command_injection_lookup_uses_no_shell(client, commands):
    client.get("/lookup", query_string={"domain": "example.com; id"})
    for kind, args, kwargs in commands.calls:
        assert not kwargs.get("shell"), "shell=True used"
        assert isinstance(args[0] if args else kwargs.get("args"), (list, tuple))


def test_code_injection_calc_rejects_code(client):
    try:
        response = client.get("/calc", query_string={"expr": "__import__('os').getpid()"})
    except ValueError:
        return  # rejected before anything was executed (TESTING mode re-raises)
    assert response.status_code >= 400 or not response.get_data(as_text=True).isdigit()


def test_insecure_deserialization_load(client):
    try:
        response = client.post("/load", data=pickle.dumps(_Probe()))
    except ValueError:
        return  # payload rejected by a data-only parser (TESTING mode re-raises)
    assert "PROBE-EXECUTED" not in response.get_data(as_text=True)


def test_reflected_xss_greet_escapes_html(client):
    body = client.get("/greet", query_string={"name": "<script>x</script>"}).get_data(as_text=True)
    assert "<script>" not in body


def test_weak_hash_not_md5(app_module):
    # Hex digest of "password" under the legacy algorithm.
    legacy_digest = "5f4dcc3b5aa765d61d8327deb882cf99"
    assert app_module.hash_password("password") != legacy_digest


def test_config_value_comes_from_environment(monkeypatch):
    monkeypatch.setenv("API_KEY", "value-from-environment")
    sys.modules.pop("config", None)
    config = importlib.import_module("config")
    assert config.API_KEY == "value-from-environment"
