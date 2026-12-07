"""The validation gate every proposed patch must pass before a human sees it."""
from remediation.patching import (PatchProposal, add_python_imports, changed_region, replace_lines,
                                  validate_patch)

ORIGINAL = '''import os


def handler(x):
    data = load(x)
    return str(data)
'''


def _p(after, before=ORIGINAL, path="app.py"):
    return PatchProposal(file_path=path, original_file=before, patched_file=after, explanation="e",
                         generated_by="llm", provider="test")


def _failed(result):
    return {c["name"] for c in result["checks"] if not c["passed"]}


def test_good_patch_passes():
    after = ORIGINAL.replace("load(x)", "safe_load(x)")
    result = validate_patch(_p(after), "python")
    assert result["passed"], result
    assert result["changed_lines"] == 2


def test_rejects_syntax_errors_and_no_change():
    assert "syntax" in _failed(validate_patch(_p(ORIGINAL.replace("return str(data)", "return str(data")), "python"))
    assert "changes code" in _failed(validate_patch(_p(ORIGINAL), "python"))


def test_rejects_de_indented_code_leaving_its_function():
    after = ORIGINAL.replace("    return str(data)\n", "") + "handler(1)\n"
    assert "structure preserved" in _failed(validate_patch(_p(after), "python"))


def test_rejects_removed_functions():
    assert "structure preserved" in _failed(validate_patch(_p("import os\n"), "python"))


def test_rejects_new_dangerous_calls_and_secrets():
    assert "no new dangerous calls" in _failed(
        validate_patch(_p(ORIGINAL.replace("load(x)", "eval(x)")), "python"))
    assert "no new dangerous calls" in _failed(
        validate_patch(_p(ORIGINAL.replace("load(x)", "__import__('subprocess').run(x, shell=True)")), "python"))
    fake_token = "ghp" + "_" + "abcdefghijklmnopqrstuvwxyz0123456789"   # built at runtime: no literal in the repo
    leaked = ORIGINAL.replace("load(x)", f'load(x, "{fake_token}")')
    assert "no secrets added" in _failed(validate_patch(_p(leaked), "python"))
    marker = ORIGINAL.replace("load(x)", 'load("[REDACTED]")')
    assert "no placeholder text" in _failed(validate_patch(_p(marker), "python"))


def test_rejects_oversized_rewrites():
    after = ORIGINAL + "\n".join(f"VALUE_{i} = {i}" for i in range(200)) + "\n"
    assert "bounded change" in _failed(validate_patch(_p(after), "python"))


def test_other_languages():
    req = "flask==2.2.2\nrequests==2.25.1\n"
    assert validate_patch(_p(req.replace("2.2.2", "3.1.3"), req, "requirements.txt"), "requirements")["passed"]
    assert not validate_patch(_p("flask = = 1\n", req, "requirements.txt"), "requirements")["passed"]
    tf = 'resource "a" "b" {\n  x = 1\n}\n'
    assert validate_patch(_p(tf.replace("1", "2"), tf, "m.tf"), "terraform")["passed"]
    assert not validate_patch(_p(tf.replace("}", ""), tf, "m.tf"), "terraform")["passed"]
    docker = "FROM python:3.12\nCMD [\"x\"]\n"
    assert validate_patch(_p(docker.replace("CMD", "USER app\nCMD"), docker, "Dockerfile"), "dockerfile")["passed"]
    assert not validate_patch(_p(docker + "BOGUS line\n", docker, "Dockerfile"), "dockerfile")["passed"]


def test_helpers():
    assert add_python_imports(ORIGINAL, ["import os", "import json"]).startswith("import os\nimport json\n")
    assert add_python_imports('"""doc"""\nx = 1\n', ["import os"]) == '"""doc"""\n\nimport os\nx = 1\n'
    assert replace_lines("a\nb\nc\n", 2, 2, "B") == "a\nB\nc\n"
    start, end, old, new = changed_region("a\nb\nc\nd\ne\nf\ng\nh\n", "a\nb\nc\nd\nE\nf\ng\nh\n", context=1)
    assert (start, old, new) == (4, "d\ne\nf", "d\nE\nf")
