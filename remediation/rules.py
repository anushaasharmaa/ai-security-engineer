"""Deterministic, rule-based remediation (the fallback when no LLM is configured,
and the second attempt when an LLM patch fails validation).

Each fixer receives the original file text and the finding, and returns a
PatchProposal or raises NotFixable with a reason. Python fixes work on the AST
(node positions), not on regular expressions, so they change exactly the
vulnerable expression. Every fix explains what changed, why, and any change in
behaviour a reviewer must know about.

Coverage (CWE / check id -> fix):
    CWE-89   SQL built from strings      -> parameterized query (qmark or %s style)
    CWE-78   os.system / shell=True      -> subprocess with an argument list, no shell
    CWE-95   eval() on input             -> AST-based arithmetic evaluator
    CWE-502  pickle / yaml.load          -> json / yaml.safe_load
    CWE-79   request data in HTML        -> html.escape()
    CWE-327  MD5 / SHA-1                 -> PBKDF2-HMAC-SHA256 for passwords, SHA-256 otherwise
    CWE-798  hardcoded secret            -> read from an environment variable
    Trivy    vulnerable pinned package   -> smallest version fixing every known CVE
    Checkov  Dockerfile / Terraform      -> non-root USER, HEALTHCHECK, COPY, restricted
                                            CIDR, RDS hardening attributes
"""
from __future__ import annotations

import ast
import json
import re
from collections.abc import Callable
from pathlib import Path
from typing import Any

from agent.code_context import language_for
from remediation.patching import (Edit, PatchProposal, add_python_imports, apply_edits, insert_after_imports,
                                  node_span)

PROVIDER = "rule-based remediation templates"


class NotFixable(Exception):
    """No safe automatic fix exists for this finding; it needs manual remediation."""


# =====================================================================
# Python helpers
# =====================================================================

def _parse(source: str) -> tuple[ast.Module, list[str]]:
    try:
        return ast.parse(source), source.splitlines(keepends=True)
    except SyntaxError as exc:
        raise NotFixable(f"the file does not parse ({exc.msg})") from exc


def _src(source: str, node: ast.AST) -> str:
    text = ast.get_source_segment(source, node)
    if text is None:
        raise NotFixable("could not locate source text for an expression")
    return text


def _calls_on_line(tree: ast.AST, line: int, predicate: Callable[[ast.Call], bool]) -> list[ast.Call]:
    found = [n for n in ast.walk(tree)
             if isinstance(n, ast.Call) and n.lineno <= line <= (n.end_lineno or n.lineno) and predicate(n)]
    return sorted(found, key=lambda n: ((n.end_lineno or n.lineno) - n.lineno, n.col_offset))


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_dotted(node.value)}.{node.attr}"
    return ""


def _enclosing_function(tree: ast.AST, line: int) -> ast.FunctionDef | ast.AsyncFunctionDef | None:
    best = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.lineno <= line <= node.end_lineno:
            if best is None or node.lineno > best.lineno:
                best = node
    return best


def _py_str(text: str) -> str:
    """A double-quoted Python string literal."""
    return json.dumps(text)


def _fstring(parts: list[tuple[str, str]]) -> str:
    body = ""
    for kind, value in parts:
        if kind == "lit":
            body += value.replace("\\", "\\\\").replace('"', '\\"').replace("{", "{{").replace("}", "}}") \
                .replace("\n", "\\n")
        else:
            body += "{" + value + "}"
    return 'f"' + body + '"'


def _flatten(source: str, node: ast.AST) -> list[tuple[str, str]]:
    """String-building expression -> [("lit", text) | ("expr", source)]."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [("lit", node.value)]
    if isinstance(node, ast.JoinedStr):
        parts: list[tuple[str, str]] = []
        for value in node.values:
            if isinstance(value, ast.Constant):
                parts.append(("lit", str(value.value)))
            elif isinstance(value, ast.FormattedValue):
                if value.format_spec is not None:
                    raise NotFixable("f-string with a format specifier")
                parts.append(("expr", _src(source, value.value)))
        return parts
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _flatten(source, node.left) + _flatten(source, node.right)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod) and \
            isinstance(node.left, ast.Constant) and isinstance(node.left.value, str):
        template = node.left.value
        if re.search(r"%(?!s)", template.replace("%%", "")):
            raise NotFixable("%-format with directives other than %s")
        values = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        pieces = template.split("%s")
        if len(pieces) - 1 != len(values):
            raise NotFixable("%-format argument count mismatch")
        parts = []
        for i, piece in enumerate(pieces):
            parts.append(("lit", piece.replace("%%", "%")))
            if i < len(values):
                parts.append(("expr", _src(source, values[i])))
        return parts
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format" \
            and isinstance(node.func.value, ast.Constant) and isinstance(node.func.value.value, str) \
            and not node.keywords:
        pieces = node.func.value.value.split("{}")
        if len(pieces) - 1 != len(node.args):
            raise NotFixable("str.format with named or indexed placeholders")
        parts = []
        for i, piece in enumerate(pieces):
            parts.append(("lit", piece))
            if i < len(node.args):
                parts.append(("expr", _src(source, node.args[i])))
        return parts
    return [("expr", _src(source, node))]


def _proposal(finding: Any, before: str, after: str, explanation: str, behaviour: str | None = None) -> PatchProposal:
    if after == before:
        raise NotFixable("the fix template produced no change")
    return PatchProposal(file_path=finding.file_path, original_file=before, patched_file=after,
                         explanation=explanation, behaviour_change=behaviour,
                         generated_by="rule-based", provider=PROVIDER)


# =====================================================================
# CWE-89 SQL injection
# =====================================================================

def _parameterize(parts: list[tuple[str, str]], placeholder: str) -> tuple[str, list[str]]:
    """Turn SQL text with interpolated expressions into (sql_with_placeholders, params).
    A quoted SQL literal containing an expression becomes ONE placeholder whose
    value keeps the literal's surrounding text (e.g. LIKE '%term%')."""
    sql, params = "", []
    in_quote, buffer = False, []
    for kind, value in parts:
        if kind == "expr":
            if in_quote:
                buffer.append(("expr", value))
            else:
                sql += placeholder
                params.append(value)
            continue
        for ch in value:
            if in_quote:
                if ch == "'":
                    if any(k == "expr" for k, _ in buffer):
                        sql += placeholder
                        exprs = [v for k, v in buffer if k == "expr"]
                        only_expr = len(buffer) == 1
                        params.append(exprs[0] if only_expr else _fstring(_merge(buffer)))
                    else:
                        sql += "'" + "".join(v for _, v in buffer) + "'"
                    in_quote, buffer = False, []
                else:
                    buffer.append(("lit", ch))
            elif ch == "'":
                in_quote, buffer = True, []
            else:
                sql += ch
    if in_quote:
        raise NotFixable("unbalanced quotes in the SQL text")
    if not params:
        raise NotFixable("the SQL text contains no interpolated values")
    if placeholder == "%s":
        sql = sql.replace("%%", "%")
    return sql, params


def _merge(parts: list[tuple[str, str]]) -> list[tuple[str, str]]:
    merged: list[tuple[str, str]] = []
    for kind, value in parts:
        if merged and kind == "lit" and merged[-1][0] == "lit":
            merged[-1] = ("lit", merged[-1][1] + value)
        else:
            merged.append((kind, value))
    return merged


def _params_tuple(params: list[str]) -> str:
    return "(" + ", ".join(params) + ("," if len(params) == 1 else "") + ")"


def fix_sql_injection(source: str, finding: Any) -> PatchProposal:
    tree, lines = _parse(source)
    style = "%s" if re.search(r"\bimport\s+(psycopg2?|pymysql|MySQLdb|mysql\.connector)", source) else "?"
    calls = _calls_on_line(tree, finding.line_number or 0,
                           lambda c: isinstance(c.func, ast.Attribute) and c.func.attr in ("execute", "executemany"))
    if not calls:
        raise NotFixable("no execute() call at the reported line")
    call = calls[0]
    if len(call.args) != 1 or call.keywords:
        raise NotFixable("execute() already receives parameters; review manually")
    query = call.args[0]
    edits: list[Edit] = []
    if isinstance(query, ast.Name):
        function = _enclosing_function(tree, call.lineno)
        assignments = [n for n in ast.walk(function or tree)
                       if isinstance(n, ast.Assign) and n.lineno < call.lineno
                       and any(isinstance(t, ast.Name) and t.id == query.id for t in n.targets)]
        if not assignments:
            raise NotFixable(f"could not find where '{query.id}' is built")
        assign = max(assignments, key=lambda n: n.lineno)
        sql, params = _parameterize(_flatten(source, assign.value), style)
        start, end = node_span(source.splitlines(), assign.value)
        edits.append(Edit(start, end, _py_str(sql)))
        start, end = node_span(source.splitlines(), query)
        edits.append(Edit(start, end, f"{query.id}, {_params_tuple(params)}"))
    else:
        sql, params = _parameterize(_flatten(source, query), style)
        start, end = node_span(source.splitlines(), query)
        edits.append(Edit(start, end, f"{_py_str(sql)}, {_params_tuple(params)}"))
    after = apply_edits(source, edits)
    return _proposal(
        finding, source, after,
        "The query text was built by inserting request values into the SQL string, so input "
        "containing quotes changed the statement. The fix keeps the SQL text constant with "
        f"'{style}' placeholders and passes the values separately to execute(), so the database "
        "driver binds them as data and they can never change the query structure. Values that "
        "were inside a quoted SQL literal (for example LIKE '%...%') keep their surrounding text "
        "inside the bound parameter.")


# =====================================================================
# CWE-78 command injection
# =====================================================================

_SHELL_META = re.compile(r"[;&|`$<>*?(){}\[\]\\!~\"']")


def _argv(parts: list[tuple[str, str]]) -> list[str]:
    tokens: list[list[tuple[str, str]]] = []
    current: list[tuple[str, str]] = []
    for kind, value in parts:
        if kind == "expr":
            current.append(("expr", value))
            continue
        if _SHELL_META.search(value):
            raise NotFixable("the command uses shell syntax (pipes, quotes, variables); rewrite manually")
        for i, piece in enumerate(re.split(r"(\s+)", value)):
            if not piece:
                continue
            if piece.isspace():
                if current:
                    tokens.append(current)
                current = []
            else:
                current.append(("lit", piece))
    if current:
        tokens.append(current)
    rendered = []
    for token in _merge_tokens(tokens):
        if len(token) == 1 and token[0][0] == "lit":
            rendered.append(_py_str(token[0][1]))
        elif len(token) == 1:
            rendered.append(token[0][1])
        else:
            rendered.append(_fstring(token))
    if not rendered:
        raise NotFixable("empty command")
    return rendered


def _merge_tokens(tokens):
    return [_merge(t) for t in tokens]


def fix_command_injection(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    calls = _calls_on_line(
        tree, finding.line_number or 0,
        lambda c: _dotted(c.func) in ("os.system",)
        or (_dotted(c.func).startswith("subprocess.") and any(
            k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in c.keywords)))
    if not calls:
        raise NotFixable("no os.system() or shell=True call at the reported line")
    call = calls[0]
    if not call.args:
        raise NotFixable("command passed by keyword; review manually")
    argv = "[" + ", ".join(_argv(_flatten(source, call.args[0]))) + "]"
    name = _dotted(call.func)
    if name == "os.system":
        replacement = f"subprocess.run({argv}, check=False).returncode"
        detail = ("os.system() passed the whole string to /bin/sh. It is replaced by subprocess.run() "
                  "with an argument list and no shell; .returncode keeps the original integer result.")
    else:
        others = [_src(source, a) for a in call.args[1:]]
        others += [(f"{k.arg}={_src(source, k.value)}" if k.arg else f"**{_src(source, k.value)}")
                   for k in call.keywords if k.arg != "shell"]
        replacement = f"{name}({', '.join([argv, *others])})"
        detail = (f"{name}(..., shell=True) ran the formatted string through /bin/sh. The command is now an "
                  "argument list and shell=True is removed.")
    start, end = node_span(lines, call)
    after = add_python_imports(apply_edits(source, [Edit(start, end, replacement)]), ["import subprocess"])
    return _proposal(
        finding, source, after,
        f"{detail} Each user-supplied value becomes exactly one argument, so characters such as ';', "
        "'|' or '$(...)' are passed to the program literally instead of being interpreted by a shell.",
        "Shell features (pipes, globbing, variable expansion) are no longer available to this command. "
        "Consider also validating the value against an allow-list so it cannot start with '-' "
        "and be read as an option.")


# =====================================================================
# CWE-95 eval
# =====================================================================

_ARITHMETIC_HELPER = '''_ARITHMETIC_OPERATORS = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul,
    ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod,
    ast.Pow: operator.pow, ast.USub: operator.neg, ast.UAdd: operator.pos,
}


def evaluate_arithmetic(expression):
    """Evaluate a plain arithmetic expression (numbers and + - * / // % **)
    without executing code. Raises ValueError for anything else."""
    if not isinstance(expression, str) or len(expression) > 200:
        raise ValueError("expression must be a string of at most 200 characters")

    def _evaluate(node):
        if isinstance(node, ast.Expression):
            return _evaluate(node.body)
        if isinstance(node, ast.Constant) and type(node.value) in (int, float):
            return node.value
        if isinstance(node, ast.BinOp) and type(node.op) in _ARITHMETIC_OPERATORS:
            left, right = _evaluate(node.left), _evaluate(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("exponent too large")
            return _ARITHMETIC_OPERATORS[type(node.op)](left, right)
        if isinstance(node, ast.UnaryOp) and type(node.op) in _ARITHMETIC_OPERATORS:
            return _ARITHMETIC_OPERATORS[type(node.op)](_evaluate(node.operand))
        raise ValueError("only numbers and arithmetic operators are allowed")

    try:
        return _evaluate(ast.parse(expression, mode="eval"))
    except SyntaxError as exc:
        raise ValueError("not a valid arithmetic expression") from exc
'''


def fix_code_injection(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    calls = _calls_on_line(tree, finding.line_number or 0,
                           lambda c: isinstance(c.func, ast.Name) and c.func.id in ("eval", "exec"))
    if not calls:
        raise NotFixable("no eval()/exec() call at the reported line")
    call = calls[0]
    if call.func.id == "exec" or len(call.args) != 1:
        raise NotFixable("exec() or eval() with namespaces cannot be replaced automatically")
    start, end = node_span(lines, call)
    after = apply_edits(source, [Edit(start, end, f"evaluate_arithmetic({_src(source, call.args[0])})")])
    if "def evaluate_arithmetic(" not in after:
        after = add_python_imports(after, ["import ast", "import operator"])
        after = insert_after_imports(after, _ARITHMETIC_HELPER)
    return _proposal(
        finding, source, after,
        "eval() executed the request value as Python code, which allows arbitrary code execution. "
        "It is replaced by evaluate_arithmetic(), which parses the text with ast and evaluates only "
        "number literals and arithmetic operators, rejecting names, calls and attribute access. "
        "Exponents are bounded to prevent CPU exhaustion.",
        "Only arithmetic expressions are accepted; any other input raises ValueError instead of "
        "being executed.")


# =====================================================================
# CWE-502 insecure deserialization
# =====================================================================

def fix_insecure_deserialization(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    calls = _calls_on_line(tree, finding.line_number or 0,
                           lambda c: _dotted(c.func) in ("pickle.loads", "pickle.load", "yaml.load"))
    if not calls:
        raise NotFixable("no pickle/yaml deserialization call at the reported line")
    call = calls[0]
    name = _dotted(call.func)
    if name == "yaml.load":
        if not call.args:
            raise NotFixable("yaml.load() without positional data")
        replacement, imports = f"yaml.safe_load({_src(source, call.args[0])})", []
        why = "yaml.load() can construct arbitrary Python objects; yaml.safe_load() builds only plain data."
        behaviour = "Custom YAML tags that map to Python objects are no longer constructed."
    else:
        replacement = f"json.{name.split('.')[1]}({', '.join(_src(source, a) for a in call.args)})"
        imports = ["import json"]
        why = ("pickle can execute arbitrary code while deserializing attacker-controlled bytes. "
               "JSON can only produce plain data types (dict, list, str, numbers, bool, None).")
        behaviour = ("Clients must now send JSON instead of pickled bytes, and only JSON-compatible "
                     "data can be restored. Coordinate the format change with every client.")
    start, end = node_span(lines, call)
    after = apply_edits(source, [Edit(start, end, replacement)])
    if imports:
        after = add_python_imports(after, imports)
    if "pickle." not in after.replace(replacement, ""):
        after = re.sub(r"^import pickle\n", "", after, flags=re.MULTILINE)
    return _proposal(finding, source, after, f"{why} The deserialization call is replaced accordingly.", behaviour)


# =====================================================================
# CWE-79 reflected XSS
# =====================================================================

def fix_xss(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    line = finding.line_number or 0
    returns = [n for n in ast.walk(tree) if isinstance(n, ast.Return) and n.value is not None
               and n.lineno <= line <= n.end_lineno]
    if not returns:
        raise NotFixable("no return statement at the reported line")
    value = returns[0].value
    parts = _flatten(source, value)
    if not any(k == "expr" for k, _ in parts):
        raise NotFixable("nothing to escape")
    wrapped = [(k, f"html.escape(str({v}))" if k == "expr" else v) for k, v in parts]
    if isinstance(value, ast.JoinedStr):
        replacement = _fstring(_merge(wrapped))
    else:
        replacement = " + ".join(_py_str(v) if k == "lit" else v for k, v in _merge(wrapped))
    start, end = node_span(lines, value)
    after = add_python_imports(apply_edits(source, [Edit(start, end, replacement)]), ["import html"])
    return _proposal(
        finding, source, after,
        "Request data was inserted into an HTML response unescaped, so a value such as "
        "<script>...</script> would run in the victim's browser. Every interpolated value is now "
        "passed through html.escape(), which converts <, >, &, \" and ' into HTML entities.",
        "Values containing HTML are now displayed as text instead of being rendered.")


# =====================================================================
# CWE-327 weak hash
# =====================================================================

_PASSWORD_HELPERS = '''def hash_password_pbkdf2(password_bytes, iterations=600_000):
    """Salted PBKDF2-HMAC-SHA256 (OWASP 2023 iteration count). Returns
    'pbkdf2_sha256$<iterations>$<salt hex>$<hash hex>'."""
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password_bytes, salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password_pbkdf2(password_bytes, stored):
    """Constant-time check of a password against a value from hash_password_pbkdf2()."""
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
    except ValueError:
        return False
    if algorithm != "pbkdf2_sha256":
        return False
    digest = hashlib.pbkdf2_hmac("sha256", password_bytes, bytes.fromhex(salt_hex), int(iterations))
    return hmac.compare_digest(digest.hex(), digest_hex)
'''


def fix_weak_hash(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    line = finding.line_number or 0
    calls = _calls_on_line(tree, line, lambda c: _dotted(c.func) in ("hashlib.md5", "hashlib.sha1"))
    if not calls:
        raise NotFixable("no hashlib.md5/sha1 call at the reported line")
    call = calls[0]
    function = _enclosing_function(tree, call.lineno)
    names = " ".join([function.name] + [a.arg for a in function.args.args]) if function else ""
    is_password = bool(re.search(r"pass(word|wd)?|pwd", names, re.IGNORECASE))
    if is_password:
        # Replace hashlib.md5(<data>).hexdigest() as a whole.
        chains = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                  and n.func.attr == "hexdigest" and n.func.value is call]
        if not chains or not call.args:
            raise NotFixable("password hash is not of the form hashlib.md5(data).hexdigest()")
        start, end = node_span(lines, chains[0])
        after = apply_edits(source, [Edit(start, end, f"hash_password_pbkdf2({_src(source, call.args[0])})")])
        if "def hash_password_pbkdf2(" not in after:
            after = add_python_imports(after, ["import hashlib", "import hmac", "import secrets"])
            after = insert_after_imports(after, _PASSWORD_HELPERS)
        return _proposal(
            finding, source, after,
            f"{function.name}() stored passwords as unsalted MD5/SHA-1, which can be cracked at billions "
            "of guesses per second and is vulnerable to precomputed tables. It now uses salted "
            "PBKDF2-HMAC-SHA256 with 600,000 iterations (OWASP recommendation), and "
            "verify_password_pbkdf2() is added for constant-time verification.",
            "Hashes are now salted, so the same password produces a different string each time: "
            "compare with verify_password_pbkdf2() instead of string equality, and re-hash existing "
            "stored passwords at the user's next login.")
    start, end = node_span(lines, call.func)
    after = apply_edits(source, [Edit(start, end, "hashlib.sha256")])
    return _proposal(
        finding, source, after,
        "MD5 and SHA-1 have practical collision attacks. The digest now uses SHA-256.",
        "Digests are 64 hex characters instead of 32/40; stored or compared digests must be recomputed.")


# =====================================================================
# CWE-798 hardcoded secret
# =====================================================================

def fix_hardcoded_secret(source: str, finding: Any) -> PatchProposal:
    tree, _ = _parse(source)
    lines = source.splitlines()
    line = finding.line_number or 0
    targets = [n for n in tree.body if isinstance(n, (ast.Assign, ast.AnnAssign))
               and n.lineno <= line <= n.end_lineno]
    if not targets:
        raise NotFixable("the secret is not a module-level assignment; move it to configuration manually")
    node = targets[0]
    target = node.targets[0] if isinstance(node, ast.Assign) else node.target
    if not (isinstance(target, ast.Name) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)):
        raise NotFixable("the secret is not a simple NAME = \"literal\" assignment")
    env_name = re.sub(r"[^A-Z0-9_]", "_", target.id.upper())
    start, end = node_span(lines, node.value)
    after = add_python_imports(apply_edits(source, [Edit(start, end, f'os.environ.get("{env_name}", "")')]),
                               ["import os"])
    return _proposal(
        finding, source, after,
        f"The credential was committed in source code. {target.id} is now read from the "
        f"{env_name} environment variable (set it in the deployment's secret store, CI secrets or a "
        "git-ignored .env file), so the value no longer lives in the repository.",
        f"The application needs {env_name} set at runtime (empty string otherwise). IMPORTANT: the old "
        "value is still in git history; treat it as exposed and rotate it.")


# =====================================================================
# Trivy: vulnerable dependency
# =====================================================================

def _versions(text: str | None) -> list[str]:
    return [v.strip() for v in (text or "").split(",") if v.strip()]


def choose_fixed_version(installed: str, fixed_versions: list[str | None]) -> str:
    """Smallest version that fixes every listed CVE: per CVE take the lowest fixed
    version above the installed one (stays on the same release line when the
    advisory offers one), then the highest of those."""
    from packaging.version import InvalidVersion, Version

    try:
        current = Version(installed)
    except InvalidVersion as exc:
        raise NotFixable(f"cannot parse installed version {installed!r}") from exc
    chosen: list[Version] = []
    for text in fixed_versions:
        candidates = []
        for v in _versions(text):
            try:
                parsed = Version(v)
            except InvalidVersion:
                continue
            if parsed > current:
                candidates.append(parsed)
        if candidates:
            chosen.append(min(candidates))
    if not chosen:
        raise NotFixable("no fixed version has been published")
    return str(max(chosen))


def fix_vulnerable_dependency(source: str, finding: Any, related: list[Any] | None = None) -> PatchProposal:
    package, installed = finding.package_name, finding.installed_version
    if not package or not installed:
        raise NotFixable("the finding has no package/version")
    group = [finding] + [r for r in (related or []) if getattr(r, "package_name", None) == package]
    new_version = choose_fixed_version(installed, [g.fixed_version for g in group])
    pattern = re.compile(rf"^(\s*{re.escape(package)}\s*==\s*){re.escape(installed)}(\s*(#.*)?)$",
                         re.IGNORECASE | re.MULTILINE)
    after, count = pattern.subn(rf"\g<1>{new_version}\g<2>", source)
    if count != 1:
        raise NotFixable(f"could not find exactly one '{package}=={installed}' pin")
    cves = sorted({g.cve or g.rule_id for g in group})
    from packaging.version import Version

    major = Version(new_version).major != Version(installed).major
    return _proposal(
        finding, source, after,
        f"{package} {installed} has {len(cves)} known vulnerabilit{'y' if len(cves) == 1 else 'ies'} "
        f"({', '.join(cves)}). It is upgraded to {new_version}, the smallest version that contains the "
        "fix for every one of them, so one change resolves the package completely.",
        (f"This is a MAJOR version upgrade ({installed} -> {new_version}); read the changelog and run the "
         "full test suite before merging." if major else
         f"Minor/patch upgrade ({installed} -> {new_version}); run the test suite to confirm compatibility."))


# =====================================================================
# Checkov: Dockerfile
# =====================================================================

def _dockerfile_cmd_index(lines: list[str]) -> int:
    for i in range(len(lines) - 1, -1, -1):
        if re.match(r"^\s*(CMD|ENTRYPOINT)\b", lines[i], re.IGNORECASE):
            return i
    return len(lines)


def fix_dockerfile(source: str, finding: Any) -> PatchProposal:
    lines = source.splitlines()
    check = finding.rule_id
    if check == "CKV_DOCKER_3":
        base = next((ln for ln in lines if re.match(r"^\s*FROM\b", ln, re.IGNORECASE)), "")
        if "alpine" in base.lower():
            create = "RUN addgroup -S app && adduser -S -G app -u 10001 app"
        else:
            create = "RUN groupadd --system app && useradd --system --gid app --uid 10001 --no-create-home app"
        index = _dockerfile_cmd_index(lines)
        new = lines[:index] + ["# Run as an unprivileged user (CIS Docker 4.1)", create, "USER app"] + lines[index:]
        explanation = ("The image had no USER instruction, so the application ran as root inside the container. "
                       "A dedicated system user (uid 10001) is created and selected before the start command.")
        behaviour = "The process can no longer write to root-owned paths; give it write access only where needed."
    elif check == "CKV_DOCKER_2":
        port = next((m.group(1) for ln in lines if (m := re.match(r"^\s*EXPOSE\s+(\d+)", ln, re.IGNORECASE))), None)
        if not port:
            raise NotFixable("no EXPOSE port to health-check; add a HEALTHCHECK manually")
        index = _dockerfile_cmd_index(lines)
        probe = (f'HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c '
                 f'"import socket; socket.create_connection((\'127.0.0.1\', {port}), 3)" || exit 1')
        new = lines[:index] + [probe] + lines[index:]
        explanation = (f"No HEALTHCHECK was defined, so a hung application looked healthy. A TCP probe of port "
                       f"{port} is added so the orchestrator can detect and restart a broken container.")
        behaviour = "The container reports 'unhealthy' when nothing listens on the port."
    elif check == "CKV_DOCKER_4":
        index = (finding.line_number or 0) - 1
        if not (0 <= index < len(lines)) or not re.match(r"^\s*ADD\s", lines[index], re.IGNORECASE):
            raise NotFixable("no ADD instruction at the reported line")
        if re.search(r"https?://|\.(tar|gz|tgz|bz2|xz|zip)\b", lines[index], re.IGNORECASE):
            raise NotFixable("ADD fetches a URL or unpacks an archive; replace it manually")
        new = list(lines)
        new[index] = re.sub(r"^(\s*)ADD(\s)", r"\1COPY\2", lines[index], flags=re.IGNORECASE)
        explanation = ("ADD can download remote URLs and silently unpack archives. COPY only copies local "
                       "files, which is all this instruction needs.")
        behaviour = None
    else:
        raise NotFixable(f"no template for {check}")
    return _proposal(finding, source, "\n".join(new) + ("\n" if source.endswith("\n") else ""),
                     explanation, behaviour)


# =====================================================================
# Checkov: Terraform
# =====================================================================

_TF_ATTRIBUTES: dict[str, tuple[str, str, str, str | None]] = {
    # check: (attribute, value, explanation, behaviour change)
    "CKV_AWS_17": ("publicly_accessible", "false",
                   "The database had a public endpoint. publicly_accessible = false keeps it reachable only "
                   "from inside the VPC.", "Clients outside the VPC can no longer connect directly."),
    "CKV_AWS_16": ("storage_encrypted", "true",
                   "Storage, snapshots and backups were unencrypted. storage_encrypted = true enables "
                   "encryption at rest with the default RDS KMS key.",
                   "Changing encryption on an existing instance forces Terraform to REPLACE it; migrate "
                   "via an encrypted snapshot."),
    "CKV_AWS_293": ("deletion_protection", "true",
                    "Without deletion protection a single mistaken apply or API call destroys the database.",
                    "Disable the flag explicitly before an intended deletion."),
    "CKV_AWS_226": ("auto_minor_version_upgrade", "true",
                    "Minor engine upgrades carry security patches; they are now applied automatically in the "
                    "maintenance window.", None),
    "CKV_AWS_161": ("iam_database_authentication_enabled", "true",
                    "IAM database authentication allows short-lived, auditable credentials instead of "
                    "long-lived passwords.", "Existing password logins keep working."),
    "CKV_AWS_157": ("multi_az", "true",
                    "A standby in a second availability zone protects against an AZ outage.",
                    "Roughly doubles the instance cost."),
}
# Checks whose safe fix needs a decision the tool cannot make (manual review, with the reason).
_TF_MANUAL = {
    "CKV_AWS_353": "enabling Performance Insights also requires choosing a customer-managed KMS key "
                   "(otherwise Checkov raises CKV_AWS_354); decide which key and add both settings",
    "CKV_AWS_118": "enhanced monitoring needs an IAM role for RDS monitoring that does not exist yet",
}
_TF_LOG_EXPORTS = {"postgres": '["postgresql", "upgrade"]', "mysql": '["audit", "error", "general", "slowquery"]',
                   "mariadb": '["audit", "error", "general", "slowquery"]'}


def _tf_block(lines: list[str], start: int) -> tuple[int, int]:
    depth, opened = 0, False
    for i in range(start - 1, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        opened = opened or "{" in lines[i]
        if opened and depth == 0:
            return start - 1, i
    raise NotFixable("could not find the end of the resource block")


def _tf_set_attribute(lines: list[str], block: tuple[int, int], attribute: str, value: str) -> list[str]:
    begin, end = block
    pattern = re.compile(rf"^(\s*){re.escape(attribute)}(\s*)=\s*.*$")
    depth = 0
    for i in range(begin, end + 1):
        if depth == 1 and pattern.match(lines[i]):
            m = pattern.match(lines[i])
            new = list(lines)
            new[i] = f"{m.group(1)}{attribute}{m.group(2)}= {value}"
            return new
        depth += lines[i].count("{") - lines[i].count("}")
    indent = next((re.match(r"^(\s*)", lines[i]).group(1) for i in range(begin + 1, end) if lines[i].strip()), "  ")
    return lines[:end] + [f"{indent}{attribute} = {value}"] + lines[end:]


def fix_terraform(source: str, finding: Any) -> PatchProposal:
    lines = source.splitlines()
    check = finding.rule_id
    if check in _TF_MANUAL:
        raise NotFixable(_TF_MANUAL[check])
    block = _tf_block(lines, finding.line_number or 1)
    if check in _TF_ATTRIBUTES:
        attribute, value, explanation, behaviour = _TF_ATTRIBUTES[check]
        new = _tf_set_attribute(lines, block, attribute, value)
    elif check == "CKV_AWS_129":
        engine = next((m.group(1) for ln in lines[block[0]:block[1]]
                       if (m := re.match(r'^\s*engine\s*=\s*"([a-z\-]+)"', ln))), None)
        exports = _TF_LOG_EXPORTS.get((engine or "").split("-")[0])
        if not exports:
            raise NotFixable(f"unknown log types for engine {engine!r}")
        new = _tf_set_attribute(lines, block, "enabled_cloudwatch_logs_exports", exports)
        explanation = "Database logs were not exported, which hides attacks and failures. They are now sent to CloudWatch Logs."
        behaviour = "CloudWatch Logs storage costs apply."
    elif check in ("CKV_AWS_24", "CKV_AWS_25"):
        port = 22 if check == "CKV_AWS_24" else 3389
        new = list(lines)
        changed = False
        i = block[0]
        while i <= block[1]:
            if re.match(r"^\s*ingress\s*\{", new[i]):
                sub_end = _tf_block(new, i + 1)[1]
                body = "\n".join(new[i:sub_end + 1])
                ports = [int(p) for p in re.findall(r"(?:from|to)_port\s*=\s*(\d+)", body)]
                if len(ports) == 2 and ports[0] <= port <= ports[1]:
                    for j in range(i, sub_end + 1):
                        if "0.0.0.0/0" in new[j] and "cidr_blocks" in new[j]:
                            new[j] = re.sub(r"cidr_blocks\s*=\s*\[[^\]]*\]", "cidr_blocks = var.admin_cidr_blocks", new[j])
                            changed = True
                i = sub_end
            i += 1
        if not changed:
            raise NotFixable("no 0.0.0.0/0 ingress rule for the port was found")
        if not re.search(r'variable\s+"admin_cidr_blocks"', source):
            new += ["", 'variable "admin_cidr_blocks" {',
                    '  description = "CIDR ranges allowed to reach administrative ports (e.g. your VPN). Never 0.0.0.0/0."',
                    "  type        = list(string)",
                    # A private default keeps the rule closed to the internet even if nobody sets it
                    # (Checkov - rightly - treats an unset variable as possibly 0.0.0.0/0).
                    '  default     = ["10.0.0.0/8"]', "}"]
        explanation = (f"Port {port} was open to the whole internet (0.0.0.0/0), exposing it to automated "
                       "brute-force and exploitation. The rule now only allows the ranges in the new "
                       "admin_cidr_blocks variable, which defaults to the private 10.0.0.0/8 network.")
        behaviour = ("Administrators must connect from an address in admin_cidr_blocks (default 10.0.0.0/8, "
                     "e.g. through a VPN or bastion); set it per environment to your real admin range.")
    else:
        raise NotFixable(f"no template for {check}")
    return _proposal(finding, source, "\n".join(new) + ("\n" if source.endswith("\n") else ""),
                     explanation, behaviour)


# =====================================================================
# dispatch
# =====================================================================

_SAST_FIXERS = {
    "CWE-89": fix_sql_injection,
    "CWE-78": fix_command_injection,
    "CWE-95": fix_code_injection,
    "CWE-502": fix_insecure_deserialization,
    "CWE-79": fix_xss,
    "CWE-327": fix_weak_hash,
}


def generate_rule_based(source: str, finding: Any, related: list[Any] | None = None) -> PatchProposal:
    language = language_for(finding.file_path)
    category = getattr(finding, "category", None)
    if category == "secret" and language == "python":
        return fix_hardcoded_secret(source, finding)
    if category == "dependency" and language == "requirements":
        return fix_vulnerable_dependency(source, finding, related)
    if category == "iac" and language == "dockerfile":
        return fix_dockerfile(source, finding)
    if category == "iac" and language == "terraform":
        return fix_terraform(source, finding)
    if language == "python" and finding.cwe in _SAST_FIXERS:
        return _SAST_FIXERS[finding.cwe](source, finding)
    raise NotFixable(f"no remediation template for {finding.cwe or finding.rule_id} in {Path(finding.file_path or '').name or 'this location'}")
