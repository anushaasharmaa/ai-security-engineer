"""Patch representation, text edits, diffs and the validation gate.

A patch is always a complete new version of ONE file inside the scan target.
It is kept in memory / the database until a human approves it; nothing in this
module writes to the repository.
"""
from __future__ import annotations

import ast
import difflib
import hashlib
import re
from dataclasses import asdict, dataclass, field
from typing import Any

from backend.security import redact

MAX_CHANGED_LINES = 80          # larger rewrites are refused (likely an LLM rewrite of the file)
MAX_FILE_CHARS = 400_000


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass
class PatchProposal:
    file_path: str
    original_file: str
    patched_file: str
    explanation: str
    generated_by: str                 # "llm" | "rule-based"
    provider: str
    behaviour_change: str | None = None
    validation: dict[str, Any] = field(default_factory=dict)

    @property
    def diff(self) -> str:
        return unified_diff(self.file_path, self.original_file, self.patched_file)

    def region(self) -> tuple[int, int, str, str]:
        return changed_region(self.original_file, self.patched_file)

    def to_dict(self) -> dict[str, Any]:
        start, end, original, proposed = self.region()
        data = asdict(self)
        data.update(diff=self.diff, start_line=start, end_line=end, original_code=original,
                    proposed_code=proposed, original_sha256=sha256_text(self.original_file))
        return data


# ---------- text helpers ----------

def unified_diff(path: str, before: str, after: str) -> str:
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True),
        fromfile=f"a/{path}", tofile=f"b/{path}", n=3))


def changed_region(before: str, after: str, context: int = 3) -> tuple[int, int, str, str]:
    """Smallest line span covering every change (plus context), as
    (start_line, end_line, original_text, proposed_text); lines refer to `before`."""
    a, b = before.splitlines(), after.splitlines()
    opcodes = [op for op in difflib.SequenceMatcher(a=a, b=b, autojunk=False).get_opcodes() if op[0] != "equal"]
    if not opcodes:
        return 1, 1, "", ""
    a0 = max(0, opcodes[0][1] - context)
    a1 = min(len(a), opcodes[-1][2] + context)
    b0 = max(0, opcodes[0][3] - context)
    b1 = min(len(b), opcodes[-1][4] + context)
    return a0 + 1, max(a0 + 1, a1), "\n".join(a[a0:a1]), "\n".join(b[b0:b1])


def changed_line_count(before: str, after: str) -> int:
    count = 0
    for line in difflib.ndiff(before.splitlines(), after.splitlines()):
        if line.startswith(("+ ", "- ")):
            count += 1
    return count


def replace_lines(source: str, start: int, end: int, new_text: str) -> str:
    """Replace lines [start, end] (1-based, inclusive)."""
    lines = source.splitlines(keepends=True)
    if not (1 <= start <= end <= len(lines)):
        raise ValueError(f"line range {start}-{end} is outside the file (1-{len(lines)})")
    if new_text and not new_text.endswith("\n"):
        new_text += "\n"
    return "".join(lines[:start - 1]) + new_text + "".join(lines[end:])


@dataclass
class Edit:
    """Replace source text between two (line, column) positions. Lines are 1-based,
    columns are character offsets (converted from ast's UTF-8 byte offsets)."""
    start: tuple[int, int]
    end: tuple[int, int]
    text: str


def char_col(lines: list[str], lineno: int, byte_col: int) -> int:
    return len(lines[lineno - 1].encode("utf-8")[:byte_col].decode("utf-8", errors="ignore"))


def node_span(lines: list[str], node: ast.AST) -> tuple[tuple[int, int], tuple[int, int]]:
    return ((node.lineno, char_col(lines, node.lineno, node.col_offset)),
            (node.end_lineno, char_col(lines, node.end_lineno, node.end_col_offset)))


def apply_edits(source: str, edits: list[Edit]) -> str:
    lines = source.splitlines(keepends=True)
    offsets = [0]
    for line in lines:
        offsets.append(offsets[-1] + len(line))

    def absolute(pos: tuple[int, int]) -> int:
        return offsets[pos[0] - 1] + pos[1]

    spans = sorted(((absolute(e.start), absolute(e.end), e.text) for e in edits), reverse=True)
    for i in range(1, len(spans)):
        if spans[i][1] > spans[i - 1][0]:
            raise ValueError("overlapping edits")
    for begin, end, text in spans:
        source = source[:begin] + text + source[end:]
    return source


def add_python_imports(source: str, imports: list[str]) -> str:
    """Insert `import x` / `from x import y` statements that are not present yet,
    after the last top-level import (or after the module docstring)."""
    tree = ast.parse(source)
    existing = {ast.unparse(node) for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))}
    missing = []
    for statement in imports:
        normalized = ast.unparse(ast.parse(statement).body[0])
        if normalized not in existing and statement not in missing:
            missing.append(statement)
    if not missing:
        return source
    import_nodes = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    lines = source.splitlines(keepends=True)
    if import_nodes:
        # stdlib-style placement: before the first import that sorts after it, else after the block
        block_end = max(n.end_lineno for n in import_nodes)
    elif tree.body and isinstance(tree.body[0], ast.Expr) and isinstance(getattr(tree.body[0], "value", None), ast.Constant) \
            and isinstance(tree.body[0].value.value, str):
        block_end = tree.body[0].end_lineno
        missing = ["", *missing] if lines[block_end:block_end + 1] != ["\n"] else missing
    else:
        block_end = 0
    insertion = "".join(f"{m}\n" for m in missing)
    return "".join(lines[:block_end]) + insertion + "".join(lines[block_end:])


def insert_after_imports(source: str, block: str) -> str:
    """Insert a module-level block (e.g. a helper function) after the imports."""
    tree = ast.parse(source)
    import_nodes = [n for n in tree.body if isinstance(n, (ast.Import, ast.ImportFrom))]
    anchor = max((n.end_lineno for n in import_nodes), default=0)
    lines = source.splitlines(keepends=True)
    return "".join(lines[:anchor]) + "\n\n" + block.rstrip("\n") + "\n" + "".join(lines[anchor:])


# ---------- validation gate ----------

_PY_DANGEROUS = {
    "eval()": re.compile(r"(?<![\w.])eval\s*\("),
    "exec()": re.compile(r"(?<![\w.])exec\s*\("),
    "os.system()": re.compile(r"\bos\.system\s*\("),
    "os.popen()": re.compile(r"\bos\.popen\s*\("),
    "shell=True": re.compile(r"shell\s*=\s*True"),
    "pickle.load": re.compile(r"\bpickle\.loads?\s*\("),
    "marshal.load": re.compile(r"\bmarshal\.loads?\s*\("),
    "yaml.load()": re.compile(r"\byaml\.load\s*\("),
    "md5/sha1": re.compile(r"hashlib\.(md5|sha1)\s*\("),
    "verify=False": re.compile(r"verify\s*=\s*False"),
}
_REQUIREMENT_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._\-\[\],]*)\s*((==|>=|<=|~=|!=|>|<)\s*[\w.*+!\-]+\s*,?\s*)*(;.*)?$")
_DOCKER_INSTRUCTIONS = {"FROM", "RUN", "CMD", "LABEL", "MAINTAINER", "EXPOSE", "ENV", "ADD", "COPY", "ENTRYPOINT",
                        "VOLUME", "USER", "WORKDIR", "ARG", "ONBUILD", "STOPSIGNAL", "HEALTHCHECK", "SHELL"}


def _check(name: str, passed: bool, detail: str = "") -> dict[str, Any]:
    return {"name": name, "passed": bool(passed), "detail": detail}


def _syntax_check(language: str, text: str) -> dict[str, Any]:
    if language == "python":
        try:
            ast.parse(text)
            return _check("syntax", True, "Python parses (ast.parse)")
        except SyntaxError as exc:
            return _check("syntax", False, f"Python syntax error at line {exc.lineno}: {exc.msg}")
    if language == "requirements":
        bad = [ln for ln in text.splitlines()
               if ln.strip() and not ln.strip().startswith(("#", "-")) and not _REQUIREMENT_LINE.match(ln)]
        return _check("syntax", not bad, "valid requirement lines" if not bad else f"invalid line: {bad[0][:80]}")
    if language == "terraform":
        stripped = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
        stripped = re.sub(r"#.*", "", stripped)
        balanced = stripped.count("{") == stripped.count("}") and stripped.count("[") == stripped.count("]")
        return _check("syntax", balanced, "braces and brackets balanced" if balanced else "unbalanced braces")
    if language == "dockerfile":
        bad = []
        continuation = False
        for line in text.splitlines():
            s = line.strip()
            if not s or s.startswith("#"):
                continuation = continuation and s != ""
                continue
            if not continuation and s.split()[0].upper() not in _DOCKER_INSTRUCTIONS:
                bad.append(s)
            continuation = s.endswith("\\")
        return _check("syntax", not bad, "valid instructions" if not bad else f"unknown instruction: {bad[0][:60]}")
    return _check("syntax", True, "no syntax checker for this file type")


def _python_structure(text: str) -> tuple[set[str], int] | None:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return None
    defs = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))}
    body = tree.body[1:] if (tree.body and isinstance(tree.body[0], ast.Expr)
                             and isinstance(getattr(tree.body[0], "value", None), ast.Constant)) else tree.body
    # Module-level code that runs at import time (calls, loops, if/try...). Imports,
    # definitions and constant assignments are allowed; a fix should never add the rest.
    executable = sum(1 for n in body if not isinstance(
        n, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Assign,
            ast.AnnAssign)))
    return defs, executable


def _structure_check(before: str, after: str) -> dict[str, Any]:
    old, new = _python_structure(before), _python_structure(after)
    if old is None or new is None:
        return _check("structure preserved", new is not None, "could not parse to compare structure")
    missing = sorted(old[0] - new[0])
    if missing:
        return _check("structure preserved", False, "removes function(s)/class(es): " + ", ".join(missing))
    if new[1] > old[1]:
        return _check("structure preserved", False,
                      "adds module-level executable code (often a de-indented line that left its function)")
    return _check("structure preserved", True, "all functions/classes kept; no new import-time code")


def validate_patch(proposal: PatchProposal, language: str) -> dict[str, Any]:
    """Run every safety check. The proposal is offered to a human only if all pass."""
    before, after = proposal.original_file, proposal.patched_file
    checks = [
        _check("changes code", before != after, "the patch modifies the file" if before != after else "no change"),
        _check("size limit", len(after) <= MAX_FILE_CHARS, f"{len(after)} characters"),
    ]
    changed = changed_line_count(before, after)
    checks.append(_check("bounded change", 0 < changed <= MAX_CHANGED_LINES,
                         f"{changed} changed line(s) (limit {MAX_CHANGED_LINES})"))
    checks.append(_syntax_check(language, after))

    if language == "python":
        checks.append(_structure_check(before, after))
        introduced = [name for name, pattern in _PY_DANGEROUS.items()
                      if len(pattern.findall(after)) > len(pattern.findall(before))]
        checks.append(_check("no new dangerous calls", not introduced,
                             "none introduced" if not introduced else "introduces " + ", ".join(introduced)))

    added = "\n".join(line[1:] for line in proposal.diff.splitlines()
                      if line.startswith("+") and not line.startswith("+++"))
    leaked = redact(added) != added
    checks.append(_check("no secrets added", not leaked,
                         "no credential-like values in added lines" if not leaked
                         else "added lines contain a credential-like value"))
    checks.append(_check("no placeholder text", "[REDACTED]" not in added and "<redacted>" not in added,
                         "patch contains no redaction markers"))
    return {"passed": all(c["passed"] for c in checks), "checks": checks, "changed_lines": changed}
