"""Investigate the code around a finding (no LLM involved).

Produces a CodeContext: the file excerpt with line numbers, the enclosing
function or IaC block, the imports, and exploitability signals such as
"request data flows into this function". The investigation and remediation
steps build on it, and it is what makes the agent look at the code rather than
only at the scanner message.

All file access goes through backend.security.safe_resolve, so a finding
whose path points outside the scan root is never read.
"""
from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from backend.security import UnsafePathError, safe_resolve

MAX_FILE_BYTES = 512_000
EXCERPT_RADIUS = 8

# Sources of attacker-controlled data, per language/framework (Python focus).
_UNTRUSTED_SOURCES = re.compile(
    r"\brequest\.(args|form|values|data|json|files|cookies|headers|get_json|get_data)\b"
    r"|\binput\s*\(|\bsys\.argv\b|\bos\.environ\b|\bQUERY_STRING\b"
)
_STRING_LITERAL = re.compile(r"""(['"])(?:\\.|(?!\1).)*\1""")


@dataclass
class CodeContext:
    file_path: str | None
    language: str
    available: bool
    line: int | None = None
    excerpt: str = ""                        # numbered lines around the finding
    region_start: int | None = None          # enclosing function / resource block
    region_end: int | None = None
    region_name: str | None = None
    region_code: str = ""
    imports: list[str] = field(default_factory=list)
    untrusted_input: bool = False
    untrusted_sources: list[str] = field(default_factory=list)
    internet_facing: bool = False            # e.g. Flask route, 0.0.0.0/0 ingress
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def language_for(path: str | None) -> str:
    if not path:
        return "none"
    name = Path(path).name.lower()
    if name.endswith(".py"):
        return "python"
    if name == "dockerfile" or name.endswith(".dockerfile") or name.startswith("dockerfile."):
        return "dockerfile"
    if name.endswith(".tf"):
        return "terraform"
    if re.match(r"requirements.*\.txt$", name):
        return "requirements"
    if name.endswith((".yml", ".yaml")):
        return "yaml"
    return "text"


def numbered(lines: list[str], start: int, end: int) -> str:
    """Lines [start, end] (1-based, inclusive) prefixed with their numbers."""
    start, end = max(1, start), min(len(lines), end)
    return "\n".join(f"{n:>4} | {lines[n - 1]}" for n in range(start, end + 1))


def read_source(source_root: Path, relative: str) -> str:
    path = safe_resolve(source_root, relative)
    if not path.is_file():
        raise FileNotFoundError(relative)
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f"{relative} is larger than {MAX_FILE_BYTES} bytes")
    return path.read_text(encoding="utf-8", errors="replace")


def _python_region(source: str, line: int) -> tuple[int, int, str] | None:
    """Innermost function (or class) containing `line`, including decorators."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    best: tuple[int, int, str] | None = None
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            start = min([node.lineno] + [d.lineno for d in node.decorator_list])
            end = node.end_lineno or node.lineno
            if start <= line <= end and (best is None or end - start < best[1] - best[0]):
                best = (start, end, node.name)
    return best


def _python_imports(source: str) -> list[str]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    return [lines[node.lineno - 1].strip() for node in tree.body if isinstance(node, (ast.Import, ast.ImportFrom))]


def _terraform_region(lines: list[str], line: int) -> tuple[int, int, str] | None:
    """The top-level `resource "type" "name" {` block that contains `line`."""
    header = re.compile(r'^\s*(resource|data|module|variable)\s+"([^"]+)"(?:\s+"([^"]+)")?\s*\{')
    start = None
    for n in range(min(line, len(lines)), 0, -1):
        if header.match(lines[n - 1]):
            start = n
            break
    if start is None:
        return None
    depth = 0
    for n in range(start, len(lines) + 1):
        depth += lines[n - 1].count("{") - lines[n - 1].count("}")
        if depth == 0:
            m = header.match(lines[start - 1])
            name = ".".join(p for p in (m.group(2), m.group(3)) if p) if m else "block"
            return start, n, name
    return None


def mask_literals(code: str) -> str:
    """Replace string literal contents (used for secret findings before any text
    leaves the process, e.g. in an LLM prompt)."""
    return _STRING_LITERAL.sub(lambda m: f"{m.group(1)}<redacted>{m.group(1)}", code)


def build_code_context(source_root: Path, finding: Any) -> CodeContext:
    path = getattr(finding, "file_path", None)
    line = getattr(finding, "line_number", None)
    category = getattr(finding, "category", None)
    ctx = CodeContext(file_path=path, language=language_for(path), available=False, line=line)
    if not path:
        ctx.notes.append("The finding has no file location (e.g. a container image).")
        return ctx
    try:
        source = read_source(source_root, path)
    except (UnsafePathError, FileNotFoundError, ValueError, OSError) as exc:
        ctx.notes.append(f"Source not readable: {type(exc).__name__}: {exc}")
        return ctx

    lines = source.splitlines()
    ctx.available = True
    focus = line or 1
    region: tuple[int, int, str] | None = None
    if ctx.language == "python":
        region = _python_region(source, focus)
        ctx.imports = _python_imports(source)
    elif ctx.language == "terraform":
        region = _terraform_region(lines, focus)
    elif ctx.language in ("dockerfile", "requirements"):
        region = (1, len(lines), Path(path).name)

    if region:
        ctx.region_start, ctx.region_end, ctx.region_name = region
        ctx.region_code = "\n".join(lines[region[0] - 1:region[1]])
    ctx.excerpt = numbered(lines, focus - EXCERPT_RADIUS, focus + EXCERPT_RADIUS)

    scope = ctx.region_code or ctx.excerpt
    sources = sorted({m.group(0) for m in _UNTRUSTED_SOURCES.finditer(scope)})
    ctx.untrusted_sources = sources
    ctx.untrusted_input = bool(sources)
    if ctx.language == "python" and re.search(r"@\w+\.(route|get|post|put|delete|patch)\(", scope):
        ctx.internet_facing = True
        ctx.notes.append("The code is an HTTP route handler.")
    if ctx.language == "terraform" and "0.0.0.0/0" in scope:
        ctx.internet_facing = True
        ctx.notes.append("The resource allows traffic from any address (0.0.0.0/0).")
    if ctx.language == "terraform" and re.search(r"publicly_accessible\s*=\s*true", scope):
        ctx.internet_facing = True

    if category == "secret":
        # Never let the secret value travel further (prompts, API, dashboard).
        ctx.excerpt = mask_literals(ctx.excerpt)
        ctx.region_code = mask_literals(ctx.region_code)
        ctx.notes.append("String literals are masked because this is a secret finding.")
    return ctx
