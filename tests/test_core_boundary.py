"""P1a boundary: the trusted core imports nothing forbidden and stays small.

Guards invariant I6 (see docs/invariants.md). The check is static: it parses
every module under ``src/asl/core`` and fails on imports that would put network,
LLM, judge, dashboard or report code inside the TCB.
"""

import ast
import sys
from pathlib import Path

CORE_DIR = Path(__file__).resolve().parents[1] / "src" / "asl" / "core"
CORE_LINE_BUDGET = 3000

# Import roots that must never appear inside the core. Grouped by the reason the
# P1a brief forbids them.
FORBIDDEN_ROOTS = (
    # network
    "socket",
    "ssl",
    "http",
    "urllib",
    "requests",
    "httpx",
    "aiohttp",
    "websockets",
    "ftplib",
    "smtplib",
    "telnetlib",
    "xmlrpc",
    # LLM / judge
    "openai",
    "anthropic",
    "ollama",
    "transformers",
    "torch",
    "llama_index",
    # dashboard / report / presentation
    "matplotlib",
    "jinja2",
    "starlette",
    "fastapi",
    "uvicorn",
)


def _imported_modules(tree: ast.AST) -> list[tuple[str, int]]:
    found: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((alias.name, node.lineno))
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                found.append(("<relative import>", node.lineno))
            else:
                found.append((node.module or "", node.lineno))
    return found


def violations(source: str, filename: str = "<memory>") -> list[str]:
    """Every import in ``source`` that the core must not make."""
    problems: list[str] = []
    for name, lineno in _imported_modules(ast.parse(source, filename=filename)):
        root = name.split(".")[0]
        if name == "<relative import>":
            problems.append(f"{filename}:{lineno} uses a relative import")
            continue
        if root == "asl":
            if not (name == "asl.core" or name.startswith("asl.core.")):
                problems.append(f"{filename}:{lineno} imports outside the core: {name}")
            continue
        if root not in sys.stdlib_module_names:
            problems.append(f"{filename}:{lineno} imports a non-stdlib module: {name}")
        if root in FORBIDDEN_ROOTS:
            problems.append(f"{filename}:{lineno} imports a forbidden module: {name}")
    return problems


def _core_files() -> list[Path]:
    return sorted(CORE_DIR.rglob("*.py"))


def test_core_package_exists_and_has_modules():
    files = _core_files()
    assert files, f"no core modules found under {CORE_DIR}"
    assert any(f.name == "__init__.py" for f in files)


def test_no_forbidden_imports_anywhere_in_the_core():
    problems: list[str] = []
    for path in _core_files():
        problems += violations(path.read_text(encoding="utf-8"), path.name)
    assert not problems, "trusted core import violations:\n" + "\n".join(problems)


def test_core_imports_only_stdlib_and_itself():
    """Same walk, phrased as the positive rule the TCB depends on."""
    allowed_asl = ("asl.core", "asl.core.")
    for path in _core_files():
        for name, lineno in _imported_modules(ast.parse(path.read_text(encoding="utf-8"))):
            root = name.split(".")[0]
            if root == "asl":
                assert name == "asl.core" or name.startswith(allowed_asl), (
                    f"{path.name}:{lineno} reaches outside the core: {name}"
                )
            else:
                assert root in sys.stdlib_module_names, (
                    f"{path.name}:{lineno} is not standard library: {name}"
                )


def test_core_stays_under_the_line_budget():
    total = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in _core_files())
    assert total > 0
    assert total < CORE_LINE_BUDGET, f"core is {total} lines, budget is {CORE_LINE_BUDGET}"


# The checker itself must work, or the tests above prove nothing.


def test_checker_flags_network_import():
    assert violations("import socket\n")


def test_checker_flags_llm_and_dashboard_and_report_imports():
    assert violations("import openai\n")
    assert violations("from asl.dashboard import app\n")
    assert violations("import asl.reporting.generator\n")
    assert violations("from asl.gateway import core\n")


def test_checker_flags_non_stdlib_import():
    assert violations("import numpy\n")


def test_checker_flags_relative_import():
    assert violations("from . import tokens\n")


def test_checker_accepts_clean_core_source():
    clean = (
        "from __future__ import annotations\n"
        "import hashlib, hmac, sqlite3\n"
        "from pathlib import Path\n"
        "from asl.core.canonical import canonical_bytes\n"
    )
    assert violations(clean) == []
