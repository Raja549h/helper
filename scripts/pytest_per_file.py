#!/usr/bin/env python
"""Run the suite one test file at a time, and say which file did what.

One pytest process per ``tests/test_*.py``. A file that leaks memory, hangs a
fixture or corrupts interpreter state cannot take the rest of the suite with it,
and the log names the file behind every failure -- which is what the shared
``pytest tests/`` command cannot tell you.

This is the command CI runs on Linux, where the kernel-confinement tests
(bubblewrap, seccomp, ``AF_UNIX``, ``killpg``, read-only links) actually
execute. ``scripts/local_gate.py`` runs the identical line, and
``tests/test_local_gate.py`` fails if the two ever disagree.

Fail closed, in both directions: a file that collects no tests is a failure --
a test that silently stopped existing proves nothing -- and discovering no files
at all is a failure too. Exit 0 only when every file ran and passed.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYTEST_ARGS = ("-q", "-p", "no:cacheprovider")

#: pytest exits 5 when it collected nothing. That is a failure, not a pass.
EXIT_NO_TESTS = 5
#: This script could not start pytest at all, so nothing was proven.
EXIT_DID_NOT_RUN = 99

_COUNT_RE = re.compile(r"(\d+)\s+(passed|failed|errors?|skipped|xfailed|xpassed|deselected)")
_ORDER = ("passed", "failed", "error", "skipped", "xfailed", "xpassed", "deselected")


def discover(argv_files: list[str]) -> list[Path]:
    """The files to run: the ones named, else every test module in ``tests/``."""
    if argv_files:
        chosen = set()
        for raw in argv_files:
            path = Path(raw)
            if not path.is_absolute():
                path = ROOT / path
            chosen.add(path.resolve())
        return sorted(chosen)
    return sorted((ROOT / "tests").glob("test_*.py"))


def summarise(output: str) -> str:
    """The counts pytest printed, in a fixed order, or why there are none."""
    counts = {}
    for value, kind in _COUNT_RE.findall(output):
        counts["error" if kind == "errors" else kind] = int(value)
    if not counts:
        return "no summary line"
    return ", ".join(f"{counts[k]} {k}" for k in _ORDER if k in counts)


def relative(path: Path) -> str:
    return str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path)


def run_one(path: Path) -> tuple[int, str]:
    rel = relative(path)
    print(f"::group::{rel}")
    try:
        done = subprocess.run(  # noqa: S603 - this script's own pytest argv, no shell
            [sys.executable, "-m", "pytest", str(path), *PYTEST_ARGS],
            cwd=str(ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
    except OSError as exc:
        print("::endgroup::")
        print(f"{rel}: could not start pytest: {exc}")
        return EXIT_DID_NOT_RUN, "could not start pytest"
    print(done.stdout, end="" if done.stdout.endswith("\n") else "\n")
    print("::endgroup::")
    return done.returncode, summarise(done.stdout)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="pytest_per_file", description=__doc__)
    parser.add_argument("files", nargs="*", help="test files to run (default: tests/test_*.py)")
    args = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    paths = discover(args.files)
    if not paths:
        print("::error::no test file was discovered, so nothing was proven", file=sys.stderr)
        return 1

    print(f"pytest per file: {len(paths)} file(s), one pytest process each")
    results = [(path, *run_one(path)) for path in paths]

    print("\nfile".ljust(53) + "exit  result")
    for path, code, summary in results:
        if code == EXIT_NO_TESTS:
            verdict = "NO TESTS COLLECTED"
        else:
            verdict = "PASS" if code == 0 else "FAIL"
        print(f"{relative(path):<53} {code:>4}  {verdict}: {summary}")

    bad = [path for path, code, _ in results if code != 0]
    print(f"\npytest per file: {len(results) - len(bad)}/{len(results)} files passed")
    if bad:
        print(f"::error::{len(bad)} test file(s) did not pass", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
