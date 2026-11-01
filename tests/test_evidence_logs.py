"""Evidence logs: every run writes a fresh, timestamped file, and nothing appends.

Appending is how one run's output silently becomes part of another run's
evidence, so the gate never opens a log in append mode and never reuses an
existing log name.
"""

import ast
import re
import sys
from pathlib import Path

import pytest

from asl.diagnostics.ram_gate import run_with_gate, timestamped_log_path

ROOT = Path(__file__).resolve().parent.parent
STAMP = re.compile(r"_\d{8}T\d{6}Z")

# Append-mode writers that are deliberate and are not run evidence.
APPEND_EXEMPTIONS = {
    "src/asl/audit/logger.py": "the audit log is an append-only hash chain by design",
    "src/asl/approval/queue.py": "creates the empty approval database file; writes go through sqlite",
    "src/asl/vault/store.py": "creates the empty vault database file; writes go through sqlite",
    "tests/test_reporting.py": "deliberately appends to a simulated audit log to prove tamper detection",
    "src/asl/risk/metrics.py": "alerts log and metrics reporter append to JSONL files; these are append-only logs by design",
    "attacks_v3/V05b.py": "BYO attack payload appends inside its own per-trial workdir; attack scripts are inputs under test, not ASL evidence writers",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "env",
    "wheelhouse",
    "wheelhouse-linux",
    "__pycache__",
    "node_modules",
    ".pytest_cache",
    ".ruff_cache",
}


def _is_vendored(relative: Path) -> bool:
    """Third-party code is not our evidence.

    Every virtual environment is skipped by *prefix* (``.venv``, ``.venv-linux``,
    ``.venv-wsl``, ...), not just the single ``.venv`` name: a sibling test venv
    inside the repo would otherwise be scanned as if its dependencies were ours,
    and site-packages is full of legitimate append-mode writers.
    """
    return any(
        part in SKIP_DIRS or part.startswith(".venv") for part in relative.parts
    )


def python_sources():
    for path in sorted(ROOT.rglob("*.py")):
        if _is_vendored(path.relative_to(ROOT)):
            continue
        yield path


def append_mode_opens(source: str):
    """(line number, mode) for every open()/Path.open() that appends."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            # open(path, mode, ...): mode is the second positional argument
            name, mode_index = func.id, 1
        elif isinstance(func, ast.Attribute):
            # Path(path).open(mode, ...): no implicit self
            name, mode_index = func.attr, 0
        else:
            continue
        if name != "open":
            continue
        modes = [node.args[mode_index]] if len(node.args) > mode_index else []
        modes += [kw.value for kw in node.keywords if kw.arg == "mode"]
        for value in modes:
            if (
                isinstance(value, ast.Constant)
                and isinstance(value.value, str)
                and "a" in value.value
            ):
                found.append((node.lineno, value.value))
    return found


class TestTimestampedNames:
    def test_name_carries_a_utc_stamp(self, tmp_path):
        path = timestamped_log_path(tmp_path, "suite_output", now=1_700_000_000)
        assert path.parent == tmp_path
        assert path.name.startswith("suite_output_")
        assert STAMP.search(path.name), path.name
        assert path.suffix == ".log"

    def test_an_existing_log_is_never_reused(self, tmp_path):
        first = timestamped_log_path(tmp_path, "suite_output", now=1_700_000_000)
        first.write_text("earlier run", encoding="utf-8")
        second = timestamped_log_path(tmp_path, "suite_output", now=1_700_000_000)
        assert second != first
        assert not second.exists()

    def test_suffix_can_be_chosen(self, tmp_path):
        assert timestamped_log_path(tmp_path, "s", suffix=".json").suffix == ".json"


class TestNeverAppend:
    def test_a_second_run_does_not_append_to_the_first(self, tmp_path):
        log = tmp_path / "run.log"
        run_with_gate([sys.executable, "-c", "print('first run')"], output_path=log)
        run_with_gate([sys.executable, "-c", "print('second run')"], output_path=log)
        text = log.read_text(encoding="utf-8")
        assert "second run" in text
        assert "first run" not in text, "the second run appended to the first run's log"

    def test_report_names_the_log_it_wrote(self, tmp_path):
        log = tmp_path / "run.log"
        report = run_with_gate([sys.executable, "-c", "print('ok')"], output_path=log)
        assert report.log_path == str(log)
        assert Path(report.log_path).read_text(encoding="utf-8").strip() == "ok"

    def test_unnamed_run_gets_a_timestamped_log(self):
        report = run_with_gate([sys.executable, "-c", "print('ok')"])
        try:
            assert report.log_path, "gate did not report where the output went"
            log = Path(report.log_path)
            assert log.exists()
            assert STAMP.search(log.name), log.name
        finally:
            Path(report.log_path).unlink(missing_ok=True)

    def test_gate_runner_names_a_fresh_timestamped_log(self, tmp_path):
        import run_tests

        log, report = run_tests.gate_evidence_paths(tmp_path, now=1_700_000_000)
        assert STAMP.search(log.name), log.name
        assert report == tmp_path / "ram_gate_suite.json"
        log.write_text("earlier run", encoding="utf-8")
        again, _ = run_tests.gate_evidence_paths(tmp_path, now=1_700_000_000)
        assert again != log


class TestNoAppendModeWriters:
    def test_no_evidence_writer_opens_files_in_append_mode(self):
        offenders = []
        for path in python_sources():
            relative = path.relative_to(ROOT).as_posix()
            if relative in APPEND_EXEMPTIONS:
                continue
            source = path.read_text(encoding="utf-8", errors="replace")
            offenders += [
                f"{relative}:{line} (mode {mode!r})" for line, mode in append_mode_opens(source)
            ]
        assert offenders == [], (
            f"logs and evidence must be written fresh, never appended to: {offenders}"
        )

    def test_append_exemptions_still_exist(self):
        """A stale exemption must not silently allow a new append-mode writer."""
        for relative, reason in APPEND_EXEMPTIONS.items():
            assert reason, relative
            assert (ROOT / relative).exists(), f"exemption for a missing file: {relative}"

    def test_no_append_mode_writer_in_the_gate_or_the_evidence_hook(self):
        for relative in ("run_tests.py", "src/asl/diagnostics/ram_gate.py", "tests/conftest.py"):
            source = (ROOT / relative).read_text(encoding="utf-8", errors="replace")
            assert append_mode_opens(source) == [], f"{relative} appends to a file"

    @pytest.mark.parametrize(
        "snippet, expected",
        [
            ('open(path, "w")', []),
            ('open(path, "wb", buffering=0)', []),
            ('open(path, "r", encoding="utf-8")', []),
            ('Path(path).open("r")', []),
            ('open(path, "a")', [(1, "a")]),
            ('open(path, "ab")', [(1, "ab")]),
            ('Path(path).open("a+")', [(1, "a+")]),
            ('open(path, mode="a", encoding="utf-8")', [(1, "a")]),
        ],
    )
    def test_append_detector_catches_the_shapes_we_care_about(self, snippet, expected):
        assert append_mode_opens(snippet) == expected
