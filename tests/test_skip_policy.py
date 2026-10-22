"""The skip policy: every skip must say why, and a must-run test never skips.

These tests guard the policy that ``scripts/check_skip_policy.py`` enforces
in CI. They are in ``MUST_RUN`` themselves, so the policy is checked by the
policy.
"""

import pytest

from tests.skip_policy import (
    DEFAULT_REPORT,
    MUST_RUN,
    SkipRecord,
    SkipReport,
    check_report,
    extract_reason,
    is_must_run,
    report_path,
    violations,
)

# ── reason extraction ──────────────────────────────────────────────────────


def test_extract_reason_from_a_pytest_longrepr():
    assert extract_reason(("f.py", 3, "Skipped: no AF_UNIX here")) == "Skipped: no AF_UNIX here"


def test_extract_reason_from_an_unreasoned_skip():
    assert extract_reason(("f.py", 3, "Skipped")) == "Skipped"


def test_extract_reason_from_something_unexpected():
    assert extract_reason("plain text") == "plain text"


# ── reasoned or not ────────────────────────────────────────────────────────


def test_a_skip_with_a_reason_is_reasoned():
    assert SkipRecord("t.py::a", "Skipped: the docker CLI is absent").reasoned


def test_a_skip_without_a_reason_is_not_reasoned():
    assert not SkipRecord("t.py::a", "Skipped").reasoned
    assert not SkipRecord("t.py::a", "").reasoned
    assert not SkipRecord("t.py::a", "   ").reasoned


def test_a_skip_with_an_empty_reason_after_the_colon_is_not_reasoned():
    assert not SkipRecord("t.py::a", "Skipped:   ").reasoned


def test_an_xfail_counts_as_reasoned():
    assert SkipRecord("t.py::a", "Skipped: known gap", xfail=True).reasoned


# ── must-run ───────────────────────────────────────────────────────────────


def test_a_must_run_file_is_recognised():
    assert is_must_run("tests/test_core_boundary.py::test_x")
    assert is_must_run("tests\\test_core_boundary.py::test_x")


def test_a_ordinary_file_is_not_must_run():
    assert not is_must_run("tests/test_sandbox.py::test_x")


def test_every_must_run_entry_exists():
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent
    for entry in MUST_RUN:
        assert (root / entry).exists(), entry


# ── the policy ─────────────────────────────────────────────────────────────


def test_an_unreasoned_skip_is_a_violation():
    problems = violations([SkipRecord("tests/test_x.py::a", "Skipped")])
    assert problems
    assert "without a reason" in problems[0]


def test_a_reasoned_skip_is_allowed():
    problems = violations([SkipRecord("tests/test_sandbox.py::a", "Skipped: docker CLI absent")])
    assert problems == []


def test_a_must_run_skip_is_a_violation_even_with_a_reason():
    problems = violations([SkipRecord("tests/test_core_boundary.py::a", "Skipped: looks fine")])
    assert problems
    assert "must-run" in problems[0]


def test_an_xfail_is_not_a_violation():
    problems = violations([SkipRecord("tests/test_x.py::a", "Skipped: known gap", xfail=True)])
    assert problems == []


def test_the_policy_reports_every_problem():
    problems = violations(
        [
            SkipRecord("tests/test_x.py::a", "Skipped"),
            SkipRecord("tests/test_core_tokens.py::b", "Skipped: why not"),
        ]
    )
    assert len(problems) == 2


# ── the report ─────────────────────────────────────────────────────────────


def test_a_report_round_trips(tmp_path):
    report = SkipReport(
        skips=[
            SkipRecord("t.py::a", "Skipped: because"),
            SkipRecord("t.py::b", "Skipped", xfail=True),
        ],
        passed=10,
        failed=0,
        errors=0,
        xfailed=1,
    )
    target = report.save(tmp_path / "skip_report.json")
    loaded = SkipReport.load(target)
    assert loaded.passed == 10
    assert loaded.xfailed == 1
    assert len(loaded.skips) == 2
    assert loaded.skips[0].reasoned
    assert loaded.skips[1].xfail


def test_a_missing_report_is_an_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        SkipReport.load(tmp_path / "nope.json")


def test_check_report_flags_failures_and_errors():
    report = SkipReport(failed=1, errors=2)
    problems = check_report(report)
    assert any("failed" in p for p in problems)
    assert any("errored" in p for p in problems)


def test_check_report_passes_a_clean_run():
    report = SkipReport(
        passed=100, skips=[SkipRecord("tests/test_sandbox.py::a", "Skipped: docker CLI absent")]
    )
    assert check_report(report) == []


def test_the_report_path_is_under_the_evidence_directory():
    assert DEFAULT_REPORT.parts[0] == "evidence"


def test_the_report_path_can_be_overridden(monkeypatch, tmp_path):
    monkeypatch.setenv("ASL_SKIP_REPORT", str(tmp_path / "custom.json"))
    assert report_path() == tmp_path / "custom.json"
