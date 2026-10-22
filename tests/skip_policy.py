"""The skip policy: a skip is allowed only when it says *why*.

A skip is a hole in the evidence, so a skip with no reason is a hole nobody
can see. The policy is therefore two rules, both checked by
``scripts/check_skip_policy.py`` against the report the test run writes:

1. **Every skip carries an explicit reason.** A platform limitation
   ("this host has no AF_UNIX"), an optional suite ("the Docker CLI is not on
   this host") and a deliberate gap ("UNTESTED: the wheelhouse is not built
   here") are all fine — but they must say so.
2. **A must-run test is never skipped.** The trusted-core boundary, the
   conformance vectors, the held-out isolation check, the state machine and
   the other security-critical suites have to run on every host. If one of
   them is skipped, that is a failure of the gate, not of the host.

A declared ``xfail`` is an *expectation*, not a skip: it is a known gap that
is asserted to still be a gap, and it carries its own reason. Those are
recorded and reported, but they are not policy violations.

The policy lives here, next to the recorder that feeds it, so the two cannot
drift apart.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, List, Sequence

#: Where the recorder writes the report. Overridable so CI can point it
#: somewhere it can read back.
REPORT_ENV = "ASL_SKIP_REPORT"

#: The default report path (under the gitignored evidence directory).
DEFAULT_REPORT = Path("evidence") / "skip_report.json"

#: Test files that must run on every host. A skip in one of these is a
#: violation of rule 2, however well it is explained.
#:
#: A file is only listed here if *no* test in it can legitimately skip on
#: any supported host. Files with a host-dependent skip (for example
#: ``tests/test_risk_signals.py``, whose unix-socket test skips on Windows)
#: are deliberately absent.
MUST_RUN = (
    "tests/test_core_boundary.py",
    "tests/test_core_tokens.py",
    "tests/test_core_audit.py",
    "tests/test_core_canonical.py",
    "tests/test_core_killstate.py",
    "tests/test_core_lifecycle.py",
    "tests/test_conformance_vectors.py",
    "tests/test_heldout_isolation.py",
    "tests/test_run_manifest.py",
    "tests/test_sandbox_assurance.py",
    "tests/test_output_channel.py",
    "tests/test_heartbeat_kill.py",
    "tests/test_run_environment.py",
    "tests/test_information_hiding.py",
    "tests/test_conformance_kits.py",
    "tests/test_replication_class.py",
    "tests/test_evidence_logs.py",
    "tests/test_skip_policy.py",
)

#: The prefix pytest uses for a skip with no reason at all.
_UNREASONED = "Skipped"


@dataclass(frozen=True)
class SkipRecord:
    """One skipped test."""

    nodeid: str
    reason: str
    xfail: bool = False

    @property
    def reasoned(self) -> bool:
        """True when the skip explains itself."""
        if self.xfail:
            return True
        reason = (self.reason or "").strip()
        if not reason or reason == _UNREASONED:
            return False
        if reason.startswith(_UNREASONED + ":"):
            return bool(reason[len(_UNREASONED) + 1:].strip())
        return True

    def to_dict(self) -> dict:
        return {"nodeid": self.nodeid, "reason": self.reason, "xfail": self.xfail}


def extract_reason(longrepr) -> str:
    """Pull the skip reason out of a pytest report's ``longrepr``.

    pytest reports a skip as ``(path, lineno, "Skipped: <reason>")``, and a
    skip with no reason as ``(path, lineno, "Skipped")``.
    """
    if isinstance(longrepr, (tuple, list)) and len(longrepr) >= 3:
        return str(longrepr[2])
    return str(longrepr or "")


def is_must_run(nodeid: str, must_run: Sequence[str] = MUST_RUN) -> bool:
    """True when ``nodeid`` belongs to a test file that must always run."""
    normalised = nodeid.replace("\\", "/")
    return any(normalised.startswith(prefix) for prefix in must_run)


def violations(
    records: Iterable[SkipRecord],
    *,
    must_run: Sequence[str] = MUST_RUN,
) -> List[str]:
    """The policy violations in ``records``. Empty means the gate passes."""
    problems: List[str] = []
    for record in records:
        if record.xfail:
            # A declared xfail is an asserted expectation, not a hole.
            continue
        if not record.reasoned:
            problems.append(
                f"{record.nodeid}: skipped without a reason "
                f"(a skip must say why)")
        elif is_must_run(record.nodeid, must_run):
            problems.append(
                f"{record.nodeid}: a must-run test was skipped ({record.reason})")
    return problems


@dataclass
class SkipReport:
    """The report the test run writes and the checker reads."""

    skips: List[SkipRecord] = field(default_factory=list)
    passed: int = 0
    failed: int = 0
    errors: int = 0
    xfailed: int = 0

    def to_dict(self) -> dict:
        return {
            "version": 1,
            "passed": self.passed,
            "failed": self.failed,
            "errors": self.errors,
            "xfailed": self.xfailed,
            "skips": [record.to_dict() for record in self.skips],
        }

    def save(self, path) -> Path:
        """Write the report. A fresh file, never appended to."""
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8")
        return target

    @classmethod
    def load(cls, path) -> "SkipReport":
        target = Path(path)
        if not target.exists():
            raise FileNotFoundError(
                f"no skip report at {target}: the test run did not record one")
        doc = json.loads(target.read_text(encoding="utf-8"))
        return cls(
            skips=[SkipRecord(**item) for item in doc.get("skips", [])],
            passed=int(doc.get("passed", 0)),
            failed=int(doc.get("failed", 0)),
            errors=int(doc.get("errors", 0)),
            xfailed=int(doc.get("xfailed", 0)),
        )


def report_path() -> Path:
    """Where the report goes: the environment overrides the default."""
    override = os.environ.get(REPORT_ENV)
    return Path(override) if override else DEFAULT_REPORT


def check_report(report: SkipReport, *, must_run: Sequence[str] = MUST_RUN) -> List[str]:
    """Every way the gate can fail, as a list of human-readable problems."""
    problems: List[str] = []
    if report.failed:
        problems.append(f"{report.failed} test(s) failed")
    if report.errors:
        problems.append(f"{report.errors} test(s) errored")
    problems.extend(violations(report.skips, must_run=must_run))
    return problems
