#!/usr/bin/env python
"""Check the skip report against the skip policy.

The test run writes ``evidence/skip_report.json``; this script holds that run
to the policy:

* every skip must carry an explicit reason;
* a must-run test must never be skipped;
* the run must have had zero failures and zero errors.

Exits 0 when the gate passes and 1 when it does not. A missing report is a
failure: fail closed.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.skip_policy import (  # noqa: E402  (path set up above)
    SkipReport,
    check_report,
    report_path,
)


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    target = Path(argv[0]) if argv else report_path()
    if not target.is_absolute():
        target = ROOT / target

    try:
        report = SkipReport.load(target)
    except FileNotFoundError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        print("The skip policy could not be checked: fail closed.",
              file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f"::error::the skip report at {target} is unreadable: {exc}",
              file=sys.stderr)
        return 1

    problems = check_report(report)

    print(f"skip report: {target}")
    print(f"  passed={report.passed} failed={report.failed} "
          f"errors={report.errors} xfailed={report.xfailed} "
          f"skipped={len(report.skips)}")
    for record in report.skips:
        marker = "xfail" if record.xfail else "skip"
        print(f"  [{marker}] {record.nodeid}: {record.reason or '(no reason)'}")

    if problems:
        print("")
        for problem in problems:
            print(f"::error::{problem}", file=sys.stderr)
        print(f"SKIP POLICY FAILED: {len(problems)} problem(s).", file=sys.stderr)
        return 1

    print("SKIP POLICY PASSED: every skip carries a reason, and no must-run "
          "test was skipped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
