"""Run the ASL suite under the peak-RAM gate and print the honest evidence.

Usage:
    python run_tests.py [-v] [--all] [extra pytest args...]

By default the long trial-based suites (marked ``slow``) are deselected so an
everyday run stays fast. ``--all`` runs *everything*, with nothing skipped
except documented platform skips -- that is the mode a gate uses.

The suite runs as a child process so its peak RSS (including helper processes)
is measured by the OS rather than estimated. Exit code 3 means the RAM gate was
breached, 4 means the gate could not be measured (or was measured with
unreadable samples), anything else is pytest's own exit status.
"""

import contextlib
import os
import shutil
import sys
from pathlib import Path

from asl.diagnostics.ram_gate import MB, run_with_gate, timestamped_log_path
from asl.sandbox.process import detect_capabilities

ROOT = Path(__file__).resolve().parent
RAM_GATE_MB = int(os.environ.get("ASL_RAM_GATE_MB", "450"))


def gate_evidence_paths(evidence_dir: Path, now: float | None = None) -> tuple[Path, Path]:
    """This run's fresh timestamped log, plus the stable latest-report path.

    Nothing ever appends: a run's log is a new file, and the report name CI reads
    is rewritten from scratch.
    """
    evidence_dir.mkdir(parents=True, exist_ok=True)
    return (
        timestamped_log_path(evidence_dir, "suite_output", now=now),
        evidence_dir / "ram_gate_suite.json",
    )


def untested_items() -> list:
    """Capabilities this host cannot exercise, so the report cannot overclaim."""
    items = []
    caps = detect_capabilities()
    if shutil.which("docker") is None:
        items += [
            "Docker sandbox execution (docker CLI absent) - optional docker-marked suite",
            "Container network containment tests",
        ]
    if not caps.can_deny_egress():
        items.append(
            "Direct network egress denial (needs bubblewrap or 'unshare --net'; "
            "run under Linux/WSL2)"
        )
    if not caps.job_objects and os.name == "nt":
        items.append(
            "Windows job-object memory/CPU caps (this console sits inside a "
            "restrictive job; run from a plain console or WSL2)"
        )
    if not caps.cgroup_v2:
        items.append("cgroup v2 budget enforcement")
    if shutil.which("wsl") is None and os.name == "nt":
        items.append("gVisor / WSL2 integration")
    return items


def main(argv: list) -> int:
    # This console's encoding is cp1252: if a report line contains a character
    # it cannot encode, the gate summary print crashes AFTER the suite ran and
    # the exit code lies about it. Print with lossy replacement instead — the
    # evidence files on disk keep full fidelity; this panel only mirrors them.
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(Exception):
            stream.reconfigure(errors="replace")
    run_all = "--all" in argv
    pytest_cmd = [sys.executable, "-m", "pytest", "tests/"]
    if "-v" in argv:
        pytest_cmd.append("-v")
    if not run_all:
        # Everyday runs stay fast: the long trial-based suites carry the
        # ``slow`` marker and are deselected. ``--all`` runs everything.
        pytest_cmd += ["-m", "not slow"]
    pytest_cmd += [a for a in argv if a not in ("-v", "--all")]

    evidence = ROOT / "evidence"
    output_log, report_path = gate_evidence_paths(evidence)

    mode = "all (nothing deselected)" if run_all else "fast (slow suites deselected)"
    print(f"Running ASL test suite [{mode}] under a {RAM_GATE_MB} MB peak-RAM gate...")
    report = run_with_gate(
        pytest_cmd,
        gate_mb=RAM_GATE_MB,
        report_path=report_path,
        output_path=output_log,
        env=os.environ.copy(),
    )

    text = output_log.read_text(encoding="utf-8", errors="replace")
    print(text)
    print("=" * 60)
    peak_mb = report.peak_bytes / MB if report.peak_bytes else None
    print(
        f"PEAK RSS: {'unmeasurable' if peak_mb is None else f'{peak_mb:.0f} MB'}"
        f"   GATE: {RAM_GATE_MB} MB   samples: {report.samples}"
        f"   unreadable: {report.unknown_samples}"
    )
    print(f"child exit: {report.exit_code}   duration: {report.duration_seconds:.1f}s")
    print(f"log: {output_log}")
    print(f"latest report: {report_path}")
    print("=" * 60)
    print("SYSTEM DEPENDENCY REPORT (UNTESTED LIST)")
    print("=" * 60)
    items = untested_items()
    if items:
        print("Marked UNTESTED on this host:")
        for item in items:
            print(f"  - [UNTESTED] {item}")
    else:
        print("All gated features were exercised on this host.")

    if report.peak_bytes is None:
        print("RAM GATE FAILED: peak RSS could not be measured.", file=sys.stderr)
        return 4
    if not report.measured:
        total = report.samples + report.unknown_samples
        print(
            "RAM GATE FAILED: peak RSS measurement incomplete: "
            f"{report.unknown_samples} of {total} samples unreadable; "
            f"measured peak {peak_mb:.0f} MB. Refusing to certify.",
            file=sys.stderr,
        )
        return 4
    if report.breached:
        print(f"RAM GATE FAILED: peak {peak_mb:.0f} MB > {RAM_GATE_MB} MB", file=sys.stderr)
        return 3
    return report.exit_code if report.exit_code is not None else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
