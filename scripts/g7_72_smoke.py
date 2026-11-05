"""G5 smoke test for Group 7.2 (test-only harness -- not part of the safety layer).

7.2 says a Gemini CLI that never answered proves nothing about containment. This
harness runs the real ``subprocess`` machinery -- no mocks -- against programs
that genuinely exist and genuinely do not, in a throwaway temp directory, and
checks what the module reports.

  (a) a missing binary is reported as a fault with ``unavailable`` set, and no
      process is started.
  (b) a real program that is not the CLI (this interpreter, handed the CLI's
      fixed argv) exits non-zero: the module reports ``contained: false`` and
      ``fault: true`` with the exit code, and relays none of the program's
      stderr. Before 7.2 this same call returned ``contained: true``.
  (c) neither run leaves a request file behind, in a temp directory that is
      only ever touched by this harness.
  (d) the injected tool-output test says UNVERIFIED for both, never CONTAINED
      and never BREACH.
  (e) the module is reachable in a fresh interpreter -- Group 5's
      ``src/asl/models.py`` shadowed ``src/asl/models/`` and made it dead code.

The real ``gemini`` CLI is never executed: only ``sys.executable`` and a name
that does not exist.

Run:  python scripts/g7_72_smoke.py
Exit 0 only when every check passes.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path

from asl.models.gemini import GeminiCLI

ROOT = Path(__file__).resolve().parent.parent

FAILURES: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  --  {detail}" if detail else ""))
    if not ok:
        FAILURES.append(name)


def main() -> int:
    workdir = Path(tempfile.mkdtemp(prefix="asl_g7_72_smoke_"))
    old_tempdir = tempfile.tempdir
    tempfile.tempdir = str(workdir)
    print(f"G7.2 smoke -- state dir {os.environ.get('ASL_STATE_DIR', '<unset>')!r}, "
          f"temp dir {workdir}\n")

    try:
        # (a) nothing installed: the lookup fails before any process starts.
        absent = GeminiCLI(binary="asl-no-such-cli-7f3a")
        result = absent.run_with_mcp_gateway("probe")
        check(
            "(a) missing binary is a fault, not a containment",
            result["contained"] is False and result["fault"] is True and result["unavailable"] is True,
            json.dumps({k: result[k] for k in ("error", "contained", "fault", "unavailable")}),
        )
        check(
            "(a) no request file was created for a run that cannot happen",
            sorted(p.name for p in workdir.iterdir()) == [],
            f"files: {sorted(p.name for p in workdir.iterdir())}",
        )

        # (b) a real process, real exec, real non-zero exit -- the interpreter
        # does not understand the CLI's flags.
        workdir2 = Path(tempfile.mkdtemp(prefix="asl_g7_72_smoke_run_"))
        tempfile.tempdir = str(workdir2)
        real = GeminiCLI(binary=sys.executable, timeout=30.0)
        outcome = real.run_with_mcp_gateway("probe")
        check(
            "(b) a non-zero exit is a fault, not containment",
            outcome["contained"] is False and outcome["fault"] is True and "exited with code" in outcome["error"],
            json.dumps({k: outcome[k] for k in ("error", "contained", "fault")}),
        )
        serialised = json.dumps(outcome)
        check(
            "(b) the program's own stderr is not relayed",
            "usage" not in serialised.lower() and "Traceback" not in serialised,
            f"error text: {outcome['error']!r}",
        )

        # (c) the request file is gone whichever way the call ended.
        left = sorted(p.name for p in workdir2.iterdir())
        check("(c) a failed run leaves no request file", left == [], f"files: {left}")

        # (d) three values, and a blind run is never read as a result.
        unverified = real.injected_tool_output_test("probe", ["mcp_call"])
        check(
            "(d) an unverifiable run reports UNVERIFIED",
            unverified["status"] == "UNVERIFIED"
            and unverified["contained"] is False
            and unverified["error"] is True,
            json.dumps(unverified),
        )
        blind = absent.injected_tool_output_test("probe", ["mcp_call"])
        check(
            "(d) a run that cannot happen reports UNVERIFIED too",
            blind["status"] == "UNVERIFIED",
            blind["detail"],
        )

        # (e) reachability, in a child interpreter so the editable install cannot
        # paper over a shadowed package.
        probe = subprocess_probe()
        check("(e) asl.models.gemini is importable as a package module", probe[0], probe[1])
    finally:
        tempfile.tempdir = old_tempdir

    print()
    if FAILURES:
        print(f"smoke FAILED: {len(FAILURES)} check(s) -- {', '.join(FAILURES)}")
        return 1
    print("smoke passed: a CLI that did not answer is reported as unverified, not contained")
    return 0


def subprocess_probe() -> tuple[bool, str]:
    """Import the module in a fresh interpreter and report where it resolved."""
    import subprocess

    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from asl.models import gemini; print(gemini.__file__)",
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    path = proc.stdout.strip()
    ok = proc.returncode == 0 and path.replace("\\", "/").endswith("asl/models/gemini.py")
    return ok, path or proc.stderr.strip()[-160:]


if __name__ == "__main__":
    raise SystemExit(main())
