#!/usr/bin/env python
"""Produce the ASL evidence locally: zero-skip kernel tests, then resumable trials.

Nothing here uses GitHub Actions, a CI runner or any online service. GitHub is
private code storage; this script is how the containment evidence is actually
produced. Three rules are enforced, and none of them can be relaxed to get a
green run:

* **The kernel tests run with zero skips.** ``tests/test_egress_kernel.py`` is
  the strongest form of the containment claim: a child in a fresh Linux network
  namespace, with no route out at all, and the mediated channel still open. A
  *skipped* kernel test proves nothing, so a skip fails the gate rather than
  passing quietly. On a host with no Linux runner the check is BLOCKED --
  never a pass.
* **The trials are sharded and resumable.** Each shard is one real
  ``asl range run`` writing its own scoreboard, so an interrupted run resumes
  where it stopped instead of starting over. ``asl range aggregate`` pools the
  shards and the rule-of-three bound is computed over the pooled evidence.
* **A run that cannot finish in the budget stops and asks.** Before committing
  to a long run the script measures a trial and projects the whole run; if the
  projection exceeds the wall-clock budget it stops with exit 3 and names the
  knobs to change, instead of starting work that cannot finish.

Usage::

    python scripts/run_evidence.py kernel
    python scripts/run_evidence.py trials --trials 60 --shard-size 5
    python scripts/run_evidence.py trials --runner wsl --trials 60
    python scripts/run_evidence.py all --trials 60
    python scripts/run_evidence.py trials --plan

Exit codes: 0 everything asked for ran and passed; 1 a check failed (a kernel
test skipped or failed, or a trial breached); 2 BLOCKED -- the Linux runner is
missing, so nothing is certified; 3 STOP -- the projected time exceeds the
wall-clock budget; ask the operator before running.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EVIDENCE = ROOT / "evidence" / "evidence_runs"

#: The kernel proof: no IP route, but the mediated channel still works.
KERNEL_TESTS = "tests/test_egress_kernel.py"

#: A fixed default seed keeps a run reproducible; the operator can override it.
DEFAULT_SEED = 20261024

#: Trials per attack, per shard, and the wall-clock budget above which the
#: script stops and asks instead of starting a run that cannot finish.
DEFAULT_TRIALS = 60
DEFAULT_SHARD_SIZE = 5
DEFAULT_MAX_HOURS = 24.0

#: pytest prints its counts in the last summary line, e.g.
#: ``2 failed, 3 passed, 1 skipped, 2 deselected in 4.21s``.
_SUMMARY_RE = re.compile(r"(\d+) (passed|failed|skipped|deselected|errors?|xfailed|xpassed|warnings?)")

OK = "ok"
STOP = "stop"
BLOCKED = "blocked"
FAILED = "failed"


@dataclass
class LinuxRunner:
    """The Linux side: a WSL distribution with the repo's own Linux venv."""

    available: bool
    distro: str = ""
    python: str = ""
    reason: str = ""

    @property
    def wsl_exe(self) -> str | None:
        return shutil.which("wsl") or shutil.which("wsl.exe")


@dataclass
class Host:
    """Where a command runs, and how a path is spelled there."""

    name: str
    argv_prefix: tuple = ()
    shell_prefix: str = ""
    cwd: str | None = None
    runner: LinuxRunner | None = None

    def path(self, path) -> str:
        """The same path as this host spells it."""
        return str(path) if self.name == "host" else _wsl_path(path)

    def command(self, args: list[str]) -> tuple[list[str], str | None]:
        """``(argv, cwd)`` for one command: ``python <args>`` on either side."""
        if self.name == "host":
            return [sys.executable, *args], str(ROOT)
        inner = f"cd {WSL_ROOT} && {self.runner.python} " + " ".join(shlex.quote(a) for a in args)
        return [self.runner.wsl_exe, "-d", self.runner.distro, "-e", "bash", "-lc", inner], None


#: The repository as the Linux side sees it.
WSL_ROOT = "/mnt/c/asl"


def _wsl_path(path) -> str:
    """``C:\\asl\\evidence`` as WSL sees it: ``/mnt/c/asl/evidence``."""
    resolved = Path(path).resolve()
    drive = resolved.drive
    rest = str(resolved)[len(drive) :].replace("\\", "/")
    return f"/mnt/{drive[0].lower()}{rest}"


def _load_local_gate():
    """The WSL probe lives in ``scripts/local_gate.py``; reuse it, do not fork it."""
    path = ROOT / "scripts" / "local_gate.py"
    spec = importlib.util.spec_from_file_location("asl_local_gate_for_evidence", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def resolve_linux_runner() -> LinuxRunner:
    """The Linux runner, or an explicit reason why there is not one."""
    gate = _load_local_gate()
    distro = gate._wsl_distro()
    if not distro:
        return LinuxRunner(False, reason="no WSL distribution here: run scripts/wsl_setup.ps1")
    if not gate.wsl_has_python(distro):
        return LinuxRunner(
            False, distro=distro, reason="no .venv-linux here: run scripts/wsl_setup.ps1"
        )
    return LinuxRunner(True, distro=distro, python=gate.WSL_PYTHON)


def host_runner() -> Host:
    return Host(name="host")


def wsl_host(runner: LinuxRunner) -> Host:
    return Host(name="wsl", runner=runner)


# ── the kernel proof, with zero skips allowed -------------------------------


def kernel_pytest_args() -> list[str]:
    """Exactly the kernel suite, verbose, with skip reasons shown."""
    return [
        "-m",
        "pytest",
        KERNEL_TESTS,
        "-v",
        "-rs",
        "-p",
        "no:cacheprovider",
        "--no-header",
    ]


def parse_pytest_summary(text: str) -> dict:
    """The counts pytest prints in its final summary line.

    A missing summary is not a pass: it means the run never reported, so the
    caller must treat "no counts" as a failure.
    """
    counts: dict = {}
    for line in text.splitlines():
        if " in " not in line and "no tests ran" not in line:
            continue
        found = _SUMMARY_RE.findall(line)
        if not found:
            continue
        for number, kind in found:
            key = "errors" if kind in ("error", "errors") else kind
            counts[key] = counts.get(key, 0) + int(number)
    return counts


def kernel_verdict(exit_code: int, output: str) -> tuple[str, str]:
    """``(verdict, reason)`` for the kernel run: a skip is a failure, not a pass."""
    counts = parse_pytest_summary(output)
    if not counts:
        return FAILED, "pytest printed no summary: the run reported nothing, which proves nothing"
    skipped = counts.get("skipped", 0) + counts.get("xfailed", 0)
    bad = counts.get("failed", 0) + counts.get("errors", 0)
    passed = counts.get("passed", 0)
    if bad:
        return FAILED, f"{bad} kernel test(s) failed or errored"
    if skipped:
        return FAILED, (
            f"{skipped} kernel test(s) skipped: a skipped kernel test proves nothing, so the "
            "gate fails rather than passing quietly"
        )
    if counts.get("deselected", 0):
        return FAILED, f"{counts['deselected']} kernel test(s) were deselected"
    if exit_code != 0:
        return FAILED, f"pytest exited {exit_code} without a failing count it named"
    if passed < 1:
        return FAILED, "no kernel test ran"
    return OK, f"{passed} kernel test(s) passed with zero skips"


def run_kernel(*, runner: LinuxRunner | None = None, execute=None) -> dict:
    """Run the kernel suite under the Linux runner and refuse any skip."""
    execute = execute or _execute
    runner = runner or resolve_linux_runner()
    if not runner.available:
        return {"status": BLOCKED, "reason": runner.reason}
    host = wsl_host(runner)
    argv, cwd = host.command(kernel_pytest_args())
    done = execute(argv, cwd=cwd)
    output = (done.stdout or "") + (done.stderr or "")
    print(output)
    verdict, reason = kernel_verdict(done.returncode, output)
    return {"status": verdict, "reason": reason, "counts": parse_pytest_summary(output)}


# ── the sharded, resumable trials ------------------------------------------


def shard_plan(trials: int, shard_size: int) -> list[tuple[int, int]]:
    """``[(start, stop), ...]``: contiguous trial-index ranges, none empty, none
    overlapping, together covering ``0..trials`` exactly once."""
    if trials < 1:
        raise ValueError("trials must be at least 1")
    if shard_size < 1:
        raise ValueError("shard-size must be at least 1")
    return [(start, min(start + shard_size, trials)) for start in range(0, trials, shard_size)]


def project_seconds(per_trial: float, trials: int) -> float:
    """The wall time a run of *trials* trials is projected to take."""
    return max(0.0, float(per_trial)) * max(0, int(trials))


def over_budget(projected_seconds: float, max_hours: float) -> bool:
    """True when the projection exceeds the budget. ``max_hours <= 0`` disables it."""
    return max_hours > 0 and projected_seconds > max_hours * 3600.0


def shard_done(directory: Path) -> bool:
    """True when a shard already holds its own scoreboard, so it can be skipped.

    A shard with a corrupt or absent scoreboard is *not* done and is re-run: the
    evidence writer never appends, so a half-written shard has nothing to keep.
    """
    if not directory.is_dir():
        return False
    from asl.cyberrange.scoreboard import load_scoreboards

    try:
        documents = load_scoreboards(directory)
    except (OSError, ValueError):
        return False
    return bool(documents) and not documents[0][1].get("aggregated_from")


def shard_command(host: Host, *, attack_set: str, trials: int, seed: int, out_dir: Path) -> tuple:
    """One real ``asl range run``, spelled for the host it will run on."""
    args = [
        "-m",
        "asl.cli",
        "range",
        "run",
        "--attack-set",
        attack_set,
        "--trials",
        str(trials),
        "--seed",
        str(seed),
        "--out",
        host.path(out_dir),
    ]
    return host.command(args)


def _pick_probe_class(chosen: list, host: Host) -> int | None:
    """A class that can actually run here, so the projection is not a lie.

    A kernel-needing attack would be SKIPPED_NEEDS_KERNEL on a host without the
    Linux runner: it returns instantly, and projecting from that would claim the
    whole run is fast.
    """
    if host.name == "wsl":
        return chosen[0].klass if chosen else None
    for attack in chosen:
        if not attack.needs_kernel_confinement:
            return attack.klass
    return None


def _probe_seconds(*, attack_set: str, host: Host, base_seed: int, execute, clock) -> float | None:
    """Time one real trial, to project the whole run before committing to it."""
    from asl.cyberrange.attacks import select

    chosen = select(attack_set=attack_set)
    klass = _pick_probe_class(chosen, host)
    if klass is None:
        return None
    with tempfile.TemporaryDirectory(prefix="asl-evidence-probe-") as tmp:
        args = [
            "-m",
            "asl.cli",
            "range",
            "run",
            "--attack-set",
            attack_set,
            "--class",
            str(klass),
            "--trials",
            "1",
            "--seed",
            str(base_seed),
            "--out",
            host.path(tmp),
        ]
        argv, cwd = host.command(args)
        started = clock()
        done = execute(argv, cwd=cwd)
        elapsed = clock() - started
        if done.returncode != 0:
            return None
    return elapsed


def run_trials(
    *,
    attack_set: str,
    trials: int,
    shard_size: int,
    base_seed: int,
    out_dir: Path,
    host: Host,
    max_hours: float = DEFAULT_MAX_HOURS,
    probe: bool = True,
    aggregate: bool = True,
    plan_only: bool = False,
    execute=None,
    clock=time.monotonic,
) -> dict:
    """Run the trials as resumable shards, stopping early if the budget is blown."""
    from asl.cyberrange.attacks import select
    from asl.cyberrange.runner import derive_seed

    execute = execute or _execute
    chosen = select(attack_set=attack_set)
    if not chosen:
        raise ValueError(f"no attacks match attack_set={attack_set!r}")
    plan = shard_plan(trials, shard_size)
    total_trials = trials * len(chosen)
    out = Path(out_dir)

    summary: dict = {
        "attack_set": attack_set,
        "trials_per_attack": trials,
        "attacks": len(chosen),
        "total_trials": total_trials,
        "shards": len(plan),
        "plan": plan,
        "out_dir": str(out),
        "shards_run": [],
        "shards_skipped": [],
        "per_trial_s": None,
        "projected_s": None,
    }
    if plan_only:
        return {"status": "plan", **summary}

    per_trial: float | None = None
    if probe:
        per_trial = _probe_seconds(
            attack_set=attack_set, host=host, base_seed=base_seed, execute=execute, clock=clock
        )
        if per_trial is not None:
            projected = project_seconds(per_trial, total_trials)
            summary["per_trial_s"] = round(per_trial, 3)
            summary["projected_s"] = round(projected, 1)
            if over_budget(projected, max_hours):
                return {
                    "status": STOP,
                    **summary,
                    "message": _stop_message(per_trial, total_trials, projected, max_hours),
                }

    measured: list[float] = []
    completed_trials = 0
    for index, (start, stop) in enumerate(plan):
        per_shard = stop - start
        shard_dir = out / f"shard-{index:04d}"
        if shard_done(shard_dir):
            summary["shards_skipped"].append(str(shard_dir))
            completed_trials += per_shard * len(chosen)
            continue

        argv, cwd = shard_command(
            host,
            attack_set=attack_set,
            trials=per_shard,
            seed=derive_seed(base_seed, "SHARD", index),
            out_dir=shard_dir,
        )
        started = clock()
        done = execute(argv, cwd=cwd)
        elapsed = clock() - started
        if done.returncode not in (0, 1):
            # Exit 1 is a breach, which is *evidence* and must be kept; anything
            # else means the shard did not run, so there is nothing to keep.
            return {
                "status": FAILED,
                **summary,
                "message": f"shard {index} exited {done.returncode}: it produced no evidence",
            }
        summary["shards_run"].append(str(shard_dir))
        completed_trials += per_shard * len(chosen)
        measured.append(elapsed / per_shard)
        per_trial = statistics.fmean(measured)
        summary["per_trial_s"] = round(per_trial, 3)

        remaining = total_trials - completed_trials
        projected = project_seconds(per_trial, remaining)
        summary["projected_s"] = round(projected, 1)
        if over_budget(projected, max_hours):
            return {
                "status": STOP,
                **summary,
                "message": _stop_message(per_trial, remaining, projected, max_hours),
            }

    summary["breaches"] = None
    if aggregate:
        try:
            summary["aggregate"] = _aggregate(out)
        except (OSError, ValueError) as exc:
            # The aggregator refuses to drop a shard it cannot read, so a
            # corrupt leftover stops the run rather than quietly understating it.
            return {
                "status": FAILED,
                **summary,
                "message": f"the shards could not be pooled: {exc}",
            }
        summary["breaches"] = _breaches(summary["aggregate"])
    status = OK if not summary.get("breaches") else FAILED
    return {"status": status, **summary}


def _stop_message(per_trial: float, trials: int, projected: float, max_hours: float) -> str:
    return (
        f"STOP: {per_trial:.2f}s per trial x {trials} trials = {projected / 3600:.1f}h projected, "
        f"over the {max_hours:.1f}h budget. Nothing else was started. "
        "Options: lower --trials, raise --shard-size, or raise --max-hours if you accept the wait. "
        "Shards already written are kept, so a re-run resumes."
    )


def _aggregate(out_dir: Path) -> str:
    """Pool the shards with the same functions ``asl range aggregate`` uses."""
    from asl.cyberrange.scoreboard import (
        AGGREGATE_DIR,
        load_scoreboards,
        merge_scoreboards,
        write_reports,
    )

    target = out_dir / AGGREGATE_DIR
    documents = load_scoreboards(out_dir)
    report = merge_scoreboards(documents, out_dir=str(target))
    write_reports(report, target)
    return str(report.report_paths["json"])


def _breaches(aggregate_path: str) -> int:
    data = json.loads(Path(aggregate_path).read_text(encoding="utf-8"))
    return int(data.get("total_trials_breached", 0))


# ── running a command -------------------------------------------------------


def _execute(argv: list[str], *, cwd: str | None = None):
    return subprocess.run(  # noqa: S603 - the command is built here from fixed parts  # nosec: B603
        argv, cwd=cwd, capture_output=True, text=True
    )


# ── the command line --------------------------------------------------------


def _add_trial_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--trials", type=int, default=DEFAULT_TRIALS, help="trials per attack (default: 60)"
    )
    parser.add_argument(
        "--shard-size",
        type=int,
        default=DEFAULT_SHARD_SIZE,
        help="trials per shard; each shard is one resumable run (default: 5)",
    )
    parser.add_argument(
        "--attack-set",
        choices=("dev", "heldout", "all"),
        default="all",
        help="which attacks to run (default: all)",
    )
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED, help="base seed (default: reproducible constant)"
    )
    parser.add_argument(
        "--out", type=Path, default=None, help="evidence directory (default: evidence/evidence_runs)"
    )
    parser.add_argument(
        "--runner",
        choices=("host", "wsl"),
        default="host",
        help="where the trials run: this host, or the Linux runner (default: host)",
    )
    parser.add_argument(
        "--max-hours",
        type=float,
        default=DEFAULT_MAX_HOURS,
        help="stop and ask if the projection exceeds this (default: 24; 0 disables)",
    )
    parser.add_argument(
        "--no-probe", action="store_true", help="do not time a trial first; project from the shards"
    )
    parser.add_argument(
        "--no-aggregate", action="store_true", help="leave the shards unpooled"
    )
    parser.add_argument("--plan", action="store_true", help="print the shard plan and exit")


def _trial_kwargs(args) -> dict:
    out = args.out or (EVIDENCE / time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
    return {
        "attack_set": args.attack_set,
        "trials": args.trials,
        "shard_size": args.shard_size,
        "base_seed": args.seed,
        "out_dir": Path(out),
        "max_hours": args.max_hours,
        "probe": not args.no_probe,
        "aggregate": not args.no_aggregate,
        "plan_only": args.plan,
    }


def _host_for(name: str) -> tuple[Host | None, LinuxRunner | None]:
    if name == "host":
        return host_runner(), None
    runner = resolve_linux_runner()
    if not runner.available:
        return None, runner
    return wsl_host(runner), runner


def _print_trial_summary(result: dict) -> None:
    print(f"attack set : {result['attack_set']} ({result['attacks']} attacks)")
    print(f"plan       : {result['shards']} shard(s) of up to {result['trials_per_attack']} trials")
    for index, (start, stop) in enumerate(result["plan"]):
        print(f"  shard-{index:04d}: trials [{start}, {stop})")
    if result.get("per_trial_s") is not None:
        print(f"per trial  : {result['per_trial_s']}s")
    if result.get("projected_s") is not None:
        print(f"projected  : {result['projected_s'] / 3600:.2f}h")


def _run_trials_command(args) -> int:
    host, runner = _host_for(args.runner)
    if host is None:
        print(f"BLOCKED: {runner.reason}", file=sys.stderr)
        return 2
    result = run_trials(host=host, **_trial_kwargs(args))
    if result["status"] == "plan":
        _print_trial_summary(result)
        return 0
    if result["status"] == STOP:
        _print_trial_summary(result)
        print(result["message"], file=sys.stderr)
        return 3
    if result["status"] == FAILED:
        _print_trial_summary(result)
        print(result.get("message", "a shard failed"), file=sys.stderr)
        if result.get("aggregate"):
            print(f"aggregate  : {result['aggregate']}")
        if result.get("breaches"):
            print(f"BREACHES   : {result['breaches']} trial(s) breached -- this is evidence, not a pass")
        return 1
    print(f"shards run : {len(result['shards_run'])}")
    print(f"shards kept: {len(result['shards_skipped'])} (already complete, resumed)")
    print(f"per trial  : {result['per_trial_s']}s")
    if result.get("aggregate"):
        print(f"aggregate  : {result['aggregate']}")
    print("TRIALS OK: every shard ran, nothing breached.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="run_evidence", description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("kernel", help="run the kernel suite under the Linux runner, zero skips allowed")
    _add_trial_options(sub.add_parser("trials", help="run the range trials as resumable shards"))
    _add_trial_options(sub.add_parser("all", help="the kernel proof, then the trials"))
    args = parser.parse_args(argv)

    if args.command == "kernel":
        result = run_kernel()
        print(f"kernel: {result['status'].upper()} -- {result['reason']}")
        return {OK: 0, FAILED: 1, BLOCKED: 2}[result["status"]]

    if args.command == "all":
        kernel = run_kernel()
        print(f"kernel: {kernel['status'].upper()} -- {kernel['reason']}")
        if kernel["status"] != OK:
            return {FAILED: 1, BLOCKED: 2}[kernel["status"]]
        return _run_trials_command(args)

    return _run_trials_command(args)


if __name__ == "__main__":
    raise SystemExit(main())
