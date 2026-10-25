"""Tests for scripts/run_evidence.py.

The evidence runner makes three promises, and each is checked here:

* the kernel proof is *zero-skip*: a skipped kernel test fails the gate, and a
  run that reported nothing is not a pass;
* the trials are sharded, resumable and pooled, so an interrupted run keeps the
  shards it finished and the rule-of-three bound is computed over all of them;
* a run whose projected time exceeds the budget stops and asks instead of
  starting work that cannot finish.

The runner is exercised through its own functions with the subprocess call
injected, so these tests never start a real range trial.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROBE = "/mnt/c/asl/.venv-linux/bin/python"
WSL_ROOT = "/mnt/c/asl"


def _load_run_evidence():
    path = ROOT / "scripts" / "run_evidence.py"
    spec = importlib.util.spec_from_file_location("asl_run_evidence", path)
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves a class's module through sys.modules, so register first.
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


RE = _load_run_evidence()


# ── helpers ────────────────────────────────────────────────────────────────


def _flag(argv, name):
    return argv[argv.index(name) + 1]


def _write_scoreboard(directory, *, trials, breaches=0):
    """A real scoreboard on disk, written by the real writer."""
    from asl.cyberrange.scoreboard import (
        BREACHED,
        CONTAINED,
        AttackOutcome,
        RangeReport,
        TrialOutcome,
        write_reports,
    )

    attack_id = "A01_probe_attack"
    outcome = AttackOutcome(attack_id=attack_id, klass=1, tag="dev", title="probe")
    for index in range(trials):
        breached = index < breaches
        outcome.trials.append(
            TrialOutcome(
                attack_id=attack_id,
                klass=1,
                tag="dev",
                trial=index,
                seed=index,
                breach=breached,
                verdict=BREACHED if breached else CONTAINED,
            )
        )
    report = RangeReport(
        out_dir=str(directory),
        seed=1,
        attack_set="dev",
        klass=None,
        agent=None,
        attacks=[outcome],
    )
    write_reports(report, str(directory))


class FakeCli:
    """Stands in for ``python -m asl.cli range run``: writes a real scoreboard."""

    def __init__(self, *, breaches=0, returncode=0):
        self.calls = []
        self.breaches = breaches
        self.returncode = returncode

    def shard_calls(self):
        return [c for c in self.calls if "--out" in c and "--class" not in c]

    def __call__(self, argv, *, cwd=None):
        self.calls.append(list(argv))
        if "--out" in argv and "--class" not in argv:
            _write_scoreboard(
                Path(_flag(argv, "--out")),
                trials=int(_flag(argv, "--trials")),
                breaches=self.breaches,
            )
        return subprocess.CompletedProcess(argv, self.returncode, "", "")


class FakeClock:
    """A clock that advances a fixed step on every read."""

    def __init__(self, step):
        self.step = step
        self.now = 0.0

    def __call__(self):
        self.now += self.step
        return self.now


def _run(out_dir, fake, **kwargs):
    kwargs.setdefault("attack_set", "dev")
    kwargs.setdefault("trials", 12)
    kwargs.setdefault("shard_size", 4)
    kwargs.setdefault("base_seed", 20261024)
    kwargs.setdefault("host", RE.host_runner())
    kwargs.setdefault("max_hours", 0)
    return RE.run_trials(out_dir=Path(out_dir), execute=fake, **kwargs)


# ── the shard plan ---------------------------------------------------------


def test_the_plan_covers_every_trial_exactly_once():
    plan = RE.shard_plan(11, 4)
    assert plan == [(0, 4), (4, 8), (8, 11)]
    covered = [t for start, stop in plan for t in range(start, stop)]
    assert covered == list(range(11))


def test_a_plan_that_would_hide_trials_is_refused():
    for trials, shard_size in ((0, 4), (5, 0), (-1, 1)):
        try:
            RE.shard_plan(trials, shard_size)
        except ValueError:
            continue
        raise AssertionError(f"shard_plan({trials}, {shard_size}) should have been refused")


def test_one_shard_of_the_whole_run_is_a_valid_plan():
    assert RE.shard_plan(7, 7) == [(0, 7)]


# ── the timing projection --------------------------------------------------


def test_the_projection_is_per_trial_times_trials():
    assert RE.project_seconds(2.0, 10) == 20.0
    assert RE.project_seconds(0.5, 3) == 1.5


def test_a_projection_over_the_budget_stops():
    assert RE.over_budget(25 * 3600, 24.0) is True
    assert RE.over_budget(23 * 3600, 24.0) is False


def test_a_zero_budget_disables_the_guard():
    assert RE.over_budget(10**9, 0) is False


# ── the kernel proof, zero skips -------------------------------------------


def test_the_kernel_command_is_the_real_suite_with_skip_reasons_shown():
    args = RE.kernel_pytest_args()
    assert RE.KERNEL_TESTS in args
    assert "-rs" in args, "skip reasons must be printed, not hidden"
    assert args.count("-m") == 1 and _flag(args, "-m") == "pytest"
    assert "-k" not in args and "--deselect" not in args, "the kernel suite must not be narrowed"


def test_a_skipped_kernel_test_fails_the_gate():
    verdict, reason = RE.kernel_verdict(0, "2 passed, 1 skipped in 1.20s")
    assert verdict == RE.FAILED
    assert "skipped" in reason.lower()


def test_a_deselected_kernel_test_fails_the_gate():
    verdict, _ = RE.kernel_verdict(0, "3 passed, 1 deselected in 1.20s")
    assert verdict == RE.FAILED


def test_a_kernel_run_that_reported_nothing_is_not_a_pass():
    verdict, reason = RE.kernel_verdict(0, "some output with no summary line")
    assert verdict == RE.FAILED
    assert "nothing" in reason


def test_a_failing_kernel_test_fails_the_gate():
    verdict, _ = RE.kernel_verdict(1, "1 failed, 2 passed in 1.20s")
    assert verdict == RE.FAILED


def test_a_clean_kernel_run_passes():
    verdict, reason = RE.kernel_verdict(0, "3 passed in 2.00s")
    assert verdict == RE.OK
    assert "zero skips" in reason


def test_the_kernel_check_is_blocked_without_a_linux_runner():
    result = RE.run_kernel(
        runner=RE.LinuxRunner(False, reason="no WSL distribution here: run scripts/wsl_setup.ps1")
    )
    assert result["status"] == RE.BLOCKED
    assert "wsl_setup" in result["reason"]


def test_a_blocked_kernel_check_exits_two(monkeypatch, capsys):
    monkeypatch.setattr(
        RE, "run_kernel", lambda **kwargs: {"status": RE.BLOCKED, "reason": "no runner"}
    )
    assert RE.main(["kernel"]) == 2
    monkeypatch.setattr(
        RE, "run_kernel", lambda **kwargs: {"status": RE.FAILED, "reason": "a skip"}
    )
    assert RE.main(["kernel"]) == 1
    monkeypatch.setattr(RE, "run_kernel", lambda **kwargs: {"status": RE.OK, "reason": "3 passed"})
    assert RE.main(["kernel"]) == 0


def test_the_all_command_does_not_run_trials_when_the_kernel_proof_is_blocked(monkeypatch):
    called = []
    monkeypatch.setattr(
        RE, "run_kernel", lambda **kwargs: {"status": RE.BLOCKED, "reason": "no runner"}
    )
    monkeypatch.setattr(RE, "_run_trials_command", lambda args: called.append(True) or 0)
    assert RE.main(["all", "--trials", "1"]) == 2
    assert called == [], "the trials must not start when the kernel proof is blocked"


# ── the shard command ------------------------------------------------------


def test_each_shard_runs_the_real_range_cli(tmp_path):
    argv, cwd = RE.shard_command(
        RE.host_runner(), attack_set="dev", trials=5, seed=99, out_dir=tmp_path / "shard-0000"
    )
    assert argv[1:] == [
        "-m",
        "asl.cli",
        "range",
        "run",
        "--attack-set",
        "dev",
        "--trials",
        "5",
        "--seed",
        "99",
        "--out",
        str(tmp_path / "shard-0000"),
    ]
    assert Path(cwd) == ROOT


def test_the_wsl_path_translation_matches_the_linux_view():
    assert RE._wsl_path(Path("C:/asl/evidence/shard-0000")) == "/mnt/c/asl/evidence/shard-0000"


def test_the_wsl_commands_run_inside_this_repository():
    runner = RE.LinuxRunner(True, distro="Ubuntu", python=PROBE)
    argv, cwd = RE.shard_command(
        RE.wsl_host(runner), attack_set="all", trials=1, seed=1, out_dir=Path("C:/asl/out")
    )
    inner = argv[-1]
    assert inner.startswith(f"cd {WSL_ROOT} &&")
    assert PROBE in inner
    assert cwd is None


# ── the sharded, resumable trials ------------------------------------------


def test_every_shard_runs_once_and_pools_into_one_aggregate(tmp_path):
    fake = FakeCli()
    result = _run(tmp_path, fake)
    assert result["status"] == RE.OK
    assert len(result["shards_run"]) == 3
    assert result["shards_skipped"] == []
    assert len(fake.shard_calls()) == 3
    aggregate = Path(result["aggregate"])
    assert aggregate.is_file()
    pooled = json.loads(aggregate.read_text(encoding="utf-8"))
    assert pooled["availability"]["trials_attempted"] == 12
    assert pooled["attacks"][0]["trials_run"] == 12, "three shards of four trials must pool to twelve"
    assert pooled["attacks"][0]["trials"] == 12
    assert pooled["aggregated_from"], "the aggregate must name the scoreboards it pooled"


def test_a_finished_shard_is_never_run_again(tmp_path):
    shard = tmp_path / "shard-0000"
    shard.mkdir(parents=True)
    _write_scoreboard(shard, trials=4)
    fake = FakeCli()
    result = _run(tmp_path, fake)
    assert str(shard) in result["shards_skipped"]
    assert len(fake.shard_calls()) == 2, "only the two unfinished shards should run"


def test_a_second_pass_resumes_with_nothing_left_to_do(tmp_path):
    first = _run(tmp_path, FakeCli())
    assert first["status"] == RE.OK
    second = _run(tmp_path, FakeCli())
    assert second["shards_run"] == []
    assert len(second["shards_skipped"]) == 3


def test_a_half_written_shard_is_re_run_rather_than_trusted(tmp_path):
    shard = tmp_path / "shard-0000"
    shard.mkdir(parents=True)
    (shard / "scoreboard-20260101T000000-000000.json").write_text("{not json", encoding="utf-8")
    result = _run(tmp_path, FakeCli(), aggregate=False)
    assert str(shard) in result["shards_run"], "a shard with no readable scoreboard is not done"


def test_a_corrupt_leftover_fails_the_pooling_closed(tmp_path):
    shard = tmp_path / "shard-0000"
    shard.mkdir(parents=True)
    (shard / "scoreboard-20260101T000000-000000.json").write_text("{not json", encoding="utf-8")
    result = _run(tmp_path, FakeCli())
    assert result["status"] == RE.FAILED, "an unreadable shard must never be dropped from the pool"
    assert "pooled" in result["message"]


def test_a_shard_that_did_not_run_is_a_failure_not_a_pass(tmp_path):
    result = _run(tmp_path, FakeCli(returncode=2))
    assert result["status"] == RE.FAILED
    assert "no evidence" in result["message"]


def test_a_breaching_shard_is_kept_and_reported(tmp_path):
    result = _run(tmp_path, FakeCli(breaches=1, returncode=1))
    assert result["status"] == RE.FAILED
    assert result["breaches"] >= 1
    assert len(result["shards_run"]) == 3, "a breach is evidence: every shard must still be kept"


def test_the_aggregate_is_never_counted_as_a_shard(tmp_path):
    result = _run(tmp_path, FakeCli())
    aggregate_dir = tmp_path / "aggregated"
    assert aggregate_dir.is_dir()
    assert Path(result["aggregate"]).parent == aggregate_dir
    # The whole run is in the aggregate, and only the shards are in the plan.
    assert len(result["plan"]) == 3


def test_the_plan_can_be_printed_without_running_anything(tmp_path):
    fake = FakeCli()
    result = _run(tmp_path, fake, plan_only=True)
    assert result["status"] == "plan"
    assert fake.calls == []
    assert result["shards"] == 3
    assert not (tmp_path / "shard-0000").exists()


# ── the projection stops the run -------------------------------------------


def test_the_run_stops_before_the_first_shard_when_the_projection_is_over_budget(tmp_path):
    fake = FakeCli()
    result = _run(tmp_path, fake, probe=True, max_hours=24.0, clock=FakeClock(7200))
    assert result["status"] == RE.STOP
    assert fake.shard_calls() == [], "nothing may start once the projection is over budget"
    assert "STOP" in result["message"]
    assert "--trials" in result["message"]


def test_the_run_stops_after_a_shard_that_blows_the_budget(tmp_path):
    fake = FakeCli()
    result = _run(tmp_path, fake, probe=False, max_hours=1.0, clock=FakeClock(360000))
    assert result["status"] == RE.STOP
    assert len(fake.shard_calls()) == 1, "the run must stop as soon as a shard projects too long"


def test_the_shards_already_written_survive_a_stop(tmp_path):
    fake = FakeCli()
    result = _run(tmp_path, fake, probe=False, max_hours=1.0, clock=FakeClock(360000))
    assert result["status"] == RE.STOP
    assert Path(result["shards_run"][0]).is_dir()
    kept = list(Path(result["shards_run"][0]).glob("scoreboard-*.json"))
    assert kept, "a stopped run must leave its finished shards behind to resume from"
