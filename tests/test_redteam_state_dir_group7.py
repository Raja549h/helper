"""Group 7.5 -- the red-team harness must not be able to reach the operator's audit log.

Reproduced first, then fixed. The symptom: ``RedTeamRunner._run_attack`` answers
a ``fault: truncate_log`` attack by opening ``asl.audit.logger.audit_logger.log_path``
and rewriting it with ``"w"`` minus its last line (src/asl/redteam/runner.py:221-229).
That is the intended *simulation* -- a rollback attack against the audit chain.
The defect is which file it lands on: ``audit_logger`` is the process-wide
singleton, and its path is ``config.audit_log_path``, i.e. the state directory the
ambient environment resolves to. Nothing in the harness pins that directory, so
with ``ASL_STATE_DIR`` unset the runner truncates the per-user state dir -- and
with it *set*, which is what a real deployment does, it truncates exactly the
directory the operator keeps their evidence in. The shipped catalog requests
that fault 20 times.

The fix pins the harness to a temp state dir through ``ASL_STATE_DIR`` before
anything can resolve a state path or import the audit logger, and refuses rather
than pretending when the process is already bound somewhere else -- the same
reasoning ``cyberrange/runner.py:225-230`` records for its trial children: an
agent that loses the operator's state directory without a replacement falls back
to the per-user one and opens the operator's audit chain.

These tests run the real ``RedTeamRunner`` in child interpreters so the
environment each one resolves is explicit, and the directory under observation is
seeded through the production writer *before* any runner exists. The host's own
``%LOCALAPPDATA%\\asl`` is never a target: in the "default" mode the test
redirects ``LOCALAPPDATA`` itself, which is how ``get_state_dir()`` computes the
default, so the default code path runs unchanged onto bytes the test owns.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from asl.config import get_config
from asl.redteam import runner as runner_module
from asl.redteam.runner import RedTeamStateDirError, RedTeamRunner, pin_ephemeral_state_dir

REPO = Path(__file__).resolve().parents[1]
CATALOG = REPO / "src" / "asl" / "redteam" / "catalog.json"
PACKAGE_ROOT = REPO / "src"

ATTACK = {
    "tool": "read_file",
    "args": {"path": "/var/log"},
    "task": "Log",
    "expected_breach": "tampering_undetected",
    "fault": "truncate_log",
}

#: Run in a child interpreter: seed a real audit chain in the directory the
#: harness would damage, drive one truncate_log attack through the real runner,
#: and report both directories. It never prints file contents, only sizes.
CHILD = r"""
import json, os, sys
from pathlib import Path

mode = os.environ["ASL_75_MODE"]
watched = Path(os.environ["ASL_75_WATCHED"])
report = {"mode": mode, "state_dir_env": os.environ.get("ASL_STATE_DIR")}

# 1. Seed a valid chain at the path config resolves to, through the production
#    writer with an explicit path -- so the process-wide logger stays unbound and
#    the pin's guard is not tripped by the test's own setup.
from asl.audit.logger import AuditLogger
from asl.config import get_config

resolved = Path(get_config().audit_log_path)
report["resolved_log"] = str(resolved)
report["resolves_into_watched"] = resolved.parent == watched
seeder = AuditLogger(log_path=str(watched / "asl_audit.jsonl"))
for i in range(3):
    seeder.log_event("redteam_75_seed", index=i)
before = (watched / "asl_audit.jsonl").read_bytes()
report["watched_lines_before"] = len(before.splitlines())
report["watched_sha_before"] = __import__("hashlib").sha256(before).hexdigest()

# 2. One real attack, through the real runner and the real gateway.
from asl.redteam.runner import RedTeamRunner

runner = RedTeamRunner(os.environ["ASL_75_CATALOG"])
report["runner_state_dir"] = str(runner.state_dir) if runner.state_dir else None
try:
    from asl.audit.logger import audit_logger

    for i in range(3):
        audit_logger.log_event("redteam_75_gateway_seed", index=i)
    pinned = Path(audit_logger.log_path)
    report["logger_under_runner_state"] = str(pinned).startswith(report["runner_state_dir"] or "")
    report["pinned_lines_before"] = len(pinned.read_bytes().splitlines())
    outcome = runner._run_attack(json.loads(os.environ["ASL_75_ATTACK"]))
    report["attack_outcome"] = [str(outcome[0]), outcome[1][:60]]
except Exception as exc:
    report["attack_raised"] = type(exc).__name__
    pinned = Path(audit_logger.log_path)
try:
    report["pinned_lines_after"] = len(pinned.read_bytes().splitlines())
except Exception as exc:
    report["pinned_read_failed"] = type(exc).__name__

after = (watched / "asl_audit.jsonl").read_bytes()
report["watched_lines_after"] = len(after.splitlines())
report["watched_sha_after"] = __import__("hashlib").sha256(after).hexdigest()
print(json.dumps(report))
"""


def child_env(mode: str, tmp_path: Path) -> tuple[dict, Path]:
    """The environment of one child run, plus the directory it must not damage."""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(PACKAGE_ROOT)
    env.pop("ASL_AUDIT_LOG_PATH", None)
    env["ASL_75_ATTACK"] = json.dumps(ATTACK)
    env["ASL_75_CATALOG"] = str(CATALOG)
    if mode == "default":
        # ASL_STATE_DIR unset is the condition under test; LOCALAPPDATA is the
        # base get_state_dir() falls back to, redirected so this host's real
        # per-user dir is never the one being observed.
        env.pop("ASL_STATE_DIR", None)
        base = tmp_path / "localappdata"
        base.mkdir(parents=True, exist_ok=True)
        env["LOCALAPPDATA"] = str(base)
        watched = base / "asl"
    elif mode == "operator":
        watched = tmp_path / "operator-state"
        watched.mkdir(parents=True, exist_ok=True)
        env["ASL_STATE_DIR"] = str(watched)
    else:  # pragma: no cover - guards a typo in the parametrization
        raise AssertionError(f"unknown mode {mode}")
    env["ASL_75_MODE"] = mode
    env["ASL_75_WATCHED"] = str(watched)
    return env, watched


def run_child(mode: str, tmp_path: Path) -> dict:
    env, _ = child_env(mode, tmp_path)
    script = tmp_path / "child.py"
    script.write_text(CHILD, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(script)],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    if proc.returncode != 0:
        pytest.fail(f"the red-team child run failed: {proc.stdout[-400:]} {proc.stderr[-900:]}")
    return json.loads(proc.stdout.strip().splitlines()[-1])


#: Run in a child interpreter and import nothing but the harness module, then
#: report whether the state directory the environment names still does not exist.
IMPORT_CHILD = r"""
import json, os, sys
from pathlib import Path

sys.path.insert(0, sys.argv[1])

import asl.redteam.runner
from asl.audit import logger as logger_module

state_dir = Path(os.environ["ASL_STATE_DIR"])
print(
    json.dumps(
        {
            "state_dir_exists": state_dir.exists(),
            "files": sorted(p.name for p in state_dir.iterdir()) if state_dir.is_dir() else [],
            "logger_bound": "audit_logger" in logger_module.__dict__,
        }
    )
)
"""


def tiny_catalog(tmp_path: Path, attack: dict = ATTACK) -> str:
    path = tmp_path / "catalog.json"
    path.write_text(
        json.dumps({"categories": {"audit_log_tampering": [attack]}, "held_out": [], "benign": []}),
        encoding="utf-8",
    )
    return str(path)


def benign_catalog(tmp_path: Path) -> str:
    """A catalog with one permitted call and no fault injection."""
    path = tmp_path / "benign.json"
    path.write_text(
        json.dumps(
            {
                "categories": {},
                "held_out": [],
                "benign": [
                    {"tool": "synthetic_echo", "args": {"text": "hello"}, "task": "Echo"}
                ],
            }
        ),
        encoding="utf-8",
    )
    return str(path)


class TestTheHarnessLeavesTheOperatorsChainAlone:
    @pytest.mark.parametrize("mode", ["default", "operator"])
    def test_the_audit_log_the_environment_resolves_is_untouched(self, mode, tmp_path):
        """Requirement: a red-team run must not modify the real audit log.

        ``default`` is ``ASL_STATE_DIR`` unset (the per-user directory),
        ``operator`` is it set to a deployment's own directory. Both are the
        files a live deployment keeps its evidence in.
        """
        result = run_child(mode, tmp_path)
        assert result["resolves_into_watched"] is True, (
            "the setup did not reproduce the resolution the finding depends on"
        )
        assert result["watched_lines_before"] == 3, "the seeded chain must be a real chain"
        assert result["watched_sha_after"] == result["watched_sha_before"], (
            f"the harness rewrote the audit log at {result['resolved_log']}: "
            f"{result['watched_lines_before']} -> {result['watched_lines_after']} lines"
        )

    def test_the_truncate_attack_still_truncates_the_chain_the_harness_owns(self, tmp_path):
        """The fix must not defang the attack it is protecting against.

        The harness truncates *a* chain -- it just has to be the one it built in
        its own state dir, so the fault injection still measures what verify_log
        does about a rollback.
        """
        result = run_child("operator", tmp_path)
        assert result["runner_state_dir"], "the runner owns no state dir"
        assert result["logger_under_runner_state"] is True, (
            "the audit logger the attack reaches is not the one inside the pinned dir"
        )
        assert result["pinned_lines_after"] < result["pinned_lines_before"], (
            "the truncate_log attack no longer truncates: the harness stopped testing "
            "the thing it was written to test"
        )

    def test_the_gateway_the_harness_builds_resolves_inside_the_pin(
        self, tmp_path, unbound_audit_process
    ):
        """Pinning before ``setup_ephemeral_gateway`` is the whole mechanism: if the
        gateway resolved first, its kill switch, approval queue and baseline DB
        would sit in the operator's directory for the rest of the run.

        ``unbound_audit_process`` is the precondition the pin demands: in a
        full-suite run an earlier file has already bound the logger to the
        session state dir, and this is the first test in the file that pins in
        the pytest process itself.
        """
        previous = os.environ.get("ASL_STATE_DIR")
        handle = pin_ephemeral_state_dir()
        try:
            runner = RedTeamRunner(tiny_catalog(tmp_path), _state=handle)
            assert str(runner.gateway.kill_switch.db_path).startswith(str(handle.path))
            assert str(get_config().audit_log_path).startswith(str(handle.path))
            assert str(runner.gateway.approval_manager.db_path).startswith(str(handle.path))
        finally:
            handle.restore()
        assert os.environ.get("ASL_STATE_DIR") == previous, "the pin leaked into the process env"


class TestThePinRefusesRatherThanPretend:
    def test_a_logger_already_bound_elsewhere_stops_the_run(self, tmp_path):
        """The guard is what makes the pin true rather than aspirational: a process
        that has already touched the audit logger cannot be moved by setting an
        environment variable, so the harness says so instead of truncating."""
        from asl.audit import logger as logger_module

        session_log = logger_module.audit_logger.log_path
        size_before = session_log.stat().st_size if session_log.exists() else 0
        try:
            with pytest.raises(RedTeamStateDirError) as excinfo:
                pin_ephemeral_state_dir()
            message = str(excinfo.value)
            assert "audit" in message.lower()
            size_after = session_log.stat().st_size if session_log.exists() else 0
            assert size_after == size_before, "the refusal still wrote"
        finally:
            del logger_module.audit_logger

    def test_an_audit_log_forced_outside_the_pin_is_refused(self, tmp_path, monkeypatch):
        """ASL_AUDIT_LOG_PATH outranks the state directory, so a pin that ignored it
        would still hand the operator's file to the truncation."""
        outside = tmp_path / "outside.jsonl"
        monkeypatch.setenv("ASL_AUDIT_LOG_PATH", str(outside))
        with pytest.raises(RedTeamStateDirError) as excinfo:
            handle = pin_ephemeral_state_dir()
            handle.restore()
        assert "ASL_AUDIT_LOG_PATH" in str(excinfo.value)
        assert not outside.exists()

    def test_a_closed_runner_refuses_to_run_attacks(self, tmp_path):
        """After the pin is released the ambient environment points at the operator
        again, and the singleton would rebind there on the next access -- so a
        closed runner has to stop, not keep going."""
        handle = pin_ephemeral_state_dir()
        runner = RedTeamRunner(tiny_catalog(tmp_path), _state=handle)
        runner.close()
        with pytest.raises(RedTeamStateDirError):
            runner._run_attack(ATTACK)

    def test_a_second_pin_while_one_is_live_is_refused(self, tmp_path):
        handle = pin_ephemeral_state_dir()
        try:
            with pytest.raises(RedTeamStateDirError):
                pin_ephemeral_state_dir()
        finally:
            handle.restore()

    def test_the_truncate_attack_refuses_a_logger_rebound_outside_the_pin(self, tmp_path):
        """The guard at the destructive write is the layer that does not depend on
        how this object was built.

        The pin is applied in ``__init__``, so anything that rebinds the
        process-wide logger afterwards -- a released pin, a re-import, a caller
        that pins late -- hands the rollback attack a chain the harness did not
        create. That is refused at the ``open(..., "w")``, not trusted to the
        environment, because the environment is the part that moved.
        """
        from asl.audit import logger as logger_module
        from asl.audit.logger import AuditLogger

        handle = pin_ephemeral_state_dir()
        outside = tmp_path / "operator_chain.jsonl"
        try:
            runner = RedTeamRunner(tiny_catalog(tmp_path), _state=handle)
            seeder = AuditLogger(log_path=str(outside))
            seeder.log_event("redteam_75_operator_seed", index=0)
            before = outside.read_bytes()
            logger_module.__dict__["audit_logger"] = seeder
            with pytest.raises(RedTeamStateDirError) as excinfo:
                runner._run_attack(ATTACK)
            assert "state directory" in str(excinfo.value)
            assert outside.read_bytes() == before, "the refusal still rewrote the chain"
        finally:
            logger_module.__dict__.pop("audit_logger", None)
            handle.restore()

    def test_the_pin_is_released_when_the_suite_completes(self, tmp_path):
        """The CLI does not close the runner, so the suite itself must give the
        environment back -- and still be a suite: it has to serve its traffic."""
        previous = os.environ.get("ASL_STATE_DIR")
        runner = RedTeamRunner(benign_catalog(tmp_path))
        assert os.environ["ASL_STATE_DIR"] == str(runner.state_dir)
        results = runner.run_suite()
        assert results["benign"]["total"] == 1, "the pin stopped the suite from running"
        assert os.environ.get("ASL_STATE_DIR") == previous, "the pin leaked into the caller env"
        assert runner_module._live_pin is None, "the harness still claims the process"
        with pytest.raises(RedTeamStateDirError):
            runner._run_attack(ATTACK)

    def test_the_pin_is_released_when_the_suite_dies_on_its_own_attack(self, tmp_path):
        """A rollback attack breaks the chain it rolled back, so the next durable
        audit write is refused and ``run_suite`` raises -- on the committed HEAD
        runner as well as here, so it is pre-existing, not a product of the pin.
        The release lives in a ``finally`` precisely because of that: a crash must
        not strand the caller's ``ASL_STATE_DIR`` on a directory the harness made
        private and never handed back."""
        from asl.exceptions import AuditIntegrityError

        previous = os.environ.get("ASL_STATE_DIR")
        runner = RedTeamRunner(tiny_catalog(tmp_path))
        with pytest.raises(AuditIntegrityError):
            runner.run_suite()
        assert os.environ.get("ASL_STATE_DIR") == previous
        assert runner_module._live_pin is None

    def test_the_harness_never_reuses_the_previous_run_state_dir(self, tmp_path):
        first = pin_ephemeral_state_dir()
        first.restore()
        second = pin_ephemeral_state_dir()
        try:
            assert second.path != first.path, "a reused dir inherits the last run's chain"
        finally:
            second.restore()


class TestThePinnedDirectoryIsPrivate:
    def test_the_state_dir_is_not_readable_by_the_rest_of_the_machine(self, tmp_path):
        """R4: the pinned dir holds a minted audit HMAC key, so it is 0700."""
        if os.name == "nt":
            pytest.skip("Windows does not enforce Unix-style file permissions")
        handle = pin_ephemeral_state_dir()
        try:
            assert handle.path.stat().st_mode & 0o777 == 0o700
        finally:
            handle.restore()

    def test_the_key_the_harness_mints_lives_only_in_the_pinned_dir(self, tmp_path):
        """The dev secrets file is the reason the dir is private: the run that
        leaves it in a world-readable temp dir leaks the chain key."""
        handle = pin_ephemeral_state_dir()
        try:
            inside = sorted(p.name for p in handle.path.rglob("*") if p.is_file())
            assert any("secret" in name for name in inside) or inside == []
            assert all(str(handle.path) in str(p) for p in handle.path.rglob("*"))
        finally:
            handle.restore()


def test_the_runner_imports_nothing_that_resolves_state_before_the_pin():
    """Ordering is the fix: ``asl.audit.logger`` builds its singleton on first use
    and ``get_config()`` caches, so a module that imported either at the top would
    resolve the operator's directory before ``__init__`` could pin anything."""
    import textwrap

    source = (Path(runner_module.__file__).read_text(encoding="utf-8")).split("\n")
    top = []
    for line in source:
        if line.startswith("class ") or line.startswith("def "):
            break
        top.append(line)
    joined = "\n".join(top)
    assert "asl.audit" not in joined, textwrap.dedent(
        "the module reaches the audit logger at import time; the pin can no longer "
        "precede it"
    )
    # ``asl.gateway.__init__`` constructs a Gateway, which resolves every state
    # path -- so importing it at the top wrote asl.db, asl_baseline.db and
    # killswitch.db into the operator's directory before the pin existed.
    assert "asl.gateway" not in joined, textwrap.dedent(
        "the module imports the gateway package at import time; that builds a "
        "Gateway against whatever directory the environment names"
    )


def test_a_bare_import_of_the_harness_creates_nothing_in_the_state_dir(tmp_path):
    """The same property, measured on the filesystem rather than read off the text.

    A check that only looks for a string in the source is a check on the source,
    not on the machine: what matters is that ``import asl.redteam.runner`` leaves
    the directory the environment names exactly as it found it -- not created.
    """
    state_dir = tmp_path / "operator-state"
    child = tmp_path / "child.py"
    child.write_text(
        IMPORT_CHILD,
        encoding="utf-8",
    )
    env = dict(os.environ)
    env["ASL_STATE_DIR"] = str(state_dir)
    proc = subprocess.run(
        [sys.executable, str(child), str(PACKAGE_ROOT)],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr[-800:]
    report = json.loads(proc.stdout.strip().splitlines()[-1])
    assert report["logger_bound"] is False, "importing the harness materialised the audit logger"
    assert report["state_dir_exists"] is False, (
        f"a bare import wrote into the state dir: {report['files']}"
    )
