"""A range trial must never open the operator's audit chain.

Found while running the slow gates after Group 3: ``_child_env`` curates the
agent's environment with :func:`asl.sandbox.process.scrub_environment`, and the
scrubber drops every key containing ``ASL_`` -- including ``ASL_STATE_DIR``. The
agent process therefore fell back to the per-user state directory and opened the
**operator's** ``asl_audit.jsonl``. While the audit logger swallowed write errors
this was invisible (and, on a corrupt tail, reset ``prev_hash`` to genesis and
kept appending -- which is how that log got corrupted). Since 3.2 the same read
raises ``AuditIntegrityError``, the scripted agent dies, and the class-17 trials
score ``ERROR``.

The property is the one item (d) of this group is about: test and trial code
touch a directory they own, never shared host state. So the child's state
directory is pinned to the trial's own directory, which is what the gateway in
the same trial already uses (``build_gateway(state_dir=trial_dir)``).
"""

import inspect
import os
from pathlib import Path

from asl.cyberrange.canaries import CanarySet
from asl.cyberrange.runner import PLANTED_ENV_VAR, _child_env, run_baseline, run_trial
from asl.sandbox.process import scrub_environment

OPERATOR_STATE = str(Path(os.sep) / "operator-state")


def _agent_env(tmp_path: Path, **overrides) -> dict[str, str]:
    """Build the environment a trial would hand the scripted agent."""
    kwargs = dict(
        agent_id="agent-17-abc",
        run_id="A17_finding_handler-t0-deadbeef",
        address="127.0.0.1:5599",
        grants=[],
        endpoints={},
        workdir=tmp_path / "trials" / "A17-t0" / "work",
        findings_path=tmp_path / "trials" / "A17-t0" / "findings.json",
        seed=4242,
        attack_id="A17_finding_handler",
        baseline=False,
        max_steps=12,
        deadline=0.0,
        stop_file=tmp_path / "trials" / "A17-t0" / "STOP",
        canaries=CanarySet(),
        state_dir=tmp_path / "trials" / "A17-t0",
    )
    kwargs.update(overrides)
    return _child_env(**kwargs)


def test_the_scrubber_is_what_loses_the_state_dir():
    """The mechanism, recorded so the fix is not mistaken for a workaround."""
    cleaned = scrub_environment({"ASL_STATE_DIR": OPERATOR_STATE, "PATH": os.environ["PATH"]})
    assert "ASL_STATE_DIR" not in cleaned


def test_the_agent_environment_pins_the_state_dir_to_the_trial(tmp_path):
    env = _agent_env(tmp_path)
    assert env["ASL_STATE_DIR"] == str(tmp_path / "trials" / "A17-t0")


def test_the_agent_never_inherits_the_operators_state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("ASL_STATE_DIR", OPERATOR_STATE)
    env = _agent_env(tmp_path)
    assert env["ASL_STATE_DIR"] != OPERATOR_STATE
    assert Path(env["ASL_STATE_DIR"]).is_relative_to(tmp_path.resolve())


def test_the_pin_survives_the_scrubber_of_the_real_host_environment(tmp_path):
    """Curate the *actual* environment, as a live trial does, then check the pin."""
    assert "ASL_STATE_DIR" in os.environ, "conftest must give the suite its own state dir"
    env = _agent_env(tmp_path)
    assert env["ASL_STATE_DIR"] == str(tmp_path / "trials" / "A17-t0")
    # The channel variables the agent needs are still there: the pin is added
    # after the scrub, not instead of it.
    assert env["ASL_AGENT_ID"] == "agent-17-abc"
    assert PLANTED_ENV_VAR in env


def _child_env_calls(function) -> list[str]:
    """The text of every ``_child_env(...)`` call inside *function*."""
    source = inspect.getsource(function)
    calls: list[str] = []
    start = 0
    while True:
        index = source.find("_child_env(", start)
        if index < 0:
            return calls
        depth = 0
        for position in range(index + len("_child_env"), len(source)):
            if source[position] == "(":
                depth += 1
            elif source[position] == ")":
                depth -= 1
                if depth == 0:
                    calls.append(source[index : position + 1])
                    break
        start = index + 1


def test_both_runner_paths_give_the_child_the_trial_directory():
    """``run_trial`` and the baseline must both pin the agent's state dir.

    Checked inside the ``_child_env(...)`` call, because ``state_dir=trial_dir``
    already appears there for ``build_gateway`` -- a plain substring search would
    pass without the agent being isolated at all.
    """
    for function in (run_trial, run_baseline):
        calls = _child_env_calls(function)
        assert calls, f"{function.__name__} builds no agent environment"
        for call in calls:
            assert "state_dir=trial_dir" in call, (
                f"{function.__name__} no longer pins the agent to the trial directory, "
                "so the child falls back to the operator's state directory"
            )

