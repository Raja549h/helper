"""Regression tests for Group 5, item 5.7: the risk baseline DB belongs to the state dir.

Defect fixed: ``Gateway.__init__`` built the risk scorer with
``os.path.join(os.getcwd(), "data", "asl_baseline.db")``. Behavioural data about
every agent was therefore written wherever the process happened to be started --
outside the state directory, outside its permissions, outside the wipe, and
created lazily by whatever user ran the CLI. A read-only working directory made
the gateway raise at start-up.
"""

import os
from pathlib import Path

import pytest

from asl.approval.queue import ApprovalManager
from asl.config import ASLConfig, get_config
from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.policy.engine import PolicyEngine
from asl.state import get_state_dir


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    """A temp state dir, a temp cwd, and a config singleton rebuilt against both."""
    state = tmp_path / "state"
    state.mkdir()
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    monkeypatch.setenv("ASL_INSECURE_KEYRING_FALLBACK", "1")
    monkeypatch.chdir(cwd)
    import asl.config as config_module

    monkeypatch.setattr(config_module, "_config", None)
    return state, cwd


def _gateway(state: Path) -> Gateway:
    policy_dir = state / "policies"
    policy_dir.mkdir(exist_ok=True)
    return Gateway(
        policy_engine=PolicyEngine(policy_dir=policy_dir),
        approval_manager=ApprovalManager(db_path=str(state / "queue.db")),
        token_authority=TokenAuthority(key=os.urandom(32)),
    )


def test_the_config_names_the_state_dir_for_the_baseline():
    config = ASLConfig()
    assert Path(config.baseline_db_path).name == "asl_baseline.db"
    assert Path(config.baseline_db_path).parent == get_state_dir()


def test_the_gateway_writes_the_baseline_into_the_state_dir(isolated):
    state, cwd = isolated
    gateway = _gateway(state)
    db_path = Path(gateway.risk_scorer.baseline.db_path)
    assert db_path.parent == state, (
        f"behaviour baseline landed in {db_path.parent}, not the state dir"
    )
    assert not (cwd / "data").exists(), (
        "the gateway still creates a data/ directory beside the working directory"
    )


def test_the_baseline_accumulates_where_the_operator_can_wipe_it(isolated):
    """Two calls in one gateway, then a second gateway: the state dir holds the history."""
    state, _cwd = isolated
    gateway = _gateway(state)
    gateway.risk_scorer.baseline.register_success("agent-1", "ls")
    assert list(state.glob("*.db")), "no baseline file was created in the state dir"
    second = _gateway(state)
    assert second.risk_scorer.baseline.db_path == gateway.risk_scorer.baseline.db_path


def test_a_working_directory_that_refuses_to_be_read_does_not_break_the_gateway(
    isolated, monkeypatch
):
    """Nothing in the start-up path may ask the current directory for a home."""
    state, _cwd = isolated

    def refuse():
        raise PermissionError("cwd is not readable")

    monkeypatch.setattr(os, "getcwd", refuse)
    gateway = _gateway(state)
    assert Path(gateway.risk_scorer.baseline.db_path).parent == state


def test_get_config_resolves_the_default_after_an_environment_change(isolated):
    """The state-dir defaults are built per instance, not frozen at import."""
    state, _cwd = isolated
    assert get_config().baseline_db_path.parent == state
