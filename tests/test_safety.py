import os
import threading
from pathlib import Path

import pytest

from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.models import ActionType
from asl.safety.circuit_breaker import CircuitBreaker
from asl.safety.kill_switch import KillSwitch


@pytest.fixture
def kill_switch(tmp_path: Path):
    ks_path = tmp_path / "kill.lock"
    return KillSwitch(db_path=str(ks_path))


@pytest.fixture
def circuit_breaker(kill_switch):
    return CircuitBreaker(kill_switch, max_consecutive_failures=3)


def test_kill_switch_activation(kill_switch):
    assert kill_switch.is_active() is False
    kill_switch.activate()
    assert kill_switch.is_active() is True
    kill_switch.deactivate()
    assert kill_switch.is_active() is False


def test_circuit_breaker_trips_kill_switch(circuit_breaker, kill_switch):
    agent_id = "test_agent"
    assert kill_switch.is_active() is False

    # 3 failures should trip it
    circuit_breaker.record_denial(agent_id)
    circuit_breaker.record_denial(agent_id)
    assert kill_switch.is_active() is False

    circuit_breaker.record_denial(agent_id)
    assert kill_switch.is_active() is True


def test_circuit_breaker_resets_on_success(circuit_breaker, kill_switch):
    agent_id = "test_agent"
    circuit_breaker.record_denial(agent_id)
    circuit_breaker.record_denial(agent_id)

    circuit_breaker.record_success(agent_id)  # reset

    circuit_breaker.record_denial(agent_id)
    circuit_breaker.record_denial(agent_id)
    assert kill_switch.is_active() is False  # Would be 4 if not reset


def test_gateway_blocks_when_kill_switch_active(kill_switch):
    # Use a dummy gateway with the kill switch activated
    # R5: the gateway now fails closed before evaluation, so the request carries
    # a valid capability token. The assertion (an active kill switch halts the
    # call) is unchanged; the old no-token request encoded the defect that
    # unauthenticated traffic reached enforcement at all.
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(kill_switch=kill_switch, token_authority=authority)
    kill_switch.activate()

    req = ToolCallRequest(
        tool_name="any_tool",
        arguments={},
        agent_id="a",
        auth_token=authority.mint(
            agent_id="a", run_id="default", action="any_tool", arguments={}
        ).to_wire(),
        task_description="t",
    )
    res = gateway.process_tool_call(req)

    assert res.success is False
    assert "Kill Switch is ACTIVE" in res.error


def test_gateway_in_flight_kill(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from unittest.mock import MagicMock

    # Create an engine that always requires approval
    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.REQUIRE_APPROVAL, "test")

    ks = KillSwitch(str(tmp_path / "kill.lock"))
    # R5: only authenticated traffic reaches the approval queue, so the request
    # now presents a capability token. The in-flight kill assertion is unchanged.
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(policy_engine=engine, kill_switch=ks, token_authority=authority)

    req = ToolCallRequest(
        tool_name="tool",
        arguments={},
        agent_id="a",
        auth_token=authority.mint(
            agent_id="a", run_id="default", action="tool", arguments={}
        ).to_wire(),
        task_description="t",
    )

    # Observe the moment the request enters the approval poll loop. A fixed sleep
    # here raced the gateway's entry kill-check on a loaded machine, so the pull
    # landed before the request was in flight and the test proved nothing.
    in_flight = threading.Event()
    real_get_status = gateway.approval_manager.get_status

    def watched_get_status(req_id):
        in_flight.set()
        return real_get_status(req_id)

    monkeypatch.setattr(gateway.approval_manager, "get_status", watched_get_status)

    # Run request in thread, it will block waiting for approval
    result_holder = {}

    def run_gateway():
        result_holder["res"] = gateway.process_tool_call(req)

    t = threading.Thread(target=run_gateway)
    t.start()

    assert in_flight.wait(10.0), "request never reached the approval poll loop"

    # Pull the kill switch
    ks.activate()

    t.join(timeout=15.0)

    # The request should have aborted with KillSwitchError
    assert "res" in result_holder, "gateway thread did not return after the kill switch"
    assert result_holder["res"].success is False
    assert "System halted by Kill Switch" in result_holder["res"].error
