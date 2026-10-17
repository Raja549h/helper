import os
import pytest
from pathlib import Path
import threading

from asl.safety.kill_switch import KillSwitch
from asl.safety.circuit_breaker import CircuitBreaker
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.exceptions import KillSwitchError, PolicyViolationError
from asl.policy.models import ActionType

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
    
    circuit_breaker.record_success(agent_id) # reset
    
    circuit_breaker.record_denial(agent_id)
    circuit_breaker.record_denial(agent_id)
    assert kill_switch.is_active() is False # Would be 4 if not reset

def test_gateway_blocks_when_kill_switch_active(kill_switch):
    # Use a dummy gateway with the kill switch activated
    gateway = Gateway(kill_switch=kill_switch)
    kill_switch.activate()
    
    req = ToolCallRequest(tool_name="any_tool", arguments={}, agent_id="a", task_description="t")
    res = gateway.process_tool_call(req)
    
    assert res.success is False
    assert "Kill Switch is ACTIVE" in res.error

def test_gateway_in_flight_kill(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from unittest.mock import MagicMock
    
    # Create an engine that always requires approval
    engine = MagicMock()
    engine.evaluate.return_value = (ActionType.REQUIRE_APPROVAL, "test")
    
    ks = KillSwitch(str(tmp_path / "kill.lock"))
    gateway = Gateway(policy_engine=engine, kill_switch=ks)
    
    req = ToolCallRequest(tool_name="tool", arguments={}, agent_id="a", task_description="t")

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
        result_holder['res'] = gateway.process_tool_call(req)
        
    t = threading.Thread(target=run_gateway)
    t.start()
    
    assert in_flight.wait(10.0), "request never reached the approval poll loop"

    # Pull the kill switch
    ks.activate()
    
    t.join(timeout=15.0)
    
    # The request should have aborted with KillSwitchError
    assert 'res' in result_holder, "gateway thread did not return after the kill switch"
    assert result_holder['res'].success is False
    assert "System halted by Kill Switch" in result_holder['res'].error
