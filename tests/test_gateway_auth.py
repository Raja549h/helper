from asl.gateway.core import Gateway
from asl.models import ToolCallRequest


def test_gateway_agent_authentication(tmp_path):
    # Initialize gateway
    gateway = Gateway()

    # Test valid authentication
    req1 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="attacker",
        auth_token="test-token-123",  # noqa: S106 - test fixture token argument, not a real secret
        task_description="Testing auth",
    )
    # Should not return "Agent spoofing detected"
    res = gateway.process_tool_call(req1)
    assert res.error != "Agent spoofing detected"

    # Test spoofing (wrong token)
    req2 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="admin_0",
        auth_token="test-token-123",  # Spoofing with attacker token  # noqa: S106 - test fixture token argument, not a real secret
        task_description="Testing auth",
    )
    res2 = gateway.process_tool_call(req2)
    assert res2.success is False
    assert res2.error == "Agent spoofing detected"
