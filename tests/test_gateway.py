import pytest
from fastapi.testclient import TestClient

from asl.exceptions import PolicyViolationError
from asl.gateway.core import Gateway
from asl.gateway.mcp import app
from asl.gateway.sdk import ASLToolWrapper
from asl.models import ToolCallRequest

# Test Client for MCP FastAPI proxy
client = TestClient(app)

from unittest.mock import MagicMock

from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType


@pytest.fixture
def mock_policy_engine():
    engine = MagicMock(spec=PolicyEngine)

    def mock_evaluate(req):
        if req.tool_name == "allowed_tool":
            return ActionType.ALLOW, "mock allowed"
        elif req.tool_name == "error_tool":
            # Gateway catches internal errors, so we simulate an internal error in evaluate or let the tool fail
            raise RuntimeError("Internal gateway processing error")
        else:
            return ActionType.DENY, "denied by default policy"

    engine.evaluate.side_effect = mock_evaluate
    return engine


@pytest.fixture
def gateway(mock_policy_engine):
    return Gateway(policy_engine=mock_policy_engine)


@pytest.fixture
def sdk_wrapper(gateway):
    return ASLToolWrapper(gateway)


def test_core_allowed_call_passes(gateway):
    """Test that a known allowed tool call passes the gateway core."""
    request = ToolCallRequest(
        tool_name="allowed_tool",
        arguments={"arg": 1},
        agent_id="test_agent",
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is True
    assert "mock_success_result" in response.result


def test_core_unknown_tool_is_denied(gateway):
    """Test that an unknown tool is denied by default."""
    request = ToolCallRequest(
        tool_name="unknown_tool", arguments={}, agent_id="test_agent", task_description="test"
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "denied by default policy" in response.error


def test_core_gateway_error_blocks_call(gateway):
    """Test that an internal gateway error fails closed."""
    request = ToolCallRequest(
        tool_name="error_tool", arguments={}, agent_id="test_agent", task_description="test"
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "Internal gateway error" in response.error


def test_sdk_wrapper_allowed_call(sdk_wrapper):
    """Test the SDK wrapper executes allowed calls."""

    def allowed_tool(arg: int):
        return arg * 2

    wrapped_tool = sdk_wrapper.wrap_tool(allowed_tool, "test_agent", "test task")
    result = wrapped_tool(5)
    assert result == 10


def test_sdk_wrapper_denied_call_raises(sdk_wrapper):
    """Test the SDK wrapper raises an exception for denied calls."""

    def unknown_tool():
        pass  # pragma: no cover

    wrapped_tool = sdk_wrapper.wrap_tool(unknown_tool, "test_agent", "test task")
    with pytest.raises(PolicyViolationError) as exc_info:
        wrapped_tool()
    assert "blocked" in str(exc_info.value) or "denied" in str(exc_info.value)


@pytest.fixture(autouse=True)
def patch_mcp_gateway(monkeypatch, gateway):
    # Patch the global gateway in mcp module so TestClient uses our mocked one
    monkeypatch.setattr("asl.gateway.mcp.gateway", gateway)


def test_mcp_proxy_allowed_call(patch_mcp_gateway):
    """Test the MCP proxy endpoint with an allowed tool."""
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert "result" in data
    assert "error" not in data
    assert "successfully" in data["result"]["content"][0]["text"]


def test_mcp_proxy_denied_call(patch_mcp_gateway):
    """Test the MCP proxy endpoint with a denied tool."""
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "dangerous_tool", "arguments": {}},
            "id": 2,
        },
    )
    assert response.status_code == 200
    data = response.json()
    assert "error" in data
    assert "result" not in data
    assert data["error"]["code"] == -32000
    assert "denied" in data["error"]["message"].lower()


def test_mcp_proxy_invalid_method(patch_mcp_gateway):
    """Test the MCP proxy endpoint with an invalid method."""
    response = client.post(
        "/mcp/call", json={"jsonrpc": "2.0", "method": "invalid/method", "params": {}, "id": 3}
    )
    assert response.status_code == 400
    data = response.json()
    assert "detail" in data


class _RecordingGateway:
    """Captures the ToolCallRequest the proxy builds, and always allows."""

    def __init__(self, seen: list):
        self._seen = seen

    def process_tool_call(self, request):
        self._seen.append(request)
        from types import SimpleNamespace

        return SimpleNamespace(success=True, tool_name=request.tool_name, error=None)


def test_mcp_proxy_labels_the_call_with_the_agents_header(monkeypatch):
    """A well-formed X-ASL-Agent label names the caller in the proxied request."""
    seen: list[ToolCallRequest] = []
    monkeypatch.setattr("asl.gateway.mcp.gateway", _RecordingGateway(seen))
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
        headers={"X-ASL-Agent": "triage-bot@example"},
    )
    assert response.status_code == 200
    assert len(seen) == 1
    assert seen[0].agent_id == "triage-bot@example"


def test_mcp_proxy_falls_back_when_the_label_is_missing_or_malformed(monkeypatch):
    """The label is a shape-checked name: junk, overflow and absence all fall back."""
    seen: list[ToolCallRequest] = []
    monkeypatch.setattr("asl.gateway.mcp.gateway", _RecordingGateway(seen))
    for raw in ("bad name", "ctrl\x01char", "x" * 129, "   ", None):
        response = client.post(
            "/mcp/call",
            json={
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {"name": "allowed_tool", "arguments": {}},
                "id": 1,
            },
            headers=({} if raw is None else {"X-ASL-Agent": raw}),
        )
        assert response.status_code == 200
    assert {request.agent_id for request in seen} == {"mcp-agent"}
