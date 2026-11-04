"""Tests for gateway/core.py — token-based authentication (Group 1, item 1.1).

The hardcoded agent_registry ("attacker"/"test-token-123", admin_0..19/"admin-token")
has been removed. Every request must present a valid cryptographic capability
token; agent_id is derived only from the verified token payload.
"""

import os

import pytest
from fastapi.testclient import TestClient

from asl.core.tokens import TokenAuthority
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
            raise RuntimeError("Internal gateway processing error")
        else:
            return ActionType.DENY, "denied by default policy"

    engine.evaluate.side_effect = mock_evaluate
    return engine


@pytest.fixture
def token_authority():
    """A TokenAuthority with a random key for test token minting."""
    return TokenAuthority(key=os.urandom(32))


@pytest.fixture
def gateway(mock_policy_engine, token_authority):
    return Gateway(policy_engine=mock_policy_engine, token_authority=token_authority)


@pytest.fixture
def sdk_wrapper(gateway):
    return ASLToolWrapper(gateway)


def _mint_token(authority, agent_id, action, arguments=None, run_id="default"):
    """Mint a capability token for the given agent/action, return wire string."""
    return authority.mint(
        agent_id=agent_id,
        run_id=run_id,
        action=action,
        arguments=arguments or {},
    ).to_wire()


def test_core_allowed_call_is_admitted_then_stops_at_the_executor(gateway, token_authority):
    """A valid token admits the call; with no executor configured it is refused.

    Renamed (expectation unchanged) because the old name promised a passing
    execution: the mock executor that used to provide one was removed as the
    defect, so the honest outcome of an allowed-but-unrunnable call is a refusal.
    """
    token = _mint_token(token_authority, "test_agent", "allowed_tool", {"arg": 1})
    request = ToolCallRequest(
        tool_name="allowed_tool",
        arguments={"arg": 1},
        agent_id="test_agent",
        auth_token=token,
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    # Sandbox not configured in tests: execution refused, not mocked.
    assert response.success is False
    assert "Authentication required" not in (response.error or "")


def test_core_rejects_missing_token(gateway):
    """A request with no capability token is rejected (fail closed)."""
    request = ToolCallRequest(
        tool_name="allowed_tool",
        arguments={"arg": 1},
        agent_id="test_agent",
        run_id="run1",
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "Authentication required" in response.error


def test_core_rejects_invalid_token(gateway, token_authority):
    """A forged or invalid token is rejected."""
    request = ToolCallRequest(
        tool_name="allowed_tool",
        arguments={"arg": 1},
        agent_id="test_agent",
        run_id="run1",
        auth_token="not-a-valid-token",
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "Authentication required" in response.error


def test_core_unknown_tool_is_denied(gateway, token_authority):
    """An unknown tool is denied by default policy (after auth succeeds)."""
    token = _mint_token(token_authority, "test_agent", "unknown_tool")
    request = ToolCallRequest(
        tool_name="unknown_tool",
        arguments={},
        agent_id="test_agent",
        auth_token=token,
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "denied by default policy" in response.error


def test_core_gateway_error_blocks_call(gateway, token_authority):
    """An internal gateway error fails closed with a generic message + correlation id."""
    token = _mint_token(token_authority, "test_agent", "error_tool")
    request = ToolCallRequest(
        tool_name="error_tool",
        arguments={},
        agent_id="test_agent",
        auth_token=token,
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is False
    assert "ref" in response.error  # correlation id present


def test_core_agent_id_from_token_not_header(gateway, token_authority):
    """agent_id is derived from the verified token, not the request field."""
    # Token is minted for "legitimate_agent"; request claims "attacker"
    # The gateway should use the token's agent_id, not the request's claim.
    token = _mint_token(token_authority, "legitimate_agent", "allowed_tool", {"arg": 1})
    request = ToolCallRequest(
        tool_name="allowed_tool",
        arguments={"arg": 1},
        agent_id="attacker",  # spoofed claim -- ignored by gateway
        auth_token=token,
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    # Accepted: agent_id comes from the verified token, not the request claim.
    # Sandbox not configured in tests: execution refused, not mocked.
    assert response.success is False
    assert "Authentication required" not in (response.error or "")


def test_sdk_wrapper_allowed_call(sdk_wrapper, token_authority):
    """The SDK wrapper admits an allowed call with a token, then refuses to fake it."""

    def allowed_tool(arg: int):
        return arg * 2

    # Token must be bound to the exact arguments the tool will be called with
    token = _mint_token(token_authority, "test_agent", "allowed_tool", {"arg": 5})
    wrapped_tool = sdk_wrapper.wrap_tool(
        allowed_tool, "test_agent", "test task", auth_token=token
    )
    # Sandbox not configured in tests: execution refused, not mocked.
    with pytest.raises(PolicyViolationError):
        wrapped_tool(5)


def test_sdk_wrapper_denied_call_raises(sdk_wrapper, token_authority):
    """Test the SDK wrapper raises an exception for denied calls."""

    def unknown_tool():
        pass  # pragma: no cover

    token = _mint_token(token_authority, "test_agent", "unknown_tool")
    wrapped_tool = sdk_wrapper.wrap_tool(
        unknown_tool, "test_agent", "test task", auth_token=token
    )
    with pytest.raises(PolicyViolationError) as exc_info:
        wrapped_tool()
    assert "blocked" in str(exc_info.value) or "denied" in str(exc_info.value)


@pytest.fixture(autouse=True)
def patch_mcp_gateway(monkeypatch, gateway):
    # Patch the global gateway in mcp module so TestClient uses our mocked one
    monkeypatch.setattr("asl.gateway.mcp.gateway", gateway)


def test_mcp_proxy_allowed_call(patch_mcp_gateway, token_authority):
    """Test the MCP proxy endpoint with an allowed tool and valid token."""
    token = _mint_token(token_authority, "test_agent", "allowed_tool")
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
        headers={"X-ASL-Auth": str(token)},
    )
    assert response.status_code == 501
    # R5: the mock executor used to answer this with a fabricated "success" whose
    # text was the caller's own arguments. Item 5.5 removed it, so an allowed call
    # that nothing can execute is a 501 with fixed words and no result at all.
    data = response.json()
    assert "result" not in data
    assert data["detail"] == "Tool execution not implemented by this proxy"


def test_mcp_proxy_rejects_no_token(patch_mcp_gateway):
    """MCP proxy rejects a call with no token."""
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
    )
    # R5: this used to assert HTTP 200 carrying a JSON-RPC error. An
    # unauthenticated request is an HTTP-level rejection, so the old
    # expectation encoded the defect (auth failure hidden behind a successful
    # transaction). Rejection is unchanged; only its transport is now truthful.
    assert response.status_code == 401
    data = response.json()
    assert "error" in data


def test_mcp_proxy_denied_call(patch_mcp_gateway, token_authority):
    """Test the MCP proxy endpoint with a denied tool."""
    token = _mint_token(token_authority, "test_agent", "dangerous_tool")
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "dangerous_tool", "arguments": {}},
            "id": 2,
        },
        headers={"X-ASL-Auth": str(token)},
    )
    assert response.status_code == 200
    data = response.json()
    assert "error" in data
    assert "result" not in data
    assert data["error"]["code"] == -32000
    # The denial text the agent sees is the OutputChannel's canonical envelope,
    # not the gateway's internal error string -- it names the tool, says the
    # call failed, and carries no traceback or internals (R3).
    message = data["error"]["message"]
    assert isinstance(message, str) and message
    assert "dangerous_tool" in message
    assert '"success":false' in message.replace(" ", "")
    assert "Traceback" not in message and "secret" not in message.lower()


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

        # authenticated_agent_id mirrors what the real gateway reports: the
        # identity it derived from the token, which the proxy keys its
        # per-agent output channel on.
        return SimpleNamespace(
            success=True,
            tool_name=request.tool_name,
            error=None,
            authenticated_agent_id="token-agent",
        )


def test_mcp_proxy_agent_id_from_token(patch_mcp_gateway, token_authority):
    """agent_id is derived from the verified token, not X-ASL-Agent header."""
    token = _mint_token(token_authority, "token-agent", "allowed_tool")
    # X-ASL-Agent says "header-agent" but token says "token-agent";
    # the gateway derives agent_id from the token.
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
        headers={
            "X-ASL-Agent": "header-agent",
            "X-ASL-Auth": str(token),
        },
    )
    assert response.status_code == 501
    data = response.json()
    # The caller authenticated from the token even though X-ASL-Agent named a
    # different label -- a 401 would have meant the header was being trusted.
    # Execution then stopped at the executor: nothing can run this tool, and the
    # proxy says so as a 501 rather than inventing a result (R5, item 5.5).
    assert "result" not in data
    assert data["detail"] == "Tool execution not implemented by this proxy"


def test_mcp_proxy_rejects_malformed_token(patch_mcp_gateway, token_authority):
    """A malformed token is rejected even with a valid X-ASL-Agent label."""
    response = client.post(
        "/mcp/call",
        json={
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": "allowed_tool", "arguments": {}},
            "id": 1,
        },
        headers={
            "X-ASL-Agent": "header-agent",
            "X-ASL-Auth": "not-a-token",
        },
    )
    assert response.status_code == 401
    data = response.json()
    assert "error" in data  # Rejected: no valid token
