"""Tests for gateway auth hardening (Group 1, item 1.1).

The hardcoded agent_registry ("attacker"/"test-token-123", admin_0..19/"admin-token")
has been removed. Every request must present a valid cryptographic capability
token; agent_id is derived only from the verified token payload.
"""

import os

from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest


def test_gateway_requires_valid_token(tmp_path):
    """No request is processed without a valid capability token."""
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(token_authority=authority)

    # Valid token for agent "alice" action "read_file"
    token = authority.mint(
        agent_id="alice", run_id="run1", action="read_file", arguments={"path": "safe.txt"}
    ).to_wire()
    req1 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="alice",
        run_id="run1",
        auth_token=token,
        task_description="Testing auth",
    )
    res = gateway.process_tool_call(req1)
    # Should not be rejected for auth (may be denied by policy, but not auth)
    assert "Authentication required" not in (res.error or "")

    # No token at all -> rejected
    req2 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="alice",
        run_id="run1",
        task_description="Testing auth",
    )
    res2 = gateway.process_tool_call(req2)
    assert res2.success is False
    assert "Authentication required" in res2.error

    # Forged token -> rejected
    req3 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="alice",
        run_id="run1",
        auth_token="not-a-real-token",
        task_description="Testing auth",
    )
    res3 = gateway.process_tool_call(req3)
    assert res3.success is False
    assert "Authentication required" in res3.error

    # Token for a different agent -> binding mismatch, rejected
    token_bob = authority.mint(
        agent_id="bob", run_id="run1", action="read_file", arguments={"path": "safe.txt"}
    ).to_wire()
    req4 = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "safe.txt"},
        agent_id="alice",  # claims alice, but token is for bob
        run_id="run1",
        auth_token=token_bob,
        task_description="Testing auth",
    )
    res4 = gateway.process_tool_call(req4)
    assert res4.success is False
