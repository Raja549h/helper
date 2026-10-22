from pathlib import Path

import pytest
import yaml

from asl.models import ToolCallRequest
from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType


@pytest.fixture
def tmp_policies(tmp_path: Path):
    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()

    # Write a test policy
    policy_content = {
        "version": "1.0",
        "name": "test_policy",
        "rules": [
            {
                "id": "allow-read",
                "match": {"tool": "read_file", "path_prefix": "/safe/dir"},
                "action": "allow",
            },
            {
                "id": "deny-delete",
                "match": {"tool": "delete_file"},
                "action": "deny",
                "reason": "Deletions not allowed",
            },
            {
                "id": "spending-cap",
                "match": {"tool": "buy_item", "max_amount": 50.0},
                "action": "require_approval",
            },
            {
                "id": "allow-github",
                "match": {"tool": "fetch_url", "domain": "github.com"},
                "action": "allow",
            },
            {
                "id": "exact-args",
                "match": {"tool": "exec", "arguments": {"cmd": "ls"}},
                "action": "allow",
            },
        ],
    }
    with open(policy_dir / "test.yaml", "w") as f:
        yaml.dump(policy_content, f)

    return policy_dir


@pytest.fixture
def engine(tmp_policies):
    return PolicyEngine(policy_dir=tmp_policies)


def test_default_deny(engine):
    req = ToolCallRequest(tool_name="unknown", arguments={}, agent_id="a1", task_description="d")
    action, reason = engine.evaluate(req)
    assert action == ActionType.DENY
    assert "Default Deny" in reason


def test_allow_read_safe_dir(engine):
    req = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "/safe/dir/file.txt"},
        agent_id="a1",
        task_description="d",
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.ALLOW


def test_deny_read_unsafe_dir(engine):
    req = ToolCallRequest(
        tool_name="read_file",
        arguments={"path": "/unsafe/dir/file.txt"},
        agent_id="a1",
        task_description="d",
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.DENY  # Falls through to default deny


def test_deny_delete(engine):
    req = ToolCallRequest(
        tool_name="delete_file",
        arguments={"path": "/safe/dir/file.txt"},
        agent_id="a1",
        task_description="d",
    )
    action, reason = engine.evaluate(req)
    assert action == ActionType.DENY
    assert "Deletions not allowed" in reason


def test_spending_cap(engine):
    req = ToolCallRequest(
        tool_name="buy_item", arguments={"amount": 40}, agent_id="a1", task_description="d"
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.REQUIRE_APPROVAL


def test_spending_cap_exceeded(engine):
    req = ToolCallRequest(
        tool_name="buy_item", arguments={"amount": 100}, agent_id="a1", task_description="d"
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.DENY  # Falls through to default deny


def test_domain_allowlist(engine):
    req = ToolCallRequest(
        tool_name="fetch_url",
        arguments={"url": "https://github.com/repo"},
        agent_id="a1",
        task_description="d",
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.ALLOW


def test_exact_arguments(engine):
    req = ToolCallRequest(
        tool_name="exec", arguments={"cmd": "ls"}, agent_id="a1", task_description="d"
    )
    action, _ = engine.evaluate(req)
    assert action == ActionType.ALLOW

    req2 = ToolCallRequest(
        tool_name="exec", arguments={"cmd": "rm -rf"}, agent_id="a1", task_description="d"
    )
    action2, _ = engine.evaluate(req2)
    assert action2 == ActionType.DENY


def test_rate_limiter(tmp_policies):
    engine = PolicyEngine(policy_dir=tmp_policies, max_calls_per_minute=2)
    req = ToolCallRequest(
        tool_name="fetch_url",
        arguments={"url": "https://github.com/repo"},
        agent_id="a1",
        task_description="d",
    )

    action1, _ = engine.evaluate(req)
    assert action1 == ActionType.ALLOW

    action2, _ = engine.evaluate(req)
    assert action2 == ActionType.ALLOW

    action3, reason = engine.evaluate(req)
    assert action3 == ActionType.DENY
    assert "Rate limit" in reason
