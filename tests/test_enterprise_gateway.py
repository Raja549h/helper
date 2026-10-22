import base64
import json

import pytest

from asl.adapters.base import AuditSink, JudgeBackend, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import OIDCAuthenticator, PermissionDeniedError, RBACRole
from asl.gateway.enterprise_core import EnterpriseGateway
from asl.policy.models import FailMode, Policy, RiskTier, TenantPolicy


# Mocks
class MockStorage(StorageAdapter):
    def __init__(self):
        self.data = {}

    async def get_state(self, tenant_id, key):
        return self.data.get(f"{tenant_id}_{key}")

    async def set_state(self, tenant_id, key, value, ttl=None):
        self.data[f"{tenant_id}_{key}"] = value


class MockKill(KillBackend):
    def __init__(self):
        self.killed = []

    async def hard_kill(self, tenant_id, agent_id, reason):
        self.killed.append((tenant_id, agent_id))


class MockAudit(AuditSink):
    def __init__(self):
        self.events = []

    async def log_event(self, tenant_id, event_type, payload):
        self.events.append((tenant_id, event_type, payload))

    async def verify_chain(self, tenant_id):
        return True


class MockSecrets(SecretsBackend):
    async def get_secret(self, tenant_id, key):
        return "secret"


class MockJudge(JudgeBackend):
    def __init__(self, score):
        self.score = score

    async def score_risk(self, tenant_id, prompt, tool, args):
        if self.score < 0:
            raise ValueError("Judge offline")
        return self.score


def make_token(tenant_id, roles):
    payload = json.dumps({"tenant_id": tenant_id, "sub": "user123", "roles": roles})
    b64 = base64.b64encode(payload.encode()).decode().rstrip("=")
    return f"Bearer header.{b64}.sig"


@pytest.fixture
def gateway():
    return EnterpriseGateway(MockStorage(), MockKill(), MockSecrets(), MockAudit())


@pytest.fixture
def policy():
    base = Policy(name="test")
    return TenantPolicy(tenant_id="t1", base_policy=base)


@pytest.mark.asyncio
async def test_oidc_rbac_success():
    auth = OIDCAuthenticator()
    token = make_token("t1", ["agent"])
    ctx = auth.authenticate(token)
    assert ctx.tenant_id == "t1"
    assert ctx.has_role(RBACRole.AGENT)


@pytest.mark.asyncio
async def test_oidc_rbac_denied():
    auth = OIDCAuthenticator()
    token = make_token("t1", ["auditor"])  # Missing agent role
    ctx = auth.authenticate(token)
    with pytest.raises(PermissionDeniedError):
        ctx.enforce_role(RBACRole.AGENT)


@pytest.mark.asyncio
async def test_gateway_enforce_block_critical(gateway, policy):
    auth = OIDCAuthenticator().authenticate(make_token("t1", ["agent"]))
    action = {"name": "rm_rf", "safe": False, "tier": "critical"}

    allowed = await gateway.evaluate_action(auth, "ag1", action, policy)
    assert not allowed
    # Verify hard kill triggered
    assert len(gateway.kill_switch.kill_backend.killed) == 1
    assert gateway.audit.events[-1][1] == "action_blocked"


@pytest.mark.asyncio
async def test_gateway_shadow_mode(gateway, policy):
    auth = OIDCAuthenticator().authenticate(make_token("t1", ["agent"]))
    action = {"name": "rm_rf", "safe": False, "tier": "critical"}
    policy.shadow_mode = True

    allowed = await gateway.evaluate_action(auth, "ag1", action, policy)
    # Allowed despite being unsafe
    assert allowed is True
    # Audit recorded a shadow block
    assert gateway.audit.events[-1][1] == "shadow_block_simulated"
    # No kill triggered
    assert len(gateway.kill_switch.kill_backend.killed) == 0


@pytest.mark.asyncio
async def test_gateway_fail_open(gateway, policy):
    # Simulate a judge failure (throws ValueError)
    gateway.judge = MockJudge(-1.0)
    auth = OIDCAuthenticator().authenticate(make_token("t1", ["agent"]))

    action = {"name": "lookup", "safe": True, "tier": "low"}

    # LOW tier defaults to FailMode.OPEN in models.py
    assert policy.fail_modes[RiskTier.LOW] == FailMode.OPEN

    allowed = await gateway.evaluate_action(auth, "ag1", action, policy)
    # Allowed because fail_mode is OPEN
    assert allowed is True
    assert gateway.audit.events[-1][1] == "policy_evaluation_error"
    assert gateway.audit.events[-1][2]["applied_fail_mode"] == "open"


@pytest.mark.asyncio
async def test_gateway_fail_closed(gateway, policy):
    gateway.judge = MockJudge(-1.0)
    auth = OIDCAuthenticator().authenticate(make_token("t1", ["agent"]))

    action = {"name": "deploy", "safe": True, "tier": "critical"}

    # CRITICAL tier defaults to FailMode.CLOSED
    assert policy.fail_modes[RiskTier.CRITICAL] == FailMode.CLOSED

    allowed = await gateway.evaluate_action(auth, "ag1", action, policy)
    # Blocked because fail_mode is CLOSED
    assert allowed is False
    assert gateway.audit.events[-1][1] == "policy_evaluation_error"
    assert gateway.audit.events[-1][2]["applied_fail_mode"] == "closed"
