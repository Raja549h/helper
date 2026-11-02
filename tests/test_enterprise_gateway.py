"""Enterprise gateway tests (Group 1, items 1.6-1.8).

Real PyJWT verification with static keys replaces the mock base64 decoder.
The OIDCAuthenticator now requires JWKS or static keys (fail closed).
"""

import base64
import json

import jwt
import pytest

from asl.adapters.base import AuditSink, JudgeBackend, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import OIDCAuthenticator, PermissionDeniedError, RBACRole
from asl.gateway.enterprise_core import EnterpriseGateway
from asl.policy.models import FailMode, Policy, RiskTier, TenantPolicy


# Generate an Ed25519 key pair for test token signing
try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    _TEST_PRIVATE_KEY = Ed25519PrivateKey.generate()
    _TEST_PUBLIC_KEY_PEM = _TEST_PRIVATE_KEY.public_key().public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo,
    ).decode()
except Exception:
    _TEST_PRIVATE_KEY = None
    _TEST_PUBLIC_KEY_PEM = None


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


def make_jwt(tenant_id, roles, key=None, kid="test-kid"):
    """Create a signed Ed25519 JWT."""
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    private_key = key or _TEST_PRIVATE_KEY
    if private_key is None:
        pytest.skip("cryptography library not available for Ed25519 test keys")

    payload = {
        "tenant_id": tenant_id,
        "sub": "user123",
        "roles": roles,
        "exp": 9999999999,
        "aud": "asl-gateway",
        "iss": "https://idp.example.com",
    }
    token = jwt.encode(
        payload,
        private_key,
        algorithm="EdDSA",
        headers={"kid": kid},
    )
    return token


@pytest.fixture
def auth():
    if _TEST_PRIVATE_KEY is None:
        pytest.skip("cryptography library not available")
    return OIDCAuthenticator(
        static_keys={"test-kid": _TEST_PUBLIC_KEY_PEM},
        audience="asl-gateway",
        issuer="https://idp.example.com",
    )


@pytest.fixture
def gateway():
    return EnterpriseGateway(MockStorage(), MockKill(), MockSecrets(), MockAudit())


@pytest.fixture
def policy():
    base = Policy(name="test")
    return TenantPolicy(tenant_id="t1", base_policy=base)


@pytest.mark.asyncio
async def test_oidc_rbac_success(auth):
    token = make_jwt("t1", ["agent"])
    ctx = auth.authenticate(f"Bearer {token}")
    assert ctx.tenant_id == "t1"
    assert ctx.has_role(RBACRole.AGENT)


@pytest.mark.asyncio
async def test_oidc_rbac_denied(auth):
    token = make_jwt("t1", ["auditor"])  # Missing agent role
    ctx = auth.authenticate(f"Bearer {token}")
    with pytest.raises(PermissionDeniedError):
        ctx.enforce_role(RBACRole.AGENT)


@pytest.mark.asyncio
async def test_oidc_rejects_expired_token(auth):
    """Expired token must be rejected (fail closed)."""
    private_key = _TEST_PRIVATE_KEY
    payload = {
        "tenant_id": "t1",
        "sub": "user123",
        "roles": ["agent"],
        "exp": 1,  # long expired
        "aud": "asl-gateway",
        "iss": "https://idp.example.com",
    }
    token = jwt.encode(payload, private_key, algorithm="EdDSA", headers={"kid": "test-kid"})
    with pytest.raises(PermissionDeniedError):
        auth.authenticate(f"Bearer {token}")


@pytest.mark.asyncio
async def test_oidc_rejects_bad_algorithm(auth):
    """HS256 token must be rejected (not in allowlist)."""
    token = jwt.encode(
        {"tenant_id": "t1", "sub": "u", "roles": ["agent"], "exp": 9999999999},
        "secret",
        algorithm="HS256",
    )
    with pytest.raises(PermissionDeniedError):
        auth.authenticate(f"Bearer {token}")


@pytest.mark.asyncio
async def test_gateway_enforce_block_critical(gateway, policy, auth):
    token = make_jwt("t1", ["agent"])
    auth_ctx = auth.authenticate(f"Bearer {token}")
    action = {"name": "rm_rf", "safe": False, "tier": "critical"}

    gateway.judge = MockJudge(0.9)  # High risk → critical tier
    allowed = await gateway.evaluate_action(auth_ctx, "ag1", action, policy)
    assert not allowed
    assert len(gateway.kill_switch.kill_backend.killed) == 1
    assert gateway.audit.events[-1][1] == "action_blocked"


@pytest.mark.asyncio
async def test_gateway_shadow_mode(gateway, policy, auth):
    token = make_jwt("t1", ["agent"])
    auth_ctx = auth.authenticate(f"Bearer {token}")
    action = {"name": "rm_rf", "safe": False, "tier": "critical"}
    policy.shadow_mode = True

    gateway.judge = MockJudge(0.9)  # High risk → critical tier, but shadow mode allows
    allowed = await gateway.evaluate_action(auth_ctx, "ag1", action, policy)
    assert allowed is True
    assert gateway.audit.events[-1][1] == "shadow_block_simulated"
    assert len(gateway.kill_switch.kill_backend.killed) == 0


@pytest.mark.asyncio
async def test_gateway_fail_closed(gateway, policy, auth):
    """Judge failure must deny (fail closed) — FailMode.OPEN removed."""
    token = make_jwt("t1", ["agent"])
    auth_ctx = auth.authenticate(f"Bearer {token}")

    gateway.judge = MockJudge(-1.0)  # Judge raises ValueError

    action = {"name": "deploy", "safe": True, "tier": "critical"}
    allowed = await gateway.evaluate_action(auth_ctx, "ag1", action, policy)
    assert allowed is False  # Fail closed: judge error denies
    assert gateway.audit.events[-1][1] == "policy_evaluation_error"


@pytest.mark.asyncio
async def test_gateway_no_judge_denies(gateway, policy, auth):
    """Missing judge means DENY (fail closed)."""
    token = make_jwt("t1", ["agent"])
    auth_ctx = auth.authenticate(f"Bearer {token}")

    gateway.judge = None
    action = {"name": "lookup", "safe": True, "tier": "low"}
    allowed = await gateway.evaluate_action(auth_ctx, "ag1", action, policy)
    assert allowed is False
    assert gateway.audit.events[-1][1] == "action_blocked"
