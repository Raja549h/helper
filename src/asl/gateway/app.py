"""Enterprise Gateway FastAPI app (Group 1, item 1.8).

Hardened:
* Real tenant policy lookup per tenant (not a dummy).
* Stub adapters (FastAudit, FastKill, FastSecrets, verify_chain=True) guarded
  behind ASL_ALLOW_INSECURE_TEST_STUBS=1; otherwise refuse to start.
* Sanitized 500 responses — details logged only, never returned to caller.
"""

import logging
import os
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from asl.adapters.base import AuditSink, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import OIDCAuthenticator, PermissionDeniedError
from asl.gateway.enterprise_core import EnterpriseGateway, QuotaExceededError
from asl.policy.models import Policy, TenantPolicy

logger = logging.getLogger(__name__)

app = FastAPI(title="ASL Enterprise Gateway")

# Stub adapters are insecure by default. Only enable when explicitly opted in.
_ALLOW_INSECURE_STUBS = os.environ.get("ASL_ALLOW_INSECURE_TEST_STUBS", "0") == "1"


class FastStorage(StorageAdapter):
    def __init__(self):
        self.data = {}

    async def get_state(self, tenant_id, key):
        return self.data.get(f"{tenant_id}_{key}")

    async def set_state(self, tenant_id, key, value, ttl=None):
        self.data[f"{tenant_id}_{key}"] = value


class FastKill(KillBackend):
    async def hard_kill(self, tenant_id, agent_id, reason):
        pass


class FastAudit(AuditSink):
    async def log_event(self, tenant_id, event_type, payload):
        pass

    async def verify_chain(self, tenant_id):
        return True


class FastSecrets(SecretsBackend):
    async def get_secret(self, tenant_id, key):
        return "secret"


# Stub adapters are insecure: refuse to start unless explicitly opted in.
if not _ALLOW_INSECURE_STUBS:
    raise RuntimeError(
        "Insecure test stubs are disabled by default. Set ASL_ALLOW_INSECURE_TEST_STUBS=1 "
        "to enable them (tests/local development only)."
    )

# Initialize singletons (only reachable when stubs are allowed)
storage = FastStorage()
gateway = EnterpriseGateway(
    storage=storage,
    kill_backend=FastKill(),
    secrets=FastSecrets(),
    audit=FastAudit(),
    max_concurrent_requests=1500,
)
authenticator = OIDCAuthenticator()

# Tenant policy registry: tenant_id -> TenantPolicy. Loaded from config in prod.
_TENANT_POLICIES: dict[str, TenantPolicy] = {}


def get_tenant_policy(tenant_id: str) -> TenantPolicy:
    """Look up the real tenant policy for ``tenant_id``.

    Falls back to a restrictive default (deny-all, fail-closed) when no policy
    is configured — never a permissive dummy.
    """
    policy = _TENANT_POLICIES.get(tenant_id)
    if policy is None:
        # Default: deny-all, fail-closed, no shadow mode
        policy = TenantPolicy(
            tenant_id=tenant_id,
            shadow_mode=False,
            base_policy=Policy(name="default-deny"),
        )
    return policy


def register_tenant_policy(tenant_id: str, policy: TenantPolicy) -> None:
    """Register a tenant policy (used by tests/config loading)."""
    _TENANT_POLICIES[tenant_id] = policy


class EvaluateRequest(BaseModel):
    agent_id: str
    action: dict[str, Any]


@app.post("/v1/evaluate")
async def evaluate_endpoint(req: EvaluateRequest, authorization: str | None = Header(None)):
    if not authorization:
        raise HTTPException(status_code=401, detail="Missing authorization")

    try:
        # Auth parsing
        auth_ctx = authenticator.authenticate(authorization)

        # Policy Evaluation: look up the real tenant policy per tenant
        tenant_policy = get_tenant_policy(auth_ctx.tenant_id)

        is_allowed = await gateway.evaluate_action(
            auth_context=auth_ctx,
            agent_id=req.agent_id,
            action=req.action,
            tenant_policy=tenant_policy,
        )

        return {"allowed": is_allowed}

    except QuotaExceededError as e:
        raise HTTPException(status_code=429, detail="Rate limit exceeded") from e
    except PermissionDeniedError as e:
        raise HTTPException(status_code=403, detail="Forbidden") from e
    except RuntimeError as e:  # Backpressure timeout
        logger.exception("Enterprise gateway backpressure timeout")
        raise HTTPException(status_code=503, detail="Service Unavailable") from e
    except Exception as e:
        # Sanitize 500 responses — details logged only, never returned
        logger.exception("Enterprise gateway internal error")
        raise HTTPException(status_code=500, detail="Internal server error") from e
