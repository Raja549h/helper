from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

from asl.adapters.base import AuditSink, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import OIDCAuthenticator, PermissionDeniedError
from asl.gateway.enterprise_core import EnterpriseGateway, QuotaExceededError
from asl.policy.models import Policy, TenantPolicy

app = FastAPI(title="ASL Enterprise Gateway")


# Fast In-Memory Adapters for Load Testing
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


# Initialize singletons
storage = FastStorage()
gateway = EnterpriseGateway(
    storage=storage,
    kill_backend=FastKill(),
    secrets=FastSecrets(),
    audit=FastAudit(),
    max_concurrent_requests=1500,
)
authenticator = OIDCAuthenticator()

# Dummy policy loaded once
dummy_policy = TenantPolicy(tenant_id="t1", base_policy=Policy(name="test"))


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

        # Policy Evaluation
        # We pass dummy_policy which defaults to 't1'. In prod, we look it up via auth_ctx.tenant_id
        is_allowed = await gateway.evaluate_action(
            auth_context=auth_ctx,
            agent_id=req.agent_id,
            action=req.action,
            tenant_policy=dummy_policy,
        )

        return {"allowed": is_allowed}

    except QuotaExceededError as e:
        raise HTTPException(status_code=429, detail=str(e)) from e
    except PermissionDeniedError as e:
        raise HTTPException(status_code=403, detail=str(e)) from e
    except RuntimeError as e:  # Backpressure timeout
        raise HTTPException(status_code=503, detail="Service Unavailable (Backpressure)") from e
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e)) from e
