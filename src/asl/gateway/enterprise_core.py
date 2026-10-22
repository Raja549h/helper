import logging
import time
from typing import Any

from asl.adapters.base import AuditSink, JudgeBackend, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import AuthContext, RBACRole
from asl.policy.models import FailMode, RiskTier, TenantPolicy
from asl.safety.kill_switch import DistributedKillSwitch

logger = logging.getLogger(__name__)


class QuotaExceededError(Exception):
    pass


class EnterpriseGateway:
    """
    Stateless Enterprise Agent Gateway.
    Implements multi-tenant policy enforcement, shadow-mode, fail-open/closed tiers,
    backpressure, and forwards isolation directives to pluggable backend adapters.
    """

    def __init__(
        self,
        storage: StorageAdapter,
        kill_backend: KillBackend,
        secrets: SecretsBackend,
        audit: AuditSink,
        judge: JudgeBackend = None,
        max_concurrent_requests: int = 2000,
    ):
        self.storage = storage
        self.kill_switch = DistributedKillSwitch(storage, kill_backend)
        self.secrets = secrets
        self.audit = audit
        self.judge = judge

        # Async backpressure semaphore
        import asyncio

        self._semaphore = asyncio.Semaphore(max_concurrent_requests)

    async def _check_tenant_quota(self, tenant_id: str):
        # A simple token-bucket / counter implementation for the refactor.
        # Uses StorageAdapter to track requests in the current second.
        current_sec = int(time.time())
        key = f"quota_{current_sec}"

        state = await self.storage.get_state(tenant_id, key) or {"count": 0}

        # Suppose the quota is 500 requests per second per tenant
        if state["count"] > 500:
            raise QuotaExceededError(f"Tenant {tenant_id} exceeded 500 req/sec quota.")

        await self.storage.set_state(tenant_id, key, {"count": state["count"] + 1}, ttl=2)

    async def evaluate_action(
        self,
        auth_context: AuthContext,
        agent_id: str,
        action: dict[str, Any],
        tenant_policy: TenantPolicy,
    ) -> bool:
        """
        Evaluates an agent action against the tenant policy.
        Returns True if ALLOWED (or allowed by shadow/fail-open), False if BLOCKED.
        """
        import asyncio

        try:
            # Backpressure: wait for a slot if overloaded (or timeout and fail open/closed)
            await asyncio.wait_for(self._semaphore.acquire(), timeout=2.0)
        except TimeoutError as e:
            # System overloaded
            raise RuntimeError("System overloaded. Backpressure timeout.") from e

        try:
            auth_context.enforce_role(RBACRole.AGENT)
            tenant_id = auth_context.tenant_id

            await self._check_tenant_quota(tenant_id)

            # Fast path: is kill switch active?
            if await self.kill_switch.is_active(tenant_id, agent_id):
                await self.audit.log_event(
                    tenant_id,
                    "action_blocked_by_killswitch",
                    {"agent_id": agent_id, "action": action},
                )
                return False

            action_name = action.get("name", "unknown")
            # In a real system, we parse action and determine its tier.
            # For this refactor, we simulate tier extraction.
            tier = RiskTier(action.get("tier", "critical").lower())

            # Step 1: Syntactic Rule evaluation (simulated check here for architecture)
            is_syntactic_safe = action.get("safe", True)

            # Step 2: Semantic Judge Evaluation (if configured)
            score = 0.0
            if self.judge and is_syntactic_safe:
                score = await self.judge.score_risk(
                    tenant_id, action_name, action_name, action.get("args", {})
                )
                if score > 0.8:  # Arbitrary high-risk threshold for demonstration
                    is_syntactic_safe = False

            if not is_syntactic_safe:
                # Block path
                if tenant_policy.shadow_mode:
                    await self.audit.log_event(
                        tenant_id,
                        "shadow_block_simulated",
                        {
                            "agent_id": agent_id,
                            "action": action_name,
                            "tier": tier.value,
                            "score": score,
                        },
                    )
                    return True  # Allow due to shadow mode
                else:
                    await self.audit.log_event(
                        tenant_id,
                        "action_blocked",
                        {
                            "agent_id": agent_id,
                            "action": action_name,
                            "tier": tier.value,
                            "score": score,
                        },
                    )

                    # If it's critical, we actively isolate the agent
                    if tier == RiskTier.CRITICAL:
                        await self.kill_switch.activate(
                            tenant_id, agent_id, reason=f"Critical violation by {action_name}"
                        )

                    return False

            # Safe path
            await self.audit.log_event(
                tenant_id, "action_allowed", {"agent_id": agent_id, "action": action_name}
            )
            return True

        except Exception as e:
            # Failure occurred evaluating policy (e.g. timeout on judge API)
            fail_mode = tenant_policy.fail_modes.get(tier, FailMode.CLOSED)

            await self.audit.log_event(
                tenant_id,
                "policy_evaluation_error",
                {
                    "agent_id": agent_id,
                    "action": action_name if "action_name" in locals() else "unknown",
                    "error": str(e),
                    "applied_fail_mode": fail_mode.value,
                },
            )

            if fail_mode == FailMode.OPEN:
                return True
            else:
                return False
        finally:
            self._semaphore.release()
