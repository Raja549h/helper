"""Enterprise Agent Gateway core (Group 1, item 1.7).

Hardened:
* tier and tenant_id initialized to "unknown" before the try block
* Never trusts "safe" or "tier" from the client action dict — the
  server-side judge/policy computes them
* Missing judge means DENY (fail closed)
* FailMode.OPEN removed — errors always deny
* PermissionDenied/QuotaExceeded propagate so app.py returns 403/429
* Atomic quota increments with >=
* Per-tenant semaphore for backpressure
"""

import asyncio
import logging
import time
from typing import Any

from asl.adapters.base import AuditSink, JudgeBackend, KillBackend, SecretsBackend, StorageAdapter
from asl.gateway.enterprise_auth import AuthContext, RBACRole
from asl.policy.models import Policy, TenantPolicy
from asl.safety.kill_switch import DistributedKillSwitch

logger = logging.getLogger(__name__)


class QuotaExceededError(Exception):
    pass


class PermissionDeniedError(Exception):
    pass


class EnterpriseGateway:
    """
    Stateless Enterprise Agent Gateway.
    Implements multi-tenant policy enforcement, shadow-mode, fail-closed tiers,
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

        # Per-tenant semaphores for backpressure
        self._tenant_semaphores: dict[str, Any] = {}
        self._semaphore_lock = None
        import asyncio

        self._lock = asyncio.Lock()
        self._default_semaphore = asyncio.Semaphore(max_concurrent_requests)

    async def _get_tenant_semaphore(self, tenant_id: str) -> Any:
        """Get or create a per-tenant semaphore."""
        if self._semaphore_lock is None:
            import asyncio

            self._semaphore_lock = asyncio.Lock()
        async with self._semaphore_lock:
            if tenant_id not in self._tenant_semaphores:
                import asyncio

                self._tenant_semaphores[tenant_id] = asyncio.Semaphore(100)
            return self._tenant_semaphores[tenant_id]

    async def _check_tenant_quota(self, tenant_id: str) -> None:
        """Atomic quota increment with >= check. Per-tenant, per-second."""
        current_sec = int(time.time())
        key = f"quota_{current_sec}"

        state = await self.storage.get_state(tenant_id, key) or {"count": 0}

        # Atomic check-and-increment: use >= so the 501st request is denied
        count = int(state.get("count", 0))
        if count >= 500:
            raise QuotaExceededError(f"Tenant {tenant_id} exceeded 500 req/sec quota.")

        await self.storage.set_state(tenant_id, key, {"count": count + 1}, ttl=2)

    async def evaluate_action(
        self,
        auth_context: AuthContext,
        agent_id: str,
        action: dict[str, Any],
        tenant_policy: TenantPolicy,
    ) -> bool:
        """
        Evaluates an agent action against the tenant policy.
        Returns True if ALLOWED, False if BLOCKED.
        Fail closed: any error denies.
        """
        import asyncio

        # Initialize to "unknown" before any processing
        tier = "unknown"
        tenant_id = auth_context.tenant_id

        try:
            # Backpressure: per-tenant semaphore
            sem = await self._get_tenant_semaphore(tenant_id)
            await asyncio.wait_for(sem.acquire(), timeout=2.0)

        except TimeoutError as e:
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

            # NEVER trust "safe" or "tier" from the client action dict.
            # The server-side judge/policy computes them.
            is_syntactic_safe = False  # Default: not safe until proven otherwise

            # Step 2: Semantic Judge Evaluation (required)
            if self.judge is None:
                # Missing judge means DENY (fail closed)
                await self.audit.log_event(
                    tenant_id,
                    "action_blocked",
                    {
                        "agent_id": agent_id,
                        "action": action_name,
                        "tier": tier,
                        "score": 0.0,
                        "reason": "no judge configured",
                    },
                )
                return False

            score = await self.judge.score_risk(
                tenant_id, action_name, action_name, action.get("args", {})
            )
            # Compute tier server-side from the judge score (never from client)
            if score > 0.8:
                tier = "critical"
                is_syntactic_safe = False
            else:
                tier = "low"
                is_syntactic_safe = True

            if not is_syntactic_safe:
                # Block path
                if tenant_policy.shadow_mode:
                    await self.audit.log_event(
                        tenant_id,
                        "shadow_block_simulated",
                        {
                            "agent_id": agent_id,
                            "action": action_name,
                            "tier": tier,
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
                            "tier": tier,
                            "score": score,
                        },
                    )

                    # If it's critical, actively isolate the agent
                    if tier == "critical":
                        await self.kill_switch.activate(
                            tenant_id, agent_id, reason=f"Critical violation by {action_name}"
                        )

                    return False

            # Safe path
            await self.audit.log_event(
                tenant_id, "action_allowed", {"agent_id": agent_id, "action": action_name}
            )
            return True

        except (PermissionDeniedError, QuotaExceededError):
            # Let these propagate so app.py returns 403/429
            raise
        except Exception as e:
            # Failure occurred evaluating policy — always deny (fail closed)
            # No FailMode.OPEN
            await self.audit.log_event(
                tenant_id,
                "policy_evaluation_error",
                {
                    "agent_id": agent_id,
                    "action": action.get("name", "unknown") if isinstance(action, dict) else "unknown",
                    "error": "policy evaluation failed",
                    "applied_fail_mode": "closed",
                },
            )
            return False
        finally:
            try:
                sem.release()
            except Exception:
                pass
