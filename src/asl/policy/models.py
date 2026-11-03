from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field


class ActionType(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class MatchCondition(BaseModel):
    tool: str = Field("*", description="Glob pattern or exact name of the tool")

    # Optional constraints
    path_prefix: str | None = Field(None, description="Path must start with this prefix")
    domain: str | None = Field(None, description="Domain must exactly match this")
    max_amount: float | None = Field(None, description="For spending/amounts, the maximum allowed")

    # Generic argument constraints
    arguments: dict[str, Any] | None = Field(
        default_factory=dict, description="Expected exact argument values"
    )


class Rule(BaseModel):
    id: str
    description: str = ""
    match: MatchCondition
    action: ActionType
    reason: str = ""


class SecretAccessRule(BaseModel):
    """Which vault keys one tool may spend.

    This is a separate lock from :class:`Rule`: a rule says the tool may run, a
    grant says it may substitute *this* secret while running. Allowing ``exec``
    must not hand it every credential in the vault, and granting ``api_key`` must
    not allow a tool the policy never allowed to run.
    """

    tool: str = Field(..., description="Glob pattern or exact name of the tool spending the secret")
    keys: list[str] = Field(
        default_factory=list, description="Exact vault key names this tool may expand"
    )


class Policy(BaseModel):
    version: str = "1.0"
    name: str
    description: str = ""
    rules: list[Rule] = Field(default_factory=list)
    secret_access: list[SecretAccessRule] = Field(
        default_factory=list,
        description="Per-tool vault grants; empty means no tool may expand any secret",
    )


# ==========================================
# Enterprise / Multi-tenant Extensions
# ==========================================


class FailMode(StrEnum):
    OPEN = "open"
    CLOSED = "closed"


class RiskTier(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TenantPolicy(BaseModel):
    """
    Multi-tenant enterprise policy container.
    Supports shadow mode (monitor-only) and granular fail-closed/fail-open per risk tier.
    """

    tenant_id: str
    shadow_mode: bool = False
    fail_modes: dict[RiskTier, FailMode] = Field(
        default_factory=lambda: {
            RiskTier.LOW: FailMode.OPEN,
            RiskTier.MEDIUM: FailMode.CLOSED,
            RiskTier.HIGH: FailMode.CLOSED,
            RiskTier.CRITICAL: FailMode.CLOSED,
        }
    )
    base_policy: Policy


class RBACRole(StrEnum):
    OPERATOR = "operator"
    AUDITOR = "auditor"
    AGENT = "agent"
    TENANT_ADMIN = "tenant_admin"
