from typing import Any, Dict, List, Optional
from enum import Enum
from pydantic import BaseModel, Field

class ActionType(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"

class MatchCondition(BaseModel):
    tool: str = Field("*", description="Glob pattern or exact name of the tool")
    
    # Optional constraints
    path_prefix: Optional[str] = Field(None, description="Path must start with this prefix")
    domain: Optional[str] = Field(None, description="Domain must exactly match this")
    max_amount: Optional[float] = Field(None, description="For spending/amounts, the maximum allowed")
    
    # Generic argument constraints
    arguments: Optional[Dict[str, Any]] = Field(default_factory=dict, description="Expected exact argument values")

class Rule(BaseModel):
    id: str
    description: str = ""
    match: MatchCondition
    action: ActionType
    reason: str = ""

class Policy(BaseModel):
    version: str = "1.0"
    name: str
    description: str = ""
    rules: List[Rule] = Field(default_factory=list)

# ==========================================
# Enterprise / Multi-tenant Extensions
# ==========================================

class FailMode(str, Enum):
    OPEN = "open"
    CLOSED = "closed"

class RiskTier(str, Enum):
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
    fail_modes: Dict[RiskTier, FailMode] = Field(
        default_factory=lambda: {
            RiskTier.LOW: FailMode.OPEN,
            RiskTier.MEDIUM: FailMode.CLOSED,
            RiskTier.HIGH: FailMode.CLOSED,
            RiskTier.CRITICAL: FailMode.CLOSED
        }
    )
    base_policy: Policy
    
class RBACRole(str, Enum):
    OPERATOR = "operator"
    AUDITOR = "auditor"
    AGENT = "agent"
    TENANT_ADMIN = "tenant_admin"
