from enum import Enum
from pydantic import BaseModel
from typing import Any, Dict

class ApprovalStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"

class PendingRequest(BaseModel):
    id: str
    tool_name: str
    arguments: Dict[str, Any]
    agent_id: str
    task_description: str
    reason: str
    hash_binding: str
    status: ApprovalStatus
    created_at: float
    approver: str = ""
    independent_facts: Dict[str, Any] = {}
    cooling_off_until: float = 0.0
