from enum import StrEnum
from typing import Any

from pydantic import BaseModel


class ApprovalStatus(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    CONSUMED = "CONSUMED"


class PendingRequest(BaseModel):
    id: str
    tool_name: str
    arguments: dict[str, Any]
    agent_id: str
    task_description: str
    reason: str
    hash_binding: str
    status: ApprovalStatus
    created_at: float
    approver: str = ""
    independent_facts: dict[str, Any] = {}
    cooling_off_until: float = 0.0
