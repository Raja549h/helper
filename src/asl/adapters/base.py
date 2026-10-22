from abc import ABC, abstractmethod
from typing import Any


class StorageAdapter(ABC):
    """Distributed, multi-tenant state storage."""

    @abstractmethod
    async def get_state(self, tenant_id: str, key: str) -> dict[str, Any] | None:
        pass

    @abstractmethod
    async def set_state(self, tenant_id: str, key: str, value: dict[str, Any], ttl: int = None):
        pass


class KillBackend(ABC):
    """Pluggable termination layer for agent isolation boundaries."""

    @abstractmethod
    async def hard_kill(self, tenant_id: str, agent_id: str, reason: str) -> bool:
        pass


class SecretsBackend(ABC):
    """Enterprise credential management (Vault, AWS Secrets Manager, etc)."""

    @abstractmethod
    async def get_secret(self, tenant_id: str, secret_key: str) -> str | None:
        pass


class AuditSink(ABC):
    """Tamper-evident, WORM-compliant or SIEM audit ingestion."""

    @abstractmethod
    async def log_event(self, tenant_id: str, event_type: str, payload: dict[str, Any]):
        pass

    @abstractmethod
    async def verify_chain(self, tenant_id: str) -> bool:
        pass


class ApprovalChannel(ABC):
    """Out-of-band human-in-the-loop approval routing (Slack, Teams, Email)."""

    @abstractmethod
    async def request_approval(self, tenant_id: str, request_id: str, summary: str) -> str:
        pass


class JudgeBackend(ABC):
    """External LLM-as-a-judge scoring API."""

    @abstractmethod
    async def score_risk(self, tenant_id: str, prompt: str, tool_name: str, args: dict) -> float:
        pass
