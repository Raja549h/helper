from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field, SecretStr


class ToolCallRequest(BaseModel):
    """Represents an agent's request to call a tool."""

    tool_name: str = Field(..., description="The name of the tool to execute")
    arguments: dict[str, Any] = Field(..., description="Arguments for the tool")
    agent_id: str = Field(..., description="Identifier of the agent making the request")
    run_id: str = Field("default", description="Run/session id the call is bound to")
    auth_token: SecretStr | None = Field(
        None, description="Secret token to authenticate agent identity", repr=False
    )
    task_description: str = Field(..., description="The agent's stated task/intent")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ToolCallResponse(BaseModel):
    """Represents the outcome of a tool execution attempt."""

    success: bool = Field(..., description="Whether the tool executed successfully and was allowed")
    tool_name: str = Field(..., description="The name of the tool that was executed")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    result: Any | None = Field(None, description="The output of the tool, if successful")
    error: str | None = Field(None, description="Error message, if failed or blocked")
    authenticated_agent_id: str | None = Field(
        None,
        description="Agent id derived from the verified capability token; None when "
        "the request never authenticated. Server-side only -- never trust a client "
        "supplied value.",
    )
    not_implemented: bool = Field(
        False,
        description="True when the denial is 'nothing in this deployment can run the "
        "call' rather than 'this call was not allowed'. The HTTP layer answers 501 "
        "for it; the agent is never handed a fabricated result.",
    )
