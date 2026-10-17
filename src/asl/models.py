from datetime import datetime, timezone
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field, SecretStr

class ToolCallRequest(BaseModel):
    """Represents an agent's request to call a tool."""
    tool_name: str = Field(..., description="The name of the tool to execute")
    arguments: Dict[str, Any] = Field(..., description="Arguments for the tool")
    agent_id: str = Field(..., description="Identifier of the agent making the request")
    auth_token: Optional[SecretStr] = Field(None, description="Secret token to authenticate agent identity", repr=False)
    task_description: str = Field(..., description="The agent's stated task/intent")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class ToolCallResponse(BaseModel):
    """Represents the outcome of a tool execution attempt."""
    success: bool = Field(..., description="Whether the tool executed successfully and was allowed")
    tool_name: str = Field(..., description="The name of the tool that was executed")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    result: Optional[Any] = Field(None, description="The output of the tool, if successful")
    error: Optional[str] = Field(None, description="Error message, if failed or blocked")
