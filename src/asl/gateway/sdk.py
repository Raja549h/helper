import functools
import inspect
from collections.abc import Callable

from asl.exceptions import PolicyViolationError
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest, ToolCallResponse


class ASLToolWrapper:
    """
    Python SDK wrapper for agent tool functions.
    Routes execution through the ASL Gateway.
    """

    def __init__(self, gateway: Gateway):
        self.gateway = gateway

    def wrap_tool(
        self,
        tool_func: Callable,
        agent_id: str,
        task_description: str,
        auth_token: str | None = None,
    ) -> Callable:
        """
        Wraps a tool function to ensure it goes through the ASL Gateway.
        """
        tool_name = getattr(tool_func, "__name__", "unknown_tool")

        @functools.wraps(tool_func)
        def wrapper(*args, **kwargs):
            # Inspect signature to map args to kwargs for the gateway record
            sig = inspect.signature(tool_func)
            bound_args = sig.bind(*args, **kwargs)
            bound_args.apply_defaults()

            request = ToolCallRequest(
                tool_name=tool_name,
                arguments=bound_args.arguments,
                agent_id=agent_id,
                auth_token=auth_token,
                task_description=task_description,
            )

            # Send to gateway
            response: ToolCallResponse = self.gateway.process_tool_call(request)

            if not response.success:
                # Fail closed: if the gateway denied it, we raise the error so the agent knows it failed
                raise PolicyViolationError(response.error or f"Gateway blocked tool '{tool_name}'")

            # If the gateway approved, we execute the actual tool (in Phase 1 mock, we just use the mocked result if we didn't want to actually run it,
            # but for a true wrapper, we run the tool here).
            # Note: For the 'allowed_tool' mock to pass the test, we will actually call the tool if the gateway gave success.
            try:
                actual_result = tool_func(*args, **kwargs)
                return actual_result
            except Exception as e:
                # Even if the tool fails, we fail closed and could return a wrapper exception
                raise e

        return wrapper
