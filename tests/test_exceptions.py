"""
Tests for ASL exception hierarchy and fail-closed error contracts.
"""

import inspect

from asl import exceptions
from asl.exceptions import (
    ASLError,
    ApprovalRequiredError,
    KillSwitchActiveError,
    KillSwitchError,
    PolicyViolationError,
)


def test_all_exceptions_inherit_from_asl_error() -> None:
    """Verify all custom ASL exceptions inherit from the base ASLError."""
    exception_classes = [
        cls
        for name, cls in inspect.getmembers(exceptions, inspect.isclass)
        if issubclass(cls, Exception) and cls is not Exception and cls is not BaseException
    ]
    assert len(exception_classes) > 0, "No exceptions found in asl.exceptions"

    for cls in exception_classes:
        assert issubclass(cls, ASLError), f"{cls.__name__} does not inherit from ASLError"

    # Base exception must inherit from standard Exception
    assert issubclass(ASLError, Exception)


def test_policy_violation_error_has_message() -> None:
    """Verify PolicyViolationError preserves and formats its violation message."""
    message = "Action 'exec_cmd' denied by default policy"
    err = PolicyViolationError(message)
    assert str(err) == message
    assert isinstance(err, ASLError)


def test_approval_required_error_fields() -> None:
    """Verify ApprovalRequiredError exposes request_id, tool_name, and reason attributes."""
    err = ApprovalRequiredError(
        message="Manual approval required before proceeding",
        request_id="req-9988",
        tool_name="delete_database",
        reason="Destructive tool execution requires admin approval",
    )
    assert err.request_id == "req-9988"
    assert err.tool_name == "delete_database"
    assert err.reason == "Destructive tool execution requires admin approval"
    assert "Manual approval required" in str(err)
    assert isinstance(err, ASLError)


def test_kill_switch_error() -> None:
    """Verify kill switch exception inherits from ASLError and preserves error messages."""
    err = KillSwitchActiveError("Emergency kill switch engaged")
    assert isinstance(err, ASLError)
    assert "Emergency kill switch engaged" in str(err)

    # Verify KillSwitchError alias compatibility
    err_alias = KillSwitchError("Emergency stop triggered")
    assert isinstance(err_alias, ASLError)
    assert isinstance(err_alias, KillSwitchActiveError)
    assert "Emergency stop triggered" in str(err_alias)
