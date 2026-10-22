"""
ASL exception hierarchy.
Defines security-conscious exceptions that fail closed by default.
"""

__all__ = [
    "ASLError",
    "PolicyViolationError",
    "ApprovalRequiredError",
    "ApprovalTimeoutError",
    "KillSwitchActiveError",
    "KillSwitchError",
    "CircuitBreakerOpenError",
    "VaultError",
    "SandboxError",
    "AuditIntegrityError",
    "SecretExposureError",
    "RiskThresholdExceededError",
]


class ASLError(Exception):
    """Base for all ASL errors. Use when a generic safety error occurs."""

    pass


class PolicyViolationError(ASLError):
    """Action blocked by policy (default deny)."""

    pass


class ApprovalRequiredError(ASLError):
    """Action needs human approval to proceed."""

    def __init__(self, message: str, request_id: str, tool_name: str, reason: str):
        super().__init__(message)
        self.request_id = request_id
        self.tool_name = tool_name
        self.reason = reason


class ApprovalTimeoutError(ASLError):
    """Approval timed out (fail closed = deny)."""

    pass


class KillSwitchActiveError(ASLError):
    """The system kill switch is engaged. All actions blocked."""

    pass


KillSwitchError = KillSwitchActiveError


class CircuitBreakerOpenError(ASLError):
    """Circuit breaker tripped due to excessive errors or risk."""

    pass


class VaultError(ASLError):
    """Vault operation failed (e.g., encryption/decryption error)."""

    pass


class SandboxError(ASLError):
    """Sandbox execution failed or resource limits exceeded."""

    pass


class AuditIntegrityError(ASLError):
    """Log tampering detected in the tamper-evident hash chain."""

    pass


class SecretExposureError(ASLError):
    """A secret was found where it shouldn't be (e.g., in logs or model output)."""

    pass


class RiskThresholdExceededError(ASLError):
    """Calculated risk score exceeded the allowed threshold."""

    pass


# Alias for convenience
KillSwitchError = type(
    "KillSwitchError",
    (KillSwitchActiveError,),
    {
        "__doc__": "Alias for KillSwitchActiveError.",
    },
)
