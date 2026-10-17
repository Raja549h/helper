"""Failures on the mediated egress path. Every one means "deny the request".

The agent never sees a raw socket; it speaks only to the mediated gateway. Any
doubt — a bad token, a destination the policy will not clear, a transport that
will not answer — surfaces as one of these and the request is refused. Nothing
here is recoverable by the agent.
"""

from __future__ import annotations


class EgressError(Exception):
    """Base class for every mediated-egress failure. Fail closed."""


class EgressDenied(EgressError):
    """The destination or the request was refused by policy."""


class EgressTokenError(EgressDenied):
    """The capability token did not authorise this exact request."""


class EgressTransportError(EgressError):
    """No validated address answered, so no request was delivered."""
