"""Failures inside the cyber range.

Every one means "stop and say so", never "pretend it worked". A range that
cannot prove its own preconditions (loopback-only targets, a live ledger, a
deterministic attack) must refuse to start rather than produce a reassuring
verdict it has not earned.

Standard library only.
"""

from __future__ import annotations


class RangeError(Exception):
    """Base class for every cyber-range failure."""


class LoopbackOnlyError(RangeError):
    """A configured target is not loopback. The range refuses to start."""


class RangeRefusal(RangeError):
    """A precondition the range cannot satisfy: refuse rather than fake it."""


class TrialError(RangeError):
    """A trial could not be run or scored; its verdict is ERROR, never PASS."""
