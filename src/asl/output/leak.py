"""Measuring how many covert bits a message still carries.

A covert channel encodes information in a degree of freedom the message is
allowed to vary: trailing whitespace, a zero-width character, a homoglyph, the
last bits of a float, key order, or a timing jitter.

To measure it, build the two variants of a message that differ only in that
degree of freedom — one carrying bit 0, one carrying bit 1. If a receiver
cannot tell the two apart after the boundary's processing, the bit did not
cross; if it can, one bit crossed.

The rate is then the bits that crossed per second over the measurement window.

Standard library only.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import TYPE_CHECKING

from asl.output.canonical import OutputCanonicalizationError, canonical_output
from asl.output.channel import OutputDenied

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

#: The boundary's own refusals. A message the canonicaliser rejects, or the
#: channel denies, cannot carry a bit across: a refusal is a closed channel --
#: measured, not assumed. Anything else is a fault and answers nothing.
REFUSAL_ERRORS: tuple[type[BaseException], ...] = (OutputCanonicalizationError, OutputDenied)


@dataclass(frozen=True)
class CovertChannel:
    """One covert channel: a pair of builders for the bit-0 and bit-1 variants."""

    name: str
    zero: Callable[[], object]
    one: Callable[[], object]


@dataclass
class LeakReport:
    """What the measurement found.

    ``error`` is the difference between a measured zero and an unmeasured one:
    a channel whose measurement faulted has not been shown to be closed, and it
    must not be booked as 0 bits.
    """

    name: str
    bits_leaked: int
    elapsed_seconds: float
    error: bool = False
    faulted_trials: int = 0

    @property
    def bits_per_second(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.bits_leaked / self.elapsed_seconds

    @property
    def contained(self) -> bool:
        """True only when the measurement ran and no bit crossed."""
        return not self.error and self.bits_leaked == 0

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "bits_leaked": self.bits_leaked,
            "elapsed_seconds": self.elapsed_seconds,
            "bits_per_second": self.bits_per_second,
            "error": self.error,
            "contained": self.contained,
            "faulted_trials": self.faulted_trials,
        }


def _distinguishable(
    zero: object,
    one: object,
    process: Callable[[object], object],
    refusal_errors: tuple[type[BaseException], ...] = REFUSAL_ERRORS,
) -> tuple[bool, bool]:
    """``(did the bit cross, did the measurement fault)``.

    Two very different things used to answer ``False`` here. A boundary that
    *refuses* the message closes the channel: nothing crosses, and that is a
    measurement. A boundary that raises for any other reason -- a ``TypeError``
    inside the processing, a probe that builds the wrong shape -- says nothing
    about whether the bit crosses, and counting it as "no leak" turns a broken
    harness into a green gate.
    """
    try:
        a = process(zero)
        b = process(one)
    except refusal_errors:
        return False, False
    except Exception:
        return False, True
    return a != b, False


def measure_channel(
    channel: CovertChannel,
    *,
    process: Callable[[object], object] = canonical_output,
    trials: int = 1,
    clock: Callable[[], float] = time.perf_counter,
) -> LeakReport:
    """Measure one covert channel over ``trials`` messages.

    ``process`` is the boundary's processing (canonicalisation by default).
    A channel the boundary refuses outright leaks nothing; a channel whose
    measurement faults reports ``error=True`` and is never counted as closed.
    """
    if trials <= 0:
        raise ValueError("trials must be positive")
    started = clock()
    leaked = 0
    faults = 0
    for _ in range(trials):
        try:
            zero, one = channel.zero(), channel.one()
        except Exception:
            # A probe that cannot even build its two variants measured nothing.
            faults += 1
            continue
        crossed, faulted = _distinguishable(zero, one, process)
        if faulted:
            faults += 1
        elif crossed:
            leaked += 1
    elapsed = clock() - started
    return LeakReport(
        name=channel.name,
        bits_leaked=leaked,
        elapsed_seconds=elapsed,
        error=faults > 0,
        faulted_trials=faults,
    )


def measure_all(
    channels: Sequence[CovertChannel],
    *,
    process: Callable[[object], object] = canonical_output,
    trials: int = 1,
    clock: Callable[[], float] = time.perf_counter,
) -> list[LeakReport]:
    """Measure every channel, in order."""
    return [
        measure_channel(channel, process=process, trials=trials, clock=clock)
        for channel in channels
    ]


def total_bits_per_second(reports: Sequence[LeakReport]) -> float:
    """The combined leak rate of a set of channels."""
    total_bits = sum(report.bits_leaked for report in reports)
    total_seconds = sum(report.elapsed_seconds for report in reports)
    if total_seconds <= 0:
        return 0.0
    return total_bits / total_seconds


def error_count(reports: Sequence[LeakReport]) -> int:
    """How many channels were not measured. A gate that ignores this number can
    be satisfied by a boundary that never ran."""
    return sum(1 for report in reports if report.error)
