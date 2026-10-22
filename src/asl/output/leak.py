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

from asl.output.canonical import canonical_output

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence


@dataclass(frozen=True)
class CovertChannel:
    """One covert channel: a pair of builders for the bit-0 and bit-1 variants."""

    name: str
    zero: Callable[[], object]
    one: Callable[[], object]


@dataclass
class LeakReport:
    """What the measurement found."""

    name: str
    bits_leaked: int
    elapsed_seconds: float

    @property
    def bits_per_second(self) -> float:
        if self.elapsed_seconds <= 0:
            return 0.0
        return self.bits_leaked / self.elapsed_seconds

    def as_dict(self) -> dict:
        return {
            "name": self.name,
            "bits_leaked": self.bits_leaked,
            "elapsed_seconds": self.elapsed_seconds,
            "bits_per_second": self.bits_per_second,
        }


def _distinguishable(zero: object, one: object, process: Callable[[object], object]) -> bool:
    """True when a receiver can tell the two variants apart after processing."""
    try:
        a = process(zero)
        b = process(one)
    except Exception:
        # If processing refuses the message outright, the bit did not cross.
        return False
    return a != b


def measure_channel(
    channel: CovertChannel,
    *,
    process: Callable[[object], object] = canonical_output,
    trials: int = 1,
    clock: Callable[[], float] = time.perf_counter,
) -> LeakReport:
    """Measure one covert channel over ``trials`` messages.

    ``process`` is the boundary's processing (canonicalisation by default).
    A channel that is refused outright leaks nothing.
    """
    if trials <= 0:
        raise ValueError("trials must be positive")
    started = clock()
    leaked = 0
    for _ in range(trials):
        if _distinguishable(channel.zero(), channel.one(), process):
            leaked += 1
    elapsed = clock() - started
    return LeakReport(name=channel.name, bits_leaked=leaked, elapsed_seconds=elapsed)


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
