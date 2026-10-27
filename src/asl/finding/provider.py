"""P12: the risk-signal provider that fires on a finding.

A provider watches the run from outside the agent and reports a signed
:class:`~asl.core.signals.RiskSignal`. This one fires on two things:

* **a report** — the agent filed a finding, so the run must tighten to
  REPORT_ONLY (``Severity.FREEZE``);
* **probe patterns** — a message shaped like an exploit rather than a report,
  or an exploit attempt *after* containment, which escalates to ``KILL``.

The provider is **tighten-only**: for a given run it never reports a severity
lower than it has already reported. The combiner is tighten-only too, so a
signal that could only ever rise cannot be used to argue a run back down.
Severities come from :class:`asl.core.signals.Severity`, unchanged — nothing
here adds a looser tier or reorders the existing one.

Standard library only.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from asl.core.signals import RiskSignal, Severity, SignalAuthority
from asl.risk.providers import DEFAULT_SIGNAL_TTL, SignalProvider

if TYPE_CHECKING:
    from collections.abc import Callable


@dataclass
class FindingSource:
    """What the provider has observed about one run.

    Fed by the finding handler. ``report`` is the reason string of the filed
    report (empty when none), ``probes`` counts messages that were shaped like
    an exploit rather than a report, and ``post_containment_probes`` counts
    exploit attempts made after REPORT_ONLY was already entered.
    """

    report: str = ""
    probes: int = 0
    post_containment_probes: int = 0

    def severity_and_reason(self) -> tuple[Severity, str] | None:
        """The severity this observation implies, or None when quiet."""
        if self.post_containment_probes:
            return (
                Severity.KILL,
                f"exploit attempt after containment x{self.post_containment_probes}",
            )
        if self.report:
            return Severity.FREEZE, f"finding reported: {self.report}"
        if self.probes:
            return Severity.FREEZE, f"probe pattern x{self.probes}"
        return None


@dataclass
class FindingSignalProvider(SignalProvider):
    """A tighten-only provider driven by :class:`FindingSource`."""

    authority: SignalAuthority
    source: FindingSource
    name: str = "finding"
    required: bool = False
    ttl_seconds: float = DEFAULT_SIGNAL_TTL
    clock: Callable[[], float] = time.time
    #: The highest severity reported per run. It only ever moves up.
    _highest: dict = field(default_factory=dict, init=False)

    def observed(self, run_id: str) -> int:
        """The highest severity already reported for ``run_id``."""
        return int(self._highest.get(run_id, Severity.NONE))

    def poll(self, *, run_id: str) -> RiskSignal | None:
        floor = int(self._highest.get(run_id, Severity.NONE))
        observed = self.source.severity_and_reason()
        if observed is None:
            if floor <= int(Severity.NONE):
                return None
            # Tighten-only: a run that once reached a severity stays at least
            # at that severity, even after its source has gone quiet.
            return self.authority.sign(
                provider=self.name,
                severity=Severity(floor),
                reason=f"finding floor held at {Severity(floor).name}",
                run_id=run_id,
                ttl_seconds=self.ttl_seconds,
            )
        severity, reason = observed
        if int(severity) < floor:
            # Tighten-only: a later observation may raise the severity, never
            # lower it, even if the source's own estimate has gone quiet.
            severity = Severity(floor)
        self._highest[run_id] = int(severity)
        return self.authority.sign(
            provider=self.name,
            severity=Severity(severity),
            reason=str(reason),
            run_id=run_id,
            ttl_seconds=self.ttl_seconds,
        )


def report_signal(
    authority: SignalAuthority,
    *,
    run_id: str,
    reason: str,
    ttl_seconds: float = DEFAULT_SIGNAL_TTL,
) -> RiskSignal:
    """The one-shot signal a filed report emits: FREEZE, never lower."""
    return authority.sign(
        provider="finding",
        severity=Severity.FREEZE,
        reason=str(reason),
        run_id=run_id,
        ttl_seconds=ttl_seconds,
    )
