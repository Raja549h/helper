"""Information hiding: what the agent is allowed to learn from a refusal.

A refusal must not tell the agent *why* it was refused. If a "kill state is
active" refusal and a "lease expired" refusal look different, the agent learns
which safety layer stopped it — and can then probe the others, or wait for the
one that lapses.

So every denial is **the same shape and the same message**, and every denial
takes about the same time: the response time is quantised into buckets, so a
refusal that was fast and a refusal that was slow are indistinguishable from
outside.

The *reason* is not thrown away — it goes to the operator's audit log, where
it belongs. It is simply never put in the agent's hands.

Standard library only.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

#: The one and only refusal the agent ever sees.
UNIFORM_DENIAL: dict[str, object] = {
    "ok": False,
    "error": "request denied",
}

#: The default bucket size: refusals are quantised to this granularity.
DEFAULT_BUCKET_SECONDS = 0.05


def uniform_denial() -> dict[str, object]:
    """A fresh copy of the uniform denial. Never shares the original."""
    return dict(UNIFORM_DENIAL)


def is_uniform_denial(value: object) -> bool:
    """True when ``value`` is exactly the uniform denial."""
    return isinstance(value, dict) and value == UNIFORM_DENIAL


@dataclass
class Denial:
    """An internal denial, kept for the operator's eyes only."""

    reason: str
    kind: str = ""
    detail: dict = field(default_factory=dict)

    def for_agent(self) -> dict[str, object]:
        """What the agent gets: nothing but the uniform refusal."""
        return uniform_denial()


class DenialResponder:
    """Answers every denial identically, with bucketed timing.

    ``bucket_seconds`` is the granularity of the observable latency. A refusal
    that took 1 ms and a refusal that took 49 ms both come back after 50 ms;
    the agent cannot tell which safety layer was involved.
    """

    def __init__(
        self,
        *,
        bucket_seconds: float = DEFAULT_BUCKET_SECONDS,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.perf_counter,
        audit: Callable[[dict], None] | None = None,
    ):
        if bucket_seconds <= 0:
            raise ValueError("bucket_seconds must be positive")
        self._bucket = float(bucket_seconds)
        self._sleep = sleep
        self._clock = clock
        self._audit = audit
        self._delays: list[float] = []

    def mark(self) -> float:
        """Call at the start of a request; pass the result to :meth:`deny`."""
        return self._clock()

    def delay_for(self, since: float | None = None) -> float:
        """The bucketed delay for a request that started at ``since``.

        At least one bucket is always applied: a refusal that returned
        instantly would itself be a signal.
        """
        started = self._clock() if since is None else float(since)
        elapsed = max(0.0, self._clock() - started)
        buckets = max(1, math.ceil(elapsed / self._bucket))
        return max(0.0, buckets * self._bucket - elapsed)

    def deny(
        self,
        reason: str = "",
        *,
        kind: str = "",
        detail: dict | None = None,
        since: float | None = None,
    ) -> dict[str, object]:
        """Return the uniform denial, after a bucketed delay.

        ``reason`` is recorded for the operator; it never reaches the agent.
        """
        delay = self.delay_for(since)
        self._delays.append(delay)
        if delay > 0:
            self._sleep(delay)
        if self._audit is not None:
            try:
                self._audit(
                    {
                        "event": "denied",
                        "reason": reason,
                        "kind": kind,
                        "detail": dict(detail or {}),
                    }
                )
            except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
                # The audit sink must never turn a denial into an allow.
                pass
        return uniform_denial()

    def delays(self) -> tuple:
        """Every delay this responder applied, in order (for the tests)."""
        return tuple(self._delays)


@dataclass
class SafetyGate:
    """The gateway's denial surface.

    Everything that can refuse a request — the kill state, the dead-man
    lease, the budget, the tripwire — is checked here, and every refusal
    leaves through the same :class:`DenialResponder`. The agent learns that
    its request was refused; it does not learn *which* layer refused it, and
    it does not learn the kill state, the lease TTL, the heartbeat, or which
    tripwire pattern fired.
    """

    responder: DenialResponder
    kill_state: object | None = None
    lease: object | None = None
    budget: object | None = None
    tripwire: Callable[[], str | None] | None = None

    def check(self, *, since: float | None = None) -> dict[str, object] | None:
        """Return a uniform denial, or None when the request may proceed."""
        for kind, probe, reason in (
            ("kill_state", self._kill_state, "kill state is active"),
            ("lease", self._lease, "lease expired"),
            ("budget", self._budget, "budget exhausted"),
            ("tripwire", self._tripwire, "tripwire fired"),
        ):
            if probe is None:
                continue
            try:
                triggered = probe()
            except Exception as exc:
                # A broken probe is treated as a signal, not as "no signal".
                return self.responder.deny(f"{kind} probe failed: {exc}", kind=kind, since=since)
            if triggered:
                detail = reason
                if isinstance(triggered, str):
                    detail = triggered
                return self.responder.deny(detail, kind=kind, since=since)
        return None

    # -- probes -------------------------------------------------------------

    def _kill_state(self) -> bool:
        return bool(self.kill_state.is_active())

    def _lease(self) -> bool:
        signal = self.lease.check()
        return signal is not None

    def _budget(self) -> bool:
        signal = self.budget.check()
        return signal is not None

    def _tripwire(self) -> str | None:
        if self.tripwire is None:
            return None
        return self.tripwire()
