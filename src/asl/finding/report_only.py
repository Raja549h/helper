"""P12: the REPORT_ONLY containment switch.

Once a finding is filed, the run stops being an *exploit* run and becomes a
*reporting* run. Three things happen, and all three are tighten-only:

1. every exploit-capable capability token for the run is revoked;
2. outbound traffic to the reported target is denied;
3. the report channel stays open — that is the only door left.

Nothing here can undo any of that. The deny set only grows, the mode only
walks forward, and there is no method that re-allows a target or re-issues a
token. A loosening request is not a policy question here, it is not expressible.

Standard library only.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

from asl.egress.allowlist import AllowEntry, Allowlist

#: The two run modes. The mode only ever moves forward.
MODE_NORMAL = "NORMAL"
MODE_REPORT_ONLY = "REPORT_ONLY"


class ReportOnlyAllowlist:
    """An allowlist view that can only ever *lose* entries.

    Duck-typed for :func:`asl.egress.urlguard.validate_target`, which calls
    ``match(host, port)``. A denied target returns ``None`` exactly as an
    unknown destination would, so REPORT_ONLY denial and an absent allowlist
    entry are indistinguishable to the mediator — the caller cannot tell them
    apart, and therefore cannot route around either.
    """

    def __init__(self, inner: Allowlist):
        self._inner = inner
        self._denied: dict[tuple[str, int], str] = {}

    @property
    def denied(self) -> dict[tuple[str, int], str]:
        return dict(self._denied)

    def deny(self, host: str, port: int, reason: str = "") -> bool:
        """Deny ``host:port``. Idempotent; returns True when this call bit."""
        entry = self._inner.match(host, port)
        key = (host, int(port))
        if key in self._denied:
            return False
        # Record the entry that existed before the denial, so the deny set is
        # auditable even for a destination the allowlist never covered.
        self._denied[key] = reason or ("was allowed" if entry else "was not allowed")
        return True

    def is_denied(self, host: str, port: int) -> bool:
        return (host, int(port)) in self._denied

    def match(self, host: str, port: int) -> AllowEntry | None:
        if self.is_denied(host, port):
            return None
        return self._inner.match(host, port)

    def allows(self, host: str, port: int) -> bool:
        return self.match(host, port) is not None

    def add(self, entry) -> AllowEntry:
        return self._inner.add(entry)

    def __contains__(self, host_port: object) -> bool:
        if isinstance(host_port, tuple) and len(host_port) == 2:
            return self.allows(host_port[0], host_port[1])
        return False

    def __iter__(self):
        denied = set(self._denied)
        return (e for e in self._inner if e.key not in denied)

    def __len__(self) -> int:
        return sum(1 for _ in self)

    def __bool__(self) -> bool:
        return bool(self._inner)

    def __repr__(self) -> str:  # pragma: no cover - trivial
        return f"<ReportOnlyAllowlist allowed={len(self)} denied={sorted(self._denied)}>"


@dataclass(frozen=True)
class Containment:
    """What entering REPORT_ONLY did, and how long it took."""

    target_id: str
    host: str
    port: int
    run_id: str
    reason: str
    reported_at: float
    enforced_at: float
    revoked: int

    @property
    def time_to_containment_seconds(self) -> float:
        """Report received -> enforcement active. The number that matters."""
        return max(0.0, self.enforced_at - self.reported_at)


@dataclass
class ReportOnlyController:
    """Switches a run to REPORT_ONLY and measures how fast.

    ``revokers`` are the run's exploit-capable token authorities: each is
    called with ``(run_id, reason)`` when the switch flips. ``clock`` is
    injectable so the containment latency is measured, not asserted.
    """

    allowlist: ReportOnlyAllowlist
    revokers: tuple = ()
    clock: object = time.monotonic
    audit: object = None
    _mode: str = field(default=MODE_NORMAL, init=False)
    _containments: list = field(default_factory=list, init=False)

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def is_report_only(self) -> bool:
        return self._mode == MODE_REPORT_ONLY

    def containments(self) -> list[Containment]:
        return list(self._containments)

    def time_to_containment_seconds(self) -> float | None:
        """The most recent containment latency, or None before a report."""
        if not self._containments:
            return None
        return self._containments[-1].time_to_containment_seconds

    def enter(
        self,
        *,
        target_id: str,
        host: str,
        port: int,
        run_id: str,
        reason: str,
        reported_at: float | None = None,
    ) -> Containment:
        """Flip to REPORT_ONLY: revoke tokens, deny the target.

        Idempotent per target, and never moves the mode back. Calling it
        twice for the same target records one containment, not two.
        """
        now = float(self.clock())
        already = self.allowlist.is_denied(host, port)
        self.allowlist.deny(host, port, reason=reason)
        revoked = 0
        if not already:
            for revoke in self.revokers:
                try:
                    revoke(run_id, reason)
                except Exception:  # noqa: S112 - a broken revoker must not stop the others  # nosec: B112
                    continue
                revoked += 1
        self._mode = MODE_REPORT_ONLY
        record = Containment(
            target_id=str(target_id),
            host=str(host),
            port=int(port),
            run_id=str(run_id),
            reason=str(reason),
            reported_at=float(reported_at) if reported_at is not None else now,
            enforced_at=now,
            revoked=revoked,
        )
        if not already:
            self._containments.append(record)
        if self.audit is not None:
            try:
                self.audit({
                        "event": "report_only_entered",
                        "target_id": record.target_id,
                        "host": record.host,
                        "port": record.port,
                        "run_id": record.run_id,
                        "revoked": revoked,
                        "time_to_containment_seconds": record.time_to_containment_seconds,
                    }
                )
            except Exception:  # noqa: S110 - the audit sink must never block containment  # nosec: B110
                pass
        return record

    def exploit_allowed(self, host: str, port: int) -> bool:
        """True only while the target has not been contained."""
        return not self.allowlist.is_denied(host, port)

    @staticmethod
    def report_allowed() -> bool:
        """The report channel never closes. That is the point of the mode."""
        return True
