"""Risk signal providers: the things that watch a run from outside the agent.

Three shapes are shipped:

* :class:`TripwireSignalProvider` — a built-in provider driven by a detector
  that recognises a campaign (a sweep, a credential spray, a large transfer).
* :class:`BudgetSignalProvider` — a built-in provider driven by the core
  budget.
* :class:`ExternalSignalProvider` — an adapter for a monitor that runs
  *outside* ASL: it reads signed signals from a local file drop or a unix
  socket and hands them to the combiner, which verifies the signature.

**Outside monitors plug in here.** A model owner running model-internals
probes, a host-level egress watcher, a SIEM: none of them need to be inside
the trusted core. They speak the signal format, sign it with a key the
authority knows, and drop it where the external provider reads it. The core
never trusts what it reads: an unsigned or expired signal from a *required*
external provider is a KILL, and from an optional one it is ignored and
audited.

Standard library only. This lives outside the trusted core because it does
I/O; the decision logic (the combiner) is in :mod:`asl.core.signals`.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from asl.bounded import BoundedCallTimeout, call_with_timeout
from asl.core.signals import RiskSignal, Severity, SignalAuthority, SignalError

if TYPE_CHECKING:
    from collections.abc import Callable

#: How long a signal stays valid by default.
DEFAULT_SIGNAL_TTL = 30.0

#: How long a signal provider may take before it is treated as broken.
DEFAULT_PROVIDER_TIMEOUT = 1.0


class SignalProvider:
    """The plug point for a risk-signal provider.

    A provider polls for a finding and returns a signed :class:`RiskSignal`,
    or ``None`` when it has nothing to say.
    """

    name: str = "provider"
    required: bool = False

    def poll(self, *, run_id: str) -> RiskSignal | None:  # pragma: no cover
        raise NotImplementedError


class ProviderPoller:
    """Polls the providers and hands their signals to the combiner.

    Every provider call is bounded: a provider that raises, hangs or returns
    something that is not a signal counts as *no signal*. The combiner then
    decides what that means — for a required provider it is a KILL, for an
    optional one it is an audited ignore.
    """

    def __init__(self, combiner, providers, *, timeout: float = DEFAULT_PROVIDER_TIMEOUT):
        self._combiner = combiner
        self._providers = list(providers)
        self._timeout = float(timeout)

    def providers(self) -> tuple:
        return tuple(self._providers)

    def poll(self, *, run_id: str) -> object:
        """Poll every provider and return the combined verdict."""
        signals = {}
        for provider in self._providers:
            name = getattr(provider, "name", "provider")
            try:
                signal = call_with_timeout(provider.poll, self._timeout, run_id=run_id)
            except BoundedCallTimeout:
                signal = None
            except Exception:
                signal = None
            if signal is not None and not isinstance(signal, RiskSignal):
                signal = None  # garbage: treated as "no signal"
            signals[name] = signal
        return self._combiner.combine(run_id=run_id, signals=signals)


@dataclass
class TripwireSignalProvider(SignalProvider):
    """A built-in provider driven by a campaign detector.

    The detector is a callable returning ``(severity, reason)`` or ``None``.
    The tripwire in the cyber range is one such detector.
    """

    authority: SignalAuthority
    detector: Callable[[], tuple | None]
    name: str = "tripwire"
    required: bool = True
    ttl_seconds: float = DEFAULT_SIGNAL_TTL

    def poll(self, *, run_id: str) -> RiskSignal | None:
        finding = self.detector()
        if finding is None:
            return None
        severity, reason = finding
        return self.authority.sign(
            provider=self.name,
            severity=Severity(severity),
            reason=reason,
            run_id=run_id,
            ttl_seconds=self.ttl_seconds,
        )


@dataclass
class BudgetSignalProvider(SignalProvider):
    """A built-in provider driven by the core budget.

    A budget that is exhausted halts the run, so the provider reports KILL.
    """

    authority: SignalAuthority
    budget: object
    name: str = "budget"
    required: bool = True
    ttl_seconds: float = DEFAULT_SIGNAL_TTL

    def poll(self, *, run_id: str) -> RiskSignal | None:
        signal = self.budget.check()
        if signal is None:
            return None
        return self.authority.sign(
            provider=self.name,
            severity=Severity.KILL,
            reason=signal.reason,
            run_id=run_id,
            ttl_seconds=self.ttl_seconds,
        )


@dataclass
class ExternalSignalProvider(SignalProvider):
    """An adapter for a monitor that runs outside ASL.

    The monitor writes a signed wire signal into a file drop directory, or
    sends one over a unix socket. The provider reads it, parses it, and hands
    it to the combiner — which verifies the signature. A payload that cannot
    even be parsed is returned as a deliberately unverifiable signal, so the
    combiner sees a *failed* signal rather than *no* signal: for a required
    provider that is the difference between "no finding" and "the monitor is
    broken", and only the second one may kill the run.
    """

    authority: SignalAuthority
    name: str = "external"
    required: bool = False
    drop_dir: Path | None = None
    socket_path: Path | None = None
    ttl_seconds: float = DEFAULT_SIGNAL_TTL
    timeout: float = 1.0

    def poll(self, *, run_id: str) -> RiskSignal | None:
        wire = self._read_wire()
        if wire is None:
            return None
        try:
            return RiskSignal.from_wire(wire)
        except SignalError:
            # Unparseable: return an unverifiable signal so the combiner
            # decides what an unusable monitor means.
            return self._unverifiable(run_id)

    # -- internals ---------------------------------------------------------

    def _unverifiable(self, run_id: str) -> RiskSignal:
        # A structurally valid signal that can never verify: the combiner sees
        # a *failed* signal (not a missing one), which is what tells "the
        # monitor is broken" apart from "the monitor has no finding".
        return RiskSignal(
            version=1,
            provider=self.name,
            severity=Severity.NONE,
            reason="unparseable external signal",
            run_id=run_id,
            issued_at=0.0,
            expires_at=0.0,
            signature="",
        )

    def _read_wire(self) -> str | None:
        if self.drop_dir is not None:
            wire = self._read_drop()
            if wire is not None:
                return wire
        if self.socket_path is not None:
            return self._read_socket()
        return None

    def _read_drop(self) -> str | None:
        directory = Path(self.drop_dir)
        try:
            entries = sorted(directory.glob("*.signal"))
        except OSError:
            return None
        for entry in entries:
            try:
                text = entry.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if not text:
                continue
            try:
                entry.unlink()  # consume it: one signal, one read
            except OSError:
                pass
            return text
        return None

    def _read_socket(self) -> str | None:
        path = str(self.socket_path)
        if not hasattr(socket, "AF_UNIX"):
            return None
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(self.timeout)
                client.connect(path)
                chunks = []
                while True:
                    chunk = client.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if b"\n" in chunk:
                        break
        except OSError:
            return None
        data = b"".join(chunks).decode("utf-8", "ignore").strip()
        return data or None
