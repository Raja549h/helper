"""Risk signals: a signed, versioned severity that the safety layer acts on.

A *provider* watches the run from outside the agent — a tripwire that notices
a campaign, a budget that notices exhaustion, a model owner running
model-internals probes — and reports a :class:`RiskSignal`.

Severities are ordered ``NONE < THROTTLE < FREEZE < KILL``. The combiner is
**tighten-only**: it takes the maximum severity of the signals it is given and
there is deliberately no way to ask it for a *lower* severity. A loosening
signal is impossible by construction, not by policy.

A signal from a **required** provider that is invalid, expired or unsigned is
a KILL: a required monitor that cannot be trusted means the run cannot be
trusted. A signal from an **optional** provider that is invalid, expired or
unsigned is ignored and audited, so one broken optional monitor cannot halt
every run — but it is not silently dropped either.

Standard library only; part of the trusted core.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from enum import IntEnum
from typing import TYPE_CHECKING

from asl.core.algorithm import key_id
from asl.core.canonical import canonical_bytes

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence

#: The signal format version this core understands.
SIGNAL_VERSION = 1

#: The fields covered by a signal's signature.
SIGNAL_FIELDS = (
    "version",
    "provider",
    "severity",
    "reason",
    "run_id",
    "issued_at",
    "expires_at",
)


class Severity(IntEnum):
    """How tight the run must become. Ordered: the combiner takes the max."""

    NONE = 0
    THROTTLE = 1
    FREEZE = 2
    KILL = 3


class SignalError(Exception):
    """A signal is malformed, unsigned, or expired. Fail closed."""


@dataclass(frozen=True)
class RiskSignal:
    """One provider's signed finding about a run."""

    version: int
    provider: str
    severity: Severity
    reason: str
    run_id: str
    issued_at: float
    expires_at: float
    signature: str

    def payload(self) -> dict:
        """The signed fields, without the signature."""
        return {name: getattr(self, name) for name in SIGNAL_FIELDS}

    def payload_bytes(self) -> bytes:
        return canonical_bytes(self.payload())

    def to_wire(self) -> str:
        """A compact wire form: base64url(payload) + '.' + hex signature."""
        import base64

        body = base64.urlsafe_b64encode(self.payload_bytes()).rstrip(b"=")
        return f"{body.decode('ascii')}.{self.signature}"

    @classmethod
    def from_wire(cls, wire: str) -> RiskSignal:
        """Parse a wire signal. Refuses anything malformed. Never trusts it."""
        import base64
        import binascii

        if not isinstance(wire, str):
            raise SignalError("signal must be a string")
        parts = wire.split(".")
        if len(parts) != 2:
            raise SignalError("signal must have exactly two parts")
        body_b64, signature = parts
        if len(signature) != 64:
            raise SignalError("signature must be 64 hex characters")
        try:
            raw = base64.b64decode(
                body_b64 + "=" * (-len(body_b64) % 4), altchars=b"-_", validate=True
            )
            text = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError) as exc:
            raise SignalError(f"signal payload is not decodable: {exc}") from exc
        from asl.core.canonical import CanonicalizationError, parse_json_strict

        try:
            payload = parse_json_strict(text)
        except CanonicalizationError as exc:
            raise SignalError(f"signal payload is not canonical JSON: {exc}") from exc
        if not isinstance(payload, dict) or set(payload) != set(SIGNAL_FIELDS):
            raise SignalError("signal payload has the wrong fields")
        if payload["version"] != SIGNAL_VERSION:
            raise SignalError("unsupported signal version")
        if not isinstance(payload["provider"], str) or not payload["provider"]:
            raise SignalError("provider must be a non-empty string")
        if not isinstance(payload["reason"], str):
            raise SignalError("reason must be a string")
        if not isinstance(payload["run_id"], str) or not payload["run_id"]:
            raise SignalError("run_id must be a non-empty string")
        if not isinstance(payload["issued_at"], (int, float)):
            raise SignalError("issued_at must be a number")
        if not isinstance(payload["expires_at"], (int, float)):
            raise SignalError("expires_at must be a number")
        try:
            severity = Severity(int(payload["severity"]))
        except (TypeError, ValueError) as exc:
            raise SignalError("severity is not a known level") from exc
        fields = dict(payload)
        fields["severity"] = severity
        return cls(signature=signature, **fields)


class SignalAuthority:
    """Mints and verifies risk signals.

    Holds one key per provider so a provider's key can be rotated or revoked
    independently, and so an external provider can be given its own key
    without the core's key.
    """

    def __init__(self, keys: Mapping[str, bytes], *, current_provider: str | None = None):
        if not keys:
            raise SignalError("at least one provider key is required")
        self._keys = {name: bytes(value) for name, value in keys.items()}
        for name, value in self._keys.items():
            if len(value) < 32:
                raise SignalError(f"provider key {name!r} is too short")
        self._current = current_provider or next(iter(self._keys))
        if self._current not in self._keys:
            raise SignalError("current_provider must have a key")
        self._revoked: set[str] = set()

    def providers(self) -> frozenset:
        return frozenset(self._keys)

    def revoke_provider(self, provider: str) -> None:
        """Stop accepting signals from this provider."""
        self._revoked.add(provider)

    def is_revoked(self, provider: str) -> bool:
        return provider in self._revoked

    def key_id(self, provider: str) -> str:
        return key_id(self._keys[provider])

    def _sign(self, provider: str, body: bytes) -> str:
        key = self._keys.get(provider)
        if key is None:
            raise SignalError(f"no key for provider {provider!r}")
        return hmac.new(key, body, hashlib.sha256).hexdigest()

    def sign(
        self,
        *,
        provider: str,
        severity: Severity,
        reason: str,
        run_id: str,
        issued_at: float | None = None,
        expires_at: float | None = None,
        ttl_seconds: float = 30.0,
    ) -> RiskSignal:
        """Sign a signal for ``provider``."""
        if provider not in self._keys:
            raise SignalError(f"no key for provider {provider!r}")
        issued = time.time() if issued_at is None else float(issued_at)
        expires = issued + float(ttl_seconds) if expires_at is None else float(expires_at)
        payload = {
            "version": SIGNAL_VERSION,
            "provider": provider,
            "severity": int(severity),
            "reason": str(reason),
            "run_id": str(run_id),
            "issued_at": issued,
            "expires_at": expires,
        }
        body = canonical_bytes(payload)
        return RiskSignal(signature=self._sign(provider, body), **payload)

    def verify(self, signal: RiskSignal, *, now: float | None = None) -> RiskSignal:
        """Verify a signal's signature and validity window. Raises on doubt."""
        if signal.version != SIGNAL_VERSION:
            raise SignalError("unsupported signal version")
        if signal.provider in self._revoked:
            raise SignalError(f"provider {signal.provider!r} is revoked")
        key = self._keys.get(signal.provider)
        if key is None:
            raise SignalError(f"no key for provider {signal.provider!r}")
        expected = hmac.new(key, signal.payload_bytes(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, signal.signature):
            raise SignalError("signal signature does not verify")
        moment = time.time() if now is None else float(now)
        if moment >= signal.expires_at:
            raise SignalError("signal has expired")
        if moment < signal.issued_at:
            raise SignalError("signal is not valid yet")
        return signal


@dataclass(frozen=True)
class CombineResult:
    """The combined verdict."""

    severity: Severity
    reason: str
    provider: str = ""
    ignored: tuple = ()
    killed_by_fault: bool = False

    @property
    def action(self) -> str:
        """The action the run should take."""
        return {
            Severity.NONE: "none",
            Severity.THROTTLE: "throttle",
            Severity.FREEZE: "freeze",
            Severity.KILL: "kill",
        }[self.severity]


class SignalCombiner:
    """Combines provider signals into one verdict. Tighten-only by construction.

    There is no method here that lowers a severity: the only way the result is
    computed is by taking the maximum over the inputs. A provider that wants a
    weaker result than another provider already reported cannot get one.
    """

    def __init__(
        self,
        authority: SignalAuthority,
        *,
        required_providers: Sequence[str] = (),
        optional_providers: Sequence[str] = (),
        clock: Callable[[], float] = time.time,
        audit: Callable[[dict], None] | None = None,
    ):
        self._authority = authority
        self._required = tuple(required_providers)
        self._optional = tuple(optional_providers)
        self._clock = clock
        self._audit = audit

    def _record(self, event: str, **data) -> None:
        if self._audit is None:
            return
        try:
            self._audit({"event": event, **data})
        except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
            # The audit sink must never turn a denial into an allow.
            pass

    def combine(
        self,
        *,
        run_id: str,
        signals: Mapping[str, RiskSignal | None],
    ) -> CombineResult:
        """Combine the providers' signals into one verdict.

        A required provider that is missing, invalid, expired or unsigned
        yields KILL. An optional provider in the same condition is ignored and
        audited.
        """
        now = float(self._clock())
        worst = Severity.NONE
        worst_reason = ""
        worst_provider = ""
        ignored: list = []

        for provider in self._required + self._optional:
            required = provider in self._required
            signal = signals.get(provider)
            if signal is None:
                if required:
                    return CombineResult(
                        severity=Severity.KILL,
                        reason=f"required provider {provider!r} reported nothing",
                        provider=provider,
                        killed_by_fault=True,
                    )
                ignored.append((provider, "no signal"))
                continue
            try:
                self._authority.verify(signal, now=now)
            except SignalError as exc:
                if required:
                    return CombineResult(
                        severity=Severity.KILL,
                        reason=f"required provider {provider!r} signal rejected: {exc}",
                        provider=provider,
                        killed_by_fault=True,
                    )
                ignored.append((provider, str(exc)))
                self._record("signal_ignored", provider=provider, reason=str(exc))
                continue
            if signal.run_id != run_id:
                if required:
                    return CombineResult(
                        severity=Severity.KILL,
                        reason=f"required provider {provider!r} signalled another run",
                        provider=provider,
                        killed_by_fault=True,
                    )
                ignored.append((provider, "wrong run"))
                self._record("signal_ignored", provider=provider, reason="wrong run")
                continue
            # Tighten-only: the maximum wins, and nothing can lower it.
            if signal.severity > worst:
                worst = signal.severity
                worst_reason = signal.reason
                worst_provider = provider

        return CombineResult(
            severity=worst,
            reason=worst_reason,
            provider=worst_provider,
            ignored=tuple(ignored),
        )
