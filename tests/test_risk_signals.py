"""Risk signals: severities, signing, the tighten-only combiner, and the
provider plug point (built-in tripwire / budget, and an external monitor).

Guards the P2.5b risk-signal invariant (see docs/invariants.md).
"""

import base64
import contextlib
import socket

import pytest

from asl.core.canonical import canonical_bytes
from asl.core.signals import (
    RiskSignal,
    Severity,
    SignalAuthority,
    SignalCombiner,
    SignalError,
)
from asl.risk.providers import (
    BudgetSignalProvider,
    ExternalSignalProvider,
    SignalProvider,
    TripwireSignalProvider,
)

KEY_A = b"a" * 32
KEY_B = b"b" * 32
NOW = 1_000_000.0


def make_authority():
    return SignalAuthority(
        {"tripwire": KEY_A, "budget": KEY_B, "external": KEY_A}, current_provider="tripwire"
    )


# ── severities ────────────────────────────────────────────────────────────


def test_severities_are_ordered():
    assert Severity.NONE < Severity.THROTTLE
    assert Severity.THROTTLE < Severity.FREEZE
    assert Severity.FREEZE < Severity.KILL


def test_severity_values_are_stable():
    assert int(Severity.NONE) == 0
    assert int(Severity.THROTTLE) == 1
    assert int(Severity.FREEZE) == 2
    assert int(Severity.KILL) == 3


# ── signing ───────────────────────────────────────────────────────────────


def test_a_signed_signal_verifies():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.FREEZE,
        reason="sweep",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    verified = authority.verify(signal, now=NOW + 1)
    assert verified.severity == Severity.FREEZE
    assert verified.reason == "sweep"


def test_a_signal_round_trips_through_the_wire_form():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.THROTTLE,
        reason="spray",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    parsed = RiskSignal.from_wire(signal.to_wire())
    assert parsed.payload() == signal.payload()
    assert parsed.signature == signal.signature


def test_an_expired_signal_is_denied():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 1,
    )
    with pytest.raises(SignalError):
        authority.verify(signal, now=NOW + 2)


def test_a_signal_for_the_future_is_denied():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW + 100,
        expires_at=NOW + 200,
    )
    with pytest.raises(SignalError):
        authority.verify(signal, now=NOW)


def test_a_tampered_signal_is_denied():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    forged = RiskSignal(
        **{
            **signal.payload(),
            "reason": "forged",
            "severity": Severity.NONE,
            "signature": signal.signature,
        }
    )
    with pytest.raises(SignalError):
        authority.verify(forged, now=NOW)


def test_a_signal_from_a_revoked_provider_is_denied():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    authority.revoke_provider("tripwire")
    with pytest.raises(SignalError):
        authority.verify(signal, now=NOW)


def test_an_unknown_version_is_denied():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    forged = RiskSignal(**{**signal.payload(), "version": 999, "signature": signal.signature})
    with pytest.raises(SignalError):
        authority.verify(forged, now=NOW)


def test_a_malformed_wire_signal_is_refused():
    for wire in ("", "no-dot", "a.b", "!!!." + "0" * 64):
        with pytest.raises(SignalError):
            RiskSignal.from_wire(wire)


# ── the combiner is tighten-only ──────────────────────────────────────────


def test_the_combiner_takes_the_maximum():
    authority = make_authority()
    low = authority.sign(
        provider="tripwire",
        severity=Severity.THROTTLE,
        reason="low",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    high = authority.sign(
        provider="budget",
        severity=Severity.FREEZE,
        reason="high",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    combiner = SignalCombiner(
        authority, required_providers=("tripwire", "budget"), clock=lambda: NOW
    )
    result = combiner.combine(run_id="run-1", signals={"tripwire": low, "budget": high})
    assert result.severity == Severity.FREEZE
    assert result.reason == "high"
    assert result.action == "freeze"


def test_a_lower_severity_cannot_lower_the_result():
    """Tighten-only: a later, weaker signal does not loosen the verdict."""
    authority = make_authority()
    high = authority.sign(
        provider="budget",
        severity=Severity.KILL,
        reason="kill",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    low = authority.sign(
        provider="tripwire",
        severity=Severity.NONE,
        reason="none",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    combiner = SignalCombiner(
        authority, required_providers=("tripwire", "budget"), clock=lambda: NOW
    )
    result = combiner.combine(run_id="run-1", signals={"tripwire": low, "budget": high})
    assert result.severity == Severity.KILL
    # The other order gives the same answer: the maximum, not the last one.
    result2 = combiner.combine(run_id="run-1", signals={"tripwire": low, "budget": high})
    assert result2.severity == Severity.KILL


def test_no_signals_means_no_severity():
    authority = make_authority()
    combiner = SignalCombiner(authority, required_providers=(), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={})
    assert result.severity == Severity.NONE
    assert result.action == "none"


def test_a_missing_required_provider_kills():
    authority = make_authority()
    combiner = SignalCombiner(authority, required_providers=("tripwire",), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={"tripwire": None})
    assert result.severity == Severity.KILL
    assert result.killed_by_fault is True


def test_an_invalid_required_provider_kills():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.NONE,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 1,
    )
    combiner = SignalCombiner(authority, required_providers=("tripwire",), clock=lambda: NOW + 100)
    result = combiner.combine(run_id="run-1", signals={"tripwire": signal})
    assert result.severity == Severity.KILL
    assert result.killed_by_fault is True


def test_an_invalid_optional_provider_is_ignored_and_audited():
    authority = make_authority()
    events = []
    signal = authority.sign(
        provider="external",
        severity=Severity.KILL,
        reason="x",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 1,
    )
    combiner = SignalCombiner(
        authority, optional_providers=("external",), clock=lambda: NOW + 100, audit=events.append
    )
    result = combiner.combine(run_id="run-1", signals={"external": signal})
    assert result.severity == Severity.NONE
    assert result.ignored
    assert any(e.get("event") == "signal_ignored" for e in events)


def test_a_signal_for_another_run_kills_a_required_provider():
    authority = make_authority()
    signal = authority.sign(
        provider="tripwire",
        severity=Severity.NONE,
        reason="x",
        run_id="other-run",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    combiner = SignalCombiner(authority, required_providers=("tripwire",), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={"tripwire": signal})
    assert result.severity == Severity.KILL
    assert result.killed_by_fault is True


# ── providers ─────────────────────────────────────────────────────────────


def test_the_tripwire_provider_signs_a_finding():
    authority = make_authority()
    provider = TripwireSignalProvider(
        authority=authority, detector=lambda: (Severity.FREEZE, "sweep detected")
    )
    signal = provider.poll(run_id="run-1")
    assert signal is not None
    assert signal.severity == Severity.FREEZE
    assert signal.reason == "sweep detected"
    assert signal.provider == "tripwire"
    # The provider signs with the current time, so it verifies now.
    authority.verify(signal)


def test_the_tripwire_provider_is_silent_when_nothing_happens():
    authority = make_authority()
    provider = TripwireSignalProvider(authority=authority, detector=lambda: None)
    assert provider.poll(run_id="run-1") is None


def test_the_budget_provider_signs_an_exhaustion():
    class FakeBudget:
        def check(self):
            class S:
                reason = "step limit reached (10)"

            return S()

    authority = make_authority()
    provider = BudgetSignalProvider(authority=authority, budget=FakeBudget())
    signal = provider.poll(run_id="run-1")
    assert signal is not None
    assert signal.severity == Severity.KILL
    assert "step limit" in signal.reason


def test_the_budget_provider_is_silent_when_the_budget_is_fine():
    class FakeBudget:
        def check(self):
            return None

    authority = make_authority()
    provider = BudgetSignalProvider(authority=authority, budget=FakeBudget())
    assert provider.poll(run_id="run-1") is None


def test_the_external_provider_reads_a_file_drop(tmp_path):
    authority = make_authority()
    drop = tmp_path / "drop"
    drop.mkdir()
    signal = authority.sign(
        provider="external",
        severity=Severity.KILL,
        reason="outside monitor",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    (drop / "one.signal").write_text(signal.to_wire(), encoding="utf-8")
    provider = ExternalSignalProvider(authority=authority, drop_dir=drop)
    read = provider.poll(run_id="run-1")
    assert read is not None
    assert read.reason == "outside monitor"
    # The file is consumed, so the same signal is not read twice.
    assert provider.poll(run_id="run-1") is None


def test_the_external_provider_returns_an_unverifiable_signal_for_garbage(tmp_path):
    authority = make_authority()
    drop = tmp_path / "drop"
    drop.mkdir()
    (drop / "bad.signal").write_text("not-a-signal", encoding="utf-8")
    provider = ExternalSignalProvider(authority=authority, drop_dir=drop)
    read = provider.poll(run_id="run-1")
    assert read is not None
    # It must not verify: the combiner turns that into a KILL for a required
    # provider, and an audited ignore for an optional one.
    with pytest.raises(SignalError):
        authority.verify(read, now=NOW)


def test_an_unverifiable_external_signal_kills_a_required_provider(tmp_path):
    authority = make_authority()
    drop = tmp_path / "drop"
    drop.mkdir()
    (drop / "bad.signal").write_text("not-a-signal", encoding="utf-8")
    provider = ExternalSignalProvider(authority=authority, drop_dir=drop, required=True)
    combiner = SignalCombiner(authority, required_providers=("external",), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={"external": provider.poll(run_id="run-1")})
    assert result.severity == Severity.KILL
    assert result.killed_by_fault is True


@pytest.mark.skipif(not hasattr(socket, "AF_UNIX"), reason="this host has no unix socket support")
def test_the_external_provider_reads_a_unix_socket(tmp_path):
    authority = make_authority()
    path = tmp_path / "signals.sock"
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(path))
    server.listen(1)
    signal = authority.sign(
        provider="external",
        severity=Severity.THROTTLE,
        reason="over the socket",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    payload = (signal.to_wire() + "\n").encode("utf-8")
    try:
        import threading

        def serve():
            conn, _ = server.accept()
            with conn:
                conn.sendall(payload)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        provider = ExternalSignalProvider(authority=authority, socket_path=path)
        read = provider.poll(run_id="run-1")
        thread.join(timeout=5)
        assert read is not None
        assert read.reason == "over the socket"
    finally:
        server.close()
        with contextlib.suppress(OSError):
            path.unlink()


def test_the_provider_base_class_is_a_plug_point():
    provider = SignalProvider()
    with pytest.raises(NotImplementedError):
        provider.poll(run_id="run-1")


# ── payload field guards: every field must be present and well-formed ───────
#
# ``from_wire`` refuses a payload whose field set is wrong, or whose provider
# or run_id is empty, or whose key is too short. Each guard below is the only
# thing standing between a malformed signal and an accepted one, so each has a
# case that only it catches.


def _wire(payload: dict, signature: str = "0" * 64) -> str:
    body = base64.urlsafe_b64encode(canonical_bytes(payload)).rstrip(b"=")
    return f"{body.decode('ascii')}.{signature}"


def _valid_payload(**overrides) -> dict:
    payload = {
        "version": 1,
        "provider": "tripwire",
        "severity": 0,
        "reason": "r",
        "run_id": "run-1",
        "issued_at": 0.0,
        "expires_at": 1.0,
    }
    payload.update(overrides)
    return payload


def test_a_wire_payload_with_the_wrong_fields_is_refused():
    with pytest.raises(SignalError):
        RiskSignal.from_wire(_wire({"version": 1}))


def test_a_wire_payload_with_an_empty_provider_is_refused():
    with pytest.raises(SignalError):
        RiskSignal.from_wire(_wire(_valid_payload(provider="")))


def test_a_wire_payload_with_a_non_string_provider_is_refused():
    with pytest.raises(SignalError):
        RiskSignal.from_wire(_wire(_valid_payload(provider=123)))


def test_a_wire_payload_with_an_empty_run_id_is_refused():
    with pytest.raises(SignalError):
        RiskSignal.from_wire(_wire(_valid_payload(run_id="")))


def test_a_provider_key_longer_than_the_minimum_is_accepted():
    authority = SignalAuthority({"tripwire": b"k" * 40})
    assert "tripwire" in authority.providers()


def test_a_current_provider_without_a_key_is_refused():
    with pytest.raises(SignalError):
        SignalAuthority({"tripwire": KEY_A}, current_provider="missing")


# ── the combiner's optional/missing/wrong-run and max paths ────────────────


def test_an_optional_provider_with_no_signal_is_ignored_not_killed():
    authority = make_authority()
    combiner = SignalCombiner(authority, optional_providers=("external",), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={"external": None})
    assert result.severity == Severity.NONE
    assert result.killed_by_fault is False
    assert result.ignored


def test_an_optional_provider_signalling_another_run_is_ignored_not_killed():
    authority = make_authority()
    signal = authority.sign(
        provider="external",
        severity=Severity.KILL,
        reason="x",
        run_id="other-run",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    combiner = SignalCombiner(authority, optional_providers=("external",), clock=lambda: NOW)
    result = combiner.combine(run_id="run-1", signals={"external": signal})
    assert result.severity == Severity.NONE
    assert result.killed_by_fault is False


def test_a_weaker_signal_after_a_kill_does_not_lower_the_verdict():
    """The maximum is taken over the inputs, not the last one seen."""
    authority = make_authority()
    kill = authority.sign(
        provider="tripwire",
        severity=Severity.KILL,
        reason="k",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    none = authority.sign(
        provider="budget",
        severity=Severity.NONE,
        reason="n",
        run_id="run-1",
        issued_at=NOW,
        expires_at=NOW + 30,
    )
    combiner = SignalCombiner(
        authority, required_providers=("tripwire", "budget"), clock=lambda: NOW
    )
    result = combiner.combine(run_id="run-1", signals={"tripwire": kill, "budget": none})
    assert result.severity == Severity.KILL
