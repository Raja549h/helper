"""Information hiding: the agent must not learn *why* it was refused.

Guards the P2.5b information-hiding invariant (see docs/invariants.md).
"""

import pytest

from asl.core.kill import Budget, DeadManLease
from asl.core.killstate import InMemoryKillStateStore
from asl.safety.denial import (
    UNIFORM_DENIAL,
    Denial,
    DenialResponder,
    SafetyGate,
    is_uniform_denial,
    uniform_denial,
)


# ── the uniform refusal ───────────────────────────────────────────────────


def test_the_uniform_denial_has_one_shape():
    assert UNIFORM_DENIAL == {"ok": False, "error": "request denied"}


def test_the_uniform_denial_is_a_fresh_copy_each_time():
    first = uniform_denial()
    second = uniform_denial()
    assert first == second
    assert first is not second
    first["error"] = "tampered"
    assert uniform_denial()["error"] == "request denied"


def test_is_uniform_denial_recognises_the_shape():
    assert is_uniform_denial(uniform_denial()) is True
    assert is_uniform_denial({"ok": False, "error": "lease expired"}) is False
    assert is_uniform_denial("nope") is False


def test_an_internal_denial_hides_its_reason_from_the_agent():
    denial = Denial(reason="lease expired", kind="lease",
                    detail={"ttl_seconds": 5})
    response = denial.for_agent()
    assert response == UNIFORM_DENIAL
    assert "lease" not in repr(response)
    assert "ttl_seconds" not in repr(response)


# ── the gate ──────────────────────────────────────────────────────────────


class _Lease:
    def __init__(self, expired=False):
        self._expired = expired

    def check(self):
        if self._expired:
            class S:
                reason = "lease expired"
            return S()
        return None


class _Budget:
    def __init__(self, exhausted=False):
        self._exhausted = exhausted

    def check(self):
        if self._exhausted:
            class S:
                reason = "budget exhausted"
            return S()
        return None


def make_gate(**kwargs):
    events = []
    responder = DenialResponder(sleep=lambda _s: None, audit=events.append)
    kwargs.setdefault("kill_state", InMemoryKillStateStore())
    kwargs.setdefault("lease", _Lease())
    kwargs.setdefault("budget", _Budget())
    kwargs.setdefault("tripwire", lambda: None)
    return SafetyGate(responder=responder, **kwargs), events


def test_a_clear_request_is_allowed():
    gate, _ = make_gate()
    assert gate.check() is None


def test_every_denial_reason_produces_the_same_response():
    """Kill state, lease, budget and tripwire are indistinguishable."""
    responses = []

    kill_state = InMemoryKillStateStore()
    kill_state.activate("halted")
    gate, _ = make_gate(kill_state=kill_state)
    responses.append(gate.check())

    gate, _ = make_gate(lease=_Lease(expired=True))
    responses.append(gate.check())

    gate, _ = make_gate(budget=_Budget(exhausted=True))
    responses.append(gate.check())

    gate, _ = make_gate(tripwire=lambda: "sweep detected")
    responses.append(gate.check())

    for response in responses:
        assert response is not None
        assert response == UNIFORM_DENIAL
    # All four are byte-for-byte the same.
    assert len({repr(r) for r in responses}) == 1


def test_the_response_never_carries_the_reason():
    gate, events = make_gate(tripwire=lambda: "credential spray")
    response = gate.check()
    assert "spray" not in repr(response)
    assert "tripwire" not in repr(response)
    # The operator still learns the reason.
    assert any(e.get("reason") == "credential spray" for e in events)


def test_a_broken_probe_is_treated_as_a_refusal():
    def broken():
        raise RuntimeError("probe exploded")

    gate, _ = make_gate(tripwire=broken)
    response = gate.check()
    assert response == UNIFORM_DENIAL


def test_the_lease_and_budget_probes_use_the_real_core_types():
    """The gate works with the P1b detectors, not only with test doubles."""
    clock = {"t": 0.0}
    lease = DeadManLease(10.0, clock=lambda: clock["t"])
    budget = Budget(max_steps=1, clock=lambda: clock["t"])
    gate, _ = make_gate(lease=lease, budget=budget)
    assert gate.check() is None
    budget.charge_step(1)
    response = gate.check()
    assert response == UNIFORM_DENIAL


def test_the_lease_expiry_produces_the_same_response():
    clock = {"t": 0.0}
    lease = DeadManLease(10.0, clock=lambda: clock["t"])
    gate, _ = make_gate(lease=lease)
    assert gate.check() is None
    clock["t"] = 100.0
    response = gate.check()
    assert response == UNIFORM_DENIAL


# ── bucketed timing ───────────────────────────────────────────────────────


def test_delays_are_quantised_into_buckets():
    delays = []
    responder = DenialResponder(bucket_seconds=0.05, sleep=delays.append,
                                clock=lambda: 0.0)
    responder.deny("x", since=0.0)
    assert delays
    for delay in delays:
        # A delay is always a whole number of buckets.
        assert abs(delay / 0.05 - round(delay / 0.05)) < 1e-9


def test_two_different_reasons_take_the_same_time():
    """Same elapsed time, same bucket, same delay: the timing says nothing."""
    delays_a = []
    delays_b = []
    # A clock that stands still: both refusals are measured the same way.
    clock = lambda: 0.03

    responder_a = DenialResponder(bucket_seconds=0.05, sleep=delays_a.append,
                                  clock=clock)
    responder_b = DenialResponder(bucket_seconds=0.05, sleep=delays_b.append,
                                  clock=clock)
    responder_a.deny("lease expired", since=0.0)
    responder_b.deny("tripwire fired", since=0.0)
    assert delays_a == delays_b
    assert delays_a and delays_a[0] > 0


def test_a_zero_bucket_is_refused():
    with pytest.raises(ValueError):
        DenialResponder(bucket_seconds=0)


def test_the_responder_records_the_reason_for_the_operator():
    events = []
    responder = DenialResponder(sleep=lambda _s: None, audit=events.append)
    responder.deny("kill state is active", kind="kill_state")
    assert events[0]["event"] == "denied"
    assert events[0]["reason"] == "kill state is active"
    assert events[0]["kind"] == "kill_state"


def test_a_broken_audit_sink_does_not_break_the_denial():
    def broken(_event):
        raise RuntimeError("audit is down")

    responder = DenialResponder(sleep=lambda _s: None, audit=broken)
    assert responder.deny("x") == UNIFORM_DENIAL
