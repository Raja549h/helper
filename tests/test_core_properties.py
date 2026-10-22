"""Property tests for the trusted core.

Guards invariants I1-I5 (see docs/invariants.md). Hypothesis searches for a
counterexample to each claim; the assertions only ever check that a failure is
denied, which is exactly the fail-closed property the core must hold.
"""

import atexit
import shutil
import string
import tempfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from asl.core.audit import AuditChain, verify_chain
from asl.core.canonical import canonical_hash
from asl.core.tokens import (
    BindingError,
    ExpiredError,
    ReplayError,
    SqliteConsumptionStore,
    TokenAuthority,
    TokenError,
)

KEY = b"p" * 32
NOW = 500_000.0

SETTINGS = settings(
    max_examples=30,
    deadline=None,
    suppress_health_check=[HealthCheck.too_slow, HealthCheck.function_scoped_fixture],
)

_IDENT = st.text(alphabet=string.ascii_letters + string.digits + "-_.", min_size=1, max_size=24)
_SCALARS = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(min_value=-(10**9), max_value=10**9),
    st.floats(allow_nan=False, allow_infinity=False, width=32),
    st.text(max_size=16),
)
_JSON = st.recursive(
    _SCALARS,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.dictionaries(st.text(max_size=6), children, max_size=4),
    ),
    max_leaves=8,
)

_STATE = Path(tempfile.mkdtemp(prefix="asl_core_props_"))
atexit.register(shutil.rmtree, _STATE, ignore_errors=True)


def _authority(*, with_store: bool = False) -> TokenAuthority:
    store = SqliteConsumptionStore(_STATE / "consumed.db") if with_store else None
    return TokenAuthority(KEY, store=store, clock=lambda: NOW)


def _mint(auth, agent, run, action, args, **kw):
    return auth.mint(agent_id=agent, run_id=run, action=action, arguments=args, **kw)


# ── I1: a token is bound to exactly one (agent, run, action, args) ───────────


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON)
def test_token_never_verifies_for_a_different_agent(agent, run, action, args):
    auth = _authority()
    wire = _mint(auth, agent, run, action, args).to_wire()
    auth.verify(wire, agent_id=agent, run_id=run, action=action, arguments=args)  # sanity
    with pytest.raises(BindingError):
        auth.verify(wire, agent_id=agent + "x", run_id=run, action=action, arguments=args)


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON)
def test_token_never_verifies_for_a_different_run(agent, run, action, args):
    auth = _authority()
    wire = _mint(auth, agent, run, action, args).to_wire()
    with pytest.raises(BindingError):
        auth.verify(wire, agent_id=agent, run_id=run + "x", action=action, arguments=args)


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON)
def test_token_never_verifies_for_a_different_action(agent, run, action, args):
    auth = _authority()
    wire = _mint(auth, agent, run, action, args).to_wire()
    with pytest.raises(BindingError):
        auth.verify(wire, agent_id=agent, run_id=run, action=action + "x", arguments=args)


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON, other=_JSON)
def test_token_never_verifies_for_different_arguments(agent, run, action, args, other):
    assume(canonical_hash(args) != canonical_hash(other))
    auth = _authority()
    wire = _mint(auth, agent, run, action, args).to_wire()
    with pytest.raises(BindingError):
        auth.verify(wire, agent_id=agent, run_id=run, action=action, arguments=other)


# ── I2: a token is single-use ───────────────────────────────────────────────


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON)
def test_a_consumed_token_never_verifies_again(agent, run, action, args):
    auth = _authority(with_store=True)
    wire = _mint(auth, agent, run, action, args).to_wire()
    auth.verify_and_consume(wire, agent_id=agent, run_id=run, action=action, arguments=args)
    with pytest.raises(ReplayError):
        auth.verify_and_consume(wire, agent_id=agent, run_id=run, action=action, arguments=args)


# ── I3: an expired token never verifies ─────────────────────────────────────


@SETTINGS
@given(
    agent=_IDENT,
    run=_IDENT,
    action=_IDENT,
    args=_JSON,
    ttl=st.floats(min_value=0.001, max_value=1_000, allow_nan=False, allow_infinity=False),
    extra=st.floats(min_value=0.0, max_value=1_000, allow_nan=False, allow_infinity=False),
)
def test_an_expired_token_never_verifies(agent, run, action, args, ttl, extra):
    auth = _authority()
    token = _mint(auth, agent, run, action, args, ttl_seconds=ttl)
    with pytest.raises(ExpiredError):
        auth.verify(
            token.to_wire(),
            agent_id=agent,
            run_id=run,
            action=action,
            arguments=args,
            now=token.expires_at + extra,
        )


# ── I1/I5: any single-byte change is detected ───────────────────────────────


@SETTINGS
@given(agent=_IDENT, run=_IDENT, action=_IDENT, args=_JSON, data=st.data())
def test_any_single_byte_change_to_a_token_is_detected(agent, run, action, args, data):
    auth = _authority()
    wire = _mint(auth, agent, run, action, args).to_wire()
    # A fixed-range draw mapped with %: the constraint must not depend on the
    # (per-run) token length or Hypothesis cannot replay the example.
    index = data.draw(st.integers(min_value=0, max_value=1_000_000)) % len(wire)
    replacement = "A" if wire[index] != "A" else "B"
    mutated = wire[:index] + replacement + wire[index + 1 :]
    assert mutated != wire
    with pytest.raises(TokenError):
        auth.verify(mutated, agent_id=agent, run_id=run, action=action, arguments=args)


@SETTINGS
@given(entries=st.integers(min_value=1, max_value=4), data=st.data())
def test_any_single_byte_change_to_a_log_entry_is_detected(entries, data):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "core_audit.jsonl"
        chain = AuditChain(path, KEY)
        for i in range(entries):
            chain.append("event", i=i)
        raw = path.read_bytes()
        # Fixed-range draw mapped with %: entry timestamps make len(raw) vary
        # between replays, so the constraint cannot depend on it.
        index = data.draw(st.integers(min_value=0, max_value=1_000_000)) % len(raw)
        mutated = bytearray(raw)
        mutated[index] = (mutated[index] + 1) % 256
        assert bytes(mutated) != raw
        path.write_bytes(bytes(mutated))
        status = verify_chain(path, KEY)
        assert status.ok is False, f"single-byte change at {index} was not detected"
