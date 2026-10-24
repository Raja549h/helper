"""Run lifecycle state machine: exhaustive and Hypothesis tests.

Guards the functional core invariant that KILLED is absorbing, no path leads
from KILLED back to RUNNING, a kill request is honored from every state, and
unknown transitions are denied. The machine is pure (inputs to a decision,
effects as data) so every transition is directly checkable.
"""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from hypothesis.stateful import (
    RuleBasedStateMachine,
    invariant,
    rule,
)

from asl.core.lifecycle import (
    ALL_REQUESTS,
    ALL_STATES,
    COMPLETE,
    CREATED,
    DONE,
    KILL,
    KILLED,
    RUNNING,
    START,
    TransitionDenied,
    is_absorbing,
    is_terminal,
    transition,
)

STATE = st.sampled_from(ALL_STATES)
REQUEST = st.sampled_from(ALL_REQUESTS)


# ── exhaustive: every (state, request) pair ──────────────────────────────


def test_states_and_requests_are_enumerated():
    assert ALL_STATES == (CREATED, RUNNING, KILLED, DONE)
    assert ALL_REQUESTS == (START, KILL, COMPLETE)


def test_transition_table_every_pair_is_either_defined_or_denied():
    """Document the full matrix: every pair either transitions or denies."""
    # CREATED
    assert transition(CREATED, START, run="run-1").state == RUNNING
    assert transition(CREATED, KILL, run="run-1").state == KILLED
    with pytest.raises(TransitionDenied):
        transition(CREATED, COMPLETE, run="run-1")
    # RUNNING
    with pytest.raises(TransitionDenied):
        transition(RUNNING, START, run="run-1")
    assert transition(RUNNING, KILL, run="run-1").state == KILLED
    assert transition(RUNNING, COMPLETE, run="run-1").state == DONE
    # KILLED: absorbing
    assert transition(KILLED, KILL, run="run-1").state == KILLED
    with pytest.raises(TransitionDenied):
        transition(KILLED, START, run="run-1")
    with pytest.raises(TransitionDenied):
        transition(KILLED, COMPLETE, run="run-1")
    # DONE: terminal; kill moves to KILLED
    assert transition(DONE, KILL, run="run-1").state == KILLED
    with pytest.raises(TransitionDenied):
        transition(DONE, START, run="run-1")
    with pytest.raises(TransitionDenied):
        transition(DONE, COMPLETE, run="run-1")


# ── KILLED is absorbing ───────────────────────────────────────────────────


def test_killed_is_absorbing():
    assert transition(KILLED, KILL, run="run-1").state == KILLED
    for request in (START, COMPLETE):
        with pytest.raises(TransitionDenied):
            transition(KILLED, request, run="run-1")


def test_no_path_from_killed_to_running():
    """No sequence of requests can return a killed run to RUNNING."""
    assert transition(KILLED, KILL, run="run-1").state == KILLED
    with pytest.raises(TransitionDenied):
        transition(KILLED, START, run="run-1")
    with pytest.raises(TransitionDenied):
        transition(KILLED, COMPLETE, run="run-1")


def test_is_absorbing_flag():
    assert is_absorbing(KILLED) is True
    assert is_absorbing(CREATED) is False
    assert is_absorbing(RUNNING) is False
    assert is_absorbing(DONE) is False


# ── kill is honored from every state ──────────────────────────────────────


@pytest.mark.parametrize("state", ALL_STATES)
def test_kill_is_honored_from_every_state(state):
    out = transition(state, KILL, run="run-1")
    assert out.state == KILLED


# ── unknown transitions denied ────────────────────────────────────────────


def test_unknown_state_is_denied():
    with pytest.raises(TransitionDenied):
        transition("NOT_A_STATE", START, run="run-1")


def test_unknown_request_is_denied():
    with pytest.raises(TransitionDenied):
        transition(CREATED, "not_a_request", run="run-1")


# ── effects as data ───────────────────────────────────────────────────────


def test_kill_returns_cascade_effects_as_data():
    out = transition(RUNNING, KILL, run="run-42")
    assert out.state == KILLED
    kinds = [effect.kind for effect in out.effects]
    assert "terminate_process" in kinds
    assert "revoke_tokens" in kinds
    assert "write_audit" in kinds
    assert "evidence_snapshot" in kinds
    for effect in out.effects:
        assert effect.payload.get("run") == "run-42"


def test_kill_no_effects_when_already_killed():
    out = transition(KILLED, KILL, run="run-42")
    assert out.state == KILLED
    assert out.effects == ()


def test_start_has_no_effects():
    out = transition(CREATED, START, run="run-42")
    assert out.state == RUNNING
    assert out.effects == ()


def test_complete_has_no_effects():
    out = transition(RUNNING, COMPLETE, run="run-42")
    assert out.state == DONE
    assert out.effects == ()


def test_transition_is_pure_same_inputs_same_outputs():
    a = transition(RUNNING, KILL, run="run-1")
    b = transition(RUNNING, KILL, run="run-1")
    assert a == b


def test_without_a_run_id_the_placeholder_is_left_unsubstituted():
    # ``{run}`` is substituted only when a run id was supplied; with no run id
    # the effect payloads must keep the literal placeholder rather than turning
    # it into "None". (Mutation-killer for the ``if run is not None`` guard.)
    out = transition(CREATED, KILL)
    assert out.state == KILLED
    assert out.effects
    for effect in out.effects:
        assert effect.payload.get("run") == "{run}"


# ── terminal states ───────────────────────────────────────────────────────


def test_terminal_states():
    assert is_terminal(KILLED) is True
    assert is_terminal(DONE) is True
    assert is_terminal(CREATED) is False
    assert is_terminal(RUNNING) is False


# ── Hypothesis state machine ──────────────────────────────────────────────


class RunLifecycleMachine(RuleBasedStateMachine):
    """Explore every request from every reachable state and assert the
    absorbing/deny invariants hold for all explored paths."""

    def __init__(self):
        super().__init__()
        self.state = CREATED

    @rule(state=STATE, request=REQUEST)
    def any_transition(self, state, request):
        self.state = state
        try:
            transition(state, request, run="run-x")
        except TransitionDenied:
            pass  # denied transitions are expected and leave state unchanged

    @invariant()
    def killed_stays_killed(self):
        if self.state == KILLED:
            assert transition(KILLED, KILL, run="run-x").state == KILLED
            for request in (START, COMPLETE):
                with pytest.raises(TransitionDenied):
                    transition(KILLED, request, run="run-x")


TestLifecycle = RunLifecycleMachine.TestCase


# ── Hypothesis: direct property over every pair ───────────────────────────


@given(state=STATE, request=REQUEST)
def test_every_pair_transitions_or_denies(state, request):
    """Every (state, request) pair either yields a valid new state or denies.
    Never crashes, never returns RUNNING from KILLED."""
    try:
        out = transition(state, request, run="run-x")
    except TransitionDenied:
        return
    assert out.state in ALL_STATES
    if state == KILLED:
        assert out.state == KILLED  # absorbing


@given(state=STATE, request=REQUEST)
def test_kill_from_any_state_reaches_killed(state, request):
    if request == KILL:
        out = transition(state, KILL, run="run-x")
        assert out.state == KILLED
