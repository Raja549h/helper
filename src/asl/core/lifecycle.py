"""Functional core: the run lifecycle as an explicit state machine.

The decision logic here is *pure*: given a state and a request it returns a new
state plus a list of *effects as data*. No I/O happens in this module — an
edge layer (the gateway, the kill controller, the audit chain) interprets the
effects. This makes the machine exhaustively testable and easy to re-implement
in another language.

States
------
CREATED   the run exists but has not started
RUNNING   the run is executing
KILLED    the run has been halted (absorbing)
DONE      the run completed normally (terminal)

Requests
--------
start   begin a run (CREATED -> RUNNING)
kill    halt a run, honored from every state
complete a run finishes normally (RUNNING -> DONE)

KILLED is absorbing: once a run is killed it can never leave KILLED, and there
is no path from KILLED back to RUNNING. Unknown transitions are denied.
Standard library only; part of the trusted core.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Optional, Tuple

# ── states ──────────────────────────────────────────────────────────────────

CREATED: Final[str] = "CREATED"
RUNNING: Final[str] = "RUNNING"
KILLED: Final[str] = "KILLED"
DONE: Final[str] = "DONE"

ALL_STATES: Final[Tuple[str, ...]] = (CREATED, RUNNING, KILLED, DONE)

# Terminal states: no request (other than kill, which stays put) leaves them.
TERMINAL_STATES: Final[Tuple[str, ...]] = (KILLED, DONE)

# ── requests ────────────────────────────────────────────────────────────────

START: Final[str] = "start"
KILL: Final[str] = "kill"
COMPLETE: Final[str] = "complete"

ALL_REQUESTS: Final[Tuple[str, ...]] = (START, KILL, COMPLETE)


class TransitionDenied(Exception):
    """A transition request is not permitted from the current state."""


@dataclass(frozen=True)
class Effect:
    """One side-effect of a transition, expressed as data.

    ``kind`` names the effect; ``payload`` holds whatever an edge layer needs to
    act on it. Nothing here performs I/O.
    """

    kind: str
    payload: dict


@dataclass(frozen=True)
class Transition:
    """The outcome of one transition request."""

    state: str
    effects: Tuple[Effect, ...]


# ── transition table ────────────────────────────────────────────────────────
#
# Every entry maps (state, request) -> (new_state, effects). Anything absent is
# denied. KILLED is absorbing: the only transition out of KILLED is kill ->
# KILLED (a no-op). There is no KILLED -> RUNNING entry.

_CASCADE_EFFECTS = (
    Effect("terminate_process", {"run": "{run}"}),
    Effect("revoke_tokens", {"run": "{run}"}),
    Effect("write_audit", {"run": "{run}"}),
    Effect("evidence_snapshot", {"run": "{run}"}),
)


def _effects_for(run: str, kinds) -> Tuple[Effect, ...]:
    out = []
    for kind in kinds:
        payload = {"run": run}
        out.append(Effect(kind, dict(payload)))
    return tuple(out)


# Build the table programmatically so the absorbing/deny properties are obvious.

_TRANSITIONS: dict[tuple[str, str], tuple[str, Tuple[Effect, ...]]] = {}

# CREATED
_TRANSITIONS[(CREATED, START)] = (RUNNING, ())
_TRANSITIONS[(CREATED, KILL)] = (
    KILLED,
    _effects_for("{run}", ("terminate_process", "revoke_tokens", "write_audit",
                           "evidence_snapshot")),
)
# RUNNING
_TRANSITIONS[(RUNNING, KILL)] = (
    KILLED,
    _effects_for("{run}", ("terminate_process", "revoke_tokens", "write_audit",
                           "evidence_snapshot")),
)
_TRANSITIONS[(RUNNING, COMPLETE)] = (DONE, ())
# KILLED: absorbing. kill -> KILLED is a no-op (honored, no new effects).
_TRANSITIONS[(KILLED, KILL)] = (KILLED, ())
# DONE: terminal; kill moves it to KILLED.
_TRANSITIONS[(DONE, KILL)] = (
    KILLED,
    _effects_for("{run}", ("write_audit", "evidence_snapshot")),
)


def _substitute(run: str, effects: Tuple[Effect, ...]) -> Tuple[Effect, ...]:
    """Replace ``{run}`` placeholders in effect payloads."""
    substituted = []
    for effect in effects:
        payload = {k: (v.format(run=run) if isinstance(v, str) else v)
                   for k, v in effect.payload.items()}
        substituted.append(Effect(effect.kind, payload))
    return tuple(substituted)


def transition(state: str, request: str, *,
               run: Optional[str] = None) -> Transition:
    """Apply ``request`` to ``state``. Pure: returns (new_state, effects).

    Raises :class:`TransitionDenied` for an unknown state, an unknown request,
    or a (state, request) pair with no table entry — including every attempt to
    leave KILLED except the kill -> KILLED no-op, and every attempt to reach
    RUNNING from KILLED.
    """
    if state not in ALL_STATES:
        raise TransitionDenied(f"unknown state: {state!r}")
    if request not in ALL_REQUESTS:
        raise TransitionDenied(f"unknown request: {request!r}")
    key = (state, request)
    if key not in _TRANSITIONS:
        raise TransitionDenied(
            f"no transition from {state!r} on {request!r}: denied")
    new_state, effects = _TRANSITIONS[key]
    if run is not None:
        effects = _substitute(run, effects)
    return Transition(state=new_state, effects=effects)


def is_terminal(state: str) -> bool:
    return state in TERMINAL_STATES


def is_absorbing(state: str) -> bool:
    return state == KILLED
