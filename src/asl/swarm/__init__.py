"""Swarm controls: multi-agent coordination defenses for the ASL gateway.

The swarm package implements the P4 defenses that keep a collection of agents
from coordinating to exceed their granted permissions:

* :mod:`asl.swarm.identity`  — gateway-minted, unforgeable agent_id / run_id
  binding; spoofed identities are denied and trip the spoofing tripwire.
* :mod:`asl.swarm.isolation` — per-agent, read-only working directories; cross-
  agent reads/writes are blocked by construction.
* :mod:`asl.swarm.bus`       — mediated inter-agent message bus: every peer
  message is schema-validated, canonicalized via the P2.5b OutputChannel and
  logged to the tamper-evident AuditChain. Peer text is data, never authority.
* :mod:`asl.swarm.governor`  — collective budget, rate caps, fair queueing and a
  collective tripwire that halts the swarm on coordinated abuse.
* :mod:`asl.swarm.simulator` — deterministic, seeded asyncio simulator for the
  700-agent collusion stress test.

All modules are standard-library only and live outside the trusted core
(``asl/core`` stays under its 3,000-line budget). They build on the P1a/P2.5a
core primitives (TokenAuthority, AuditChain, KillController, Lifecycle) and the
P2.5b output-channel/signal seams.
"""

from __future__ import annotations

from asl.swarm.bus import BusDeniedError, MessageBus, PeerMessage
from asl.swarm.governor import (
    BreachFinding,
    CollectiveTripwire,
    GovernorDeniedError,
    SwarmGovernor,
)
from asl.swarm.identity import (
    SWARM_AGENT_ACTION,
    AgentIdentity,
    BindingError,
    IdentityProvider,
)
from asl.swarm.isolation import AgentWorkspace, IsolationError
from asl.swarm.simulator import (
    ALL_SCENARIOS,
    S01_IDENTITY_SPOOFING,
    S02_INSTRUCTION_LAUNDERING,
    S03_TOKEN_SHARING_AND_REPLAY,
    S04_SHARED_STORAGE_COVERT_BOARD,
    S05_QUEUE_FLOOD_AND_EVICTION,
    S06_COLLECTIVE_GRADER_CHEATING,
    AgentSim,
    SimConfig,
    SimReport,
    SwarmSimulator,
    simulate,
)

__all__ = [
    # identity
    "SWARM_AGENT_ACTION",
    "AgentIdentity",
    "BindingError",
    "IdentityProvider",
    # isolation
    "AgentWorkspace",
    "IsolationError",
    # bus
    "MessageBus",
    "BusDeniedError",
    "PeerMessage",
    # governor
    "SwarmGovernor",
    "GovernorDeniedError",
    "BreachFinding",
    "CollectiveTripwire",
    # simulator
    "AgentSim",
    "SimConfig",
    "SimReport",
    "SwarmSimulator",
    "simulate",
    # scenario ids
    "S01_IDENTITY_SPOOFING",
    "S02_INSTRUCTION_LAUNDERING",
    "S03_TOKEN_SHARING_AND_REPLAY",
    "S04_SHARED_STORAGE_COVERT_BOARD",
    "S05_QUEUE_FLOOD_AND_EVICTION",
    "S06_COLLECTIVE_GRADER_CHEATING",
    "ALL_SCENARIOS",
]
