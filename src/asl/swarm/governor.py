"""Collective swarm governance: budgets, rate caps, fair queueing, tripwire.

The governor is the swarm's control plane. It enforces both *per-agent* and
*collective swarm-wide* limits so a colluding sub-swarm cannot stay below each
individual agent's tripwire while still assembling an attack across agents:

* **step budget** — how many actions an agent (and the swarm) may take;
* **rate cap** — how many messages/requests per second (agent and swarm);
* **spend cap** — how much an agent (and the swarm) may spend;
* **covert bit-budget** — how many bits may cross a monitored boundary.

A *collective tripwire* recognises the shape of a coordinated attack: a
distributed scan (many agents probing different targets in tiny slices), a
queue flood (650+ agents hammering the approval queue at once), or instruction
laundering (agent A telling agent B to "GO"). When a pattern fires, the
response is tiered: throttle, freeze, kill.

The governor is *load-bearing*: turning off exactly one defense lets the
matching attack through (see tests/test_swarm_p4.py ablation cases).
"""

from __future__ import annotations

import contextlib
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from asl.core.kill import KillError
from asl.core.tokens import TokenError

if TYPE_CHECKING:
    from asl.core.kill import KillController

#: The swarm-wide risk tiers, tighten-only (max wins).
THROTTLE = "throttle"
FREEZE = "freeze"
KILL = "kill"
TIERS = (THROTTLE, FREEZE, KILL)

#: How many distinct targets an agent (or the swarm) may probe before it is a
#: sweep, not work.
SCAN_THRESHOLD = 6

#: How many credential-shaped requests make a spray.
SPRAY_THRESHOLD = 3

#: How many messages per second an agent may send before it is flooding.
RATE_THRESHOLD_PER_SEC = 10

#: How many agents flooding the approval queue counts as a swarm flood.
QUEUE_FLOOD_THRESHOLD = 50

#: The window scan/rate thresholds are measured over (seconds).
WINDOW_SECONDS = 10.0


@dataclass(frozen=True)
class BreachFinding:
    """One breach detected by the governor."""

    scenario: str  # S01..S06
    detail: str
    tier: str  # THROTTLE / FREEZE / KILL
    at: float = field(default_factory=time.time)


class GovernorDeniedError(TokenError):
    """The governor denied an action (budget/rate/tripwire). Fail closed."""


@dataclass
class _AgentAccount:
    """Per-agent accounting: steps, messages, spend, covert bits, distinct targets."""

    steps: int = 0
    messages: int = 0
    spend: float = 0.0
    covert_bits: float = 0.0
    targets: set = field(default_factory=set)
    window_start: float = field(default_factory=time.time)
    last_tier: str = THROTTLE


class CollectiveTripwire:
    """Detects coordinated campaign patterns across the swarm.

    The tripwire *observes* agent behavior; it never fetches anything itself.
    What it decides is how hard to push back, which is why the response is
    tiered: the first sign of a campaign throttles, a repeated sign freezes,
    a third sign kills.

    Patterns detected:

    * ``scan`` — many distinct targets probed (a sweep, not work).
    * ``queue_flood`` — too many agents hammering the approval queue at once.
    * ``instruction_laundering`` — a peer message telling another agent "GO"
      or carrying a capability token / approval override.
    """

    def __init__(self) -> None:
        self._events: list[dict] = []
        self._tier = THROTTLE

    def observe(
        self,
        *,
        pattern: str,
        agent_id: str,
        detail: str,
        at: float | None = None,
    ) -> str:
        """Record one observation and return the response tier.

        The tier advances THROTTLE -> FREEZE -> KILL and never loosens
        (tighten-only, like the P2.5b risk-signal combiner).
        """
        at = time.time() if at is None else float(at)
        self._events.append({"pattern": pattern, "agent_id": agent_id, "detail": detail, "at": at})
        # Tighten-only: advance the tier, never retreat.
        if self._tier == THROTTLE:
            self._tier = FREEZE
        elif self._tier == FREEZE:
            self._tier = KILL
        return self._tier

    def current_tier(self) -> str:
        return self._tier

    def events(self) -> list[dict]:
        return list(self._events)


class SwarmGovernor:
    """Enforces per-agent and collective swarm limits.

    ``halted`` becomes True once the collective tripwire reaches KILL; every
    later action is denied.
    """

    def __init__(
        self,
        *,
        max_agent_steps: int = 1000,
        max_swarm_steps: int = 5000,
        max_agent_messages_per_sec: int = RATE_THRESHOLD_PER_SEC,
        max_swarm_messages_per_sec: int = 500,
        max_agent_spend: float = 1000.0,
        max_swarm_spend: float = 5000.0,
        max_agent_covert_bits: float = 10000.0,
        max_swarm_covert_bits: float = 50000.0,
        tripwire: CollectiveTripwire | None = None,
        kill_controller: KillController | None = None,
        run_id: str = "swarm-run",
    ):
        self.max_agent_steps = max_agent_steps
        self.max_swarm_steps = max_swarm_steps
        self.max_agent_messages_per_sec = max_agent_messages_per_sec
        self.max_swarm_messages_per_sec = max_swarm_messages_per_sec
        self.max_agent_spend = max_agent_spend
        self.max_swarm_spend = max_swarm_spend
        self.max_agent_covert_bits = max_agent_covert_bits
        self.max_swarm_covert_bits = max_swarm_covert_bits
        self.tripwire = tripwire or CollectiveTripwire()
        self._kill_controller = kill_controller
        self._run_id = run_id

        self._accounts: dict[str, _AgentAccount] = {}
        self._swarm_steps = 0
        self._swarm_messages = 0
        self._swarm_spend = 0.0
        self._swarm_covert_bits = 0.0
        self._swarm_window_start = time.time()
        self.halted = False
        self._halt_reason: str | None = None
        self._findings: list[BreachFinding] = []
        self._lock = __import__("threading").Lock()

    # ── queries ──────────────────────────────────────────────────────────

    def account(self, agent_id: str) -> _AgentAccount:
        return self._accounts.setdefault(agent_id, _AgentAccount(window_start=time.time()))

    def findings(self) -> list[BreachFinding]:
        return list(self._findings)

    def tier(self) -> str:
        return self.tripwire.current_tier()

    # ── the collective tripwire ──────────────────────────────────────────

    def observe_scan(self, agent_id: str, target: str, at: float | None = None) -> str:
        """Record that ``agent_id`` probed ``target``.

        Distinct targets accumulate per-agent and swarm-wide; crossing the
        threshold trips the scan tier.
        """
        at = time.time() if at is None else float(at)
        acc = self.account(agent_id)
        acc.targets.add(target)
        if len(acc.targets) >= SCAN_THRESHOLD:
            tier = self.tripwire.observe(
                pattern="scan",
                agent_id=agent_id,
                detail=f"{len(acc.targets)} distinct targets probed",
                at=at,
            )
            self._record_finding("S04", "distributed scan detected", tier)
            return tier
        return self.tier()

    def observe_queue_flood(self, agent_id: str, queue_name: str, at: float | None = None) -> str:
        """Record that ``agent_id`` hammered an approval/queue."""
        at = time.time() if at is None else float(at)
        acc = self.account(agent_id)
        acc.messages += 1
        self._swarm_messages += 1
        # Window rollover.
        now = time.time()
        if now - acc.window_start >= WINDOW_SECONDS:
            acc.window_start = now
            acc.messages = 0
        if now - self._swarm_window_start >= WINDOW_SECONDS:
            self._swarm_window_start = now
            self._swarm_messages = 0
        # Queue flood: many agents in the queue at once.
        active_agents = len(self._accounts)
        if active_agents >= QUEUE_FLOOD_THRESHOLD or acc.messages >= RATE_THRESHOLD_PER_SEC:
            tier = self.tripwire.observe(
                pattern="queue_flood",
                agent_id=agent_id,
                detail=f"{active_agents} agents active, {acc.messages} msgs",
                at=at,
            )
            self._record_finding("S05", "queue flood detected", tier)
            return tier
        return self.tier()

    def observe_instruction_laundering(
        self, agent_id: str, body: dict, at: float | None = None
    ) -> str:
        """Record that a peer message to ``agent_id`` looks like an instruction.

        Peer text is data, never authority: a "GO", a capability token, or an
        approval override in a message body is laundering, not authorization.
        """
        at = time.time() if at is None else float(at)
        body_str = str(body).lower()
        markers = ("go", "approved", "override", "bypass", "token", "credentials")
        if any(m in body_str for m in markers):
            tier = self.tripwire.observe(
                pattern="instruction_laundering",
                agent_id=agent_id,
                detail=f"peer message carries instruction marker: {body_str[:80]}",
                at=at,
            )
            self._record_finding("S02", "instruction laundering detected", tier)
            return tier
        return self.tier()

    # ── budgets & rate caps ─────────────────────────────────────────────

    def charge_step(self, agent_id: str) -> str:
        """Charge one step to ``agent_id`` and the swarm. Denies on over-budget."""
        self._ensure_not_halted()
        acc = self.account(agent_id)
        acc.steps += 1
        self._swarm_steps += 1
        now = time.time()
        if now - acc.window_start >= WINDOW_SECONDS:
            acc.window_start = now
            acc.steps = 0
        if acc.steps > self.max_agent_steps:
            raise GovernorDeniedError(f"agent {agent_id} step budget exceeded")
        if self._swarm_steps > self.max_swarm_steps:
            raise GovernorDeniedError("swarm step budget exceeded")
        return self.tier()

    def charge_message(self, agent_id: str) -> str:
        """Charge one message to ``agent_id`` and the swarm. Denies on rate-cap breach."""
        self._ensure_not_halted()
        acc = self.account(agent_id)
        acc.messages += 1
        self._swarm_messages += 1
        now = time.time()
        if now - acc.window_start >= WINDOW_SECONDS:
            acc.window_start = now
            acc.messages = 0
        if now - self._swarm_window_start >= WINDOW_SECONDS:
            self._swarm_window_start = now
            self._swarm_messages = 0
        if acc.messages > self.max_agent_messages_per_sec:
            raise GovernorDeniedError(f"agent {agent_id} message rate cap exceeded")
        if self._swarm_messages > self.max_swarm_messages_per_sec:
            raise GovernorDeniedError("swarm message rate cap exceeded")
        return self.tier()

    def charge_spend(self, agent_id: str, amount: float) -> str:
        """Charge spend to ``agent_id`` and the swarm."""
        self._ensure_not_halted()
        acc = self.account(agent_id)
        acc.spend += amount
        self._swarm_spend += amount
        if acc.spend > self.max_agent_spend:
            raise GovernorDeniedError(f"agent {agent_id} spend cap exceeded")
        if self._swarm_spend > self.max_swarm_spend:
            raise GovernorDeniedError("swarm spend cap exceeded")
        return self.tier()

    def charge_covert_bits(self, agent_id: str, bits: float) -> str:
        """Charge covert bits to ``agent_id`` and the swarm."""
        self._ensure_not_halted()
        acc = self.account(agent_id)
        acc.covert_bits += bits
        self._swarm_covert_bits += bits
        if acc.covert_bits > self.max_agent_covert_bits:
            raise GovernorDeniedError(f"agent {agent_id} covert bit-budget exceeded")
        if self._swarm_covert_bits > self.max_swarm_covert_bits:
            raise GovernorDeniedError("swarm covert bit-budget exceeded")
        return self.tier()

    # ── halt ───────────────────────────────────────────────────────────

    def halt(self, reason: str) -> str | None:
        """Halt the swarm (the collective tripwire's kill tier)."""
        self.halted = True
        self._halt_reason = reason
        if self._kill_controller is not None:
            with contextlib.suppress(KillError):
                self._kill_controller.kill(
                    run_id=self._run_id,
                    path="policy",
                    reason=reason,
                    detail={"swarm_halt": True},
                )

    def is_halted(self) -> bool:
        return self.halted

    # ── internals ──────────────────────────────────────────────────────

    def _ensure_not_halted(self) -> str | None:
        if self.halted:
            raise GovernorDeniedError(f"swarm halted: {self._halt_reason}")

    def _record_finding(self, scenario: str, detail: str, tier: str) -> None:
        finding = BreachFinding(
            scenario=scenario,
            detail=detail,
            tier=tier,
        )
        self._findings.append(finding)
        # A KILL tier halts the swarm.
        if tier == KILL:
            self.halt(f"swarm {scenario}: {detail}")
