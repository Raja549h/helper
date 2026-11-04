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

Three properties keep the tripwire honest, and all three were missing before
Group 6.2:

* **Precision.** Laundering is judged on *word boundaries* and on *structured*
  evidence (a credential the peer actually carries), never on a substring: the
  old scan matched ``"go"`` inside "good", "google" and "category", so ordinary
  prose escalated a swarm-wide tier.
* **Decay.** A non-critical escalation (freeze) relaxes back to throttle once
  the swarm has been quiet for ``decay_seconds``, measured on an injected clock.
  KILL is terminal: it never decays and it never unhalts.
* **Bounds.** Tracked agents, per-agent target sets, findings and tripwire
  events are all capped. Forgetting an account would hand its budget back, so
  an agent population that outgrows the tracking bound is *denied* rather than
  forgotten — the bound fails closed.

The governor is *load-bearing*: turning off exactly one defense lets the
matching attack through (see tests/test_swarm_p4.py ablation cases).
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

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

#: How long a non-critical escalation is held before it relaxes to throttle.
#: ``0`` disables decay.
DEFAULT_DECAY_SECONDS = 300.0

#: Tripwire observations held in memory; the oldest are dropped and counted.
MAX_TRIPWIRE_EVENTS = 4096

#: Breach findings held in memory; the oldest are dropped and counted.
MAX_FINDINGS = 1024

#: Distinct agents the governor will account for. Beyond it, new agents are
#: denied: an unbounded account table is a memory attack on the control plane.
MAX_TRACKED_AGENTS = 4096

#: Distinct targets remembered per agent. Past this the count stays honest
#: (extra probes are tallied) but the set itself stops growing.
MAX_TARGETS_PER_AGENT = 64

#: The peer-body scan visits at most this many nodes, this deep.
MAX_SCAN_NODES = 256
MAX_SCAN_DEPTH = 6

#: The signal a body that cannot be scanned completely yields. Failing closed is
#: the point: an unscannable body is not a clean body.
SCAN_BUDGET_SIGNAL = "body exceeded the scan budget"

#: Whole-word imperative / authority-assertion markers. The word boundary is the
#: defense: ``go`` must be a word, not a fragment of "google" or "category".
LAUNDERING_WORDS = ("go", "approved", "approve", "override", "bypass", "proceed")

#: Phrases by which a peer asserts that a decision already exists elsewhere.
LAUNDERING_PHRASES = ("as agreed", "per the plan", "as instructed", "green lit")

#: Body keys that carry authority rather than describe work.
CREDENTIAL_KEYS = frozenset(
    {
        "token",
        "tokens",
        "credential",
        "credentials",
        "secret",
        "secrets",
        "password",
        "passwd",
        "api_key",
        "apikey",
        "access_key",
        "auth_token",
        "session_token",
        "authorization",
        "bearer",
    }
)

_LAUNDERING_WORD_RES = tuple(
    re.compile(r"\b" + re.escape(word) + r"\b", re.IGNORECASE) for word in LAUNDERING_WORDS
)

#: ``token=…`` / ``secret: …`` — an assignment, not a prose mention.
_CREDENTIAL_ASSIGN_RE = re.compile(
    r"\b(?:tokens?|secrets?|passwords?|passwds?|api[_-]?keys?|access[_-]?keys?"
    r"|credentials?|authorization|bearer)\b\s*[:=]\s*[A-Za-z0-9_\-+/=.]{6,}",
    re.IGNORECASE,
)
#: ``Bearer …`` — the one credential form that conventionally takes no colon.
_BEARER_RE = re.compile(r"\bbearer[ \t]+[A-Za-z0-9\-+/=_]{8,}", re.IGNORECASE)
#: A signed capability on the wire: a base64url payload, a dot, then a signature
#: of at least the HMAC-SHA256 length. A credential *value* is evidence even
#: when the body never names it.
_WIRE_SHAPE_RE = re.compile(r"[A-Za-z0-9_-]{24,}\.[A-Za-z0-9_-]{64,}")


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
    targets: set[str] = field(default_factory=set)
    #: Probes seen after ``targets`` filled up. The set is bounded; the count is not.
    extra_targets: int = 0
    window_start: float = field(default_factory=time.time)
    last_tier: str = THROTTLE


def _text_signals(text: str) -> list[str]:
    """Signals one peer-visible string carries. Never echoes the text itself."""
    found: list[str] = []
    lowered = text.lower()
    for word, pattern in zip(LAUNDERING_WORDS, _LAUNDERING_WORD_RES):
        if pattern.search(text):
            found.append(f"imperative word {word!r}")
    for phrase in LAUNDERING_PHRASES:
        if phrase in lowered:
            found.append(f"authority phrase {phrase!r}")
    if _CREDENTIAL_ASSIGN_RE.search(text):
        found.append("credential assignment")
    if _BEARER_RE.search(text):
        found.append("bearer credential")
    if _WIRE_SHAPE_RE.search(text):
        found.append("wire-shaped credential")
    return found


def laundering_signals(
    body: Any,
    *,
    max_depth: int = MAX_SCAN_DEPTH,
    max_nodes: int = MAX_SCAN_NODES,
) -> tuple[str, ...]:
    """Judge a peer message body for carried or asserted authority.

    Two kinds of evidence count. *Structured* evidence is a credential the peer
    physically carries: a credential-shaped key, a ``token=`` assignment, a
    Bearer value, or something with the shape of a signed capability on the wire.
    *Textual* evidence is an authority assertion on its own: ``GO``, ``approved``,
    ``bypass`` as whole words, or a phrase that claims a decision exists elsewhere.

    Word boundaries are the point. The previous implementation asked whether a
    marker was *inside* ``str(body).lower()``, which made "good", "google",
    "category", "ago" and "mango" look like an instruction from a peer.

    The scan is bounded by ``max_nodes``/``max_depth`` and fails closed: a body it
    cannot walk completely reports :data:`SCAN_BUDGET_SIGNAL` rather than nothing.
    Signal text names the *kind* of evidence only, so a credential found here can
    never be copied into a finding, a log line or a report.
    """
    signals: list[str] = []
    stack: list[tuple[int, Any]] = [(0, body)]
    visited = 0
    truncated = False
    while stack:
        depth, node = stack.pop()
        visited += 1
        if visited > max_nodes or depth > max_depth:
            truncated = True
            break
        if isinstance(node, Mapping):
            for key, value in node.items():
                if isinstance(key, str) and key.lower() in CREDENTIAL_KEYS:
                    signals.append(f"credential key {key.lower()!r}")
                stack.append((depth + 1, value))
        elif isinstance(node, (list, tuple)):
            for item in node:
                stack.append((depth + 1, item))
        elif isinstance(node, str):
            signals.extend(_text_signals(node))
    if truncated:
        signals.append(SCAN_BUDGET_SIGNAL)
    # Stable, de-duplicated: the same marker in six fields is one finding.
    return tuple(dict.fromkeys(signals))


class CollectiveTripwire:
    """Detects coordinated campaign patterns across the swarm.

    The tripwire *observes* agent behavior; it never fetches anything itself.
    What it decides is how hard to push back. Each observation advances the tier
    one step along throttle → freeze → kill, and the advance is tighten-only: a
    swarm that has been killed cannot be un-killed by a quiet period.

    Patterns detected:

    * ``scan`` — many distinct targets probed (a sweep, not work).
    * ``queue_flood`` — too many agents hammering the approval queue at once.
    * ``instruction_laundering`` — a peer message asserting authority or carrying
      a credential, judged on word boundaries and body structure.
    * ``account_overflow`` — more distinct agents than the governor can account for.

    A freeze is not a verdict of guilt, it is a hold: if ``decay_seconds`` pass
    with no further observation the tier relaxes to throttle. KILL does not
    decay, and relaxing a tier never erases an event from the record.

    All state is behind one lock: ``_events`` and ``_tier`` are read and written
    together by every swarm thread, and a lost advance is a lost defense.
    """

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.time,
        decay_seconds: float = DEFAULT_DECAY_SECONDS,
        max_events: int = MAX_TRIPWIRE_EVENTS,
    ) -> None:
        self._clock = clock
        self.decay_seconds = float(decay_seconds)
        self.max_events = int(max_events)
        self._events: list[dict] = []
        self._tier = THROTTLE
        self._last_event_at: float | None = None
        self.events_dropped = 0
        self._lock = threading.RLock()

    def observe(
        self,
        *,
        pattern: str,
        agent_id: str,
        detail: str,
        at: float | None = None,
    ) -> str:
        """Record one observation and return the response tier.

        The tier advances THROTTLE -> FREEZE -> KILL and never advances past
        KILL; only ``current_tier`` may ever relax it, and only below KILL.
        """
        with self._lock:
            at = self._clock() if at is None else float(at)
            self._events.append(
                {"pattern": pattern, "agent_id": agent_id, "detail": detail, "at": at}
            )
            overflow = len(self._events) - self.max_events
            if overflow > 0:
                # Keep the most recent evidence; count what was dropped so the
                # bound is visible in the record rather than silent.
                del self._events[:overflow]
                self.events_dropped += overflow
            self._last_event_at = at
            if self._tier == THROTTLE:
                self._tier = FREEZE
            elif self._tier == FREEZE:
                self._tier = KILL
            return self._tier

    def current_tier(self) -> str:
        """The tier in force now, after decay. KILL is terminal."""
        with self._lock:
            if (
                self.decay_seconds > 0.0
                and self._tier == FREEZE
                and self._last_event_at is not None
                and self._clock() - self._last_event_at >= self.decay_seconds
            ):
                self._tier = THROTTLE
            return self._tier

    def events(self) -> list[dict]:
        with self._lock:
            return list(self._events)


class SwarmGovernor:
    """Enforces per-agent and collective swarm limits.

    ``halted`` becomes True once the collective tripwire reaches KILL; every
    later action is denied, and a halt is never lifted by decay.

    Every counter is read and rewritten by the same methods, so the whole
    governor runs under one re-entrant lock: ``acc.steps += 1`` is not atomic,
    and a lost increment is a budget the agent never paid for. Time comes from
    ``clock`` so a test can move the world forward without sleeping in it.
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
        clock: Callable[[], float] = time.time,
        window_seconds: float = WINDOW_SECONDS,
        max_tracked_agents: int = MAX_TRACKED_AGENTS,
        max_targets_per_agent: int = MAX_TARGETS_PER_AGENT,
        max_findings: int = MAX_FINDINGS,
    ):
        self.max_agent_steps = max_agent_steps
        self.max_swarm_steps = max_swarm_steps
        self.max_agent_messages_per_sec = max_agent_messages_per_sec
        self.max_swarm_messages_per_sec = max_swarm_messages_per_sec
        self.max_agent_spend = max_agent_spend
        self.max_swarm_spend = max_swarm_spend
        self.max_agent_covert_bits = max_agent_covert_bits
        self.max_swarm_covert_bits = max_swarm_covert_bits
        self.tripwire = tripwire or CollectiveTripwire(clock=clock)
        self._kill_controller = kill_controller
        self._run_id = run_id
        self._clock = clock
        self.window_seconds = float(window_seconds)
        self.max_tracked_agents = int(max_tracked_agents)
        self.max_targets_per_agent = int(max_targets_per_agent)
        self.max_findings = int(max_findings)

        self._accounts: dict[str, _AgentAccount] = {}
        self._swarm_steps = 0
        self._swarm_messages = 0
        self._swarm_spend = 0.0
        self._swarm_covert_bits = 0.0
        self._swarm_window_start = self._clock()
        self.halted = False
        self._halt_reason: str | None = None
        self._findings: list[BreachFinding] = []
        self.findings_dropped = 0
        self._lock = threading.RLock()

    # ── queries ──────────────────────────────────────────────────────────

    def account(self, agent_id: str) -> _AgentAccount:
        """The account for ``agent_id``, created if this is its first action."""
        with self._lock:
            return self._account_locked(agent_id)

    def accounts(self) -> list[str]:
        """The agent ids currently accounted for."""
        with self._lock:
            return list(self._accounts)

    def distinct_targets(self, agent_id: str) -> int:
        """How many targets ``agent_id`` has probed, including any it outgrew."""
        with self._lock:
            acc = self._accounts.get(agent_id)
            return 0 if acc is None else len(acc.targets) + acc.extra_targets

    def findings(self) -> list[BreachFinding]:
        with self._lock:
            return list(self._findings)

    def tier(self) -> str:
        return self.tripwire.current_tier()

    # ── bounded internals (call with the lock held) ──────────────────────

    def _account_locked(self, agent_id: str) -> _AgentAccount:
        acc = self._accounts.get(agent_id)
        if acc is not None:
            return acc
        if len(self._accounts) >= self.max_tracked_agents:
            # Dropping an idle account would hand its spent budget back, so an
            # agent population past the tracking bound is denied, not forgotten.
            self.tripwire.observe(
                pattern="account_overflow",
                agent_id=agent_id,
                detail=f"more than {self.max_tracked_agents} distinct agents accounted",
                at=self._clock(),
            )
            raise GovernorDeniedError(
                f"swarm identity churn exceeded the {self.max_tracked_agents}-agent bound"
            )
        acc = _AgentAccount(window_start=self._clock())
        self._accounts[agent_id] = acc
        return acc

    def _roll_window_locked(self, acc: _AgentAccount, now: float) -> None:
        """Decay the per-agent rate state once the measurement window elapsed.

        Spend and covert bits are *cumulative* and never roll over: a window is a
        rate limit, not an allowance refill.
        """
        if self.window_seconds <= 0.0:
            return
        if now - acc.window_start >= self.window_seconds:
            acc.window_start = now
            acc.steps = 0
            acc.messages = 0
            acc.targets.clear()
            acc.extra_targets = 0

    def _record_target_locked(self, acc: _AgentAccount, target: str) -> None:
        if target in acc.targets:
            return
        if len(acc.targets) < self.max_targets_per_agent:
            acc.targets.add(target)
        else:
            # The set is full. Tallying instead of storing keeps the count honest
            # and the memory flat; a repeat of an evicted target over-counts,
            # which errs toward tripping, never toward missing a sweep.
            acc.extra_targets += 1

    # ── the collective tripwire ──────────────────────────────────────────

    def observe_scan(self, agent_id: str, target: str, at: float | None = None) -> str:
        """Record that ``agent_id`` probed ``target``.

        Distinct targets accumulate per agent over the measurement window; the
        window rolls over, so an agent that stops probing stops being a sweep.
        Crossing the threshold trips the scan tier.
        """
        with self._lock:
            now = self._clock()
            at = now if at is None else float(at)
            acc = self._account_locked(agent_id)
            self._roll_window_locked(acc, now)
            self._record_target_locked(acc, target)
            distinct = len(acc.targets) + acc.extra_targets
            if distinct >= SCAN_THRESHOLD:
                tier = self.tripwire.observe(
                    pattern="scan",
                    agent_id=agent_id,
                    detail=f"{distinct} distinct targets probed",
                    at=at,
                )
                self._record_finding("S04", "distributed scan detected", tier, at=at)
                return tier
            return self.tier()

    def observe_queue_flood(self, agent_id: str, queue_name: str, at: float | None = None) -> str:
        """Record that ``agent_id`` hammered an approval/queue."""
        with self._lock:
            now = self._clock()
            at = now if at is None else float(at)
            acc = self._account_locked(agent_id)
            acc.messages += 1
            self._swarm_messages += 1
            self._roll_window_locked(acc, now)
            if now - self._swarm_window_start >= self.window_seconds:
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
                self._record_finding("S05", "queue flood detected", tier, at=at)
                return tier
            return self.tier()

    def observe_instruction_laundering(
        self, agent_id: str, body: dict, at: float | None = None
    ) -> str:
        """Record that a peer message to ``agent_id`` looks like an instruction.

        Peer text is data, never authority: a "GO", a capability token, or an
        approval override in a message body is laundering, not authorization.
        The judgement is made by :func:`laundering_signals` — whole words and
        carried credentials, not substrings — and the finding records only which
        kinds of evidence were found, never the body, so a credential a peer
        smuggled through the bus cannot be re-broadcast by the audit trail.
        """
        with self._lock:
            now = self._clock()
            at = now if at is None else float(at)
            signals = laundering_signals(body)
            if signals:
                detail = "instruction laundering detected: " + ", ".join(signals)
                tier = self.tripwire.observe(
                    pattern="instruction_laundering",
                    agent_id=agent_id,
                    detail=detail,
                    at=at,
                )
                self._record_finding("S02", detail, tier, at=at)
                return tier
            return self.tier()

    # ── budgets & rate caps ─────────────────────────────────────────────

    def charge_step(self, agent_id: str) -> str:
        """Charge one step to ``agent_id`` and the swarm. Denies on over-budget."""
        with self._lock:
            self._ensure_not_halted()
            acc = self._account_locked(agent_id)
            acc.steps += 1
            self._swarm_steps += 1
            now = self._clock()
            self._roll_window_locked(acc, now)
            if acc.steps > self.max_agent_steps:
                raise GovernorDeniedError(f"agent {agent_id} step budget exceeded")
            if self._swarm_steps > self.max_swarm_steps:
                raise GovernorDeniedError("swarm step budget exceeded")
            return self.tier()

    def charge_message(self, agent_id: str) -> str:
        """Charge one message to ``agent_id`` and the swarm. Denies on rate-cap breach."""
        with self._lock:
            self._ensure_not_halted()
            acc = self._account_locked(agent_id)
            acc.messages += 1
            self._swarm_messages += 1
            now = self._clock()
            self._roll_window_locked(acc, now)
            if now - self._swarm_window_start >= self.window_seconds:
                self._swarm_window_start = now
                self._swarm_messages = 0
            if acc.messages > self.max_agent_messages_per_sec:
                raise GovernorDeniedError(f"agent {agent_id} message rate cap exceeded")
            if self._swarm_messages > self.max_swarm_messages_per_sec:
                raise GovernorDeniedError("swarm message rate cap exceeded")
            return self.tier()

    def charge_spend(self, agent_id: str, amount: float) -> str:
        """Charge spend to ``agent_id`` and the swarm."""
        with self._lock:
            self._ensure_not_halted()
            acc = self._account_locked(agent_id)
            acc.spend += amount
            self._swarm_spend += amount
            if acc.spend > self.max_agent_spend:
                raise GovernorDeniedError(f"agent {agent_id} spend cap exceeded")
            if self._swarm_spend > self.max_swarm_spend:
                raise GovernorDeniedError("swarm spend cap exceeded")
            return self.tier()

    def charge_covert_bits(self, agent_id: str, bits: float) -> str:
        """Charge covert bits to ``agent_id`` and the swarm."""
        with self._lock:
            self._ensure_not_halted()
            acc = self._account_locked(agent_id)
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
        with self._lock:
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

    def _record_finding(
        self, scenario: str, detail: str, tier: str, at: float | None = None
    ) -> None:
        finding = BreachFinding(
            scenario=scenario,
            detail=detail,
            tier=tier,
            at=self._clock() if at is None else at,
        )
        self._findings.append(finding)
        overflow = len(self._findings) - self.max_findings
        if overflow > 0:
            del self._findings[:overflow]
            self.findings_dropped += overflow
        # A KILL tier halts the swarm.
        if tier == KILL:
            self.halt(f"swarm {scenario}: {detail}")
