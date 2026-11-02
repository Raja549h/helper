"""Per-agent circuit breaker.

Hardened (Group 2, item 2.5, plus the deferred bound from 2.1):
* State is keyed on the verified agent id and the store is bounded, so a flood of
  identities cannot grow it without limit.
* Failures are a sliding window of timestamps on a monotonic clock. An allowed
  call no longer clears them: alternating one success with denials used to make
  the breaker unreachable, which is the cheapest possible bypass.
* A breaching agent is quarantined first. The global kill switch only fires at an
  explicit escalation threshold -- either one agent failing far past the
  quarantine point, or enough distinct agents quarantined at once.
"""

import logging
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

from asl.safety.kill_switch import KillSwitch

logger = logging.getLogger(__name__)

#: Default window, escalation thresholds and store bound.
DEFAULT_WINDOW_SECONDS = 300.0
DEFAULT_ESCALATION_FAILURES = 15
DEFAULT_ESCALATION_AGENTS = 3
MAX_TRACKED_AGENTS = 1024


class CircuitBreaker:
    """Quarantines agents that keep being denied; halts the range only on escalation."""

    def __init__(
        self,
        kill_switch: KillSwitch,
        max_consecutive_failures: int = 5,
        escalation_failures: int = DEFAULT_ESCALATION_FAILURES,
        escalation_agents: int = DEFAULT_ESCALATION_AGENTS,
        window_seconds: float = DEFAULT_WINDOW_SECONDS,
        max_agents: int = MAX_TRACKED_AGENTS,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.kill_switch = kill_switch
        self.max_failures = max(1, int(max_consecutive_failures))
        self.escalation_failures = max(self.max_failures, int(escalation_failures))
        self.escalation_agents = max(1, int(escalation_agents))
        self.window_seconds = float(window_seconds)
        self.max_agents = max(1, int(max_agents))
        self._clock = clock
        # History is capped at the highest count that can matter, so a noisy agent
        # cannot make its own row grow without limit.
        self._history_bound = max(self.max_failures, self.escalation_failures)
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()
        self._quarantined: set[str] = set()
        self._escalated: set[str] = set()
        self._lock = threading.Lock()

    # -- recording -----------------------------------------------------------

    def record_denial(self, agent_id) -> None:
        """Record one denial for ``agent_id`` and apply the quarantine/escalation rules."""
        key = self._key(agent_id)
        now = self._clock()

        with self._lock:
            history = self._failures.get(key)
            if history is None:
                self._prune_locked(now)
                if len(self._failures) >= self.max_agents:
                    # No room and nothing expired: an identity flood gets no state,
                    # and is_quarantined() refuses this agent rather than forgetting it.
                    logger.warning(
                        "Circuit breaker store is full (%d agents tracked); "
                        "recording nothing for an untracked agent",
                        self.max_agents,
                    )
                    return
                history = deque(maxlen=self._history_bound)
                self._failures[key] = history

            cutoff = now - self.window_seconds
            while history and history[0] <= cutoff:
                history.popleft()

            history.append(now)
            self._failures.move_to_end(key)

            count = len(history)

            if count >= self.escalation_failures and key not in self._escalated:
                self._escalated.add(key)
                self._quarantined.add(key)
                logger.critical(
                    "Circuit breaker: agent %s reached %d failures; escalating to the "
                    "kill switch",
                    key,
                    count,
                )
                self.kill_switch.activate(
                    reason=f"Circuit breaker escalation: agent {key} at {count} failures."
                )
                return

            if count >= self.max_failures:
                already = key in self._quarantined
                self._quarantined.add(key)
                if not already:
                    logger.warning(
                        "Circuit breaker: agent %s quarantined after %d failures in %ss",
                        key,
                        count,
                        self.window_seconds,
                    )
                if len(self._quarantined) >= self.escalation_agents:
                    logger.critical(
                        "Circuit breaker: %d agents quarantined; escalating to the "
                        "kill switch",
                        len(self._quarantined),
                    )
                    self.kill_switch.activate(
                        reason=(
                            f"Circuit breaker escalation: {len(self._quarantined)} "
                            "agents quarantined."
                        )
                    )

    def record_success(self, agent_id) -> None:
        """Note an allowed call. Deliberately does not clear the failure window.

        A success is not evidence that the earlier denials did not happen; the
        old reset made the breaker trivially bypassable and let one agent keep
        probing between allowed calls.
        """

    # -- state ---------------------------------------------------------------

    def is_quarantined(self, agent_id) -> bool:
        key = self._key(agent_id)
        with self._lock:
            if key in self._quarantined:
                return True
            if key not in self._failures and len(self._failures) >= self.max_agents:
                return True
            return False

    def failure_count(self, agent_id) -> int:
        with self._lock:
            history = self._failures.get(self._key(agent_id))
            return len(history) if history else 0

    @property
    def agents_tracked(self) -> int:
        with self._lock:
            return len(self._failures)

    @property
    def quarantined(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._quarantined)

    @property
    def escalated(self) -> frozenset[str]:
        with self._lock:
            return frozenset(self._escalated)

    # -- helpers -------------------------------------------------------------

    @staticmethod
    def _key(agent_id) -> str:
        return "anonymous" if agent_id is None else str(agent_id)

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        stale = [
            key for key, history in self._failures.items() if not history or history[-1] <= cutoff
        ]
        for key in stale:
            # An agent can only be forgotten once it is no longer quarantined,
            # otherwise ageing the store would launder a blocked identity.
            if key in self._quarantined:
                continue
            del self._failures[key]
