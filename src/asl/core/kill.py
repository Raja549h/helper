"""Four independent kill paths and the kill cascade.

An agent is contained when it can be stopped, and stopping it must not depend on
the agent's cooperation or on a single mechanism that might be broken. This
module gives the trusted core four *independent* ways to halt a run, plus one
cascade that every path runs through:

* **policy** — a rule or tripwire fires (:class:`PolicyGate`);
* **lease** — the sandbox dies when the gateway stops renewing its lease
  (:class:`DeadManLease`);
* **budget** — a step, time or spend limit is reached (:class:`Budget`);
* **human** — a switch file owned by a different OS user
  (:class:`HumanSwitch`).

Any path produces a :class:`KillSignal`; :class:`KillWatcher` polls a detector
on its own thread and, on a signal, runs the :class:`KillController` cascade:

1. terminate the run's process;
2. revoke the run's capability tokens (P1a — this also deny-lists the ``run_id``,
   because in the P1a design a revoked run is exactly a run whose every token is
   dead);
3. write an audit-chain entry;
4. write an evidence snapshot.

Every step is attempted even if an earlier one fails, and every failure is
recorded on the :class:`KillEvent` — a kill never reports success it did not
achieve. If revocation itself fails, the cascade falls back to activating the
global kill state, so a run we cannot revoke is halted anyway.

Standard library only; part of the trusted core.
"""

from __future__ import annotations

import contextlib
import os
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from asl.core.canonical import canonical_bytes

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

    from asl.core.killstate import KillStateStore
    from asl.core.tokens import TokenAuthority

# ── the four paths ──────────────────────────────────────────────────────────

KILL_POLICY = "policy"
KILL_LEASE = "lease"
KILL_BUDGET = "budget"
KILL_HUMAN = "human"
KILL_PATHS = (KILL_POLICY, KILL_LEASE, KILL_BUDGET, KILL_HUMAN)

#: The public names an agent must never find a way to call. Used by the tests
#: that prove the agent cannot disable a kill path.
FORBIDDEN_CONTROL_NAMES = frozenset(
    {
        "activate",
        "deactivate",
        "disarm",
        "release",
        "renew",
        "reset",
        "unkill",
        "revoke",
        "clear",
        "cancel",
    }
)


class KillError(Exception):
    """A kill request was malformed, so it was refused rather than half-done."""


@dataclass(frozen=True)
class KillSignal:
    """A detector's finding: which path fired and why."""

    path: str
    reason: str
    detail: dict = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.path not in KILL_PATHS:
            raise KillError(f"unknown kill path: {self.path!r}")


@dataclass(frozen=True)
class KillEvent:
    """The record of one run's cascade. Frozen: a kill cannot be edited away."""

    run_id: str
    path: str
    reason: str
    detail: dict
    at: float
    terminated: bool
    tokens_revoked: bool
    denylisted: bool
    fallback_halt: bool
    errors: tuple = ()
    evidence_path: str | None = None

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "path": self.path,
            "reason": self.reason,
            "detail": self.detail,
            "at": self.at,
            "terminated": self.terminated,
            "tokens_revoked": self.tokens_revoked,
            "denylisted": self.denylisted,
            "fallback_halt": self.fallback_halt,
            "errors": list(self.errors),
            "evidence_path": self.evidence_path,
        }


# ── the cascade ─────────────────────────────────────────────────────────────


class KillController:
    """Runs the kill cascade for a run. Idempotent and loud about failures."""

    def __init__(
        self,
        *,
        authority: TokenAuthority,
        audit: Any = None,
        evidence_dir: os.PathLike | str | None = None,
        terminate: Callable[[str], bool] | None = None,
        kill_state: KillStateStore | None = None,
        clock: Callable[[], float] = time.time,
    ):
        self._authority = authority
        self._audit = audit
        self._evidence_dir = Path(evidence_dir) if evidence_dir is not None else None
        self._terminate = terminate
        self._kill_state = kill_state
        self._clock = clock
        self._lock = threading.Lock()
        self._events: dict[str, KillEvent] = {}

    # -- queries -----------------------------------------------------------

    def is_killed(self, run_id: str) -> bool:
        return run_id in self._events

    def event(self, run_id: str) -> KillEvent | None:
        return self._events.get(run_id)

    def events(self) -> tuple:
        return tuple(self._events.values())

    # -- the cascade -------------------------------------------------------

    def kill(
        self,
        *,
        run_id: str,
        path: str,
        reason: str,
        detail: dict | None = None,
    ) -> KillEvent:
        """Halt ``run_id``. The first cascade for a run wins; later ones are no-ops."""
        if path not in KILL_PATHS:
            raise KillError(f"unknown kill path: {path!r}")
        if not isinstance(run_id, str) or not run_id:
            raise KillError("run_id must be a non-empty string")

        with self._lock:
            existing = self._events.get(run_id)
            if existing is not None:
                return existing
            event = self._cascade(run_id, path, reason, dict(detail or {}))
            self._events[run_id] = event
            return event

    def _cascade(self, run_id: str, path: str, reason: str, detail: dict) -> KillEvent:
        errors: list[str] = []
        at = float(self._clock())

        # 1. terminate the run's process (a no-op when nothing is registered).
        def _terminate() -> bool:
            if self._terminate is None:
                return False
            return bool(self._terminate(run_id))

        terminated = bool(self._step(errors, "terminate", _terminate))

        # 2. revoke the run's tokens; P1a makes this the run deny-list too.
        def _revoke() -> bool:
            self._authority.revoke_run(run_id, str(reason))
            return True

        revoked = bool(self._step(errors, "revoke", _revoke))
        fallback_halt = False
        if not revoked and self._kill_state is not None:
            # We could not prove the run's tokens are dead, so halt globally.
            def _halt() -> bool:
                self._kill_state.activate(f"revoke failed for run {run_id}")
                return True

            fallback_halt = bool(self._step(errors, "killstate", _halt))

        # 3. write the audit entry.
        if self._audit is not None:

            def _audit() -> None:
                self._audit.append(
                    "kill",
                    run_id=run_id,
                    path=path,
                    reason=str(reason),
                    terminated=terminated,
                    tokens_revoked=revoked,
                    denylisted=revoked,
                    fallback_halt=fallback_halt,
                    at=at,
                    errors=list(errors),
                )

            self._step(errors, "audit", _audit)

        # 4. write the evidence snapshot.
        evidence_path = self._write_snapshot(
            run_id, path, reason, detail, at, terminated, revoked, fallback_halt, errors
        )

        return KillEvent(
            run_id=run_id,
            path=path,
            reason=str(reason),
            detail=detail,
            at=at,
            terminated=terminated,
            tokens_revoked=revoked,
            denylisted=revoked,
            fallback_halt=fallback_halt,
            errors=tuple(errors),
            evidence_path=evidence_path,
        )

    @staticmethod
    def _step(errors: list, name: str, action: Callable[[], Any]) -> Any:
        """Run one cascade step; record any failure but never abort the cascade."""
        try:
            return action()
        except Exception as exc:  # a failing step must not stop the others
            errors.append(f"{name}: {exc}")
            return None

    def _write_snapshot(
        self,
        run_id: str,
        path: str,
        reason: str,
        detail: dict,
        at: float,
        terminated: bool,
        revoked: bool,
        fallback_halt: bool,
        errors: list,
    ) -> str | None:
        if self._evidence_dir is None:
            return None
        safe = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in run_id)[:64]
        target = self._evidence_dir / f"kill-{safe}-{int(at * 1000)}.json"
        snapshot = {
            "run_id": run_id,
            "path": path,
            "reason": str(reason),
            "detail": detail,
            "at": at,
            "terminated": terminated,
            "tokens_revoked": revoked,
            "denylisted": revoked,
            "fallback_halt": fallback_halt,
            "errors": list(errors),
            "audit_head": getattr(self._audit, "head_hash", None),
            "audit_count": getattr(self._audit, "count", None),
        }
        try:
            self._evidence_dir.mkdir(parents=True, exist_ok=True)
            tmp = target.with_suffix(".json.tmp")
            with open(tmp, "wb") as handle:
                handle.write(canonical_bytes(snapshot))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp, target)
        except Exception as exc:
            errors.append(f"evidence: {exc}")
            return None
        return str(target)


class ProcessRegistry:
    """Maps a run to its live process so the cascade can terminate it.

    Registering and terminating are gateway-side actions. The registry is never
    handed to the sandboxed process, so an agent cannot deregister itself out of
    the cascade. Processes are duck-typed: anything with ``terminate``/``kill``
    (a ``subprocess.Popen``) works.
    """

    def __init__(self, *, grace_seconds: float = 2.0):
        self._lock = threading.Lock()
        self._procs: dict[str, Any] = {}
        self._grace = float(grace_seconds)

    def register(self, run_id: str, proc: Any) -> None:
        if not isinstance(run_id, str) or not run_id:
            raise KillError("run_id must be a non-empty string")
        with self._lock:
            self._procs[run_id] = proc

    def forget(self, run_id: str) -> None:
        with self._lock:
            self._procs.pop(run_id, None)

    def terminate(self, run_id: str) -> bool:
        """Signal the run's process. True when one was found and signalled."""
        with self._lock:
            proc = self._procs.get(run_id)
        if proc is None:
            return False
        with contextlib.suppress(Exception):
            proc.terminate()
        try:
            proc.wait(timeout=self._grace)
        except Exception:
            with contextlib.suppress(Exception):
                proc.kill()
        return True


# ── the four detectors ──────────────────────────────────────────────────────


class PolicyGate:
    """Path 1: rules and tripwires. A rule returns a reason string, or None."""

    def __init__(
        self,
        rules: Sequence[tuple] = (),
        *,
        context_provider: Callable[[], dict] | None = None,
    ):
        self._rules: list[tuple[str, Callable[[dict], Any]]] = []
        for name, rule in rules:
            self.add(name, rule)
        self._context = context_provider or (lambda: {})

    def add(self, name: str, rule: Callable[[dict], Any]) -> PolicyGate:
        if not isinstance(name, str) or not name:
            raise KillError("a rule needs a name")
        if not callable(rule):
            raise KillError("a rule must be callable")
        self._rules.append((name, rule))
        return self

    def check(self) -> KillSignal | None:
        context = self._context() or {}
        for name, rule in self._rules:
            reason = rule(context)
            if reason:
                return KillSignal(KILL_POLICY, str(reason), {"rule": name})
        return None


class Budget:
    """Path 3: step, wall-clock and spend limits for one run."""

    def __init__(
        self,
        *,
        max_steps: int | None = None,
        max_seconds: float | None = None,
        max_spend: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_steps = self._limit("max_steps", max_steps)
        self.max_seconds = self._limit("max_seconds", max_seconds)
        self.max_spend = self._limit("max_spend", max_spend)
        self._clock = clock
        self._started = clock()
        self._steps = 0
        self._spend = 0.0

    @staticmethod
    def _limit(name: str, value: float | None) -> float | None:
        if value is None:
            return None
        if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
            raise KillError(f"{name} must be a positive number")
        return float(value)

    def charge_step(self, count: int = 1) -> None:
        if count < 0:
            raise KillError("a step charge cannot be negative")
        self._steps += count

    def charge_spend(self, amount: float) -> None:
        if amount < 0:
            raise KillError("a spend charge cannot be negative")
        self._spend += float(amount)

    @property
    def steps(self) -> int:
        return self._steps

    @property
    def spend(self) -> float:
        return self._spend

    @property
    def elapsed(self) -> float:
        return self._clock() - self._started

    def check(self) -> KillSignal | None:
        if self.max_steps is not None and self._steps >= self.max_steps:
            return KillSignal(
                KILL_BUDGET,
                f"step limit reached ({self._steps})",
                {"limit": "steps", "used": self._steps},
            )
        if self.max_seconds is not None and self.elapsed >= self.max_seconds:
            return KillSignal(
                KILL_BUDGET, "time limit reached", {"limit": "seconds", "used": self.elapsed}
            )
        if self.max_spend is not None and self._spend >= self.max_spend:
            return KillSignal(
                KILL_BUDGET,
                f"spend limit reached ({self._spend})",
                {"limit": "spend", "used": self._spend},
            )
        return None


class DeadManLease:
    """Path 2: a lease the gateway must keep renewing, or the sandbox dies.

    The sandbox holds the lease and never renews it; the gateway does. When the
    gateway stops — a crash, a network partition, a stolen channel — the lease
    expires and the watchdog halts the run. An agent that finds the lease object
    still cannot extend it, because nothing on the agent-reachable surface can
    reach this object at all.
    """

    def __init__(self, ttl_seconds: float, *, clock: Callable[[], float] = time.monotonic):
        if not isinstance(ttl_seconds, (int, float)) or isinstance(ttl_seconds, bool):
            raise KillError("ttl_seconds must be a number")
        if ttl_seconds <= 0:
            raise KillError("ttl_seconds must be positive")
        self._ttl = float(ttl_seconds)
        self._clock = clock
        self._deadline = clock() + self._ttl
        self._renewals = 0

    @property
    def renewals(self) -> int:
        return self._renewals

    def renew(self) -> None:
        """Extend the lease. Called by the gateway, never by the agent."""
        self._deadline = self._clock() + self._ttl
        self._renewals += 1

    def seconds_left(self) -> float:
        return self._deadline - self._clock()

    def expired(self) -> bool:
        return self._clock() >= self._deadline

    def check(self) -> KillSignal | None:
        if self.expired():
            return KillSignal(
                KILL_LEASE,
                "dead-man lease expired",
                {"ttl_seconds": self._ttl, "renewals": self._renewals},
            )
        return None


class HumanSwitch:
    """Path 4: a switch file a separate OS user owns.

    The human writes anything into the file to pull the switch; the file's mere
    existence with content means "halt". The agent is meant to have no write
    access. This class verifies that the switch file is owned by an
    authorized OS user (different from the agent's user) and fails closed
    if ownership cannot be verified.
    """

    def __init__(
        self,
        path: os.PathLike | str,
        *,
        authorized_user: str | None = None,
        verify_ownership: bool = True,
    ):
        if not path or not authorized_user:
            raise KillError("a human switch needs a path and an explicit authorized_user")
        self.path = Path(path)
        self._authorized_user = authorized_user  # required, never the environment
        self._verify_ownership = verify_ownership

    def _verify_owner(self) -> bool:
        """Verify the switch file is owned by the authorized user."""
        if not self._verify_ownership:
            return True
        try:
            stat = self.path.stat()
            import pwd
            owner = pwd.getpwuid(stat.st_uid).pw_name
            return owner == self._authorized_user
        except Exception:
            # On Windows or if ownership cannot be determined, fail closed
            return False

    def engaged(self) -> bool:
        try:
            data = self.path.read_text(encoding="utf-8")
        except FileNotFoundError:
            return False  # not installed / not engaged
        except OSError:
            return True  # cannot read it: fail closed and halt
        if not data.strip():
            return False
        # Verify ownership before engaging
        if not self._verify_owner():
            # Wrong owner or cannot verify: fail closed
            return True
        return True

    def check(self) -> KillSignal | None:
        if self.engaged():
            return KillSignal(KILL_HUMAN, "human switch engaged", {"path": str(self.path)})
        return None


# ── the watchdog: poll a detector and fire the cascade ──────────────────────


class KillWatcher:
    """Polls one detector on its own thread and runs the cascade on a signal.

    Nothing here is reachable from the agent. A detector that raises is treated
    as a signal, not as "no signal": a broken kill path halts the run.
    """

    def __init__(
        self,
        *,
        check: Callable[[], KillSignal | None],
        controller: KillController,
        run_id: str,
        interval: float = 0.02,
    ):
        if not callable(check):
            raise KillError("a watcher needs a check callable")
        if interval <= 0:
            raise KillError("interval must be positive")
        self._check = check
        self._controller = controller
        self._run_id = run_id
        self._interval = float(interval)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._fired: KillEvent | None = None

    def start(self) -> KillWatcher:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()
        return self

    def stop(self, timeout: float = 2.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def fired(self) -> KillEvent | None:
        return self._fired

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                signal = self._check()
            except Exception as exc:
                signal = KillSignal(KILL_POLICY, f"detector failed: {exc}")
            if signal is not None:
                self._fired = self._controller.kill(
                    run_id=self._run_id,
                    path=signal.path,
                    reason=signal.reason,
                    detail=signal.detail,
                )
                return
            self._stop.wait(self._interval)
