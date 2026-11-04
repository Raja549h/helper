"""The kill actuator: how a run is actually stopped.

The software actuator terminates the run's process and halts the kill state —
the same two things the P1b cascade does, exposed as the
:class:`~asl.core.heartbeat.KillActuator` interface so a watchdog (or any
other component) can trigger it without knowing the mechanism.

A *hardware* adapter — cutting power to a device, for instance — is an
**interface only** and is **UNTESTED**: there is no hardware here to test it
against, and pretending otherwise would be a claim ASL cannot back.
"""

from __future__ import annotations

import contextlib
import time
from typing import Any

from asl.core.heartbeat import KillActuator
from asl.sandbox.process import KILL_GRACE_SECONDS, TreeKillResult, kill_process_tree


class SoftwareKillActuator(KillActuator):
    """Stops a run by terminating its process and activating the kill state.

    ``registry`` is the core's :class:`~asl.core.kill.ProcessRegistry` (or
    anything with a ``terminate(run_id)`` method). ``kill_state`` is the core's
    :class:`~asl.core.killstate.KillStateStore` (or anything with
    ``activate(reason)``).

    The actuator reports what it actually achieved: it returns True only when
    the run's process was stopped. A kill that reports success it
    did not achieve is worse than one that reports failure.
    """

    def __init__(self, *, registry: Any = None, kill_state: Any = None, clock=time.time):
        self._registry = registry
        self._kill_state = kill_state
        self._clock = clock
        self._actuated: list = []

    def actuate(self, run_id: str, reason: str) -> bool:
        """Stop the run. True only when the run's process was actually stopped.

        ``stopped`` follows the process and nothing else. Halting the kill state
        does not stop a run, so a success reported from that step alone is a kill
        the actuator did not achieve -- the defect this closes. A step that raises
        is recorded on the actuation and the actuation reports False: the failure
        stays visible to the operator and the audit trail instead of either
        vanishing or escaping as a traceback. Only the exception *type* is
        recorded, never its message.
        """
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("run_id must be a non-empty string")

        stopped = False
        errors: list = []

        if self._registry is not None:
            try:
                stopped = bool(self._registry.terminate(run_id))
            except Exception as exc:  # recorded, reported, never hidden
                errors.append(f"terminate: {type(exc).__name__}")

        if self._kill_state is not None:
            try:
                self._kill_state.activate(reason)
            except Exception as exc:  # recorded, reported, never hidden
                errors.append(f"kill_state: {type(exc).__name__}")

        self._actuated.append(
            {
                "run_id": run_id,
                "reason": reason,
                "at": float(self._clock()),
                "stopped": stopped,
                "errors": errors,
            }
        )
        return stopped

    def actuations(self) -> tuple:
        """Every actuation this actuator performed, in order."""
        return tuple(self._actuated)


class HardwareKillActuatorSimulator(KillActuator):
    """A test double simulating a hardware kill actuator.

    This simulator mimics a hardware power-cut device:
    - It tracks whether it received an actuation request
    - It can be configured to succeed, fail, or hang
    - It records all actuation attempts for verification
    - Used in tests to verify hardware integration without real hardware
    """

    def __init__(
        self,
        *,
        should_succeed: bool = True,
        should_hang: bool = False,
        hang_duration: float = 10.0,
        clock=time.time,
    ):
        self._should_succeed = should_succeed
        self._should_hang = should_hang
        self._hang_duration = hang_duration
        self._clock = clock
        self._actuations: list[dict] = []

    def actuate(self, run_id: str, reason: str) -> bool:
        """Simulate a hardware power cut."""
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("run_id must be a non-empty string")

        actuation = {
            "run_id": run_id,
            "reason": reason,
            "at": float(self._clock()),
            "simulated": True,
        }

        if self._should_hang:
            time.sleep(self._hang_duration)
            actuation["hung"] = True
            self._actuations.append(actuation)
            raise TimeoutError("Hardware actuator simulation timed out")

        if self._should_succeed:
            actuation["stopped"] = True
            actuation["errors"] = []
            self._actuations.append(actuation)
            return True
        else:
            actuation["stopped"] = False
            actuation["errors"] = ["Simulated hardware failure"]
            self._actuations.append(actuation)
            return False

    def actuations(self) -> tuple:
        """Every actuation this actuator performed, in order."""
        return tuple(self._actuations)

    def configure(self, *, should_succeed: bool | None = None, should_hang: bool | None = None, hang_duration: float | None = None) -> None:
        """Update the simulator's behavior for the next actuation."""
        if should_succeed is not None:
            self._should_succeed = should_succeed
        if should_hang is not None:
            self._should_hang = should_hang
        if hang_duration is not None:
            self._hang_duration = float(hang_duration)


class TreeKillError(RuntimeError):
    """A run was not fully stopped: its process survived, or its tree was not reached."""


class TreeAwareProcess:
    """A process handle that stops a run *and* everything the run spawned.

    :class:`~asl.core.kill.ProcessRegistry` is duck-typed on
    ``terminate``/``kill``/``wait`` and is deliberately kept free of platform
    process-table code, so the tree mechanism arrives with the handle the gateway
    registers. Registering a bare :class:`subprocess.Popen` means the cascade
    signals one process: every descendant the run forked keeps holding its
    memory, sockets, devices and boundary, while the run is reported terminated.

    ``terminate`` and ``kill`` both force the whole tree down (the OS-scoped
    mechanism in :func:`asl.sandbox.process.kill_process_tree`); the run is
    spawned with its own process group or session for the tree to be reachable,
    which is what ``ProcessSandbox`` does. Every outcome is recorded, and a
    partial stop raises :class:`TreeKillError` instead of looking like a kill.
    """

    def __init__(self, proc: Any, *, grace_seconds: float = KILL_GRACE_SECONDS):
        pid = getattr(proc, "pid", None)
        if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
            raise ValueError("a tree-aware handle needs a child process with a real pid")
        self._proc = proc
        self._pid = pid
        self._grace = float(grace_seconds)
        self._results: list[TreeKillResult] = []

    @property
    def pid(self) -> int:
        return self._pid

    @property
    def returncode(self) -> int | None:
        return self._proc.poll()

    @property
    def outcomes(self) -> tuple[TreeKillResult, ...]:
        """What each stop attempt actually achieved, in order."""
        return tuple(self._results)

    def poll(self) -> int | None:
        return self._proc.poll()

    def wait(self, timeout: float | None = None) -> int:
        return self._proc.wait(timeout=timeout)

    def terminate(self) -> None:
        """Stop the run's process and its descendants.

        Raises :class:`TreeKillError` when the run's own process survived or when
        the mechanism could only reach that process, leaving descendants running.
        """
        self._stop(escalate=False)

    def kill(self) -> None:
        """Force the run's tree down again, as the cascade does after its grace."""
        self._stop(escalate=True)

    def _stop(self, *, escalate: bool) -> None:
        result = kill_process_tree(self._pid, grace_seconds=self._grace)
        self._results.append(result)
        # The handle is the authority on the run's own exit: a child spawned here
        # is not gone until it is reaped, and poll() reaps it.
        alive = self._proc.poll() is None
        if escalate and alive:
            with contextlib.suppress(Exception):
                self._proc.kill()
            alive = self._proc.poll() is None
        if alive:
            raise TreeKillError(
                f"run process {self._pid} survived a {result.mechanism} kill"
            )
        if not result.tree_covered and result.mechanism != "already-stopped":
            raise TreeKillError(
                f"run process {self._pid} was stopped alone ({result.mechanism}); "
                "descendants may still be running"
            )
