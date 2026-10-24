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

import time
from typing import Any

from asl.core.heartbeat import KillActuator


class SoftwareKillActuator(KillActuator):
    """Stops a run by terminating its process and activating the kill state.

    ``registry`` is the core's :class:`~asl.core.kill.ProcessRegistry` (or
    anything with a ``terminate(run_id)`` method). ``kill_state`` is the core's
    :class:`~asl.core.killstate.KillStateStore` (or anything with
    ``activate(reason)``).

    The actuator reports what it actually achieved: it returns True only when
    at least one of the two steps took effect. A kill that reports success it
    did not achieve is worse than one that reports failure.
    """

    def __init__(self, *, registry: Any = None, kill_state: Any = None, clock=time.time):
        self._registry = registry
        self._kill_state = kill_state
        self._clock = clock
        self._actuated: list = []

    def actuate(self, run_id: str, reason: str) -> bool:
        """Stop the run. True when the run was actually stopped."""
        if not isinstance(run_id, str) or not run_id:
            raise ValueError("run_id must be a non-empty string")
        stopped = False
        errors: list = []

        if self._registry is not None:
            try:
                stopped = bool(self._registry.terminate(run_id)) or stopped
            except Exception as exc:
                errors.append(f"terminate: {exc}")

        if self._kill_state is not None:
            try:
                self._kill_state.activate(reason)
                stopped = True
            except Exception as exc:
                errors.append(f"kill_state: {exc}")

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
