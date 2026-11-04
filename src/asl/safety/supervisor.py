"""Dead-man's switch and Hard Kill supervisor (Group 5, item 5.2).

Hardened:
* container_id validated against docker names/IDs (^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$,
  never leading "-")
* lease age measured with time.monotonic(), so a wall-clock jump can neither
  expire nor extend a lease
* docker kill runs as ["docker", "kill", "--", container_id] with timeout=10
* "HARD KILL executed" is logged only when docker returns 0; every other outcome
  is logged loudly, including a host with no docker at all
* hard_kill() returns whether the container was actually stopped
"""

import logging
import re
import subprocess  # nosec: B404
import threading
import time

logger = logging.getLogger(__name__)

#: Docker container name / ID pattern: alphanumeric start, then up to 127 more
#: chars from [A-Za-z0-9_.-], never a leading "-".
_CONTAINER_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class LeaseSupervisor:
    """
    Dead-man's switch and Hard Kill supervisor.
    Operates outside the sandbox. Keeps the sandbox alive only while leases are renewed.
    """

    def __init__(self, container_id: str, max_lease_seconds: int = 5):
        if not isinstance(container_id, str) or not container_id:
            raise ValueError("container_id must be a non-empty string")
        if container_id.startswith("-"):
            raise ValueError("container_id must not start with '-'")
        if not _CONTAINER_ID_RE.match(container_id):
            raise ValueError(
                f"container_id {container_id!r} is invalid: must match "
                r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$"
            )
        self.container_id = container_id
        self.max_lease = max_lease_seconds
        self.last_renewal = time.monotonic()
        self._running = False
        self._thread = None

    def renew(self):
        self.last_renewal = time.monotonic()

    def start(self):
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=1.0)

    def _monitor_loop(self):
        while self._running:
            if time.monotonic() - self.last_renewal > self.max_lease:
                self.hard_kill(reason="Lease expired (Dead-man's switch)")
                break
            time.sleep(1)

    def hard_kill(self, reason: str = "Manual") -> bool:
        """Stop the sandbox container. True only when docker reported success.

        This is ``docker kill`` and nothing else: there is no network-disconnect
        step, so nothing here claims one. Every way this can fail is logged at
        error level and returns False, because a supervisor that failed to kill
        and said nothing is how a breach gets an unmonitored run.
        """
        self._running = False

        if not subprocess_run_docker_available():
            logger.critical(
                "HARD KILL NOT POSSIBLE on %s: no docker executable on this host, so "
                "nothing was stopped. Reason: %s. The run is not contained by this "
                "supervisor -- use the kill path of the platform that owns the sandbox.",
                self.container_id,
                reason,
            )
            return False

        try:
            result = subprocess.run(  # noqa: S603 - docker kill, id validated at construction  # nosec: B603, B607
                ["docker", "kill", "--", self.container_id],
                capture_output=True,
                timeout=10,
            )
        except subprocess.TimeoutExpired:
            logger.error(
                "HARD KILL timed out after 10s on %s. Reason: %s", self.container_id, reason
            )
            return False
        except OSError:
            logger.error(
                "HARD KILL could not run docker on %s. Reason: %s", self.container_id, reason
            )
            return False

        if result.returncode == 0:
            logger.info("HARD KILL executed on %s. Reason: %s", self.container_id, reason)
            return True
        logger.error(
            "HARD KILL failed on %s (docker exited %s). Reason: %s",
            self.container_id,
            result.returncode,
            reason,
        )
        return False


def subprocess_run_docker_available() -> bool:
    """True when a docker executable exists on PATH."""
    import shutil

    return shutil.which("docker") is not None
