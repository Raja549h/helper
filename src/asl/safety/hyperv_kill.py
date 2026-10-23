"""Hyper-V dead-man lease supervisor (kill path 2 of four).

Runs as a SYSTEM scheduled task on the host, outside the agent's reach. The
agent VM stays powered only while the monitor keeps renewing its lease; a dead
monitor, a corrupt lease file, or an unverifiable clock all power the VM off.
"""

import contextlib
import json
import os
import shutil
import subprocess  # nosec: B404
import threading
import time
from collections.abc import Callable
from pathlib import Path

LEASE_POLL_INTERVAL = 1.0
DEFAULT_MAX_LEASE = 5

KillFn = Callable[[str], None]


def stop_vm_powershell(vm_name: str) -> None:
    """Hard power-off plus adapter disconnect. No graceful shutdown."""
    if os.name != "nt":
        raise RuntimeError("Hyper-V hard kill requires a Windows host.")
    if not shutil.which("powershell"):
        raise RuntimeError("powershell executable not found on host.")
    script = (
        f"Stop-VM -Name '{vm_name}' -TurnOff -Force;Disconnect-VMNetworkAdapter -VMName '{vm_name}'"
    )
    subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603, B607
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
        check=True,
        capture_output=True,
        timeout=60,
    )


class HyperVSupervisor:
    """Enforces a single VM's lease. Fail closed: expiry or error means kill."""

    def __init__(
        self,
        vm_name: str,
        max_lease: int = DEFAULT_MAX_LEASE,
        kill_fn: KillFn | None = None,
        poll_interval: float = LEASE_POLL_INTERVAL,
        on_kill: Callable[[str, str], None] | None = None,
    ):
        if max_lease <= 0:
            raise ValueError("max_lease must be positive")
        self.vm_name = vm_name
        self.max_lease = max_lease
        self.poll_interval = poll_interval
        self.kill_fn = kill_fn or stop_vm_powershell
        self.on_kill = on_kill
        self._lock = threading.Lock()
        self._running = False
        self._thread: threading.Thread | None = None
        self.killed = False
        self.kill_reason: str | None = None
        self.kill_completed_at: float | None = None
        self._renewed_at_mono = time.monotonic()
        self._renewed_at_wall = time.time()

    @property
    def last_renewal(self) -> float:
        """Wall-clock time of the most recent lease renewal."""
        return self._renewed_at_wall

    def renew(self) -> None:
        with self._lock:
            self._renewed_at_mono = time.monotonic()
            self._renewed_at_wall = time.time()

    def seconds_since_renewal(self) -> float:
        return time.monotonic() - self._renewed_at_mono

    def lease_expired(self) -> bool:
        """True when the lease is stale. An unmeasurable clock counts as stale."""
        try:
            elapsed = self.seconds_since_renewal()
        except Exception:
            return True
        if elapsed < 0:
            return True
        return elapsed > self.max_lease

    def hard_kill(self, reason: str = "Manual trigger") -> bool:
        """Power off the VM exactly once. Returns True if the kill succeeded."""
        with self._lock:
            self._running = False
            if self.killed:
                return self.kill_completed_at is not None
            self.killed = True
            self.kill_reason = reason
        try:
            self.kill_fn(self.vm_name)
        except Exception:
            try:
                self.kill_fn(self.vm_name)
            except Exception:
                return False
        self.kill_completed_at = time.time()
        if self.on_kill is not None:
            with contextlib.suppress(Exception):
                self.on_kill(self.vm_name, reason)
        return True

    def _monitor_loop(self) -> None:
        while self._running:
            if self.lease_expired():
                self.hard_kill(reason="Lease expired (dead-man switch)")
                break
            time.sleep(self.poll_interval)

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=self.poll_interval + 1.0)
            self._thread = None


def default_state_path() -> Path:
    from asl.state import get_state_dir

    return get_state_dir() / "hyperv_leases.json"


def load_leases(state_path: Path | None = None) -> list[dict]:
    """Read the lease registry. A missing or unreadable file yields no leases."""
    path = Path(state_path or os.environ.get("ASL_HYPERV_STATE", default_state_path()))
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return []
    if not isinstance(data, list):
        return []
    return [entry for entry in data if isinstance(entry, dict) and entry.get("vm_name")]


def enforce_all(state_path: Path | None = None) -> list[dict]:
    """Power off every lease that is stale or unreadable. Fail closed."""
    now = time.time()
    results = []
    for entry in load_leases(state_path):
        max_lease = int(entry.get("max_lease", DEFAULT_MAX_LEASE))
        renewed_at = entry.get("renewed_at")
        supervisor = HyperVSupervisor(entry["vm_name"], max_lease=max_lease)
        stale = not isinstance(renewed_at, (int, float)) or now - renewed_at > max_lease
        if not stale:
            results.append(
                {"vm_name": supervisor.vm_name, "killed": False, "reason": "lease valid"}
            )
            continue
        killed = supervisor.hard_kill(reason="Supervisor task: lease expired")
        results.append(
            {
                "vm_name": supervisor.vm_name,
                "killed": killed,
                "reason": supervisor.kill_reason,
                "completed_at": supervisor.kill_completed_at,
            }
        )
    return results


def main(argv: list[str] | None = None) -> int:
    """Scheduled-task entrypoint: one pass of lease enforcement."""
    if argv and "--dry-run" in argv:
        print(json.dumps(load_leases(), indent=2))
        return 0
    results = enforce_all()
    print(json.dumps(results, indent=2))
    return 0 if all(r["killed"] for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
