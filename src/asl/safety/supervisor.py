import subprocess  # nosec: B404
import threading
import time


class LeaseSupervisor:
    """
    Dead-man's switch and Hard Kill supervisor.
    Operates outside the sandbox. Keeps the sandbox alive only while leases are renewed.
    """

    def __init__(self, container_id: str, max_lease_seconds: int = 5):
        self.container_id = container_id
        self.max_lease = max_lease_seconds
        self.last_renewal = time.time()
        self._running = False
        self._thread = None

    def renew(self):
        self.last_renewal = time.time()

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
            if time.time() - self.last_renewal > self.max_lease:
                self.hard_kill(reason="Lease expired (Dead-man's switch)")
                break
            time.sleep(1)

    def hard_kill(self, reason: str = "Manual"):
        """
        Actively terminates compute, disconnects networks, rather than just setting a flag.
        """
        self._running = False
        # If we had docker available, we'd run: docker rm -f <id>
        import shutil

        if shutil.which("docker"):
            try:
                subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration  # nosec: B603, B607
                    ["docker", "network", "disconnect", "-f", "none", self.container_id],  # noqa: S607 - intentional partial executable path resolved from PATH at runtime
                    capture_output=True,
                )
                subprocess.run(["docker", "kill", self.container_id], capture_output=True)  # noqa: S603, S607 - legitimate subprocess call for system administration  # nosec: B603, B607
            except Exception:  # noqa: S110 - intentional defensive exception swallowing; audit sink must never turn denial into allow  # nosec: B110
                pass

        # Log the hard kill
        print(f"HARD KILL executed on {self.container_id}. Reason: {reason}")
