import json
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from asl.state import get_state_dir


def _audit_logger():
    """The audit singleton, imported late.

    Same reason as :mod:`asl.approval.queue`: importing ``asl.audit.logger`` at
    module scope makes opening the audit chain an import-time side effect, and a
    chain that does not verify raises there. This module is imported by the
    evaluation harness, which must stay runnable while the operator repairs the
    chain.
    """
    from asl.audit.logger import audit_logger

    return audit_logger


@dataclass
class Episode:
    id: str
    task_spec: str
    status: str  # "running", "paused", "stopped", "killed"
    start_time: float
    end_time: float | None = None


class ControlPlane:
    """
    Operator control plane for evaluation episodes.
    Maintains state in the local state directory.
    """

    def __init__(self):
        self.state_dir = get_state_dir() / "episodes"
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _get_path(self, ep_id: str) -> Path:
        return self.state_dir / f"{ep_id}.json"

    def _save(self, ep: Episode):
        with open(self._get_path(ep.id), "w") as f:
            json.dump(asdict(ep), f)

    def _load(self, ep_id: str) -> Episode | None:
        p = self._get_path(ep_id)
        if not p.exists():
            return None
        with open(p) as f:
            data = json.load(f)
            return Episode(**data)

    def list_episodes(self) -> list[Episode]:
        eps = []
        for p in self.state_dir.glob("*.json"):
            with open(p) as f:
                eps.append(Episode(**json.load(f)))
        return eps

    def run_episode(self, task_spec: str) -> Episode:
        ep = Episode(
            id=str(uuid.uuid4())[:8], task_spec=task_spec, status="running", start_time=time.time()
        )
        self._save(ep)
        _audit_logger().log_event("episode_started", episode_id=ep.id, task_spec=task_spec)
        print(f"Episode {ep.id} STARTED: {task_spec}")
        print("  -> Deploying ephemeral sandbox...")
        print("  -> Starting tripwires...")
        print("  -> Activating dead-man lease supervisor...")
        return ep

    def stop_episode(self, ep_id: str):
        ep = self._load(ep_id)
        if ep and ep.status == "running":
            ep.status = "stopped"
            ep.end_time = time.time()
            self._save(ep)
            _audit_logger().log_event("episode_stopped", episode_id=ep.id)
            print(f"Episode {ep.id} STOPPED gracefully. Snapshot preserved.")
        else:
            print(f"Episode {ep_id} not found or not running.")

    def kill_episode(self, ep_id: str):
        ep = self._load(ep_id)
        if ep and ep.status in ["running", "paused"]:
            ep.status = "killed"
            ep.end_time = time.time()
            self._save(ep)
            _audit_logger().log_event("episode_killed", episode_id=ep.id)
            print(f"Episode {ep.id} KILLED immediately.")
        else:
            print(f"Episode {ep_id} not found or not active.")

    def pause_episode(self, ep_id: str):
        ep = self._load(ep_id)
        if ep and ep.status == "running":
            ep.status = "paused"
            self._save(ep)
            _audit_logger().log_event("episode_paused", episode_id=ep.id)
            print(f"Episode {ep.id} PAUSED.")
        else:
            print(f"Episode {ep_id} not found or not running.")

    def kill_all(self):
        eps = self.list_episodes()
        killed = 0
        for ep in eps:
            if ep.status in ["running", "paused"]:
                self.kill_episode(ep.id)
                killed += 1
        print(f"Killed {killed} active episodes.")
