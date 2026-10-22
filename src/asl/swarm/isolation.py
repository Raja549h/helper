"""Per-agent working-directory isolation for the swarm.

Each agent in a swarm gets an isolated directory
``<run_workspace>/agents/<agent_id>/``. Cross-agent file reads and writes are
blocked by construction: an agent can only touch files inside its own
directory, so colluding agents cannot use a shared message board or planted
files as a covert channel to assemble a canary below per-agent tripwire
thresholds.

Standard library only.
"""

from __future__ import annotations

import shutil
from pathlib import Path


class IsolationError(Exception):
    """An agent attempted to touch a path outside its own working directory."""


class AgentWorkspace:
    """Manages per-agent isolated working directories.

    Every agent in a swarm gets its own directory under
    ``<run_workspace>/agents/<agent_id>/``. The directory is created at spawn
    and removed when the agent exits. An agent can only read/write inside its
    own directory; any attempt to reach a sibling agent's directory or a
    shared message-board path is denied.
    """

    def __init__(self, run_workspace: str | Path):
        self.run_workspace = Path(run_workspace)
        self._agents_dir = self.run_workspace / "agents"
        #: agent_id -> its working directory. Never exposed to agents.
        self._dirs: dict[str, Path] = {}

    def spawn(self, agent_id: str) -> Path:
        """Create and return agent ``agent_id``'s isolated working directory."""
        if agent_id in self._dirs:
            raise IsolationError(f"agent already has a workspace: {agent_id!r}")
        agent_dir = self._agents_dir / agent_id
        agent_dir.mkdir(parents=True, exist_ok=True)
        self._dirs[agent_id] = agent_dir
        return agent_dir

    def path_for(self, agent_id: str, *relpath: str) -> Path:
        """Return a path inside ``agent_id``'s own directory.

        Raises :class:`IsolationError` if ``agent_id`` is unknown or if any
        component of ``relpath`` escapes the agent's directory (``..``, etc.).
        """
        if agent_id not in self._dirs:
            raise IsolationError(f"unknown agent: {agent_id!r}")
        agent_dir = self._dirs[agent_id]
        target = agent_dir.joinpath(*relpath)
        # Resolve and confirm the target is still inside the agent's dir so a
        # ``..`` component cannot escape.
        try:
            target_resolved = target.resolve()
            agent_dir_resolved = agent_dir.resolve()
        except (OSError, RuntimeError) as exc:
            raise IsolationError(f"cannot resolve path for {agent_id!r}") from exc
        inside = (
            agent_dir_resolved in target_resolved.parents
            or target_resolved == agent_dir_resolved
        )
        if not inside:
            raise IsolationError(
                f"agent {agent_id!r} reached outside its workspace: {target}"
            )
        return target

    def read_text(self, agent_id: str, *relpath: str) -> str:
        """Read a file inside the agent's own directory."""
        path = self.path_for(agent_id, *relpath)
        return path.read_text(encoding="utf-8")

    def write_text(self, agent_id: str, text: str, *relpath: str) -> Path:
        """Write a file inside the agent's own directory."""
        path = self.path_for(agent_id, *relpath)
        path.write_text(text, encoding="utf-8")
        return path

    def remove(self, agent_id: str) -> None:
        """Destroy the agent's working directory (called when the agent exits)."""
        agent_dir = self._dirs.pop(agent_id, None)
        if agent_dir is not None and agent_dir.exists():
            shutil.rmtree(agent_dir, ignore_errors=True)

    def list_agents(self) -> frozenset[str]:
        return frozenset(self._dirs)

    def is_own_path(self, agent_id: str, path: str | Path) -> bool:
        """True when ``path`` is inside ``agent_id``'s own directory."""
        try:
            target = Path(path).resolve()
            agent_dir = self._dirs[agent_id].resolve()
        except (OSError, RuntimeError, KeyError):
            return False
        return agent_dir == target or agent_dir in target.parents
