"""Per-agent working-directory isolation for the swarm.

Each agent in a swarm gets an isolated directory
``<run_workspace>/agents/<agent_id>/``. Cross-agent file reads and writes are
blocked by construction: an agent can only touch files inside its own
directory, so colluding agents cannot use a shared message board or planted
files as a covert channel to assemble a canary below per-agent tripwire
thresholds.

Three rules make that claim real, and all three were missing before this pass:

* **An identity is a name, never a path.** ``agent_id`` matched
  ``^[A-Za-z0-9_-]{1,64}$`` before it is used, so ``spawn("../evil")`` cannot
  adopt a directory beside the sandbox and ``spawn("/tmp/x")`` cannot *replace*
  it -- ``Path(base) / "/tmp/x"`` is ``/tmp/x``, which is how a "sandbox" ended
  up anywhere on the host and every later containment check then passed.
* **Containment is proved on the resolved path.** Components are rejected for
  ``..``, ``.``, an empty piece, a drive letter or an absolute root, and the
  joined path is resolved and asserted relative to the agent's own directory
  before anything reads or writes it. ``Path.resolve()`` follows Windows
  junctions as well as POSIX symlinks, so a link planted inside the agent
  directory resolves outside it and is refused; the final component is then
  opened with ``O_NOFOLLOW`` where the platform has it and after an explicit
  reparse-point check where it does not.
* **Destruction cannot lie.** ``shutil.rmtree(..., ignore_errors=True)``
  reported a tree as destroyed when it had deleted none of it. Removal goes
  through :func:`asl.runenv.workspace.destroy_tree`, which refuses to delete
  through a link and raises :class:`WorkspaceDestroyError` naming what survived.

Files an agent writes are private (``0600`` through ``os.open`` + atomic
replace, published by :func:`asl.secure_fs.write_private_file`) inside ``0700``
directories. Windows has no mode bits: the hardening there is an ``icacls``
grant, applied on a best-effort basis by ``secure_fs`` and reported as a warning
when it cannot be applied -- which is why the guarantee stated here is the path
containment, and the ACL is defence in depth.

Standard library only.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from asl.runenv.workspace import _is_reparse_point as is_reparse_point
from asl.runenv.workspace import destroy_tree
from asl.secure_fs import (
    PRIVATE_DIR_MODE,
    enforce_private,
    ensure_private_dir,
    write_private_file,
)

#: A swarm identity is exactly that: a name. Anything a path could be is refused.
AGENT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

#: How much of a rejected identity is echoed back. Ids arrive from agent-controlled
#: input, so a 4 KB "name" must not become a 4 KB finding, log line or traceback.
_MAX_ID_ECHO = 48


class IsolationError(Exception):
    """An agent attempted to touch a path outside its own working directory."""


def _refuse(reason: str, value: object) -> None:
    raise IsolationError(f"{reason}: {str(value)[:_MAX_ID_ECHO]!r}")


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
        self._agents_dir = (self.run_workspace / "agents").resolve()
        #: agent_id -> its working directory, already resolved. Never handed to agents.
        self._dirs: dict[str, Path] = {}

    @property
    def agents_dir(self) -> Path:
        """The resolved parent every agent directory lives under."""
        return self._agents_dir

    @staticmethod
    def validate_id(value: object) -> str:
        """Return ``value`` as a legal agent id, or refuse.

        ``^[A-Za-z0-9_-]{1,64}$``: no separators, no dots, no drive, no NUL,
        no whitespace, no overflow. A non-string is refused too -- an id minted
        by a JSON body can arrive as anything.
        """
        if not isinstance(value, str) or not AGENT_ID_RE.fullmatch(value):
            _refuse("invalid agent id", "<non-string>" if not isinstance(value, str) else value)
        return value

    def spawn(self, agent_id: str) -> Path:
        """Create and return agent ``agent_id``'s isolated working directory.

        Refuses a pre-existing directory: whoever planted ``agents/<id>`` first
        chose what is inside it, and adopting it would hand that content to the
        agent as a clean sandbox.
        """
        name = self.validate_id(agent_id)
        if name in self._dirs:
            _refuse("agent already has a workspace", name)
        ensure_private_dir(self._agents_dir)
        agent_dir = self._agents_dir / name
        if os.path.lexists(str(agent_dir)):
            _refuse("a path already exists at the agent's workspace", name)
        try:
            # No exist_ok: a race that recreates the path is a refusal, not an adoption.
            os.mkdir(str(agent_dir), PRIVATE_DIR_MODE)
        except FileExistsError as exc:
            raise IsolationError(
                f"a path already exists at the agent's workspace: {name!r}"
            ) from exc
        resolved = agent_dir.resolve()
        if not resolved.is_relative_to(self._agents_dir) or is_reparse_point(resolved):
            _refuse("the agent workspace is not inside the sandbox", name)
        enforce_private(resolved, directory=True)
        self._dirs[name] = resolved
        return resolved

    def _known(self, agent_id: str) -> Path:
        name = self.validate_id(agent_id)
        agent_dir = self._dirs.get(name)
        if agent_dir is None:
            _refuse("unknown agent", name)
        return agent_dir

    @staticmethod
    def _checked_components(relpath: tuple[str, ...]) -> None:
        for part in relpath:
            if not isinstance(part, str) or part == "":
                _refuse("empty path component", part)
            if "\x00" in part:
                _refuse("path component contains NUL", part)
            if os.path.isabs(part) or part.startswith("/") or part[:2] in ("\\\\",):
                _refuse("absolute path component", part)
            for piece in part.replace("\\", "/").split("/"):
                if piece == "":
                    _refuse("empty path component", part)
                if piece in (".", ".."):
                    _refuse("path component escapes the agent workspace", part)
                if piece.endswith(":"):
                    _refuse("drive-qualified path component", part)

    def path_for(self, agent_id: str, *relpath: str) -> Path:
        """Return a resolved path inside ``agent_id``'s own directory.

        Raises :class:`IsolationError` when ``agent_id`` is unknown, when any
        component is ``..``, ``.``, empty, absolute or drive-qualified, or when
        the resolved target lands outside the agent's directory -- which is also
        how a planted symlink or Windows junction is caught: resolution follows
        it, and the target it points at is not inside the sandbox.
        """
        agent_dir = self._known(agent_id)
        self._checked_components(relpath)
        target = agent_dir.joinpath(*relpath) if relpath else agent_dir
        # Checked before resolution: resolve() *replaces* a link with its target,
        # so a link that stays inside the sandbox would be invisible afterwards.
        if is_reparse_point(target):
            _refuse("path is a link, not a file", relpath)
        try:
            resolved = target.resolve()
        except (OSError, RuntimeError) as exc:
            raise IsolationError(f"cannot resolve path for {agent_id!r}") from exc
        if not resolved.is_relative_to(agent_dir):
            # Name the offending route, never the file's contents.
            _refuse("agent reached outside its workspace", relpath)
        return resolved

    def read_text(self, agent_id: str, *relpath: str) -> str:
        """Read a file inside the agent's own directory, following no link."""
        path = self.path_for(agent_id, *relpath)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(str(path), flags)
        try:
            handle = os.fdopen(fd, "r", encoding="utf-8")
        except BaseException:
            # fdopen did not take ownership, so this path must not leak the fd.
            os.close(fd)
            raise
        with handle:
            return handle.read()

    def write_text(self, agent_id: str, text: str, *relpath: str) -> Path:
        """Write a private file inside the agent's own directory.

        ``0600`` created with ``O_EXCL``, fsynced and published by an atomic
        replace: a pre-planted link at the target is replaced rather than written
        through, and a reader never sees a half-written file.
        """
        path = self.path_for(agent_id, *relpath)
        return write_private_file(path, text.encode("utf-8"))

    def remove(self, agent_id: str) -> None:
        """Destroy the agent's working directory (called when the agent exits).

        Raises :class:`~asl.runenv.workspace.WorkspaceEscape` when the directory
        itself is a link -- deleting "through" it would destroy whatever it
        points at -- and :class:`~asl.runenv.workspace.WorkspaceDestroyError`
        naming every entry that survived. Silence here is not success.
        """
        agent_dir = self._dirs.pop(self.validate_id(agent_id), None)
        if agent_dir is None or not os.path.lexists(str(agent_dir)):
            return
        destroy_tree(agent_dir)

    def list_agents(self) -> frozenset[str]:
        return frozenset(self._dirs)

    def is_own_path(self, agent_id: str, path: str | Path) -> bool:
        """True when ``path`` resolves inside ``agent_id``'s own directory."""
        try:
            agent_dir = self._dirs.get(self.validate_id(agent_id))
            if agent_dir is None:
                return False
            target = Path(path).resolve()
        except IsolationError:
            return False
        except (OSError, RuntimeError):
            return False
        return target.is_relative_to(agent_dir)
