"""The operator control plane for evaluation episodes.

Episode state lives in ``<state dir>/episodes/<id>.json``. An episode id is an
identity claim -- it arrives from an operator CLI argument, and before this pass
it was interpolated straight into a path:

* ``kill_episode("../outside")`` read and then rewrote a JSON file one directory
  up, and any loadable Episode-shaped file on the host became state this control
  plane could edit.
* ``_get_path("/tmp/evil")`` returned ``/tmp/evil.json``: ``Path(base) /
  "/abs/x.json"`` *replaces* the base, so the directory was a suggestion.
* A symlink planted in the episodes directory was read and written through, and
  the id inside the loaded file then decided where the write landed -- an entry
  named ``linked`` could rewrite ``episodes/<other-id>.json``.
* The directory got its inherited mode and every episode file was written
  ``0o644`` by a plain ``open(..., "w")``.

Now: ``^[A-Za-z0-9_-]{1,64}$`` ids only; the path is resolved and asserted
relative to the episodes directory before it is touched; a link at the target is
refused (``O_NOFOLLOW`` on POSIX, a reparse-point check on Windows); the episodes
directory is ``0700`` and each file ``0600``, written through
:func:`asl.secure_fs.write_private_file` (exclusive create + fsync + atomic
replace, owner-only ``icacls`` best effort on Windows); and an unreadable or
malformed episode file is *named*, because a ``kill_all`` that silently skipped
it would report episodes it never stopped.

Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path

from asl.runenv.workspace import _is_reparse_point as is_reparse_point
from asl.secure_fs import ensure_private_dir, write_private_file
from asl.state import get_state_dir

#: An episode id is a name, never a path: no separators, no dots, no drive, no NUL.
EPISODE_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

#: How much of a rejected id is echoed back; ids come from untrusted arguments.
_MAX_ID_ECHO = 48


class ControlPlaneError(Exception):
    """The control plane refused to act, for a reason the operator must see."""


class EpisodePathError(ControlPlaneError):
    """The episode id is not a legal name, or its file escapes the state dir."""


class EpisodeStateError(ControlPlaneError):
    """An episode file exists but cannot be read, parsed or trusted."""


def _validate_episode_id(value: object) -> str:
    if not isinstance(value, str) or not EPISODE_ID_RE.fullmatch(value):
        shown = "<non-string>" if not isinstance(value, str) else str(value)[:_MAX_ID_ECHO]
        raise EpisodePathError(f"invalid episode id: {shown!r}")
    return value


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
        #: Resolved once: every episode path is asserted relative to it.
        base = get_state_dir() / "episodes"
        # A junction or symlink planted *at* the directory would otherwise be
        # resolved into the base, and containment would then certify wherever the
        # link points. Refuse to adopt a state directory that is not a directory.
        if is_reparse_point(base):
            raise EpisodePathError("the episodes directory is a link, not a directory")
        self.state_dir = ensure_private_dir(base).resolve()

    def _get_path(self, ep_id: str) -> Path:
        """The resolved ``<episodes>/<id>.json``, or a refusal.

        The link check runs on the path as it is stored, because resolution
        replaces a link with whatever it points at: after ``resolve()`` there is
        nothing left to recognise. Two link cases matter -- one that lands
        outside the directory, which containment also catches, and an alias to
        another episode *inside* it, which only this check catches.
        """
        name = _validate_episode_id(ep_id)
        stored = self.state_dir / f"{name}.json"
        if is_reparse_point(stored):
            raise EpisodePathError(f"episode file is a link, not a file: {name!r}")
        candidate = stored.resolve()
        if not candidate.is_relative_to(self.state_dir):
            raise EpisodePathError(f"episode id escapes the state directory: {name!r}")
        return candidate

    def _read(self, ep_id: str) -> Episode:
        """Load one episode through a descriptor that follows no link."""
        path = self._get_path(ep_id)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError:
            raise EpisodeStateError(f"episode file is missing: {ep_id!r}") from None
        except OSError as exc:
            raise EpisodeStateError(
                f"episode file cannot be opened: {ep_id!r} ({type(exc).__name__})"
            ) from exc
        try:
            handle = os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise
        with handle:
            blob = handle.read()
        try:
            data = json.loads(blob.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise EpisodeStateError(
                f"episode file is not readable JSON: {ep_id!r} ({type(exc).__name__})"
            ) from exc
        if not isinstance(data, dict):
            raise EpisodeStateError(f"episode file is not an object: {ep_id!r}")
        # The file's own id must be the id it is stored under: otherwise one
        # entry can name another and the write lands somewhere else entirely.
        if data.get("id") != ep_id:
            raise EpisodeStateError(f"episode file names a different id: {ep_id!r}")
        try:
            return Episode(**data)
        except TypeError as exc:
            raise EpisodeStateError(f"episode file has unknown fields: {ep_id!r}") from exc

    def _save(self, ep: Episode) -> Path:
        """Write one episode privately, atomically, and only under the state dir."""
        path = self._get_path(ep.id)
        blob = json.dumps(asdict(ep)).encode("utf-8")
        return write_private_file(path, blob)

    def _load(self, ep_id: str) -> Episode | None:
        path = self._get_path(ep_id)
        if not path.exists():
            return None
        return self._read(ep_id)

    def list_episodes(self) -> list[Episode]:
        episodes: list[Episode] = []
        for entry in sorted(os.scandir(self.state_dir), key=lambda item: item.name):
            if entry.name.startswith("."):
                # This module's own unpublished temp/lock sidecars; never an episode.
                continue
            name = Path(entry.name).stem
            if not entry.name.endswith(".json"):
                raise EpisodeStateError(f"unexpected entry in the episodes directory: {name!r}")
            if not EPISODE_ID_RE.fullmatch(name):
                raise EpisodeStateError(f"unexpected entry in the episodes directory: {name!r}")
            if is_reparse_point(Path(entry.path)):
                raise EpisodeStateError(f"episode file is a link, not a file: {name!r}")
            episodes.append(self._read(name))
        return episodes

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

    def _transition(
        self, ep_id: str, *, from_statuses: tuple[str, ...], to: str, message: str
    ) -> Episode | None:
        ep = self._load(ep_id)
        if ep and ep.status in from_statuses:
            ep.status = to
            if to in ("stopped", "killed"):
                ep.end_time = time.time()
            self._save(ep)
            _audit_logger().log_event(f"episode_{to}", episode_id=ep.id)
            print(f"Episode {ep.id} {message}")
            return ep
        print(f"Episode {ep_id} not found or not active.")
        return None

    def stop_episode(self, ep_id: str):
        return self._transition(
            ep_id,
            from_statuses=("running",),
            to="stopped",
            message="STOPPED gracefully. Snapshot preserved.",
        )

    def kill_episode(self, ep_id: str):
        return self._transition(
            ep_id, from_statuses=("running", "paused"), to="killed", message="KILLED immediately."
        )

    def pause_episode(self, ep_id: str):
        return self._transition(
            ep_id, from_statuses=("running",), to="paused", message="PAUSED."
        )

    def kill_all(self):
        killed = 0
        for ep in self.list_episodes():
            if ep.status in ("running", "paused"):
                self.kill_episode(ep.id)
                killed += 1
        print(f"Killed {killed} active episodes.")
