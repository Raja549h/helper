"""Secure removal of ASL state, and the only way out of maintenance mode.

This lives in the privacy layer, not ``src/asl/core``: it is operator
infrastructure (a file remover with a safety catch), and keeping it out of the
trusted core preserves both the core's line budget and the reviewer's ability
to hold the decision logic in their head.

Two things the previous wipe got wrong are worth naming, because they are the
reason this module exists:

* it renamed the raw audit log to ``.jsonl.bak``. The data it promised to
  destroy stayed on disk, readable, one rename away from being live again.
* it deleted ``<state>/.checkpoint``, a path nothing ever writes. The real
  checkpoint is ``<log>.checkpoint``, so the old anchor survived the wipe and a
  truncated new log could not be told apart from the destroyed chain.

**Secure overwrite is best effort on SSDs.** Wear levelling, copy-on-write
filesystems, journaling, and controller block reallocation all mean the bytes
written here are not necessarily the sectors that held the data, and
``fstrim``/TRIM can move the old block into the garbage pool before it is ever
rewritten. Overwriting raises the cost of recovery (and is still what the file
carve-out and HDD cases need); it is not a guarantee. For state on solid-state
media the supported control is volume- or file-level encryption with the key
destroyed, which is why the signing key is itself overwritten here.
"""

from __future__ import annotations

import logging
import os
import shutil
from pathlib import Path

logger = logging.getLogger(__name__)

#: One read/write pass is done with fresh random bytes, the second with zeros, so
#: a single-pass recovery tool does not get a clean image of the last pattern.
OVERWRITE_CHUNK_BYTES = 64 * 1024

#: Set by a wipe, cleared only by ``asl exit-maintenance`` (a human action).
MAINTENANCE_FILENAME = ".maintenance"

#: Files that are destroyed with the log they belong to. A sqlite database can
#: leave committed data in these when it is closed uncleanly, and the lock
#: sidecars are created by :mod:`asl.secure_fs` and never removed.
_COMPANION_SUFFIXES = (".lock", "-wal", "-shm", "-journal", ".bak")

#: Names that are removed from the state directory even when the configuration
#: does not name them, because an older release wrote them there.
_LEGACY_STATE_FILENAMES = (".dev_secrets.env", ".checkpoint", "asl_audit.jsonl.bak")

#: Directories created by ``asl audit quarantine``. They hold a moved-out audit
#: log -- raw tool arguments and outputs -- so "wipe all state" has to reach them
#: too. The quarantine exists to avoid *silent* deletion; a confirmed wipe is the
#: loud kind, and it must actually destroy the data.
QUARANTINE_DIR_PREFIX = "quarantine-"


def checkpoint_path_for(log_path: os.PathLike | str) -> Path:
    """The checkpoint path for a log, matching :class:`asl.core.audit.AuditChain`."""
    return Path(str(log_path) + ".checkpoint")


def state_dir() -> Path:
    from asl.state import get_state_dir

    return get_state_dir()


# ---------------------------------------------------------------------------
# the safety catch
# ---------------------------------------------------------------------------


def _project_root(start: Path) -> Path | None:
    for candidate in (start, *start.parents):
        if (candidate / ".git").exists():
            return candidate
    return None


def protected_roots() -> list[Path]:
    """Directories a wipe must never reach into."""
    roots: list[Path] = []
    cwd = Path.cwd()
    roots.append(cwd)
    root = _project_root(cwd)
    if root is not None:
        roots.append(root)
    # The installed source tree: src/asl/privacy/wipe.py -> .../src, repo root.
    here = Path(__file__).resolve()
    roots.extend([here.parents[2], here.parents[3]])
    seen: list[Path] = []
    for path in roots:
        try:
            resolved = path.resolve()
        except OSError:  # pragma: no cover - unreadable cwd, extremely unusual
            continue
        if resolved not in seen:
            seen.append(resolved)
    return seen


def guard_state_dir(state: Path) -> Path:
    """Refuse to wipe a state directory that is the working tree or inside it.

    ``ASL_STATE_DIR`` is an unvalidated environment variable. Pointing it at the
    repository -- or leaving a stale value from a development shell -- used to
    make ``asl wipe`` a command that could delete tracked work.
    """
    target = Path(state)
    resolved = target.resolve() if target.exists() else Path(os.path.abspath(str(target)))
    for root in protected_roots():
        if resolved == root or root in resolved.parents:
            raise ValueError(
                "refusing to wipe: the state directory is inside the working tree "
                f"({root}). Set ASL_STATE_DIR to a directory outside the repository."
            )
    return resolved


# ---------------------------------------------------------------------------
# destruction primitives
# ---------------------------------------------------------------------------


def overwrite_file(path: Path) -> int:
    """Overwrite every byte of an existing file in place and fsync the result.

    Returns the number of bytes overwritten. Raises on any failure: a wipe that
    quietly could not write is not a wipe.
    """
    size = path.stat().st_size
    for pattern in (None, b"\x00"):
        with open(path, "r+b") as handle:
            offset = 0
            while offset < size:
                length = min(OVERWRITE_CHUNK_BYTES, size - offset)
                handle.seek(offset)
                handle.write(os.urandom(length) if pattern is None else pattern * length)
                offset += length
            handle.flush()
            os.fsync(handle.fileno())
    return size


def companion_paths(path: Path) -> list[Path]:
    """Sidecars that belong to *path* and must be destroyed with it."""
    out: list[Path] = []
    for suffix in _COMPANION_SUFFIXES:
        candidate = Path(str(path) + suffix)
        if candidate.exists():
            out.append(candidate)
    return out


def remove_path(path: Path, *, overwrite: bool = True) -> bool:
    """Securely delete one file or directory tree. ``True`` if anything was removed."""
    if not path.exists():
        return False
    if path.is_dir():
        for child in sorted(path.iterdir()):
            remove_path(child, overwrite=overwrite)
        shutil.rmtree(path, ignore_errors=False)
        return True
    if overwrite:
        try:
            overwrite_file(path)
        except OSError as exc:
            # An unreadable/locked file still gets unlinked; leaving it in place
            # because the overwrite failed would keep the secret, which is the
            # thing the wipe is for.
            logger.warning(
                "secure overwrite of %s failed (%s); removing it anyway",
                path.name,
                type(exc).__name__,
            )
    for sidecar in companion_paths(path):
        remove_path(sidecar, overwrite=overwrite)
    os.unlink(path)
    return True


# ---------------------------------------------------------------------------
# what belongs to a state directory
# ---------------------------------------------------------------------------


def configured_paths(config=None) -> dict[str, Path]:
    """The state files named by the current configuration."""
    if config is None:
        from asl.config import get_config

        config = get_config()
    return {
        "audit_log": Path(getattr(config, "audit_log_path", state_dir() / "asl_audit.jsonl")),
        "approval_db": Path(getattr(config, "db_path", state_dir() / "asl.db")),
        "vault_db": Path(getattr(config, "vault_path", state_dir() / "vault.db")),
        "kill_switch_db": Path(getattr(config, "kill_switch_file", state_dir() / "killswitch.db")),
    }


def state_artifacts(state: Path | None = None, config=None) -> list[Path]:
    """Every file and directory in *state* that a wipe is responsible for.

    Paths that do not exist are included; :func:`remove_path` skips them. The
    kill-switch database is deliberately on this list -- the halt it records is
    replaced by ``.maintenance``, which the gateway checks before every call and
    which nothing but a human ``asl exit-maintenance`` clears. Destroying the
    flag therefore closes the gateway rather than releasing agents.
    """
    base = Path(state) if state is not None else state_dir()
    from asl.adapters.secrets.dev_local import SECRETS_DIRNAME

    named = configured_paths(config)
    audit_log = named["audit_log"]
    secrets = base / SECRETS_DIRNAME

    paths: list[Path] = [
        audit_log,
        checkpoint_path_for(audit_log),
        named["approval_db"],
        named["vault_db"],
        named["kill_switch_db"],
        base / "consent.db",
        base / "asl_baseline.db",
        secrets,
    ]
    for db in (audit_log, named["approval_db"], named["vault_db"], named["kill_switch_db"]):
        paths.extend(companion_paths(db))
    for filename in _LEGACY_STATE_FILENAMES:
        paths.append(base / filename)
    # Copies left behind by the old rename-instead-of-delete behaviour.
    paths.extend(sorted(base.glob("*.bak")))
    # Chains moved out by ``asl audit quarantine``: whole directories of raw
    # arguments, which no other entry on this list reaches.
    paths.extend(
        sorted(
            path
            for path in base.glob(f"{QUARANTINE_DIR_PREFIX}*")
            if path.is_dir() or path.is_file()
        )
    )

    unique: list[Path] = []
    seen: set[str] = set()
    for path in paths:
        key = str(path).casefold()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def remove_state(state: Path | None = None, config=None) -> list[str]:
    """Destroy the state artifacts under *state*; returns the names removed."""
    base = Path(state) if state is not None else state_dir()
    removed: list[str] = []
    for path in state_artifacts(base, config):
        if remove_path(path):
            removed.append(path.name)
    return removed


# ---------------------------------------------------------------------------
# maintenance mode
# ---------------------------------------------------------------------------


def enter_maintenance(state: Path | None = None) -> Path:
    """Block the gateway. Created before anything is deleted so a crash mid-wipe
    cannot leave a half-destroyed state directory serving calls."""
    flag = (Path(state) if state is not None else state_dir()) / MAINTENANCE_FILENAME
    flag.touch()
    return flag


def exit_maintenance(state: Path | None = None) -> bool:
    """Clear the maintenance flag. ``True`` if a flag was removed.

    This is a human action, exposed as ``asl exit-maintenance``. An agent that
    could clear it could wipe the trail and keep working.
    """
    flag = (Path(state) if state is not None else state_dir()) / MAINTENANCE_FILENAME
    if not flag.exists():
        return False
    os.unlink(flag)
    return True
