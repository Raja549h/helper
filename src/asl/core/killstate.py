"""Kill-state storage interface for the trusted core.

The core needs one unambiguous answer to "is the halt flag set?" and it must be
the same answer from every process. Storage is an interface so the durable
backend can change without touching the decision logic; the shipped backends
both fail closed — any error reading the flag reports "active", so a broken
store halts agents rather than releasing them.

Standard library only.
"""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import os


class KillStateStore(ABC):
    """Read and change the halt flag. Implementations must fail closed."""

    @abstractmethod
    def is_active(self) -> bool:
        """True means halt. A store that cannot tell must return True."""

    @abstractmethod
    def activate(self, reason: str = "manual") -> None:
        """Set the halt flag."""

    @abstractmethod
    def deactivate(self, reason: str = "manual") -> None:
        """Clear the halt flag. A human action, never an agent's."""


class InMemoryKillStateStore(KillStateStore):
    """Non-durable store for tests and single-process use. Not persisted."""

    def __init__(self, active: bool = False):
        self._active = bool(active)
        self._lock = threading.Lock()
        self.last_reason: str | None = None

    def is_active(self) -> bool:
        return self._active

    def activate(self, reason: str = "manual") -> None:
        with self._lock:
            self._active = True
            self.last_reason = reason

    def deactivate(self, reason: str = "manual") -> None:
        with self._lock:
            self._active = False
            self.last_reason = reason


class SqliteKillStateStore(KillStateStore):
    """Durable halt flag in SQLite. Every read failure reports active."""

    def __init__(self, db_path: os.PathLike | str):
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path, timeout=5.0)

    def _init_db(self) -> None:
        with contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                "CREATE TABLE IF NOT EXISTS kill_state ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), "
                "is_active INTEGER NOT NULL, "
                "reason TEXT)"
            )
            conn.execute("INSERT OR IGNORE INTO kill_state (id, is_active) VALUES (1, 0)")

    def is_active(self) -> bool:
        try:
            with contextlib.closing(self._connect()) as conn, conn:
                row = conn.execute("SELECT is_active FROM kill_state WHERE id = 1").fetchone()
        except sqlite3.Error:
            return True  # cannot read the flag: halt
        if row is None:
            return True  # no flag row: halt
        return bool(row[0])

    def activate(self, reason: str = "manual") -> None:
        self._set(1, reason)

    def deactivate(self, reason: str = "manual") -> None:
        self._set(0, reason)

    def _set(self, value: int, reason: str) -> None:
        with self._lock, contextlib.closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE kill_state SET is_active = ?, reason = ? WHERE id = 1",
                (value, reason),
            )
            conn.commit()
