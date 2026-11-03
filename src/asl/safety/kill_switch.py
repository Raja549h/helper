import logging
import os

from asl.adapters.base import KillBackend, StorageAdapter


def _audit_logger():
    """The audit singleton, imported late.

    ``asl.audit.logger`` trips the kill switch *while it is initialising* when
    the chain it opens does not verify. A module-level import here made that
    path import itself mid-initialisation, so the halt surfaced as an
    ``ImportError`` instead of ``AuditIntegrityError`` -- the failure the audit
    path exists to report could not be reported.
    """
    from asl.audit.logger import audit_logger

    return audit_logger


logger = logging.getLogger(__name__)


class DistributedKillSwitch:
    """
    Enterprise Distributed Kill Switch.
    Uses StorageAdapter for multi-tenant state and KillBackend for hard enforcement.
    Scope can be 'global', per 'tenant_id', or per 'agent_id'.
    """

    def __init__(self, storage: StorageAdapter, kill_backend: KillBackend):
        self.storage = storage
        self.kill_backend = kill_backend

    async def activate(
        self, tenant_id: str, agent_id: str | None = None, reason: str = "Manual Trigger"
    ):
        """
        Activates the kill switch and signals the backend to hard-kill.
        """
        scope_key = f"killswitch_{tenant_id}"
        if agent_id:
            scope_key += f"_{agent_id}"

        await self.storage.set_state(tenant_id, scope_key, {"active": True, "reason": reason})

        # Dispatch hard kill to the execution layer
        await self.kill_backend.hard_kill(tenant_id, agent_id or "*", reason)
        _audit_logger().log_event(
            "kill_switch_activated", tenant_id=tenant_id, agent_id=agent_id, reason=reason
        )
        logger.critical(f"KILL SWITCH ACTIVATED for {scope_key}: {reason}")

    async def deactivate(
        self, tenant_id: str, agent_id: str | None = None, reason: str = "Manual override"
    ):
        """
        Deactivates the kill switch for the given scope.
        """
        scope_key = f"killswitch_{tenant_id}"
        if agent_id:
            scope_key += f"_{agent_id}"

        await self.storage.set_state(tenant_id, scope_key, {"active": False})
        _audit_logger().log_event(
            "kill_switch_deactivated", tenant_id=tenant_id, agent_id=agent_id, reason=reason
        )
        logger.warning(f"Kill switch deactivated for {scope_key}")

    async def is_active(self, tenant_id: str, agent_id: str | None = None) -> bool:
        """
        Checks if the kill switch is active for the agent, the tenant, or globally.
        FAIL CLOSED: If storage fails, we return True (active).
        """
        try:
            # 1. Check agent level
            if agent_id:
                state = await self.storage.get_state(
                    tenant_id, f"killswitch_{tenant_id}_{agent_id}"
                )
                if state and state.get("active"):
                    return True

            # 2. Check tenant level
            state = await self.storage.get_state(tenant_id, f"killswitch_{tenant_id}")
            if state and state.get("active"):
                return True

            # 3. Check global level
            state = await self.storage.get_state("global", "killswitch_global")
            return bool(state and state.get("active"))

        except Exception as e:
            logger.error(f"Kill Switch Storage Error, FAILING CLOSED: {e}")
            return True  # Fail closed


# Legacy synchronous KillSwitch for EvalKit backwards compatibility
import contextlib
import sqlite3
import threading
from pathlib import Path


class KillSwitch:
    """
    Manages the emergency kill switch using SQLite for atomic persistence
    and an in-memory cache. Maintained for standalone EvalKit.
    """

    def __init__(self, db_path: str):
        db_path = str(db_path)
        if db_path.endswith(".lock"):
            db_path = db_path.replace(".lock", ".db")

        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._active_cache = None

        self._init_db()

    def _init_db(self):
        try:
            with contextlib.closing(sqlite3.connect(self.db_path, timeout=5.0)) as conn, conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS switch_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        is_active INTEGER NOT NULL
                    )
                """)
                conn.execute("INSERT OR IGNORE INTO switch_state (id, is_active) VALUES (1, 0)")
                conn.commit()
        except Exception as e:
            logger.error(f"KillSwitch DB init failed: {e}")
            self._active_cache = True

    def is_active(self) -> bool:
        try:
            with contextlib.closing(sqlite3.connect(self.db_path, timeout=1.0)) as conn, conn:
                cursor = conn.execute("SELECT is_active FROM switch_state WHERE id = 1")
                row = cursor.fetchone()
                if row is None:
                    return True
                is_act = bool(row[0])
                self._active_cache = is_act
                return is_act
        except Exception as e:
            logger.error(f"Failed to check kill switch state: {e}")
            return True

    def activate(self, reason: str = "Manual intervention"):
        with self._lock:
            try:
                with contextlib.closing(sqlite3.connect(self.db_path, timeout=5.0)) as conn, conn:
                    conn.execute("UPDATE switch_state SET is_active = 1 WHERE id = 1")
                    conn.commit()
                self._active_cache = True
                with contextlib.suppress(Exception):
                    os.chmod(self.db_path, 0o600)
                _audit_logger().log_event("kill_switch_activated", reason=reason)
                logger.critical(f"KILL SWITCH ACTIVATED: {reason}")
            except Exception as e:
                logger.error(f"Failed to activate kill switch: {e}")
                self._active_cache = True
                raise RuntimeError(f"Kill switch activation failed: {e}") from e

    def force_halt(self, reason: str = "audit integrity failure"):
        """Persist the halt flag without writing an audit record.

        The audit path calls this when its own chain cannot be trusted. Going
        through ``activate()`` would write an audit event first -- so a broken
        chain would recurse into the failure it is trying to report. The halt is
        the point; the notification is the log line below.
        """
        with self._lock:
            with contextlib.closing(sqlite3.connect(self.db_path, timeout=5.0)) as conn, conn:
                conn.execute("UPDATE switch_state SET is_active = 1 WHERE id = 1")
                conn.commit()
            self._active_cache = True
            logger.critical("KILL SWITCH FORCED: %s", reason)

    def deactivate(self, reason: str = "Manual override"):
        """Lift the halt -- but only once the record of lifting it is durable.

        ``activate`` writes its record *after* the halt lands, because a halt must
        never wait on storage. The reverse action has the opposite failure mode:
        clearing the switch and then failing to write the entry leaves a host
        running with no record of who released it. With a broken audit chain that
        is the normal case, not the exotic one, so the write comes first here and
        an unwritable chain keeps the halt engaged.
        """
        with self._lock:
            try:
                _audit_logger().log_event("kill_switch_deactivated", reason=reason)
            except Exception as exc:
                logger.error(
                    "Kill switch deactivation refused: the event could not be "
                    "recorded (%s)",
                    type(exc).__name__,
                )
                raise
            try:
                with contextlib.closing(sqlite3.connect(self.db_path, timeout=5.0)) as conn, conn:
                    conn.execute("UPDATE switch_state SET is_active = 0 WHERE id = 1")
                    conn.commit()
                self._active_cache = False
                with contextlib.suppress(Exception):
                    os.chmod(self.db_path, 0o600)
                logger.warning(f"KILL SWITCH DEACTIVATED: {reason}")
            except Exception as e:
                logger.error(f"Failed to deactivate kill switch: {e}")
                self._active_cache = True
                # The chain now holds an entry for a release that did not happen;
                # record the correction next to it instead of leaving it alone.
                with contextlib.suppress(Exception):
                    _audit_logger().log_event(
                        "kill_switch_deactivate_failed", error=type(e).__name__
                    )
                raise
