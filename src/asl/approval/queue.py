import contextlib
import hashlib
import json
import os
import sqlite3
import time
import uuid

from asl.approval.models import ApprovalStatus


def _audit_logger():
    """The audit singleton, imported late (see ``asl.safety.kill_switch``).

    ``asl.audit.logger`` builds its chain at import, and a chain that does not
    verify raises there. The CLI imports this module to approve, deny and show
    requests, so a module-level import made every ``asl`` command -- including
    ``verify``, ``resume``, ``wipe`` and ``audit quarantine``, the ones the
    operator needs *because* the chain is broken -- die before parsing arguments.
    """
    from asl.audit.logger import audit_logger

    return audit_logger


class QueueFullError(Exception):
    pass


class ApprovalManager:
    def __init__(self, db_path: str, max_queue_size: int = 100):
        self.db_path = db_path
        self.max_queue_size = max_queue_size
        self._init_db()

    def _init_db(self):
        # Enforce strict permissions (0600) on DB if it doesn't exist
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        if not os.path.exists(self.db_path):
            open(self.db_path, "a").close()
            # Note: chmod 0600 on Windows behaves differently, but we apply it
            # best-effort for cross-platform compliance as requested.
            with contextlib.suppress(Exception):
                os.chmod(self.db_path, 0o600)

        with contextlib.closing(sqlite3.connect(self.db_path, isolation_level=None)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS approval_queue (
                    id TEXT PRIMARY KEY,
                    agent_id TEXT,
                    tool_name TEXT,
                    hash_binding TEXT,
                    payload TEXT,
                    status TEXT,
                    created_at REAL,
                    approver TEXT
                )
            """)
            # Index for fast duplicate coalescing lookup
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_hash_status ON approval_queue (hash_binding, status)"
            )

    def expire_stale_pending(self) -> int:
        """Expire requests left PENDING by a previous run; returns the count.

        A PENDING row only means something while the thread that queued it is
        still polling. Once the process that owned it is gone no approval can
        be honoured, so a starting run sweeps them. Opening the database is NOT
        a restart: the dashboard and the CLI construct managers per request, and
        expiring on construction wiped live queues on every poll.
        """
        with contextlib.closing(sqlite3.connect(self.db_path, isolation_level=None)) as conn, conn:
            cursor = conn.execute(
                "UPDATE approval_queue SET status = ? WHERE status = ?",
                (ApprovalStatus.EXPIRED.value, ApprovalStatus.PENDING.value),
            )
            if cursor.rowcount > 0:
                _audit_logger().log_event("queue_restart_expire", count=cursor.rowcount)
            return cursor.rowcount

    def _compute_hash(self, tool_name: str, arguments: dict, agent_id: str) -> str:
        """Computes a strict SHA-256 binding for the call."""
        # Sort keys to ensure deterministic hashing
        canonical_args = json.dumps(arguments, sort_keys=True)
        canonical_payload = f"{agent_id}:{tool_name}:{canonical_args}"
        return hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()

    def request_approval(
        self, tool_name: str, arguments: dict, agent_id: str, task: str, reason: str
    ) -> str:
        """
        Creates a new approval request or coalesces into an existing pending one.
        Returns the request ID.
        """
        hash_binding = self._compute_hash(tool_name, arguments, agent_id)

        with contextlib.closing(sqlite3.connect(self.db_path, isolation_level="EXCLUSIVE")) as conn, conn:
            cursor = conn.cursor()

            # Check for existing duplicate
            cursor.execute(
                "SELECT id FROM approval_queue WHERE hash_binding = ? AND status = ?",
                (hash_binding, ApprovalStatus.PENDING.value),
            )
            row = cursor.fetchone()
            if row:
                _audit_logger().log_event("approval_coalesced", hash=hash_binding, id=row[0])
                return row[0]

            # Enforce queue size
            cursor.execute(
                "SELECT COUNT(*) FROM approval_queue WHERE status = ?",
                (ApprovalStatus.PENDING.value,),
            )
            count = cursor.fetchone()[0]
            if count >= self.max_queue_size:
                raise QueueFullError("Approval queue is full.")

            # Insert new
            req_id = str(uuid.uuid4())
            payload = json.dumps({"task": task, "reason": reason, "arguments": arguments})

            cursor.execute(
                """
                INSERT INTO approval_queue (id, agent_id, tool_name, hash_binding, payload, status, created_at, approver)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
                (
                    req_id,
                    agent_id,
                    tool_name,
                    hash_binding,
                    payload,
                    ApprovalStatus.PENDING.value,
                    time.time(),
                    "",
                ),
            )

            _audit_logger().log_event("approval_requested", id=req_id, agent=agent_id, tool=tool_name)
            return req_id

    def _transition_status(
        self, req_id: str, new_status: ApprovalStatus, approver: str = ""
    ) -> bool:
        """Atomic Compare-and-Set to transition state. Returns True if successful."""
        with contextlib.closing(sqlite3.connect(self.db_path, isolation_level="EXCLUSIVE")) as conn, conn:
            cursor = conn.cursor()
            # Only transition if it's currently PENDING. Final states are immutable.
            cursor.execute(
                """
                UPDATE approval_queue
                SET status = ?, approver = ?
                WHERE id = ? AND status = ?
            """,
                (new_status.value, approver, req_id, ApprovalStatus.PENDING.value),
            )

            success = cursor.rowcount > 0
            if success:
                _audit_logger().log_event(
                    "approval_transition", id=req_id, new_status=new_status.value, approver=approver
                )
            return success

    def approve(self, req_id: str, approver: str) -> bool:
        return self._transition_status(req_id, ApprovalStatus.APPROVED, approver)

    def deny(self, req_id: str, approver: str) -> bool:
        return self._transition_status(req_id, ApprovalStatus.DENIED, approver)

    def expire(self, req_id: str) -> bool:
        return self._transition_status(req_id, ApprovalStatus.EXPIRED, "system")

    def get_status(self, req_id: str) -> ApprovalStatus | None:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute("SELECT status FROM approval_queue WHERE id = ?", (req_id,))
            row = cursor.fetchone()
            if row:
                return ApprovalStatus(row[0])
            return None

    def verify_and_consume(
        self, req_id: str, tool_name: str, arguments: dict, agent_id: str
    ) -> bool:
        """
        Verifies the hash binding to prevent argument swapping and consumes the approval (single-use).
        """
        expected_hash = self._compute_hash(tool_name, arguments, agent_id)

        with contextlib.closing(sqlite3.connect(self.db_path, isolation_level="EXCLUSIVE")) as conn, conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT hash_binding FROM approval_queue WHERE id = ? AND status = ?",
                (req_id, ApprovalStatus.APPROVED.value),
            )
            row = cursor.fetchone()

            if not row:
                return False  # Not approved, or already consumed, or doesn't exist

            actual_hash = row[0]
            if actual_hash != expected_hash:
                _audit_logger().log_event(
                    "approval_verification_failed",
                    id=req_id,
                    expected=expected_hash,
                    actual=actual_hash,
                )
                return False

            cursor.execute("UPDATE approval_queue SET status = 'CONSUMED' WHERE id = ?", (req_id,))
            _audit_logger().log_event("approval_consumed", id=req_id)
            return True

    def list_pending(self) -> list[dict]:
        """Returns a list of all PENDING requests."""
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT * FROM approval_queue WHERE status = ?", (ApprovalStatus.PENDING.value,)
            )
            rows = cursor.fetchall()
            return [dict(r) for r in rows]
