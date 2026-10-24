import contextlib
import sqlite3
from datetime import datetime
from pathlib import Path

from asl.state import get_state_dir


class ConsentStore:
    def __init__(self, db_path: Path = None):
        self.db_path = db_path or (get_state_dir() / "consent.db")
        self._init_db()

    def _init_db(self):
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS consent (
                    item_id TEXT PRIMARY KEY,
                    purpose TEXT NOT NULL,
                    destination TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    opt_in_status BOOLEAN NOT NULL,
                    timestamp TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
            """)

    def set_consent(
        self,
        item_id: str,
        purpose: str,
        destination: str,
        payload_hash: str,
        opt_in: bool,
        days_valid: int = 7,
    ) -> None:
        from datetime import timedelta

        expires = (datetime.utcnow() + timedelta(days=days_valid)).isoformat()
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute(
                """
                INSERT INTO consent (item_id, purpose, destination, payload_hash, opt_in_status, timestamp, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(item_id) DO UPDATE SET
                    purpose=excluded.purpose,
                    destination=excluded.destination,
                    payload_hash=excluded.payload_hash,
                    opt_in_status=excluded.opt_in_status,
                    timestamp=excluded.timestamp,
                    expires_at=excluded.expires_at
            """,
                (
                    item_id,
                    purpose,
                    destination,
                    payload_hash,
                    opt_in,
                    datetime.utcnow().isoformat(),
                    expires,
                ),
            )

    def check_consent(self, item_id: str, destination: str, payload_hash: str) -> bool:
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            cur = conn.execute(
                "SELECT opt_in_status, destination, payload_hash, expires_at FROM consent WHERE item_id = ?",
                (item_id,),
            )
            row = cur.fetchone()
            if row:
                status, db_dest, db_hash, expires_at = row
                if not status:
                    return False
                if db_dest != destination or db_hash != payload_hash:
                    return False
                return not datetime.utcnow().isoformat() > expires_at
            return False

    def revoke_all(self):
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("UPDATE consent SET opt_in_status = 0")
