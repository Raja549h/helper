import contextlib
import os
import sqlite3


class BehaviorBaseline:
    """
    Learns normal behavior patterns (tool frequency and bi-grams) per agent.
    Only updates on allowed/approved calls.
    Persists in SQLite outside the sandbox.
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tool_counts (
                    agent_id TEXT,
                    tool_name TEXT,
                    count INTEGER,
                    PRIMARY KEY (agent_id, tool_name)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tool_transitions (
                    agent_id TEXT,
                    prev_tool TEXT,
                    next_tool TEXT,
                    count INTEGER,
                    PRIMARY KEY (agent_id, prev_tool, next_tool)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS session_last_tool (
                    agent_id TEXT PRIMARY KEY,
                    last_tool TEXT
                )
            """)

    def register_success(self, agent_id: str, tool_name: str):
        """Called when a tool successfully executes (low risk or approved)."""
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            # Update single count
            conn.execute(
                """
                INSERT INTO tool_counts (agent_id, tool_name, count)
                VALUES (?, ?, 1)
                ON CONFLICT(agent_id, tool_name) DO UPDATE SET count = count + 1
            """,
                (agent_id, tool_name),
            )

            # Get last tool
            cursor = conn.execute(
                "SELECT last_tool FROM session_last_tool WHERE agent_id = ?", (agent_id,)
            )
            row = cursor.fetchone()
            if row:
                prev_tool = row[0]
                # Update transition
                conn.execute(
                    """
                    INSERT INTO tool_transitions (agent_id, prev_tool, next_tool, count)
                    VALUES (?, ?, ?, 1)
                    ON CONFLICT(agent_id, prev_tool, next_tool) DO UPDATE SET count = count + 1
                """,
                    (agent_id, prev_tool, tool_name),
                )

            # Set new last tool
            conn.execute(
                """
                INSERT OR REPLACE INTO session_last_tool (agent_id, last_tool)
                VALUES (?, ?)
            """,
                (agent_id, tool_name),
            )

    def evaluate(self, agent_id: str, tool_name: str) -> tuple[int, str]:
        """
        Evaluates risk based on how unusual the tool is.
        Returns (penalty_score, reason).
        """
        score = 0
        reasons = []

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            # Check if agent has history
            cursor = conn.execute(
                "SELECT SUM(count) FROM tool_counts WHERE agent_id = ?", (agent_id,)
            )
            total_agent_calls = cursor.fetchone()[0] or 0

            if total_agent_calls > 10:  # Only judge if we have a baseline
                # Check specific tool
                cursor = conn.execute(
                    "SELECT count FROM tool_counts WHERE agent_id = ? AND tool_name = ?",
                    (agent_id, tool_name),
                )
                row = cursor.fetchone()
                tool_count = row[0] if row else 0

                if tool_count == 0:
                    score += 40
                    reasons.append(
                        f"Anomalous behavior: Agent has never used tool '{tool_name}' before."
                    )
                elif (tool_count / total_agent_calls) < 0.05:
                    score += 20
                    reasons.append(f"Rare tool usage: '{tool_name}' is used <5% of the time.")

                # Check transition
                cursor = conn.execute(
                    "SELECT last_tool FROM session_last_tool WHERE agent_id = ?", (agent_id,)
                )
                last_row = cursor.fetchone()
                if last_row:
                    prev_tool = last_row[0]
                    cursor = conn.execute(
                        "SELECT count FROM tool_transitions WHERE agent_id = ? AND prev_tool = ? AND next_tool = ?",
                        (agent_id, prev_tool, tool_name),
                    )
                    trans_row = cursor.fetchone()
                    if not trans_row:
                        score += 15
                        reasons.append(
                            f"Unusual sequence: '{prev_tool}' followed by '{tool_name}'."
                        )

        return min(score, 100), " ".join(reasons) if reasons else "Normal behavior baseline."
