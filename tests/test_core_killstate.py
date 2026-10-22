"""Kill-state storage: one unambiguous halt flag, and failing closed when unsure.

Part of invariant I4 (see docs/invariants.md): the core's own state must never
be the thing that releases an agent. A store that cannot answer reports "halt".
"""

import sqlite3

import pytest

from asl.core.killstate import (
    InMemoryKillStateStore,
    KillStateStore,
    SqliteKillStateStore,
)


def test_kill_state_store_is_an_interface():
    with pytest.raises(TypeError):
        KillStateStore()


def test_in_memory_store_toggles_and_records_the_reason():
    store = InMemoryKillStateStore()
    assert store.is_active() is False
    store.activate("triggered")
    assert store.is_active() is True
    assert store.last_reason == "triggered"
    store.deactivate("operator cleared")
    assert store.is_active() is False
    assert store.last_reason == "operator cleared"


def test_in_memory_store_can_start_active():
    assert InMemoryKillStateStore(active=True).is_active() is True


def test_sqlite_store_starts_inactive(tmp_path):
    store = SqliteKillStateStore(tmp_path / "kill.db")
    assert store.is_active() is False


def test_sqlite_store_persists_across_instances(tmp_path):
    db = tmp_path / "kill.db"
    SqliteKillStateStore(db).activate("lease expired")
    assert SqliteKillStateStore(db).is_active() is True
    SqliteKillStateStore(db).deactivate("human reset")
    assert SqliteKillStateStore(db).is_active() is False


def test_sqlite_store_creates_its_directory(tmp_path):
    db = tmp_path / "nested" / "deeper" / "kill.db"
    SqliteKillStateStore(db)
    assert db.parent.exists()


def test_sqlite_store_fails_closed_when_the_row_is_missing(tmp_path):
    db = tmp_path / "kill.db"
    store = SqliteKillStateStore(db)
    with sqlite3.connect(db) as conn:
        conn.execute("DELETE FROM kill_state")
    assert store.is_active() is True  # cannot read the flag: halt


def test_sqlite_store_fails_closed_when_the_table_is_gone(tmp_path):
    db = tmp_path / "kill.db"
    store = SqliteKillStateStore(db)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE kill_state")
    assert store.is_active() is True  # store is broken: halt


def test_sqlite_store_fails_closed_when_the_connection_errors(tmp_path, monkeypatch):
    store = SqliteKillStateStore(tmp_path / "kill.db")

    def exploding_connect():
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(store, "_connect", exploding_connect)
    assert store.is_active() is True  # cannot read the flag: halt
