import pytest
import threading
import sqlite3
import time
from pathlib import Path
from asl.safety.kill_switch import KillSwitch

def test_kill_switch_1000_toggles(tmp_path):
    ks = KillSwitch(str(tmp_path / "ks.db"))
    
    for i in range(1000):
        ks.activate("test")
        assert ks.is_active() is True
        ks.deactivate("test")
        assert ks.is_active() is False

def test_kill_switch_concurrency(tmp_path):
    ks = KillSwitch(str(tmp_path / "ks.db"))
    
    def worker():
        for _ in range(50):
            ks.activate("concurrent")
            ks.is_active()
            ks.deactivate("concurrent")
            
    threads = [threading.Thread(target=worker) for _ in range(10)]
    for t in threads: t.start()
    for t in threads: t.join()
    
    # After all deactivates/activates, should not have crashed
    assert isinstance(ks.is_active(), bool)

def test_kill_switch_read_error_fails_closed(tmp_path):
    ks = KillSwitch(str(tmp_path / "ks.db"))
    ks.deactivate("test")
    assert ks.is_active() is False
    
    # Simulate DB failure (e.g. corruption)
    import sqlite3
    import unittest.mock
    
    with unittest.mock.patch('sqlite3.connect', side_effect=sqlite3.DatabaseError("Corrupt")):
        # Read should fail closed
        assert ks.is_active() is True
