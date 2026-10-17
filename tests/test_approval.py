import os
import pytest
import threading
import time
from pathlib import Path

from asl.approval.queue import ApprovalManager, QueueFullError
from asl.approval.models import ApprovalStatus
from asl.approval.display import TerminalSanitizer
from asl.audit.logger import audit_logger

@pytest.fixture
def queue(tmp_path: Path):
    db_path = str(tmp_path / "test_approval.db")
    return ApprovalManager(db_path=db_path, max_queue_size=5)

def test_request_and_approve(queue):
    req_id = queue.request_approval("test_tool", {"arg": 1}, "agent1", "task", "reason")
    assert queue.get_status(req_id) == ApprovalStatus.PENDING
    
    assert queue.approve(req_id, "admin") is True
    assert queue.get_status(req_id) == ApprovalStatus.APPROVED
    
    # Consume
    assert queue.verify_and_consume(req_id, "test_tool", {"arg": 1}, "agent1") is True
    
    # Single use -> can't consume again
    assert queue.verify_and_consume(req_id, "test_tool", {"arg": 1}, "agent1") is False

def test_coalesce_duplicates(queue):
    id1 = queue.request_approval("test_tool", {"arg": 1}, "agent1", "task1", "reason")
    id2 = queue.request_approval("test_tool", {"arg": 1}, "agent1", "task2", "reason") # Same agent, tool, args
    assert id1 == id2
    
    # Different agent does NOT coalesce
    id3 = queue.request_approval("test_tool", {"arg": 1}, "agent2", "task2", "reason")
    assert id1 != id3

def test_argument_swap_fails(queue):
    req_id = queue.request_approval("test_tool", {"path": "/safe"}, "agent1", "task", "reason")
    queue.approve(req_id, "admin")
    
    # Simulate agent swapping arguments at execution time (TOCTOU)
    assert queue.verify_and_consume(req_id, "test_tool", {"path": "/unsafe"}, "agent1") is False

def test_expire_on_restart(tmp_path: Path):
    db_path = str(tmp_path / "restart.db")
    q1 = ApprovalManager(db_path=db_path)
    req_id = q1.request_approval("tool", {}, "a", "t", "r")
    
    # Restart
    q2 = ApprovalManager(db_path=db_path)
    assert q2.get_status(req_id) == ApprovalStatus.EXPIRED

def test_queue_full(queue):
    for i in range(5):
        queue.request_approval(f"tool{i}", {}, "agent1", "t", "r")
        
    with pytest.raises(QueueFullError):
        queue.request_approval("tool_overflow", {}, "agent1", "t", "r")

def test_atomic_cas_race_condition(queue):
    req_id = queue.request_approval("race_tool", {}, "agent1", "t", "r")
    
    results = []
    def approver_thread():
        # Both try to approve simultaneously
        results.append(queue.approve(req_id, "admin"))
        
    def denier_thread():
        results.append(queue.deny(req_id, "admin2"))
        
    t1 = threading.Thread(target=approver_thread)
    t2 = threading.Thread(target=denier_thread)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
    
    # Only one should succeed
    assert results.count(True) == 1
    assert results.count(False) == 1
    
def test_terminal_sanitizer():
    # ANSI escape code
    malicious = "Hello \x1B[31mWorld\x1B[0m"
    assert TerminalSanitizer.sanitize(malicious) == "Hello World"
    
    # RTL override
    rtl = "Check \u202eereh\u202c"
    assert TerminalSanitizer.sanitize(rtl) == "Check ereh"
    
    # Control chars (null, backspace)
    ctrl = "test\x00\x08"
    assert TerminalSanitizer.sanitize(ctrl) == "test"
