import os
import pytest
import json
from pathlib import Path

from asl.audit.logger import AuditLogger
from asl.audit.verify import verify_log
from asl.audit.replay import replay_session

@pytest.fixture
def temp_log(tmp_path: Path):
    return str(tmp_path / "test_audit.jsonl")

def test_audit_logger_creates_valid_chain(temp_log):
    logger = AuditLogger(log_path=temp_log)
    
    logger.log_event("test_event_1", tool="ls")
    logger.log_event("test_event_2", tool="rm")
    
    is_valid, msgs = verify_log(temp_log)
    assert is_valid is True
    assert "Verified 2 entries" in msgs[0]

def test_audit_verify_detects_edit(temp_log):
    logger = AuditLogger(log_path=temp_log)
    logger.log_event("test_event_1", tool="ls")
    logger.log_event("test_event_2", tool="rm")
    
    # Tamper with the log
    with open(temp_log, 'r') as f:
        lines = f.readlines()
        
    # Edit the second line's data
    entry = json.loads(lines[1])
    entry["data"]["details"]["tool"] = "safe_tool"
    lines[1] = json.dumps(entry) + "\n"
    
    with open(temp_log, 'w') as f:
        f.writelines(lines)
        
    is_valid, msgs = verify_log(temp_log)
    assert is_valid is False
    assert any("Hash mismatch" in m for m in msgs)

def test_audit_verify_detects_deletion(temp_log):
    logger = AuditLogger(log_path=temp_log)
    logger.log_event("e1")
    logger.log_event("e2")
    logger.log_event("e3")
    
    # Tamper: delete middle event
    with open(temp_log, 'r') as f:
        lines = f.readlines()
        
    del lines[1]
    
    with open(temp_log, 'w') as f:
        f.writelines(lines)
        
    is_valid, msgs = verify_log(temp_log)
    assert is_valid is False
    assert any("Chain broken" in m for m in msgs)

def test_replay_session(temp_log, capsys):
    logger = AuditLogger(log_path=temp_log)
    logger.log_event("e1", agent_id="agentA", tool="ls")
    logger.log_event("e2", agent_id="agentB", tool="rm")
    logger.log_event("e3", agent_id="agentA", tool="cat")
    
    replay_session("agentA", log_path=temp_log)
    
    captured = capsys.readouterr()
    assert "agentA" in captured.out
    assert "ls" in captured.out
    assert "cat" in captured.out
    assert "agentB" not in captured.out
    assert "rm" not in captured.out
