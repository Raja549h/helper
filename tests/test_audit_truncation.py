import os
import json
import time

def test_audit_verify_detects_truncation(tmp_path):
    from asl.audit.logger import AuditLogger
    from asl.audit.verify import verify_log
    
    log_file = tmp_path / "asl_audit.jsonl"
    logger = AuditLogger(str(log_file))
    
    logger.log_event("test_1", data="first")
    logger.log_event("test_2", data="second")
    logger.log_event("test_3", data="third")
    
    valid, _ = verify_log(str(log_file))
    assert valid is True
    
    # Simulate attacker truncating the last line of the log
    with open(log_file, "r") as f:
        lines = f.readlines()
        
    with open(log_file, "w") as f:
        f.writelines(lines[:-1])
        
    # Attacker tries to recalculate checkpoint without key
    # (Just replacing it with some random hmac)
    import hashlib
    import hmac
    fake_hmac = hmac.new(b"wrong_key", b"2:somehash", hashlib.sha256).hexdigest()
    with open(str(log_file) + ".checkpoint", "w") as f:
        f.write(f"2:somehash:{fake_hmac}")
        
    # Verify should detect truncation/tampering
    valid, errors = verify_log(str(log_file))
    assert valid is False
    assert any("Checkpoint HMAC mismatch" in e for e in errors)
    
    # Also test if they delete the checkpoint, it doesn't crash (though they can bypass then,
    # but requirement said "store in a location outside agent's write access", assuming checkpoint is protected)
