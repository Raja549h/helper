import os
import json
import tarfile
import tempfile
from pathlib import Path
from asl.state import get_state_dir
from asl.config import get_config
from asl.privacy.consent import ConsentStore

import hashlib

def redact_sensitive_data(text: str) -> str:
    import re
    # Strip basic paths
    text = re.sub(r'[A-Za-z]:\\[\w\\\.\-]+', '[REDACTED_PATH]', text)
    text = re.sub(r'/home/[\w\.\-]+', '[REDACTED_PATH]', text)
    text = re.sub(r'/Users/[\w\.\-]+', '[REDACTED_PATH]', text)
    # Strip emails
    text = re.sub(r'[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+', '[REDACTED_EMAIL]', text)
    # Strip tokens (e.g. from URLs or typical bearer formats)
    text = re.sub(r'Bearer\s+[a-zA-Z0-9\-_]+(?:\.[a-zA-Z0-9\-_]+)*', 'Bearer [REDACTED_TOKEN]', text)
    text = re.sub(r'token=[a-zA-Z0-9\-_]+', 'token=[REDACTED_TOKEN]', text)
    return text

def filter_allowlist(entry_json: str, include_raw: bool = False) -> str:
    try:
        data = json.loads(entry_json)
        allowed = {}
        if "prev_hash" in data:
            allowed["prev_hash"] = data["prev_hash"]
        if "hash" in data:
            allowed["hash"] = data["hash"]
            
        if "data" in data:
            d = data["data"]
            allowed["data"] = {
                "timestamp": d.get("timestamp"),
                "event": d.get("event"),
                "status": d.get("details", {}).get("status")
            }
            if include_raw:
                allowed["data"]["details"] = d.get("details", {})
                
        return json.dumps(allowed)
    except Exception:
        return ""

def export_telemetry(consent_store: ConsentStore, export_path: str, include_raw: bool = False):
    state_dir = get_state_dir()
    audit_file = state_dir / "asl_audit.jsonl"
    
    if not audit_file.exists():
        raise FileNotFoundError("No audit log found.")
        
    temp_dir = tempfile.mkdtemp()
    redacted_file = Path(temp_dir) / "asl_audit_redacted.jsonl"
    
    # 1. Filter and Redact everything into temp file
    hasher = hashlib.sha256()
    with open(audit_file, 'r', encoding='utf-8') as fin, open(redacted_file, 'w', encoding='utf-8') as fout:
        for line in fin:
            filtered = filter_allowlist(line, include_raw)
            if filtered:
                redacted_line = redact_sensitive_data(filtered) + "\n"
                fout.write(redacted_line)
                hasher.update(redacted_line.encode('utf-8'))
                
    payload_hash = hasher.hexdigest()
    destination = "local_file"
    
    # 2. Check strict consent
    if not consent_store.check_consent("telemetry_export", destination, payload_hash):
        os.remove(redacted_file)
        os.rmdir(temp_dir)
        raise PermissionError(f"Consent required for this EXACT payload hash: {payload_hash}. Please preview and grant consent first.")
            
    with tarfile.open(export_path, "w:gz") as tar:
        tar.add(redacted_file, arcname="asl_audit_redacted.jsonl")
        
        # Add head hash + statement
        from asl.audit.logger import audit_logger
        head_hash = audit_logger.current_hash if hasattr(audit_logger, 'current_hash') else audit_logger._get_last_hash()
        statement = Path(temp_dir) / "STATEMENT.txt"
        statement.write_text(f"Exported via ASL. Head Hash: {head_hash}\nPayload Hash: {payload_hash}")
        tar.add(statement, arcname="STATEMENT.txt")
        
    os.remove(redacted_file)
    if statement.exists():
        statement.unlink()
    os.rmdir(temp_dir)
    return payload_hash

def perform_wipe(reason: str):
    import sqlite3
    from asl.audit.logger import audit_logger
    state_dir = get_state_dir()
    
    # Write a signed wipe event before destruction
    audit_logger.log_event("system_wipe", reason=reason, status="initiated")
    
    # Get current witness
    head_hash = audit_logger._get_last_hash()
    
    # Actually delete the state databases (EXCEPT killswitch.db)
    for db in ["asl.db", "vault.db", "consent.db"]:
        db_path = state_dir / db
        if db_path.exists():
            db_path.unlink()
            
    # Put gateway in maintenance mode
    maintenance = state_dir / ".maintenance"
    maintenance.touch()
            
    # Rotate audit log
    if audit_logger.log_path.exists():
        rotated = audit_logger.log_path.with_suffix(".jsonl.bak")
        audit_logger.log_path.rename(rotated)
        # Delete checkpoint to force a fresh chain
        cp = state_dir / ".checkpoint"
        if cp.exists():
            cp.unlink()
            
    # Reinitialize new chain
    from asl.audit.logger import AuditLogger
    import asl.audit.logger
    asl.audit.logger.audit_logger = AuditLogger()
    asl.audit.logger.audit_logger.log_event("system_wipe", reason=reason, status="completed", previous_chain_head=head_hash)
