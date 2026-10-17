import os
import json
import hashlib
from pathlib import Path
from typing import Tuple, List, Optional

from asl.config import get_config
from asl.state import get_hmac_key

class IntegrityError(Exception):
    pass

def verify_log(log_path: str = None, witness_hash: str = None) -> Tuple[bool, List[str]]:
    """
    Verifies the hash chain of the audit log.
    Returns (is_valid, list_of_errors).
    
    If witness_hash is provided, also checks that the final hash matches
    the externally-recorded witness.
    """
    if not log_path:
        config = get_config()
        log_path = getattr(config, 'audit_log_path', os.path.join(os.getcwd(), 'asl_audit.jsonl'))
        
    path = Path(log_path)
    if not path.exists():
        return False, ["Log file does not exist."]
        
    errors = []
    expected_prev = "0" * 64
    line_num = 0
    
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line_num += 1
            line = line.strip()
            if not line:
                continue
                
            try:
                entry = json.loads(line)
                
                actual_prev = entry.get("prev_hash")
                if actual_prev != expected_prev:
                    errors.append(f"Line {line_num}: Chain broken. Expected prev_hash {expected_prev}, got {actual_prev}")
                    
                data_json = json.dumps(entry.get("data"), sort_keys=True)
                computed_hash = hashlib.sha256(f"{data_json}{actual_prev}".encode('utf-8')).hexdigest()
                actual_hash = entry.get("hash")
                
                if computed_hash != actual_hash:
                    errors.append(f"Line {line_num}: Hash mismatch. Data was altered.")
                    
                expected_prev = actual_hash
                
            except json.JSONDecodeError:
                errors.append(f"Line {line_num}: Invalid JSON format.")
                
    # Checkpoint verification
    chk_path = str(path) + ".checkpoint"
    if os.path.exists(chk_path) and not errors:
        try:
            with open(chk_path, 'r', encoding='utf-8') as f:
                chk = f.read().strip()
                if chk:
                    parts = chk.split(":")
                    if len(parts) == 3:
                        chk_count, chk_hash, chk_hmac_val = int(parts[0]), parts[1], parts[2]
                        # Verify HMAC
                        hmac_key = get_hmac_key()
                                
                        import hmac
                        import secrets
                        expected_hmac = hmac.new(hmac_key, f"{chk_count}:{chk_hash}".encode(), hashlib.sha256).hexdigest()
                        if not secrets.compare_digest(chk_hmac_val, expected_hmac):
                            errors.append("Checkpoint HMAC mismatch! Checkpoint was tampered with.")
                        
                        if line_num != chk_count:
                            errors.append(f"Log truncation detected! Checkpoint count: {chk_count}, Actual: {line_num}")
                        if expected_prev != chk_hash:
                            errors.append(f"Log truncation detected! Checkpoint hash: {chk_hash}, Actual: {expected_prev}")
                    else:
                        errors.append("Invalid checkpoint format")
        except Exception as e:
            errors.append(f"Failed to read checkpoint: {e}")
    
    # Witness verification
    if witness_hash and not errors:
        if expected_prev != witness_hash:
            errors.append(f"Witness mismatch! Witness hash: {witness_hash}, Log head hash: {expected_prev}")
                
    if not errors:
        return True, [f"Verified {line_num} entries successfully."]
    return False, errors


def get_witness(log_path: str = None) -> Tuple[str, int]:
    """
    Returns the current (head_hash, entry_count) as a witness value.
    """
    if not log_path:
        config = get_config()
        log_path = getattr(config, 'audit_log_path', os.path.join(os.getcwd(), 'asl_audit.jsonl'))
    
    path = Path(log_path)
    if not path.exists():
        return "0" * 64, 0
        
    last_hash = "0" * 64
    count = 0
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
                last_hash = entry.get("hash", "0" * 64)
                count += 1
            except json.JSONDecodeError:
                pass
    return last_hash, count
