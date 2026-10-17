import os
import json
import hashlib
import logging
import time
from pathlib import Path

from asl.config import get_config
from asl.state import get_hmac_key

logger = logging.getLogger(__name__)

class AuditLogger:
    """
    Implements a Tamper-Evident Hash-Chained Log.
    Appends events as JSON Lines. Each entry contains a 'hash' field
    which is SHA-256(entry_data_json + prev_hash).
    """
    def __init__(self, log_path: str = None):
        config = get_config()
        if not log_path:
            self.log_path = Path(getattr(config, 'audit_log_path', os.path.join(os.getcwd(), 'asl_audit.jsonl')))
        else:
            self.log_path = Path(log_path)
            
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._entry_count = 0
        self._last_hash = self._get_last_hash()
        
        # Load HMAC key from OS credential store (keyring) via state module
        self.hmac_key = get_hmac_key()

    def _get_last_hash(self) -> str:
        """Reads the last line of the file to get the previous hash."""
        if not self.log_path.exists() or self.log_path.stat().st_size == 0:
            return "0" * 64 # Genesis hash
            
        try:
            with open(self.log_path, 'r', encoding='utf-8') as f:
                lines = f.readlines()
                self._entry_count = len(lines)
                if lines:
                    last_entry = json.loads(lines[-1])
                    return last_entry.get("hash", "0"*64)
        except Exception:
            pass
        return "0" * 64

    def log_event(self, event_name: str, **kwargs):
        """
        Atomically appends a hash-chained event to the log.
        """
        from asl.config import get_config
        config = get_config()
        
        # Redact raw data if privacy setting is enforced
        if not config.store_raw_data:
            if "arguments" in kwargs:
                kwargs["arguments"] = "[REDACTED_BY_POLICY]"
            if "output" in kwargs:
                kwargs["output"] = "[REDACTED_BY_POLICY]"
            if "raw_output" in kwargs:
                kwargs["raw_output"] = "[REDACTED_BY_POLICY]"
            
        entry_data = {
            "timestamp": time.time(),
            "event": event_name,
            "details": kwargs
        }
        
        entry_json = json.dumps(entry_data, sort_keys=True)
        
        # Calculate new hash
        new_hash = hashlib.sha256(f"{entry_json}{self._last_hash}".encode('utf-8')).hexdigest()
        
        full_entry = {
            "prev_hash": self._last_hash,
            "data": entry_data,
            "hash": new_hash
        }
        
        try:
            with open(self.log_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps(full_entry, sort_keys=True) + "\n")
            self._last_hash = new_hash
            self._entry_count += 1
            
            # Write checkpoint (count + hash + hmac) to prevent truncation rollback
            chk_path = str(self.log_path) + ".checkpoint"
            chk_data = f"{self._entry_count}:{new_hash}"
            import hmac
            chk_hmac = hmac.new(self.hmac_key, chk_data.encode(), hashlib.sha256).hexdigest()
            with open(chk_path, 'w', encoding='utf-8') as f:
                f.write(f"{chk_data}:{chk_hmac}")
                
            logger.debug(f"AUDIT: {event_name} - {kwargs}")
        except Exception as e:
            logger.error(f"CRITICAL: Failed to write to audit log: {e}")

audit_logger = AuditLogger()
