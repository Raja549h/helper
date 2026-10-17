"""
State directory management for ASL.
All critical state files (kill switch DB, approval DB, HMAC key, checkpoint,
audit log) are stored in a per-user app-data directory, outside the repo
and outside any agent sandbox.
"""
import os
import sys
import logging
from pathlib import Path

logger = logging.getLogger(__name__)

def get_state_dir() -> Path:
    """
    Returns the per-user ASL state directory.
    Can be overridden by ASL_STATE_DIR.
    On Windows: %LOCALAPPDATA%/asl
    On Linux/macOS: ~/.local/share/asl
    """
    env_override = os.environ.get("ASL_STATE_DIR")
    if env_override:
        state_dir = Path(env_override)
    else:
        if sys.platform == "win32":
            base = os.environ.get("LOCALAPPDATA", os.path.expanduser("~\\AppData\\Local"))
        elif sys.platform == "darwin":
            base = os.path.expanduser("~/Library/Application Support")
        else:
            base = os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share"))
        
        state_dir = Path(base) / "asl"
        
    state_dir.mkdir(parents=True, exist_ok=True)
    return state_dir


def get_hmac_key() -> bytes:
    """
    Retrieves the HMAC key via the active SecretsBackend.
    Currently defaults to DevLocalSecretsBackend (file-based).
    Enterprise configurations should override this to use Vault/KMS.
    """
    from asl.adapters.secrets.dev_local import DevLocalSecretsBackend
    backend = DevLocalSecretsBackend()
    
    # We use a default 'global' tenant ID for the HMAC key in the current architecture.
    stored = backend.get_secret_sync("global", "audit_hmac_key")
    if stored:
        return bytes.fromhex(stored)
        
    # Generate and store
    key = os.urandom(32)
    backend.set_secret_sync("global", "audit_hmac_key", key.hex())
    return key
