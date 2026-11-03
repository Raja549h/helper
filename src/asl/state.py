"""
State directory management for ASL.
All critical state files (kill switch DB, approval DB, HMAC key, checkpoint,
audit log) are stored in a per-user app-data directory, outside the repo
and outside any agent sandbox.
"""

import logging
import os
import sys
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
    """The audit HMAC key, from the active :class:`SecretsBackend`.

    Defaults to the development file backend (``adapters/secrets/dev_local.py``),
    which is a private file, not an OS keyring. Enterprise configurations replace
    the backend with a Vault/KMS implementation.

    Read-and-mint happens under one cross-process lock. Without it, two services
    starting together both find no key, both mint one, and the last writer wins:
    the other keeps signing with a key that no longer exists anywhere, and its
    records fail verification for everyone else.
    """
    from asl.adapters.secrets.dev_local import DevLocalSecretsBackend
    from asl.secure_fs import file_lock

    backend = DevLocalSecretsBackend()

    # The 'global' tenant is the current architecture's single-tenant key scope.
    with file_lock(backend.secrets_file):
        stored = backend.get_secret_sync("global", "audit_hmac_key")
        if stored:
            key = bytes.fromhex(stored)
            if len(key) < 32:
                raise ValueError("stored audit HMAC key is shorter than 32 bytes")
            return key

        key = os.urandom(32)
        backend.set_secret_sync("global", "audit_hmac_key", key.hex())
        return key
