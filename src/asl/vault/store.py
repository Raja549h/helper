import os
import sqlite3
import base64
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class VaultManager:
    """
    Manages encrypted secrets using AES-GCM.
    The master key must be exactly 32 bytes (256-bit).
    """
    def __init__(self, db_path: str, master_key_b64: str):
        self.db_path = db_path
        if not master_key_b64:
            raise ValueError("ASL_VAULT_KEY must be provided for vault access")
            
        try:
            self.key = base64.b64decode(master_key_b64)
            if len(self.key) != 32:
                raise ValueError("Vault master key must be 32 bytes")
            self.aesgcm = AESGCM(self.key)
        except Exception as e:
            raise ValueError(f"Invalid vault master key: {e}")
            
        self._init_db()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        if not os.path.exists(self.db_path):
            open(self.db_path, 'a').close()
            try:
                os.chmod(self.db_path, 0o600)
            except Exception:
                pass
                
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                CREATE TABLE IF NOT EXISTS secrets (
                    key_name TEXT PRIMARY KEY,
                    encrypted_value BLOB
                )
            ''')

    def set_secret(self, key_name: str, value: str):
        """Encrypts and stores a secret."""
        nonce = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(nonce, value.encode('utf-8'), None)
        # Store nonce prepended to ciphertext
        blob = nonce + ciphertext
        
        with sqlite3.connect(self.db_path) as conn:
            conn.execute('''
                INSERT OR REPLACE INTO secrets (key_name, encrypted_value)
                VALUES (?, ?)
            ''', (key_name, blob))

    def get_secret(self, key_name: str) -> Optional[str]:
        """Retrieves and decrypts a secret."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT encrypted_value FROM secrets WHERE key_name = ?", (key_name,))
            row = cursor.fetchone()
            
        if not row:
            return None
            
        blob = row[0]
        nonce = blob[:12]
        ciphertext = blob[12:]
        try:
            return self.aesgcm.decrypt(nonce, ciphertext, None).decode('utf-8')
        except Exception:
            raise RuntimeError(f"Failed to decrypt secret '{key_name}'. Key mismatch or corrupted data.")
            
    def list_secrets(self) -> list[str]:
        """Returns the names of all secrets."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT key_name FROM secrets")
            return [row[0] for row in cursor.fetchall()]
