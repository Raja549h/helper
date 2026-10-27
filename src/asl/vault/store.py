import base64
import contextlib
import os
import sqlite3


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
            # Imported lazily and on purpose: cryptography is the optional
            # [vault] extra, not a hard dependency, so `import asl.vault.store`
            # must not fail a fresh `pip install -e .[dev]` before a vault is
            # ever requested. Fail here instead, with the fix named.
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self.aesgcm = AESGCM(self.key)
        except ImportError as e:
            raise ValueError(
                "the vault needs the optional [vault] extra: "
                "pip install 'agent-safety-layer[vault]'"
            ) from e
        except Exception as e:
            raise ValueError(f"Invalid vault master key: {e}") from e

        self._init_db()

    def _init_db(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        if not os.path.exists(self.db_path):
            open(self.db_path, "a").close()
            with contextlib.suppress(Exception):
                os.chmod(self.db_path, 0o600)

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS secrets (
                    key_name TEXT PRIMARY KEY,
                    encrypted_value BLOB
                )
            """)

    def set_secret(self, key_name: str, value: str):
        """Encrypts and stores a secret."""
        nonce = os.urandom(12)
        ciphertext = self.aesgcm.encrypt(nonce, value.encode("utf-8"), None)
        # Store nonce prepended to ciphertext
        blob = nonce + ciphertext

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO secrets (key_name, encrypted_value)
                VALUES (?, ?)
            """,
                (key_name, blob),
            )

    def get_secret(self, key_name: str) -> str | None:
        """Retrieves and decrypts a secret."""
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute("SELECT encrypted_value FROM secrets WHERE key_name = ?", (key_name,))
            row = cursor.fetchone()

        if not row:
            return None

        blob = row[0]
        nonce = blob[:12]
        ciphertext = blob[12:]
        try:
            return self.aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
        except Exception as e:
            raise RuntimeError(
                f"Failed to decrypt secret '{key_name}'. Key mismatch or corrupted data."
            ) from e

    def list_secrets(self) -> list[str]:
        """Returns the names of all secrets."""
        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            cursor = conn.cursor()
            cursor.execute("SELECT key_name FROM secrets")
            return [row[0] for row in cursor.fetchall()]
