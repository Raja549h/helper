"""Encrypted secret storage: AES-256-GCM, each row bound to the name it lives under.

Two properties carry the security here, and neither was true before:

* **The key name is authenticated data.** ``associated_data=key_name`` means a
  ciphertext is only valid under the name it was sealed for. Copy ``svc_bravo``'s
  row onto ``svc_alpha`` and the decrypt fails instead of quietly handing
  service A's token to service B -- which is what an unbound AES-GCM blob allowed,
  because GCM authenticates the ciphertext, not its *meaning*.
* **The blob describes its own format.** ``ASLV`` + version byte + nonce +
  ciphertext. Rows without the marker are legacy rows: they are opened with AAD
  first, then without, and the plaintext is re-sealed in the current format on the
  way out. Versioned rows are never re-interpreted, so a damaged row stays a
  finding rather than a lucky guess.

The database file is created with ``os.open(..., 0o600)`` and then explicitly
made private: on POSIX that is a chmod whose failure raises, on Windows it is a
best-effort ``icacls`` that warns (NTFS ACLs are not mode bits, so the file is
still readable by its owner and SYSTEM; nothing pretends otherwise). Neither is
suppressed -- a vault that could not be locked down is a vault you should know
about.

Nothing here logs or returns plaintext. A decryption failure says the name could
not be opened, never what it might have contained.
"""

import base64
import contextlib
import os
import sqlite3

from asl.secure_fs import enforce_private, ensure_private_dir

#: Marker that says "this blob knows its own format". Four bytes, so a legacy
#: row (whose first 12 bytes are a random nonce) collides with probability 2**-32;
#: a collision is reported as an unsupported version, never silently decrypted.
BLOB_MAGIC = b"ASLV"

#: The only version this writer emits. Readers accept exactly this one.
BLOB_VERSION_1 = 1

NONCE_BYTES = 12

_HEADER_BYTES = len(BLOB_MAGIC) + 1

#: Names must be non-empty and must round-trip as UTF-8: the name *is* part of
#: the ciphertext's authentication, so an encoding change would orphan the row.
_MAX_NAME_BYTES = 256


class VaultError(RuntimeError):
    """The vault could not serve this secret. Never carries plaintext."""


class VaultDecryptionError(VaultError):
    """The row is not this name's secret under this master key."""


class VaultFormatError(VaultError):
    """The row is not a blob this build can interpret."""


def _decode_master_key(master_key_b64: str) -> bytes:
    key = base64.b64decode(master_key_b64)
    if len(key) != 32:
        raise ValueError("Vault master key must be 32 bytes")
    return key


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
            self.key = _decode_master_key(master_key_b64)
            # Imported lazily and on purpose: cryptography is the optional
            # [vault] extra, not a hard dependency, so `import asl.vault.store`
            # must not fail a fresh `pip install -e .[dev]` before a vault is
            # ever requested. Fail here instead, with the fix named.
            from cryptography.exceptions import InvalidTag
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            self._aesgcm_cls = AESGCM
            # The only errors a decrypt attempt is allowed to absorb; see ``_open``.
            self._decrypt_failures = (InvalidTag, ValueError, UnicodeDecodeError)
            self.aesgcm = AESGCM(self.key)
        except ImportError as e:
            raise ValueError(
                "the vault needs the optional [vault] extra: "
                "pip install 'agent-safety-layer[vault]'"
            ) from e
        except Exception as e:
            raise ValueError(f"Invalid vault master key: {e}") from e

        self._init_db()

    # -- storage -------------------------------------------------------------

    def _init_db(self):
        ensure_private_dir(os.path.dirname(os.path.abspath(self.db_path)))
        self._create_private()

        with contextlib.closing(sqlite3.connect(self.db_path)) as conn, conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS secrets (
                    key_name TEXT PRIMARY KEY,
                    encrypted_value BLOB
                )
            """)
            # One row, one counter. It exists so a long-lived process can tell
            # whether the vault changed under it without decrypting anything.
            conn.execute("""
                CREATE TABLE IF NOT EXISTS vault_meta (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    generation INTEGER NOT NULL
                )
            """)
            conn.execute("INSERT OR IGNORE INTO vault_meta (id, generation) VALUES (1, 0)")

    def _create_private(self):
        """Create the database file with 0600, then assert the mode.

        ``os.open`` with ``O_EXCL`` is the only way to get the mode at creation:
        creating first and chmod-ing after leaves a window in which another user
        can open the file. An existing file is still re-locked, because it may
        have been created by an older build that used ``open(path, "a")``.
        """
        try:
            fd = os.open(self.db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            enforce_private(self.db_path, directory=False)
            return
        try:
            os.close(fd)
        except OSError:  # pragma: no cover - an fd we just opened cannot fail to close
            pass
        enforce_private(self.db_path, directory=False)

    def _connect(self):
        return contextlib.closing(sqlite3.connect(self.db_path))

    # -- crypto --------------------------------------------------------------

    @staticmethod
    def _aad(key_name: str) -> bytes:
        return key_name.encode("utf-8")

    def _check_name(self, key_name: str) -> bytes:
        if not isinstance(key_name, str) or not key_name:
            raise ValueError("secret key names must be non-empty strings")
        aad = self._aad(key_name)
        if len(aad) > _MAX_NAME_BYTES:
            raise ValueError(f"secret key name is longer than {_MAX_NAME_BYTES} bytes")
        return aad

    def _seal(self, key_name: str, plaintext: str, aesgcm=None) -> bytes:
        aad = self._check_name(key_name)
        engine = aesgcm if aesgcm is not None else self.aesgcm
        nonce = os.urandom(NONCE_BYTES)
        ciphertext = engine.encrypt(nonce, plaintext.encode("utf-8"), aad)
        return BLOB_MAGIC + bytes([BLOB_VERSION_1]) + nonce + ciphertext

    def _open(self, key_name: str, blob: bytes, aesgcm=None) -> str:
        """Recover the plaintext, whatever generation the row came from.

        Raises :class:`VaultFormatError` for a row that cannot be interpreted and
        :class:`VaultDecryptionError` for one that can but does not authenticate.
        """
        engine = aesgcm if aesgcm is not None else self.aesgcm
        aad = self._check_name(key_name)
        if not isinstance(blob, (bytes, bytearray)):
            raise VaultFormatError(f"secret '{key_name}' is stored in an unreadable form")
        blob = bytes(blob)

        if blob[: len(BLOB_MAGIC)] == BLOB_MAGIC:
            if len(blob) < _HEADER_BYTES or blob[len(BLOB_MAGIC)] != BLOB_VERSION_1:
                found = blob[len(BLOB_MAGIC)] if len(blob) >= _HEADER_BYTES else "none"
                raise VaultFormatError(
                    f"secret '{key_name}' uses unsupported vault format version {found}"
                )
            body = blob[_HEADER_BYTES:]
            if len(body) <= NONCE_BYTES:
                raise VaultFormatError(f"secret '{key_name}' is truncated")
            attempts = [(body[:NONCE_BYTES], body[NONCE_BYTES:], aad)]
        else:
            # Legacy: nonce-prefixed, and we do not know whether an AAD was used.
            if len(blob) <= NONCE_BYTES:
                raise VaultFormatError(f"secret '{key_name}' is truncated")
            nonce, ciphertext = blob[:NONCE_BYTES], blob[NONCE_BYTES:]
            attempts = [(nonce, ciphertext, aad), (nonce, ciphertext, None)]

        for nonce, ciphertext, attempt_aad in attempts:
            # The absorb list is deliberate and narrow: InvalidTag is the answer
            # to a wrong master key or wrong associated data, ValueError to a
            # malformed nonce or ciphertext, UnicodeDecodeError to bytes that are
            # not a secret this vault wrote. Anything else is a bug in this file
            # and has to surface, not be reported as a failed decryption.
            with contextlib.suppress(*self._decrypt_failures):
                return engine.decrypt(nonce, ciphertext, attempt_aad).decode("utf-8")
        raise VaultDecryptionError(
            f"secret '{key_name}' could not be decrypted with this master key"
        )

    # -- public surface ------------------------------------------------------

    def set_secret(self, key_name: str, value: str):
        """Encrypts and stores a secret, bound to ``key_name``."""
        blob = self._seal(key_name, str(value))
        with self._connect() as conn, conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO secrets (key_name, encrypted_value)
                VALUES (?, ?)
            """,
                (key_name, blob),
            )
            conn.execute("UPDATE vault_meta SET generation = generation + 1 WHERE id = 1")

    def get_secret(self, key_name: str) -> str | None:
        """Retrieves and decrypts a secret; a legacy row is re-sealed on the way out."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT encrypted_value FROM secrets WHERE key_name = ?", (key_name,))
            row = cursor.fetchone()

        if not row:
            return None

        blob = row[0]
        plaintext = self._open(key_name, blob)

        if not bytes(blob).startswith(BLOB_MAGIC):
            self._migrate(key_name, plaintext, expected_blob=blob)
        return plaintext

    def _migrate(self, key_name: str, plaintext: str, *, expected_blob) -> None:
        """Rewrite one legacy row in the current format, leaving the plaintext alone.

        The update is compare-and-set on the blob that was read: if another
        process replaced the row in between, this one's view was already stale and
        the other write wins. The generation does not move -- the secret did not
        change, only how it is stored.
        """
        with self._connect() as conn, conn:
            conn.execute(
                "UPDATE secrets SET encrypted_value = ? WHERE key_name = ? AND encrypted_value = ?",
                (self._seal(key_name, plaintext), key_name, expected_blob),
            )

    def rotate_master_key(self, new_master_key_b64: str) -> int:
        """Re-seal every row under a new master key. Returns the rows rewritten.

        Every row is opened and encrypted in memory *before* the database is
        touched, so a vault with one unreadable row rotates nothing rather than
        leaving a mixture of old-key and new-key blobs behind.
        """
        new_key = _decode_master_key(new_master_key_b64)
        new_aesgcm = self._aesgcm_cls(new_key)

        with self._connect() as conn:
            rows = conn.execute("SELECT key_name, encrypted_value FROM secrets").fetchall()
            resealed = []
            try:
                for key_name, blob in rows:
                    # Open under the current key, re-seal under the new one.
                    plaintext = self._open(key_name, blob)
                    resealed.append((key_name, self._seal(key_name, plaintext, new_aesgcm)))
            except VaultError:
                conn.rollback()
                raise

            try:
                with conn:
                    for key_name, blob in resealed:
                        conn.execute(
                            "UPDATE secrets SET encrypted_value = ? WHERE key_name = ?",
                            (blob, key_name),
                        )
                    conn.execute(
                        "UPDATE vault_meta SET generation = generation + 1 WHERE id = 1"
                    )
            except Exception:
                conn.rollback()
                raise

            # Only now does the process switch keys: until this point every write
            # path still uses the key the rows are actually under.
            self.key = new_key
            self.aesgcm = new_aesgcm
            return len(resealed)

    def generation(self) -> int:
        """A counter that moves whenever a secret value is written or re-keyed.

        Cheap enough to poll before deciding that registered plaintexts are stale.
        Re-sealing a legacy row in place does not move it: the value did not
        change.
        """
        with self._connect() as conn:
            row = conn.execute("SELECT generation FROM vault_meta WHERE id = 1").fetchone()
        return int(row[0]) if row else 0

    def list_secrets(self) -> list[str]:
        """Returns the names of all secrets."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT key_name FROM secrets")
            return [row[0] for row in cursor.fetchall()]
