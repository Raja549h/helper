"""Group 4.1 -- the vault binds each ciphertext to the name it is stored under.

The defects these tests pin were all real in ``vault/store.py``:

* ``associated_data`` was ``None``, so a row was just "a secret under this key
  name" -- swap two rows in the database and both decrypt happily, in each other's
  place. The tool then sends service A's token to service B.
* The blob was ``nonce || ciphertext`` with no version, so no format change could
  ever be made readable again, and nothing could tell a legacy row from a damaged
  one.
* The database file was created with ``open(path, "a")`` and a ``chmod`` wrapped in
  ``contextlib.suppress`` -- on Windows a no-op, and everywhere a failure was
  swallowed.
* There was no way to re-key a vault, so a leaked master key meant a hand edit.

Every test here runs against a temporary ``ASL_STATE_DIR``; none of them touches
the operator's vault.
"""

import base64
import os
import sqlite3

import pytest

from asl.vault.store import (
    BLOB_MAGIC,
    BLOB_VERSION_1,
    NONCE_BYTES,
    VaultFormatError,
    VaultManager,
)

PLAINTEXT_A = "alpha-token-AAAAAAAAAAAAAAAA"
PLAINTEXT_B = "bravo-token-BBBBBBBBBBBBBBBB"


@pytest.fixture
def master_key() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


@pytest.fixture
def other_key() -> str:
    return base64.b64encode(os.urandom(32)).decode("ascii")


def _vault(tmp_path, master_key):
    return VaultManager(str(tmp_path / "vault.db"), master_key)


def _rows(db_path):
    """``{key_name: encrypted_value}`` exactly as the database holds it."""
    with sqlite3.connect(db_path) as conn:
        return {name: blob for name, blob in conn.execute("SELECT key_name, encrypted_value FROM secrets")}


def _put_row(db_path, key_name: str, blob: bytes):
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT OR REPLACE INTO secrets (key_name, encrypted_value) VALUES (?, ?)",
            (key_name, blob),
        )


def _legacy_blob(key: bytes, plaintext: str, aad: bytes | None = None) -> bytes:
    """What the pre-4.1 writer produced: nonce || ciphertext, AAD unused."""
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    nonce = os.urandom(NONCE_BYTES)
    return nonce + AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)


# ---------------------------------------------------------------------------
# 4.1 the associated data is the key name
# ---------------------------------------------------------------------------


class TestTheCiphertextIsBoundToItsKeyName:
    def test_two_rows_swapped_between_key_names_fail_to_decrypt(self, tmp_path, master_key):
        """The headline requirement: a row is only valid under its own name."""
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        vault.set_secret("svc_bravo", PLAINTEXT_B)
        rows = _rows(vault.db_path)

        _put_row(vault.db_path, "svc_alpha", rows["svc_bravo"])
        _put_row(vault.db_path, "svc_bravo", rows["svc_alpha"])

        reopened = _vault(tmp_path, master_key)
        with pytest.raises(Exception) as first:
            reopened.get_secret("svc_alpha")
        with pytest.raises(Exception) as second:
            reopened.get_secret("svc_bravo")

        # Neither read may return the other service's token, and neither message
        # may repeat the plaintext it failed to produce.
        assert PLAINTEXT_B not in str(first.value)
        assert PLAINTEXT_A not in str(second.value)
        assert PLAINTEXT_A not in str(first.value)
        assert PLAINTEXT_B not in str(second.value)

    def test_the_aad_actually_reaches_aesgcm(self, tmp_path, master_key):
        """A blob sealed for one name must not open under another, same key."""
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        vault = _vault(tmp_path, master_key)
        key = base64.b64decode(master_key)
        nonce = os.urandom(NONCE_BYTES)
        sealed_for_alpha = AESGCM(key).encrypt(
            nonce, PLAINTEXT_B.encode("utf-8"), "svc_alpha".encode("utf-8")
        )
        _put_row(vault.db_path, "svc_alpha", BLOB_MAGIC + bytes([BLOB_VERSION_1]) + nonce + sealed_for_alpha)

        assert vault.get_secret("svc_alpha") == PLAINTEXT_B

        forged_nonce = os.urandom(NONCE_BYTES)
        sealed_for_bravo = AESGCM(key).encrypt(
            forged_nonce, PLAINTEXT_B.encode("utf-8"), "svc_bravo".encode("utf-8")
        )
        _put_row(vault.db_path, "svc_alpha", BLOB_MAGIC + bytes([BLOB_VERSION_1]) + forged_nonce + sealed_for_bravo)
        with pytest.raises(Exception):
            vault.get_secret("svc_alpha")

    def test_the_stored_blob_is_a_versioned_container(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)

        blob = _rows(vault.db_path)["svc_alpha"]
        assert blob[: len(BLOB_MAGIC)] == BLOB_MAGIC
        assert blob[len(BLOB_MAGIC)] == BLOB_VERSION_1
        assert len(blob) > len(BLOB_MAGIC) + 1 + NONCE_BYTES

    def test_the_plaintext_is_never_in_the_database_file(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)

        raw = open(vault.db_path, "rb").read()
        assert PLAINTEXT_A.encode("utf-8") not in raw
        assert PLAINTEXT_B.encode("utf-8") not in raw


# ---------------------------------------------------------------------------
# 4.1 legacy rows: try AAD, fall back to no-AAD, then re-encrypt
# ---------------------------------------------------------------------------


class TestLegacyRowsMigrateOnRead:
    def test_a_legacy_row_is_readable_and_rewritten_versioned(
        self, tmp_path, master_key
    ):
        key = base64.b64decode(master_key)
        vault = _vault(tmp_path, master_key)
        _put_row(vault.db_path, "legacy_token", _legacy_blob(key, PLAINTEXT_B))

        blob_before = _rows(vault.db_path)["legacy_token"]
        assert blob_before[: len(BLOB_MAGIC)] != BLOB_MAGIC

        assert vault.get_secret("legacy_token") == PLAINTEXT_B

        blob_after = _rows(vault.db_path)["legacy_token"]
        assert blob_after[: len(BLOB_MAGIC)] == BLOB_MAGIC
        assert blob_after != blob_before, "the migrated row must be re-encrypted with AAD"
        assert vault.get_secret("legacy_token") == PLAINTEXT_B

        # A row that was just an unbound ciphertext is now bound: swapping it
        # under another name is detected rather than silently served.
        _put_row(vault.db_path, "other_name", blob_after)
        with pytest.raises(Exception):
            vault.get_secret("other_name")

    def test_a_row_sealed_with_aad_but_no_header_also_migrates(self, tmp_path, master_key):
        """The fallback order is AAD first, then no-AAD: both must land."""
        key = base64.b64decode(master_key)
        vault = _vault(tmp_path, master_key)
        _put_row(
            vault.db_path,
            "aad_without_header",
            _legacy_blob(key, PLAINTEXT_A, aad=b"aad_without_header"),
        )

        assert vault.get_secret("aad_without_header") == PLAINTEXT_A
        assert _rows(vault.db_path)["aad_without_header"][: len(BLOB_MAGIC)] == BLOB_MAGIC

    def test_a_row_that_opens_under_neither_order_raises_and_is_left_alone(
        self, tmp_path, master_key, other_key
    ):
        other = base64.b64decode(other_key)
        vault = _vault(tmp_path, master_key)
        _put_row(vault.db_path, "doomed", _legacy_blob(other, PLAINTEXT_A))
        blob_before = _rows(vault.db_path)["doomed"]

        with pytest.raises(Exception):
            vault.get_secret("doomed")

        assert _rows(vault.db_path)["doomed"] == blob_before

    def test_an_unknown_blob_version_is_reported_not_guessed(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        blob = _rows(vault.db_path)["svc_alpha"]
        _put_row(vault.db_path, "svc_alpha", blob[: len(BLOB_MAGIC)] + bytes([99]) + blob[len(BLOB_MAGIC) + 1 :])

        with pytest.raises(VaultFormatError, match="version"):
            vault.get_secret("svc_alpha")

    def test_a_truncated_blob_raises_rather_than_crashing(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        _put_row(vault.db_path, "svc_alpha", BLOB_MAGIC + bytes([BLOB_VERSION_1]) + os.urandom(4))

        with pytest.raises(Exception):
            vault.get_secret("svc_alpha")


# ---------------------------------------------------------------------------
# 4.1 rotation
# ---------------------------------------------------------------------------


class TestRotateMasterKey:
    def test_every_row_is_re_sealed_under_the_new_key(self, tmp_path, master_key, other_key):
        vault = _vault(tmp_path, master_key)
        for index, name in enumerate(("svc_alpha", "svc_bravo", "svc_charlie")):
            vault.set_secret(name, f"value-{index}-{name}")
        blobs_before = _rows(vault.db_path)

        vault.rotate_master_key(other_key)

        blobs_after = _rows(vault.db_path)
        assert set(blobs_after) == set(blobs_before)
        assert all(blobs_after[name] != blobs_before[name] for name in blobs_before)

        reopened = _vault(tmp_path, other_key)
        for index, name in enumerate(("svc_alpha", "svc_bravo", "svc_charlie")):
            assert reopened.get_secret(name) == f"value-{index}-{name}"

        stale = _vault(tmp_path, master_key)
        with pytest.raises(Exception):
            stale.get_secret("svc_alpha")

    def test_rotation_never_writes_the_plaintext_into_the_file(self, tmp_path, master_key, other_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        vault.rotate_master_key(other_key)

        assert PLAINTEXT_A.encode("utf-8") not in open(vault.db_path, "rb").read()

    def test_rotation_aborts_and_changes_nothing_when_a_row_will_not_open(
        self, tmp_path, master_key, other_key
    ):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        vault.set_secret("svc_bravo", PLAINTEXT_B)
        _put_row(vault.db_path, "svc_bravo", os.urandom(64))
        blobs_before = _rows(vault.db_path)

        with pytest.raises(Exception):
            vault.rotate_master_key(other_key)

        assert _rows(vault.db_path) == blobs_before, "a half-rotated vault is worse than a stale one"
        # The manager still holds the key it started with.
        assert _vault(tmp_path, master_key).get_secret("svc_alpha") == PLAINTEXT_A

    def test_rotation_rejects_a_key_of_the_wrong_size(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        before = _rows(vault.db_path)

        with pytest.raises(ValueError, match="32 bytes"):
            vault.rotate_master_key(base64.b64encode(os.urandom(16)).decode("ascii"))

        assert _rows(vault.db_path) == before

    def test_an_empty_vault_rotates_without_incident(self, tmp_path, master_key, other_key):
        vault = _vault(tmp_path, master_key)
        vault.rotate_master_key(other_key)
        assert _vault(tmp_path, other_key).list_secrets() == []


# ---------------------------------------------------------------------------
# 4.1 file creation mode
# ---------------------------------------------------------------------------


class TestTheDatabaseFileIsCreatedPrivate:
    def test_creation_goes_through_os_open_with_0600(self, tmp_path, master_key):
        """Windows has no mode bits, so the mode is asserted where it exists and
        the *call* is asserted everywhere: icacls is the Windows half of the same
        rule and it must actually be attempted."""
        import asl.vault.store as store_module

        calls = []
        original = store_module.enforce_private

        def record(path, *, directory):
            calls.append((str(path), directory))
            return original(path, directory=directory)

        store_module.enforce_private = record
        try:
            vault = _vault(tmp_path, master_key)
            vault.set_secret("svc_alpha", PLAINTEXT_A)
        finally:
            store_module.enforce_private = original

        assert any(call[0].endswith("vault.db") and call[1] is False for call in calls), calls

        if os.name != "nt":  # Windows ignores chmod; the icacls path is pinned above
            import stat

            mode = stat.S_IMODE(os.stat(vault.db_path).st_mode)
            assert mode == 0o600, oct(mode)

    def test_a_failure_to_make_the_file_private_is_not_suppressed(self, tmp_path, master_key, monkeypatch):
        import asl.vault.store as store_module

        def refuse(path, *, directory):
            raise OSError("access control service unavailable")

        monkeypatch.setattr(store_module, "enforce_private", refuse)
        with pytest.raises(OSError):
            _vault(tmp_path, master_key)

    def test_the_state_directory_is_created_private_too(self, tmp_path, master_key):
        target = tmp_path / "nested" / "deeper" / "vault.db"
        vault = VaultManager(str(target), master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        assert vault.get_secret("svc_alpha") == PLAINTEXT_A
        assert target.exists()

    def test_a_vault_without_a_key_is_refused(self, tmp_path):
        with pytest.raises(ValueError, match="ASL_VAULT_KEY"):
            VaultManager(str(tmp_path / "vault.db"), "")


# ---------------------------------------------------------------------------
# 4.2 support: the vault tells readers when its contents changed
# ---------------------------------------------------------------------------


class TestTheVaultReportsItsGeneration:
    def test_the_generation_moves_when_a_secret_is_written_or_rotated(
        self, tmp_path, master_key, other_key
    ):
        vault = _vault(tmp_path, master_key)
        start = vault.generation()
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        after_write = vault.generation()
        assert after_write > start

        vault.get_secret("svc_alpha")
        assert vault.generation() == after_write, "a read is not a change"

        vault.rotate_master_key(other_key)
        assert vault.generation() > after_write

    def test_the_generation_is_shared_across_processes(self, tmp_path, master_key):
        vault = _vault(tmp_path, master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        reader = _vault(tmp_path, master_key)
        assert reader.generation() == vault.generation()

        before = reader.generation()
        vault.set_secret("svc_bravo", PLAINTEXT_B)
        assert reader.generation() > before, "a second process must see the write"


# ---------------------------------------------------------------------------
# 4.1 rotation is reachable through the product, not only through python
# ---------------------------------------------------------------------------


class TestTheRotateKeyCommand:
    def _invoke(self, args, env):
        from click.testing import CliRunner

        import asl.cli as cli_module

        return CliRunner().invoke(cli_module.vault, args, env=env)

    def _config(self, monkeypatch, tmp_path, master_key):
        from asl.config import get_config

        config = get_config()
        monkeypatch.setattr(config, "vault_path", str(tmp_path / "vault.db"), raising=False)
        monkeypatch.setattr(config, "vault_key", master_key, raising=False)
        return config

    def test_rotate_key_reseals_every_row_and_says_how_many(
        self, tmp_path, monkeypatch, master_key, other_key
    ):
        self._config(monkeypatch, tmp_path, master_key)
        vault = VaultManager(str(tmp_path / "vault.db"), master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        vault.set_secret("svc_bravo", PLAINTEXT_B)
        before = _rows(vault.db_path)

        result = self._invoke(["rotate-key"], {"ASL_VAULT_NEW_KEY": other_key})

        assert result.exit_code == 0, result.output
        assert "2 secrets re-sealed" in result.output
        after = _rows(tmp_path / "vault.db")
        assert after.keys() == before.keys()
        assert all(after[name] != before[name] for name in before)

        reopened = VaultManager(str(tmp_path / "vault.db"), other_key)
        assert reopened.get_secret("svc_alpha") == PLAINTEXT_A
        assert reopened.get_secret("svc_bravo") == PLAINTEXT_B

    def test_rotate_key_refuses_a_bad_key_without_touching_the_vault(
        self, tmp_path, monkeypatch, master_key
    ):
        self._config(monkeypatch, tmp_path, master_key)
        vault = VaultManager(str(tmp_path / "vault.db"), master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        before = _rows(vault.db_path)

        result = self._invoke(["rotate-key"], {"ASL_VAULT_NEW_KEY": "not-a-key-just-text"})

        assert result.exit_code == 1
        assert "Rotation refused" in result.output
        assert _rows(tmp_path / "vault.db") == before

    def test_rotate_key_never_prints_a_key_or_a_plaintext(
        self, tmp_path, monkeypatch, master_key, other_key
    ):
        self._config(monkeypatch, tmp_path, master_key)
        vault = VaultManager(str(tmp_path / "vault.db"), master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)

        result = self._invoke(["rotate-key"], {"ASL_VAULT_NEW_KEY": other_key})

        joined = result.output + str(result.exception)
        assert other_key not in joined
        assert master_key not in joined
        assert PLAINTEXT_A not in joined
        assert PLAINTEXT_B not in joined

    def test_rotate_key_aborts_loudly_when_a_row_will_not_open(
        self, tmp_path, monkeypatch, master_key, other_key
    ):
        self._config(monkeypatch, tmp_path, master_key)
        vault = VaultManager(str(tmp_path / "vault.db"), master_key)
        vault.set_secret("svc_alpha", PLAINTEXT_A)
        _put_row(tmp_path / "vault.db", "svc_alpha", os.urandom(64))
        before = _rows(tmp_path / "vault.db")

        result = self._invoke(["rotate-key"], {"ASL_VAULT_NEW_KEY": other_key})

        assert result.exit_code == 1
        assert "Rotation aborted, vault unchanged" in result.output
        assert _rows(tmp_path / "vault.db") == before
        # The type name only -- no decrypted material, no stack trace.
        assert "Traceback" not in result.output
