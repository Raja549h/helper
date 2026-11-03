"""Group 3 (R1, #22/#36): wipe destroys the real artifacts, inside a temp state dir.

Defects fixed:
* ``perform_wipe`` renamed the raw audit log to ``.jsonl.bak`` -- the data it
  promised to destroy stayed on disk, readable, one rename away from being live.
* it deleted ``<state>/.checkpoint``, which is not where the checkpoint is ever
  written (``<log>.checkpoint``), so the old checkpoint survived and the new
  chain could not be told apart from a truncated old one.
* ``.dev_secrets.env`` and the baseline/kill/approval DBs were left behind.
* ``.maintenance`` was created by the wipe and nothing in the product could
  clear it, so a wipe bricked the gateway permanently.
* a failed export left its temp directory -- containing the redacted payload --
  behind.
"""

import contextlib
import os
import sqlite3
import tarfile
import tempfile
import time
from pathlib import Path

import pytest

from asl.privacy.export import export_telemetry, perform_wipe

KEY = bytes(range(1, 33))
SECRET_BODY = "BEGIN PRIVATE KEY supersecretvalue"
STATE_DBS = ["asl.db", "vault.db", "consent.db", "asl_baseline.db", "killswitch.db"]


def _make_db(path: Path) -> None:
    """A real sqlite file with one row, so a store can open it before the wipe."""
    with contextlib.closing(sqlite3.connect(path)) as conn, conn:
        conn.execute("CREATE TABLE IF NOT EXISTS t (v TEXT)")
        conn.execute("INSERT INTO t VALUES (?)", (f"row for {path.name}",))


def log_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line]


@pytest.fixture(autouse=True)
def restore_audit_singleton():
    """``perform_wipe`` rebinds the process singleton; each test gets its own."""
    import asl.audit.logger as audit_module

    saved = audit_module.audit_logger
    yield
    audit_module.audit_logger = saved


@pytest.fixture
def wipe_env(tmp_path, monkeypatch):
    """A state dir that is a temp directory, with a live audit chain in it."""
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    monkeypatch.setenv("ASL_INSECURE_KEYRING_FALLBACK", "1")

    from asl.audit.logger import AuditLogger
    from asl.config import get_config

    config = get_config()
    monkeypatch.setattr(config, "audit_log_path", state / "asl_audit.jsonl", raising=False)
    monkeypatch.setattr(config, "db_path", state / "asl.db", raising=False)
    monkeypatch.setattr(config, "vault_path", state / "vault.db", raising=False)
    monkeypatch.setattr(config, "kill_switch_file", state / "killswitch.db", raising=False)

    logger = AuditLogger(log_path=str(state / "asl_audit.jsonl"), key=KEY)
    logger.log_event("tool_call", arguments={"blob": "redacted by policy"})

    for name in STATE_DBS:
        _make_db(state / name)

    from asl.adapters.secrets.dev_local import DevLocalSecretsBackend

    DevLocalSecretsBackend(state).set_secret_sync("global", "audit_hmac_key", KEY.hex())
    (state / ".dev_secrets.env").write_text(f"global_audit_hmac_key={KEY.hex()}\n", encoding="utf-8")
    return state


def test_wipe_removes_the_raw_log_without_a_backup_copy(wipe_env):
    log = wipe_env / "asl_audit.jsonl"
    original = log.read_text(encoding="utf-8")
    assert '"tool_call"' in original
    # A previous release's wipe left its "rotation" behind; it is the same data.
    stale = wipe_env / "asl_audit.jsonl.bak"
    stale.write_text(original, encoding="utf-8")

    perform_wipe("unit test")

    after = log.read_text(encoding="utf-8")
    assert original not in after, "the destroyed entries are still in the live log"
    assert '"tool_call"' not in after, "the raw log was renamed, not removed"
    assert '"system_wipe"' in after, "the fresh chain does not record the wipe"
    assert not stale.exists(), "a .bak copy is still on disk"
    leftovers = sorted(p.name for p in wipe_env.iterdir() if ".bak" in p.name)
    assert leftovers == [], f"wipe left backup copies behind: {leftovers}"
    assert not list(wipe_env.glob("*.jsonl.bak"))


def test_wipe_deletes_the_real_checkpoint_path(wipe_env):
    checkpoint = wipe_env / "asl_audit.jsonl.checkpoint"
    assert checkpoint.exists(), "the test did not create a checkpoint at the real path"
    anchor_before = checkpoint.read_bytes()

    perform_wipe("unit test")

    assert len(log_lines(wipe_env / "asl_audit.jsonl")) == 1
    assert checkpoint.read_bytes() != anchor_before, (
        "the pre-wipe anchor still describes the destroyed chain"
    )
    assert not (wipe_env / ".checkpoint").exists()


def test_wipe_removes_state_databases_and_signing_key(wipe_env):
    from asl.adapters.secrets.dev_local import DevLocalSecretsBackend

    backend = DevLocalSecretsBackend(wipe_env)
    key_before = backend.secrets_file.read_text(encoding="utf-8")

    perform_wipe("unit test")

    for name in STATE_DBS:
        assert not (wipe_env / name).exists(), f"{name} survived the wipe"
    assert not (wipe_env / ".dev_secrets.env").exists(), "the legacy secrets file survived"
    # The new chain mints its own key; what must not survive is the old one.
    assert key_before not in backend.secrets_file.read_text(encoding="utf-8")
    assert KEY.hex() not in backend.secrets_file.read_text(encoding="utf-8")


def test_remove_state_destroys_the_secrets_directory(wipe_env):
    """The key directory is removed, not emptied in place."""
    from asl.adapters.secrets.dev_local import DevLocalSecretsBackend
    from asl.privacy.wipe import remove_state

    backend = DevLocalSecretsBackend(wipe_env)
    assert backend.secrets_dir.exists()

    removed = remove_state(wipe_env)

    assert not backend.secrets_dir.exists(), "the key directory survived the wipe"
    assert "dev_secrets" in removed
    assert not any(p.exists() for p in wipe_env.iterdir() if p.name != ".maintenance")


def test_wipe_overwrites_before_unlinking(wipe_env, monkeypatch):
    """Secure deletion is overwrite-then-unlink, not unlink alone."""
    from asl import privacy
    from asl.audit.chain import open_payload_chain

    log = wipe_env / "asl_audit.jsonl"
    chain = open_payload_chain(log, KEY)
    chain.append_payload(
        "tool_call",
        {
            "timestamp": time.time(),
            "event": "tool_call",
            "details": {"arguments": {"blob": SECRET_BODY}},
        },
    )
    assert SECRET_BODY.encode() in log.read_bytes(), "the log holds no secret to overwrite"

    snapshots = []
    real_unlink = os.unlink

    def sniffing_unlink(path, *args, **kwargs):
        target = Path(path)
        if target.name == "asl_audit.jsonl" and target.exists():
            snapshots.append(target.read_bytes())
        return real_unlink(path, *args, **kwargs)

    monkeypatch.setattr(privacy.wipe.os, "unlink", sniffing_unlink, raising=False)
    perform_wipe("unit test")

    assert snapshots, "the raw log was unlinked without being overwritten first"
    assert all(SECRET_BODY.encode() not in blob for blob in snapshots)


def test_new_chain_starts_after_the_wipe_and_verifies(wipe_env):
    perform_wipe("unit test")

    from asl.audit.verify import verify_log

    valid, messages = verify_log(str(wipe_env / "asl_audit.jsonl"))
    assert valid is True, messages


def test_wipe_records_maintenance_and_exit_clears_it(wipe_env):
    perform_wipe("unit test")
    assert (wipe_env / ".maintenance").exists(), "wipe must put the gateway in maintenance"

    from click.testing import CliRunner

    from asl.cli import main

    result = CliRunner().invoke(main, ["exit-maintenance"], catch_exceptions=False)
    assert result.exit_code == 0, result.output
    assert not (wipe_env / ".maintenance").exists(), "nothing could clear .maintenance before"


def test_wipe_refuses_a_state_dir_inside_the_repository(monkeypatch, tmp_path):
    """A misconfigured ASL_STATE_DIR must not let one command delete tracked work."""
    inside = Path.cwd() / "in-repo-state"
    monkeypatch.setenv("ASL_STATE_DIR", str(inside))
    try:
        with pytest.raises(ValueError):
            perform_wipe("unit test")
    finally:
        if inside.exists():
            for p in inside.iterdir():
                p.unlink()
            inside.rmdir()


def test_wipe_refuses_the_repository_root_itself(monkeypatch):
    monkeypatch.setenv("ASL_STATE_DIR", str(Path.cwd()))
    with pytest.raises(ValueError):
        perform_wipe("unit test")


# ---------------------------------------------------------------------------
# ordering: nothing is destroyed until the wipe itself is recorded
# ---------------------------------------------------------------------------


def test_wipe_aborts_before_destruction_when_the_audit_write_fails(wipe_env, monkeypatch):
    import asl.audit.logger as audit_module
    from asl.audit.chain import AuditFailureError

    def refuse(*args, **kwargs):
        raise AuditFailureError("audit unavailable")

    monkeypatch.setattr(audit_module.audit_logger, "log_event", refuse)
    with pytest.raises(AuditFailureError):
        perform_wipe("unit test")

    assert (wipe_env / "asl_audit.jsonl").exists(), "an unaudited wipe still destroyed the log"
    assert not (wipe_env / ".maintenance").exists()


def test_exit_maintenance_is_a_noop_when_the_flag_is_absent(wipe_env):
    from asl.privacy.wipe import exit_maintenance

    assert exit_maintenance(wipe_env) is False


# ---------------------------------------------------------------------------
# export temp-dir hygiene
# ---------------------------------------------------------------------------


def test_export_failure_cleans_its_temp_dir(wipe_env, monkeypatch):
    from asl.privacy.consent import ConsentStore

    created = []
    real_mkdtemp = tempfile.mkdtemp

    def recording_mkdtemp(*args, **kwargs):
        path = real_mkdtemp(*args, **kwargs)
        created.append(path)
        return path

    monkeypatch.setattr(tempfile, "mkdtemp", recording_mkdtemp)

    def refuse(*args, **kwargs):
        raise OSError("tar failed")

    monkeypatch.setattr(tarfile, "open", refuse)
    with pytest.raises(OSError):
        export_telemetry(ConsentStore(), str(wipe_env / "export.tar.gz"), include_raw=False)

    assert created, "the export did not create a temp dir at all"
    assert all(not Path(path).exists() for path in created), (
        f"temp dirs leaked the redacted payload: {created}"
    )


def test_export_still_produces_a_payload(wipe_env, monkeypatch):
    from asl.privacy.consent import ConsentStore

    consent = ConsentStore()
    payload_path = wipe_env / "export.tar.gz"
    monkeypatch.setattr(
        ConsentStore,
        "check_consent",
        lambda self, *args, **kwargs: True,
        raising=False,
    )
    digest = export_telemetry(consent, str(payload_path), include_raw=False)
    assert len(digest) == 64
    assert payload_path.exists()
