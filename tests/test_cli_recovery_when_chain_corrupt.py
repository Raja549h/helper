"""Step 0.2: the recovery commands must run when the chain is corrupt.

Group 3 made the audit chain fail-closed: opening a log that does not verify
trips the kill switch and raises ``AuditIntegrityError``. That is right for the
enforcement path and fatal for the CLI, because ``asl.audit.logger`` built its
singleton at import and ``asl.cli`` imported the approval queue at module scope
-- so a broken operator log made *every* ``asl`` command, including the four
that exist to repair it, die with the same traceback. The only way back was to
edit files by hand, which is exactly the operation that launders a tampered
trail.

These tests run the real CLI in a child process (the import graph is part of the
defect, and the config singleton is process-wide, so an in-process ``CliRunner``
cannot show it) against a temp state directory holding a deliberately corrupted
chain. Nothing here touches the operator's own directory: step 0.4's guard makes
that impossible.

What each recovery command owes the operator:

* ``asl verify`` -- report the damage, exit non-zero, change nothing.
* ``asl resume`` -- refuse to lift the halt without a record, and say what to do.
* ``asl exit-maintenance`` -- clear the human flag it was asked to clear, and
  admit the record could not be written.
* ``asl wipe`` -- destroy state even when the old chain will not open.
* ``asl audit quarantine`` -- move the evidence out (never delete, never anchor),
  write MANIFEST.txt with what was measured, and start a fresh chain whose first
  entry records the quarantined log's SHA-256.
"""

import contextlib
import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

LOG_NAME = "asl_audit.jsonl"
CHECKPOINT_NAME = "asl_audit.jsonl.checkpoint"

pytestmark = pytest.mark.slow


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _env(state: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env["ASL_STATE_DIR"] = str(state)
    env["ASL_INSECURE_KEYRING_FALLBACK"] = "1"
    return env


def _cli(state: Path, *args: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - the project's own CLI, in a temp state dir
        [sys.executable, "-m", "asl.cli", *args],
        capture_output=True,
        text=True,
        env=_env(state),
        input="y\n",
        timeout=timeout,
    )


def _python(state: Path, code: str, timeout: int = 180) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - the project's own interpreter, temp state dir
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=_env(state),
        timeout=timeout,
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _chain_entries(state: Path) -> list[dict]:
    log = state / LOG_NAME
    if not log.is_file():
        return []
    return [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines() if line]


def _corrupt_chain(state: Path, monkeypatch) -> str:
    """Build a valid 3-entry keyed chain, then tamper with the middle entry.

    Returns the SHA-256 of the corrupted log. The tamper is a payload edit with
    the original MAC left in place, so verification reports both a hash mismatch
    and the broken link it causes in the following entry -- the same failure
    family the operator's real log showed.
    """
    from asl.audit.chain import PayloadChain
    from asl.core.canonical import canonical_bytes
    from asl.state import get_hmac_key

    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    key = get_hmac_key()
    log = state / LOG_NAME
    chain = PayloadChain(log, key)
    for index in range(3):
        chain.append_payload(
            "gate_call",
            {
                "timestamp": 1730000000.0 + index,
                "event": "gate_call",
                "details": {"index": index, "marker": "clean"},
            },
        )
    lines = log.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["data"]["details"]["marker"] = "tampered"
    lines[1] = canonical_bytes(entry).decode("utf-8")
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return _sha256(log)


def _switch_db(state: Path) -> Path:
    return state / "killswitch.db"


def _halt(state: Path) -> bool:
    """Read the kill switch straight from the database: no audit path involved."""
    import sqlite3

    db = _switch_db(state)
    if not db.is_file():
        return False
    with contextlib.closing(sqlite3.connect(str(db))) as conn:
        row = conn.execute("SELECT is_active FROM switch_state WHERE id = 1").fetchone()
    return bool(row and row[0])


def _force_halt(state: Path, monkeypatch) -> None:
    monkeypatch.setenv("ASL_STATE_DIR", str(state))
    from asl.safety.kill_switch import KillSwitch

    KillSwitch(db_path=str(_switch_db(state))).force_halt("test: chain integrity failure")


# ---------------------------------------------------------------------------
# the import graph must not open the chain
# ---------------------------------------------------------------------------


class TestTheCliStillStartsWhenTheChainIsCorrupt:
    def test_importing_the_cli_does_not_verify_the_operator_chain(self, tmp_path, monkeypatch):
        digest = _corrupt_chain(tmp_path, monkeypatch)
        result = _python(tmp_path, "import asl.cli; print('IMPORTED')")
        assert result.returncode == 0, f"stdout={result.stdout!r} stderr={result.stderr[-800:]!r}"
        assert "IMPORTED" in result.stdout
        assert "AuditIntegrityError" not in result.stderr
        assert _sha256(tmp_path / LOG_NAME) == digest, "importing the CLI altered the log"

    def test_asl_help_lists_the_recovery_commands(self, tmp_path, monkeypatch):
        _corrupt_chain(tmp_path, monkeypatch)
        result = _cli(tmp_path, "--help")
        assert result.returncode == 0, result.stderr[-800:]
        for command in ("verify", "resume", "wipe", "exit-maintenance", "audit"):
            assert command in result.stdout

    def test_no_module_scope_import_of_the_fail_closed_logger_in_cli(self):
        """The structural half of the same rule."""
        import ast

        tree = ast.parse((SRC / "asl" / "cli.py").read_text(encoding="utf-8"))
        offenders = [
            node.module
            for node in tree.body
            if isinstance(node, ast.ImportFrom)
            and (node.module or "").startswith("asl.audit.logger")
        ]
        assert not offenders, "cli.py imports the audit logger at module scope"

    @pytest.mark.parametrize(
        "module_name", ["asl/approval/queue.py", "asl/evalkit/control_plane.py"]
    )
    def test_modules_the_cli_imports_hold_their_audit_logger_lazily(self, module_name):
        """A module-scope ``from asl.audit.logger import audit_logger`` bricks the CLI.

        The import constructs the singleton, which verifies the chain, which
        raises on a corrupt operator log -- so every command that imports this
        module dies before it can parse its arguments.
        """
        import ast

        tree = ast.parse((SRC / module_name).read_text(encoding="utf-8"))
        top_level = [
            node.module
            for node in tree.body
            if isinstance(node, (ast.Import, ast.ImportFrom))
            and any(
                (alias.name or "").endswith("audit.logger")
                or "audit_logger" in (alias.asname or alias.name)
                for alias in getattr(node, "names", [])
            )
        ]
        assert not top_level, f"{module_name} builds the audit logger at import time"


# ---------------------------------------------------------------------------
# verify / resume / exit-maintenance / wipe on a corrupt chain
# ---------------------------------------------------------------------------


class TestRecoveryCommandsRunAndReport:
    def test_verify_reports_the_damage_and_leaves_the_log_untouched(
        self, tmp_path, monkeypatch
    ):
        digest = _corrupt_chain(tmp_path, monkeypatch)
        result = _cli(tmp_path, "verify")
        assert result.returncode == 1, result.stdout + result.stderr
        assert "LOG INTEGRITY COMPROMISED" in result.stdout
        assert "Hash mismatch" in result.stdout
        assert "Traceback" not in result.stdout + result.stderr
        assert _sha256(tmp_path / LOG_NAME) == digest, "verify rewrote the evidence"

    def test_resume_refuses_to_lift_the_halt_without_a_record(self, tmp_path, monkeypatch):
        _corrupt_chain(tmp_path, monkeypatch)
        _force_halt(tmp_path, monkeypatch)
        assert _halt(tmp_path) is True

        result = _cli(tmp_path, "resume")
        assert result.returncode == 1, result.stdout + result.stderr
        assert "Traceback" not in result.stdout + result.stderr
        assert "not" in result.stdout.lower()
        assert "quarantine" in result.stdout.lower(), (
            "resume must tell the operator how out of this state exists"
        )
        assert _halt(tmp_path) is True, "the halt was lifted without an audit record"

    def test_exit_maintenance_clears_the_flag_and_admits_the_write_failed(
        self, tmp_path, monkeypatch
    ):
        from asl.privacy.wipe import MAINTENANCE_FILENAME

        _corrupt_chain(tmp_path, monkeypatch)
        (tmp_path / MAINTENANCE_FILENAME).write_text("", encoding="utf-8")

        result = _cli(tmp_path, "exit-maintenance")
        assert result.returncode == 1, result.stdout + result.stderr
        assert "Traceback" not in result.stdout + result.stderr
        assert not (tmp_path / MAINTENANCE_FILENAME).exists(), (
            "the operator asked for maintenance mode to end; the flag must be gone"
        )
        assert "record" in result.stdout.lower()

    def test_wipe_destroys_state_when_the_chain_will_not_open(self, tmp_path, monkeypatch):
        digest = _corrupt_chain(tmp_path, monkeypatch)
        _force_halt(tmp_path, monkeypatch)
        from asl.privacy.wipe import MAINTENANCE_FILENAME

        (tmp_path / MAINTENANCE_FILENAME).write_text("", encoding="utf-8")

        result = _cli(tmp_path, "wipe", "--yes", "--reason", "recovery test")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "Traceback" not in result.stdout + result.stderr

        entries = _chain_entries(tmp_path)
        assert len(entries) == 1, "the wipe should leave exactly one fresh entry"
        assert entries[0]["data"]["event"] == "system_wipe"
        assert entries[0]["data"]["details"]["status"] == "completed"
        # The old chain is gone, and the new one does not claim to continue it.
        assert _sha256(tmp_path / LOG_NAME) != digest
        assert not _halt(tmp_path), "the wipe destroys the halt database with the rest"

        verify = _cli(tmp_path, "verify")
        assert verify.returncode == 0, verify.stdout + verify.stderr

    def test_wipe_records_that_the_chain_it_destroyed_did_not_verify(
        self, tmp_path, monkeypatch
    ):
        _corrupt_chain(tmp_path, monkeypatch)
        result = _cli(tmp_path, "wipe", "--yes")
        assert result.returncode == 0, result.stdout + result.stderr
        entry = _chain_entries(tmp_path)[0]["data"]["details"]
        assert entry["previous_chain_head"] is None
        assert entry["previous_chain_verified"] is False

    def test_wipe_still_refuses_a_state_dir_inside_the_working_tree(self, tmp_path):
        """The Group 3 safety catch is not relaxed for a corrupt chain."""
        from asl.privacy.wipe import guard_state_dir

        inside = Path.cwd() / "not-a-state-dir"
        with pytest.raises(ValueError, match="inside the working tree"):
            guard_state_dir(inside)


# ---------------------------------------------------------------------------
# asl audit quarantine
# ---------------------------------------------------------------------------


class TestAuditQuarantine:
    def test_it_moves_the_evidence_instead_of_deleting_or_anchoring_it(
        self, tmp_path, monkeypatch
    ):
        from asl.audit.quarantine import MANIFEST_NAME, QUARANTINE_DIR_PREFIX

        digest = _corrupt_chain(tmp_path, monkeypatch)
        checkpoint_digest = _sha256(tmp_path / CHECKPOINT_NAME)
        size = (tmp_path / LOG_NAME).stat().st_size
        lines = len((tmp_path / LOG_NAME).read_text(encoding="utf-8").splitlines())

        result = _cli(tmp_path, "audit", "quarantine", "--yes", "--reason", "0.1 host repair")
        assert result.returncode == 0, result.stdout + result.stderr
        assert "Traceback" not in result.stdout + result.stderr

        # What made the chain damaged is gone from the live path, and so is the
        # anchor that went with it: the successor chain and its checkpoint are
        # freshly built, never a continuation of the quarantined head.
        assert _sha256(tmp_path / LOG_NAME) != digest
        assert (tmp_path / LOG_NAME).stat().st_size < size
        assert _sha256(tmp_path / CHECKPOINT_NAME) != checkpoint_digest

        quarantined = sorted(tmp_path.glob(f"{QUARANTINE_DIR_PREFIX}*"))
        assert len(quarantined) == 1, quarantined
        moved = quarantined[0] / LOG_NAME
        assert _sha256(moved) == digest, "quarantine must not alter the evidence"
        assert _sha256(quarantined[0] / CHECKPOINT_NAME) == checkpoint_digest

        manifest = (quarantined[0] / MANIFEST_NAME).read_text(encoding="utf-8")
        assert digest in manifest
        assert str(size) in manifest
        assert str(lines) in manifest
        assert "Hash mismatch" in manifest, "the measured verify result belongs in the manifest"
        assert "verdict" in manifest
        assert re.search(r"^verdict\s+COMPROMISED", manifest, re.MULTILINE), manifest

        # A fresh chain starts, and its first entry records the quarantined SHA-256.
        entries = _chain_entries(tmp_path)
        assert len(entries) == 1
        first = entries[0]["data"]
        assert first["event"] == "audit_chain_quarantined"
        assert first["details"]["log_sha256"] == digest
        assert first["details"]["anchored"] is False
        assert first["details"]["deleted"] is False
        assert entries[0]["prev_hash"] != digest, "the new chain must not continue the old head"

        verify = _cli(tmp_path, "verify")
        assert verify.returncode == 0, verify.stdout + verify.stderr

    def test_the_quarantine_directory_is_named_for_the_day_and_private(self, tmp_path, monkeypatch):
        from asl.audit.quarantine import QUARANTINE_DIR_PREFIX

        _corrupt_chain(tmp_path, monkeypatch)
        result = _cli(tmp_path, "audit", "quarantine", "--yes")
        assert result.returncode == 0, result.stdout + result.stderr
        expected = f"{QUARANTINE_DIR_PREFIX}{datetime.now(timezone.utc):%Y%m%d}"
        assert (tmp_path / expected).is_dir()
        if os.name != "nt":  # Windows has no mode bits; icacls is covered elsewhere
            import stat

            mode = stat.S_IMODE((tmp_path / expected).stat().st_mode)
            assert not mode & 0o077, f"quarantine dir is group/world accessible: {oct(mode)}"

    def test_a_second_quarantine_never_overwrites_the_first(self, tmp_path, monkeypatch):
        from asl.audit.quarantine import QUARANTINE_DIR_PREFIX

        first_digest = _corrupt_chain(tmp_path, monkeypatch)
        assert _cli(tmp_path, "audit", "quarantine", "--yes").returncode == 0
        assert _cli(tmp_path, "verify").returncode == 0

        # Tamper with the fresh chain and quarantine again.
        log = tmp_path / LOG_NAME
        entry = json.loads(log.read_text(encoding="utf-8").splitlines()[0])
        entry["data"]["details"]["marker"] = "tampered-again"
        from asl.core.canonical import canonical_bytes

        log.write_text(canonical_bytes(entry).decode("utf-8") + "\n", encoding="utf-8")
        second_digest = _sha256(log)

        assert _cli(tmp_path, "audit", "quarantine", "--yes").returncode == 0
        dirs = sorted(tmp_path.glob(f"{QUARANTINE_DIR_PREFIX}*"))
        assert len(dirs) == 2, dirs
        digests = sorted(_sha256(directory / LOG_NAME) for directory in dirs)
        assert digests == sorted([first_digest, second_digest])

    def test_it_quarantines_a_healthy_chain_and_reports_the_verdict_as_measured(
        self, tmp_path, monkeypatch
    ):
        """The manifest says what was measured, not what the command assumes."""
        from asl.audit.chain import PayloadChain
        from asl.audit.quarantine import MANIFEST_NAME, QUARANTINE_DIR_PREFIX
        from asl.state import get_hmac_key

        monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
        chain = PayloadChain(tmp_path / LOG_NAME, get_hmac_key())
        chain.append_payload(
            "gate_call", {"timestamp": 1730000000.0, "event": "gate_call", "details": {}}
        )
        digest = _sha256(tmp_path / LOG_NAME)

        assert _cli(tmp_path, "verify").returncode == 0
        assert _cli(tmp_path, "audit", "quarantine", "--yes").returncode == 0
        manifest = next(tmp_path.glob(f"{QUARANTINE_DIR_PREFIX}*/{MANIFEST_NAME}")).read_text(
            encoding="utf-8"
        )
        assert digest in manifest
        assert re.search(r"^verdict\s+OK", manifest, re.MULTILINE), manifest

    def test_nothing_to_quarantine_is_an_error_and_starts_no_chain(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
        result = _cli(tmp_path, "audit", "quarantine", "--yes")
        assert result.returncode == 1
        assert "Traceback" not in result.stdout + result.stderr
        assert not (tmp_path / LOG_NAME).exists()

    def test_resume_clears_the_halt_once_the_chain_has_been_quarantined(
        self, tmp_path, monkeypatch
    ):
        """The recovery sequence from 0.1 -> 0.3, end to end, in a temp state dir."""
        _corrupt_chain(tmp_path, monkeypatch)
        _force_halt(tmp_path, monkeypatch)
        assert _halt(tmp_path) is True
        assert _cli(tmp_path, "resume").returncode == 1

        assert _cli(tmp_path, "audit", "quarantine", "--yes").returncode == 0
        result = _cli(tmp_path, "resume")
        assert result.returncode == 0, result.stdout + result.stderr
        assert _halt(tmp_path) is False
        assert _cli(tmp_path, "verify").returncode == 0

    def test_it_refuses_a_state_dir_inside_the_working_tree(self):
        from asl.audit.quarantine import QuarantineError, quarantine_audit_chain

        inside = Path.cwd() / "not-a-state-dir"
        with pytest.raises(QuarantineError, match="inside the working tree"):
            quarantine_audit_chain(state_dir=inside)
        assert not inside.exists(), "a refusal must not create the directory it refused"

    def test_wipe_destroys_quarantine_directories(self, tmp_path, monkeypatch):
        """Quarantine holds raw arguments: 'wipe all state' must reach it."""
        from asl.privacy.wipe import remove_state, state_artifacts

        monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
        quarantine = tmp_path / "quarantine-20261102"
        quarantine.mkdir()
        (quarantine / LOG_NAME).write_text("evidence\n", encoding="utf-8")
        (quarantine / "MANIFEST.txt").write_text("manifest\n", encoding="utf-8")

        names = [path.name for path in state_artifacts(tmp_path)]
        assert "quarantine-20261102" in names, names

        remove_state(tmp_path)
        assert not quarantine.exists()
        assert not any(tmp_path.glob("quarantine-*"))
