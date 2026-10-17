"""Audit chain: append-only, tamper-evident, and fail-closed on any doubt.

Guards invariant I5 (see docs/invariants.md).
"""
import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from asl.core.audit import (
    GENESIS_HASH,
    AuditChain,
    AuditError,
    ChainIntegrityError,
    CheckpointError,
    read_checkpoint,
    verify_chain,
)
from asl.core.tokens import load_or_create_signing_key

KEY = b"a" * 32


@pytest.fixture
def chain(tmp_path):
    return AuditChain(tmp_path / "core_audit.jsonl", KEY)


def _lines(path: Path) -> list[bytes]:
    return path.read_bytes().split(b"\n")[:-1]


def _write_lines(path: Path, lines: list[bytes]) -> None:
    path.write_bytes(b"".join(line + b"\n" for line in lines))


# ── happy path ──────────────────────────────────────────────────────────────

def test_append_then_verify_is_ok(chain):
    chain.append("token.minted", agent_id="agent-1")
    chain.append("action.allowed", agent_id="agent-1", action="read_file")
    status = chain.verify()
    assert status.ok is True
    assert status.count == 2
    assert status.head_hash != GENESIS_HASH


def test_empty_log_verifies_against_genesis(tmp_path):
    path = tmp_path / "core_audit.jsonl"
    path.write_bytes(b"")
    status = verify_chain(path, KEY)
    assert status.ok is True
    assert status.count == 0
    assert status.head_hash == GENESIS_HASH


def test_verifying_against_a_missing_checkpoint_fails_closed(chain):
    chain.append("e1")
    status = chain.verify(checkpoint_path=chain.log_path.with_suffix(".missing"))
    assert status.ok is False
    assert any("does not exist" in e for e in status.errors)


def test_head_hash_is_a_literal_hash_of_the_previous_plus_entry(chain):
    first = chain.append("e1")
    second = chain.append("e2")
    assert second["prev_hash"] == first["hash"]
    assert chain.head_hash == second["hash"]


# ── tampering detection ─────────────────────────────────────────────────────

def test_edited_entry_is_detected(chain):
    chain.append("e1")
    chain.append("e2", value="original")
    lines = _lines(chain.log_path)
    entry = json.loads(lines[1])
    entry["data"]["value"] = "tampered"
    lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    _write_lines(chain.log_path, lines)
    status = chain.verify()
    assert status.ok is False
    assert any("hash mismatch" in e for e in status.errors)


def test_deleted_middle_entry_is_detected(chain):
    chain.append("e1")
    chain.append("e2")
    chain.append("e3")
    lines = _lines(chain.log_path)
    del lines[1]
    _write_lines(chain.log_path, lines)
    status = chain.verify()
    assert status.ok is False
    assert any("out of order" in e or "chain broken" in e for e in status.errors)


def test_reordered_entries_are_detected(chain):
    chain.append("e1")
    chain.append("e2")
    chain.append("e3")
    lines = _lines(chain.log_path)
    lines[0], lines[1] = lines[1], lines[0]
    _write_lines(chain.log_path, lines)
    status = chain.verify()
    assert status.ok is False


def test_partial_write_is_detected(chain):
    chain.append("e1")
    # Half an entry, no trailing newline: exactly what a partial write looks like.
    chain.log_path.write_bytes(chain.log_path.read_bytes() + b'{"seq":2,"timestamp":1.0')
    status = chain.verify()
    assert status.ok is False
    assert any("partial write" in e for e in status.errors)


def test_a_different_key_does_not_verify(chain):
    chain.append("e1")
    status = verify_chain(chain.log_path, b"b" * 32)
    assert status.ok is False


def test_invalid_utf8_line_is_detected(chain):
    chain.append("e1")
    chain.log_path.write_bytes(chain.log_path.read_bytes() + b"\xff\xfe\n")
    status = chain.verify()
    assert status.ok is False
    assert any("UTF-8" in e for e in status.errors)


# ── truncation and rollback against the checkpoint ───────────────────────────

def test_truncated_tail_is_detected_against_the_checkpoint(chain):
    chain.append("e1")
    chain.append("e2")
    chain.append("e3")  # each append refreshes the checkpoint at count=3
    lines = _lines(chain.log_path)
    _write_lines(chain.log_path, lines[:-1])  # attacker drops the last entry
    status = chain.verify()  # against the checkpoint written at count=3
    assert status.ok is False
    assert any("shorter than the checkpoint" in e for e in status.errors)


def test_checkpoint_from_elsewhere_catches_a_rolled_back_log(tmp_path):
    chain = AuditChain(tmp_path / "log.jsonl", KEY)
    chain.append("e1")
    chain.append("e2")
    chain.append("e3")
    older = chain.log_path.read_bytes()           # snapshot at count=3
    chain.append("e4")
    chain.append("e5")
    external = tmp_path / "published.checkpoint"
    chain.write_checkpoint(external)              # operator keeps count=5 off-box
    chain.log_path.write_bytes(older)             # rollback to count=3
    chain.write_checkpoint()                      # local checkpoint is overwritten too
    status = verify_chain(chain.log_path, KEY, checkpoint_path=external)
    assert status.ok is False
    assert any("shorter than the checkpoint" in e for e in status.errors)


def test_published_head_hash_catches_a_forked_log(tmp_path):
    """Same entry count, different content: only the published head hash catches it."""
    published = tmp_path / "published.checkpoint"
    original = AuditChain(tmp_path / "original.jsonl", KEY)
    original.append("e1")
    original.append("e2")
    original.append("e3")
    original.write_checkpoint(published)

    forked = AuditChain(tmp_path / "forked.jsonl", KEY)
    forked.append("f1")
    forked.append("f2")
    forked.append("f3")

    status = verify_chain(forked.log_path, KEY, checkpoint_path=published)
    assert status.count == 3
    assert status.ok is False
    assert any("head hash mismatch" in e for e in status.errors)


# ── checkpoint integrity ─────────────────────────────────────────────────────

def test_checkpoint_with_a_bad_hmac_is_rejected(chain):
    chain.append("e1")
    doc = {"version": 1, "checkpoint": {"count": 1, "head_hash": "0" * 64}, "hmac": "0" * 64}
    chain.checkpoint_path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(CheckpointError):
        read_checkpoint(chain.checkpoint_path, KEY)


def test_checkpoint_with_wrong_shape_is_rejected(chain, tmp_path):
    bad = tmp_path / "bad.checkpoint"
    bad.write_text('{"version":1,"checkpoint":{"count":0}}\n', encoding="utf-8")
    with pytest.raises(CheckpointError):
        read_checkpoint(bad, KEY)


# ── append discipline ───────────────────────────────────────────────────────

def test_append_refuses_a_log_that_does_not_verify(tmp_path):
    path = tmp_path / "log.jsonl"
    chain = AuditChain(path, KEY)
    chain.append("e1")
    path.write_bytes(path.read_bytes() + b"corrupt-without-newline")
    with pytest.raises(ChainIntegrityError):
        AuditChain(path, KEY)


def test_append_fsyncs_each_entry(chain, monkeypatch):
    import os as os_module

    calls = []
    real_fsync = os_module.fsync

    def spying_fsync(fd):
        calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr("asl.core.audit.os.fsync", spying_fsync)
    chain.append("e1")
    assert calls, "append must fsync before returning"


def test_append_rejects_an_empty_event(chain):
    with pytest.raises(AuditError):
        chain.append("")


def test_append_rejects_a_non_canonicalisable_payload(chain):
    with pytest.raises(AuditError):
        chain.append("e1", bad=float("nan"))


def test_checkpoint_export_writes_a_local_file(chain, tmp_path):
    chain.append("e1")
    out = tmp_path / "exported" / "cp.json"
    target = chain.write_checkpoint(out)
    assert target == out
    assert out.exists()
    # It is a local file and nothing is uploaded: the module has no network import
    # (enforced by tests/test_core_boundary.py).
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["checkpoint"]["count"] == 1


# ── the asl audit verify command ────────────────────────────────────────────

def _prepared_chain(tmp_path, monkeypatch):
    monkeypatch.setenv("ASL_CORE_KEY_PATH", str(tmp_path / "core_signing.key"))
    key = load_or_create_signing_key()
    log = tmp_path / "core_audit.jsonl"
    chain = AuditChain(log, key)
    chain.append("e1")
    chain.append("e2")
    return log, chain


def test_cli_audit_verify_passes_on_a_good_chain(tmp_path, monkeypatch):
    from asl.cli import main

    log, chain = _prepared_chain(tmp_path, monkeypatch)
    result = CliRunner().invoke(main, ["audit", "verify", "--log", str(log),
                                       "--checkpoint", str(chain.checkpoint_path)])
    assert result.exit_code == 0, result.output
    assert "verified" in result.output.lower()


def test_cli_audit_verify_fails_on_a_tampered_chain(tmp_path, monkeypatch):
    from asl.cli import main

    log, chain = _prepared_chain(tmp_path, monkeypatch)
    lines = _lines(log)
    entry = json.loads(lines[1])
    entry["data"]["value"] = "tampered"
    lines[1] = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    _write_lines(log, lines)
    result = CliRunner().invoke(main, ["audit", "verify", "--log", str(log),
                                       "--checkpoint", str(chain.checkpoint_path)])
    assert result.exit_code == 1
    assert "FAILED" in result.output


def test_cli_audit_checkpoint_exports_locally(tmp_path, monkeypatch):
    from asl.cli import main

    log, chain = _prepared_chain(tmp_path, monkeypatch)
    out = tmp_path / "published.checkpoint"
    result = CliRunner().invoke(main, ["audit", "checkpoint", "--log", str(log),
                                       "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert out.exists()
    assert "exported" in result.output.lower()
