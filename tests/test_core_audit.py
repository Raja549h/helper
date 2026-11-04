"""Audit chain: append-only, tamper-evident, and fail-closed on any doubt.

Guards invariant I5 (see docs/invariants.md).
"""

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from asl.core.audit import (
    AUDIT_LOG_ENV,
    GENESIS_HASH,
    AuditChain,
    AuditError,
    ChainIntegrityError,
    CheckpointError,
    _checkpoint_hmac,
    default_audit_log_path,
    read_checkpoint,
    verify_chain,
)
from asl.core.canonical import canonical_bytes
from asl.state import get_hmac_key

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
    older = chain.log_path.read_bytes()  # snapshot at count=3
    chain.append("e4")
    chain.append("e5")
    external = tmp_path / "published.checkpoint"
    chain.write_checkpoint(external)  # operator keeps count=5 off-box
    chain.log_path.write_bytes(older)  # rollback to count=3
    chain.write_checkpoint()  # local checkpoint is overwritten too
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
    """A core-format chain sealed with the key the audit writers seal with.

    ``asl audit verify`` now answers through ``asl.audit.verify``: one authoritative
    key (``asl.state.get_hmac_key``) and one default log for every CLI verifier.
    These three CLI tests previously pinned the command to the core token key, and
    that split -- the same log, two contradictory verdicts -- was the defect, so the
    expectation changed with it. The entry format under test is still the core one.
    """
    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    key = get_hmac_key()
    log = tmp_path / "core_audit.jsonl"
    chain = AuditChain(log, key)
    chain.append("e1")
    chain.append("e2")
    return log, chain


def test_cli_audit_verify_passes_on_a_good_chain(tmp_path, monkeypatch):
    from asl.cli import main

    log, chain = _prepared_chain(tmp_path, monkeypatch)
    result = CliRunner().invoke(
        main, ["audit", "verify", "--log", str(log), "--checkpoint", str(chain.checkpoint_path)]
    )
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
    result = CliRunner().invoke(
        main, ["audit", "verify", "--log", str(log), "--checkpoint", str(chain.checkpoint_path)]
    )
    assert result.exit_code == 1
    assert "FAILED" in result.output


def test_cli_audit_checkpoint_exports_locally(tmp_path, monkeypatch):
    from asl.cli import main

    log, chain = _prepared_chain(tmp_path, monkeypatch)
    out = tmp_path / "published.checkpoint"
    result = CliRunner().invoke(main, ["audit", "checkpoint", "--log", str(log), "--out", str(out)])
    assert result.exit_code == 0, result.output
    assert out.exists()
    assert "exported" in result.output.lower()


# ── the individual guards, each on its own ─────────────────────────────────
#
# Every test below isolates one guard: it feeds the single input that the guard
# exists to refuse and checks the specific refusal. A dropped or relaxed guard
# lets the input through, so these are what make the guards observable.


def _rewrite_entry(path: Path, index: int, mutate) -> None:
    lines = _lines(path)
    entry = json.loads(lines[index])
    mutate(entry)
    lines[index] = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
    _write_lines(path, lines)


def _write_checkpoint_doc(path: Path, doc: dict) -> None:
    path.write_bytes(canonical_bytes(doc) + b"\n")


def test_default_log_path_falls_back_when_no_override_is_set(tmp_path, monkeypatch):
    monkeypatch.delenv(AUDIT_LOG_ENV, raising=False)
    monkeypatch.setenv("ASL_STATE_DIR", str(tmp_path))
    assert default_audit_log_path().name == "core_audit.jsonl"


def test_a_boolean_timestamp_is_not_a_number(chain):
    chain.append("e1")
    _rewrite_entry(chain.log_path, 0, lambda entry: entry.__setitem__("timestamp", True))
    status = chain.verify()
    assert status.ok is False
    assert any("timestamp or event is invalid" in e for e in status.errors)


def test_a_string_key_is_refused_as_an_audit_key(tmp_path):
    with pytest.raises(AuditError):
        verify_chain(tmp_path / "log.jsonl", "a" * 32)


def test_a_key_longer_than_the_minimum_is_accepted(tmp_path):
    path = tmp_path / "log.jsonl"
    long_key = b"k" * 40
    chain = AuditChain(path, long_key)
    chain.append("e1")
    assert verify_chain(path, long_key).ok is True


def test_a_checkpoint_with_an_extra_top_level_key_is_rejected(chain):
    chain.append("e1")
    doc = chain.checkpoint_document()
    doc["extra"] = 1
    _write_checkpoint_doc(chain.checkpoint_path, doc)
    with pytest.raises(CheckpointError):
        read_checkpoint(chain.checkpoint_path, KEY)


def _tampered_checkpoint(chain, **changes):
    doc = chain.checkpoint_document()
    doc["checkpoint"].update(changes)
    doc["hmac"] = _checkpoint_hmac(KEY, doc["checkpoint"])  # keep the HMAC authentic
    _write_checkpoint_doc(chain.checkpoint_path, doc)
    return doc


def test_a_negative_checkpoint_count_is_rejected(chain):
    chain.append("e1")
    _tampered_checkpoint(chain, count=-1)
    with pytest.raises(CheckpointError):
        read_checkpoint(chain.checkpoint_path, KEY)


def test_a_checkpoint_head_of_the_wrong_length_is_rejected(chain):
    chain.append("e1")
    _tampered_checkpoint(chain, head_hash="")
    with pytest.raises(CheckpointError):
        read_checkpoint(chain.checkpoint_path, KEY)


def test_a_checkpoint_with_a_mismatched_key_id_is_rejected(chain):
    chain.append("e1")
    _tampered_checkpoint(chain, key_id="not-the-verifying-key")
    with pytest.raises(CheckpointError):
        read_checkpoint(chain.checkpoint_path, KEY)


def test_an_entry_with_the_wrong_fields_is_reported_not_crashed(chain):
    chain.append("e1")
    _write_lines(
        chain.log_path, [json.dumps({"foo": 1}, sort_keys=True, separators=(",", ":")).encode()]
    )
    status = chain.verify()
    assert status.ok is False
    assert any("wrong entry shape" in e for e in status.errors)


def test_a_non_integer_seq_is_reported(chain):
    chain.append("e1")
    _rewrite_entry(chain.log_path, 0, lambda entry: entry.__setitem__("seq", "1"))
    status = chain.verify()
    assert status.ok is False
    assert any("seq is not an integer" in e for e in status.errors)


def test_non_string_hashes_are_reported(chain):
    chain.append("e1")
    _rewrite_entry(chain.log_path, 0, lambda entry: entry.__setitem__("prev_hash", 0))
    status = chain.verify()
    assert status.ok is False
    assert any("hashes must be strings" in e for e in status.errors)


def test_an_entry_key_id_mismatch_is_reported(chain):
    chain.append("e1")
    _rewrite_entry(
        chain.log_path, 0, lambda entry: entry.__setitem__("key_id", "not-the-verifying-key")
    )
    status = chain.verify()
    assert status.ok is False
    assert any("entry key id does not match" in e for e in status.errors)


def test_a_log_that_grew_after_the_checkpoint_still_verifies(tmp_path):
    """Appending past the published checkpoint is fine: the anchored prefix is intact."""
    chain = AuditChain(tmp_path / "log.jsonl", KEY)
    chain.append("e1")
    chain.append("e2")
    published = tmp_path / "published.checkpoint"
    chain.write_checkpoint(published)  # anchored at count=2
    chain.append("e3")
    chain.append("e4")
    status = verify_chain(chain.log_path, KEY, checkpoint_path=published)
    assert status.count == 4
    assert status.ok is True


def test_an_empty_log_anchored_at_count_zero_verifies_clean(tmp_path):
    """A checkpoint taken before the first append anchors zero entries, so an empty
    log matches it exactly — it must not be reported as a missing checkpoint entry."""
    chain = AuditChain(tmp_path / "log.jsonl", KEY)
    chain.log_path.write_bytes(b"")
    chain.write_checkpoint()  # anchored at count=0
    status = verify_chain(chain.log_path, KEY, checkpoint_path=chain.checkpoint_path)
    assert status.count == 0
    assert status.ok is True
