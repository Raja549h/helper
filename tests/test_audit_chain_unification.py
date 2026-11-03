"""Group 3 (R1): the audit path is one keyed, fsynced, fail-closed chain.

Written before the fix, so each test names a defect that exists today:

* #8  ``audit/logger.py`` is a second, unkeyed audit implementation: plain
  SHA-256 (so anyone who can write the log can recompute it), no fsync, no file
  lock, and a text checkpoint that ``perform_wipe`` does not even delete.
* ``log_event`` swallows every write error, so an action can be executed with no
  audit record at all.
* a corrupt tail silently resets ``prev_hash`` to genesis and keeps appending,
  which launders the tampering instead of reporting it.
* ``store_raw_data`` defaults to True and redaction only looks at the top level.
* ``verify_log`` passes a non-empty log with no checkpoint, crashes on a non-dict
  JSON line, and cannot read the keyed format.
"""

import hashlib
import hmac
import json
import os
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from asl.audit.logger import AuditLogger
from asl.audit.verify import verify_log
from asl.config import ASLConfig, get_config
from asl.core.algorithm import DEFAULT_ALGORITHM_ID, FORMAT_VERSION, key_id
from asl.core.audit import GENESIS_HASH, read_checkpoint
from asl.core.canonical import canonical_bytes
from asl.exceptions import ASLError, AuditIntegrityError
from asl.safety.kill_switch import KillSwitch

KEY = bytes(range(1, 33))
KEYED_FIELDS = {
    "seq",
    "timestamp",
    "event",
    "data",
    "prev_hash",
    "version",
    "algorithm_id",
    "key_id",
    "hash",
}


@pytest.fixture
def temp_log(tmp_path):
    return str(tmp_path / "audit.jsonl")


@pytest.fixture(autouse=True)
def pinned_verify_key(monkeypatch):
    """verify_log reads the configured key; these tests pin their own."""
    monkeypatch.setattr("asl.audit.verify.get_hmac_key", lambda: KEY)


@pytest.fixture
def keyed_logger(temp_log):
    return AuditLogger(log_path=temp_log, key=KEY)


def _lines(path):
    target = Path(path)
    if not target.exists():
        return []
    return [line for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]


def _write_legacy_lines(path, count):
    """A log in the pre-migration shape: sha256(json(data) + prev_hash)."""
    prev = GENESIS_HASH
    with open(path, "w", encoding="utf-8") as handle:
        for index in range(1, count + 1):
            data = {"timestamp": float(index), "event": f"legacy_{index}", "details": {}}
            digest = hashlib.sha256(f"{json.dumps(data, sort_keys=True)}{prev}".encode()).hexdigest()
            handle.write(json.dumps({"prev_hash": prev, "data": data, "hash": digest}) + "\n")
            prev = digest
    return prev


# ---------------------------------------------------------------------------
# 3.1 one keyed chain, fsynced, locked, readable
# ---------------------------------------------------------------------------


def test_logger_writes_keyed_hmac_entries(keyed_logger, temp_log):
    keyed_logger.log_event("tool_call", tool="ls")

    entry = json.loads(_lines(temp_log)[-1])
    assert set(entry) == KEYED_FIELDS, "the logger is still writing the unkeyed legacy shape"
    assert entry["seq"] == 1
    assert entry["prev_hash"] == GENESIS_HASH
    assert entry["version"] == FORMAT_VERSION
    assert entry["algorithm_id"] == DEFAULT_ALGORITHM_ID
    assert entry["key_id"] == key_id(KEY)
    # The readable payload keeps the legacy shape so replay/reporting still work.
    assert entry["data"]["event"] == "tool_call"
    assert entry["data"]["details"] == {"tool": "ls"}


def test_entry_hash_is_keyed_not_plain_sha256(keyed_logger, temp_log):
    keyed_logger.log_event("tool_call", tool="ls")

    entry = json.loads(_lines(temp_log)[-1])
    body = {field: entry[field] for field in KEYED_FIELDS - {"hash"}}
    keyed = hmac.new(KEY, canonical_bytes(body), hashlib.sha256).hexdigest()
    assert entry["hash"] == keyed, "entry hash must be HMAC-SHA256 under the audit key"

    legacy = hashlib.sha256(
        f"{json.dumps(entry['data'], sort_keys=True)}{entry['prev_hash']}".encode()
    ).hexdigest()
    assert entry["hash"] != legacy, "an unkeyed chain lets a forger recompute the whole log"


def test_logger_writes_a_keyed_checkpoint(keyed_logger, temp_log):
    keyed_logger.log_event("a")
    keyed_logger.log_event("b")

    checkpoint = Path(str(temp_log) + ".checkpoint")
    assert checkpoint.exists(), "the checkpoint sidecar path must stay <log>.checkpoint"
    count, head = read_checkpoint(checkpoint, KEY)
    assert count == 2
    assert head == json.loads(_lines(temp_log)[-1])["hash"]


def test_append_fsyncs_the_log(keyed_logger, temp_log, monkeypatch):
    calls = []
    real_fsync = os.fsync

    def counting_fsync(fd):
        calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", counting_fsync)
    keyed_logger.log_event("tool_call", tool="ls")
    assert calls, "an audit append that is not fsynced can be lost with the page cache"


def test_appends_take_the_cross_process_lock(keyed_logger, monkeypatch):
    """Two processes appending must serialise; a threading.Lock does not do that."""
    if os.name == "nt":
        module, attribute = "msvcrt", "locking"
    else:
        module, attribute = "fcntl", "flock"
    try:
        namespace = __import__(module, fromlist=[attribute])
    except ImportError:  # pragma: no cover - a platform with neither primitive
        pytest.skip(f"{module}.{attribute} is not available on this platform")

    real = getattr(namespace, attribute)
    acquired = []

    def counting(*args, **kwargs):
        acquired.append(args[0])
        return real(*args, **kwargs)

    monkeypatch.setattr(namespace, attribute, counting)
    keyed_logger.log_event("tool_call", tool="ls")
    assert acquired, f"audit appends must hold {module}.{attribute} while writing"


def test_two_interleaved_loggers_still_verify(temp_log):
    """A second writer must not fork the chain the first one thinks it has."""
    first = AuditLogger(log_path=temp_log, key=KEY)
    second = AuditLogger(log_path=temp_log, key=KEY)
    first.log_event("a")
    second.log_event("b")
    first.log_event("c")

    valid, messages = verify_log(temp_log)
    assert valid is True, messages


def test_legacy_entries_still_verify(temp_log):
    """Compatibility reader: a log written before the migration must still verify."""
    _write_legacy_lines(temp_log, 3)

    valid, messages = verify_log(temp_log, allow_missing_checkpoint=True)
    assert valid is True, messages
    assert "Verified 3 entries" in messages[0]


def test_legacy_tampering_is_still_caught(temp_log):
    _write_legacy_lines(temp_log, 1)
    lines = _lines(temp_log)
    tampered = json.loads(lines[0])
    tampered["data"]["event"] = "rewritten"
    Path(temp_log).write_text(json.dumps(tampered, sort_keys=True) + "\n", encoding="utf-8")

    valid, messages = verify_log(temp_log, allow_missing_checkpoint=True)
    assert valid is False
    assert any("Hash mismatch" in message for message in messages)


def test_mixed_legacy_then_keyed_log_verifies(temp_log):
    """The chain continues across the migration boundary; it does not restart."""
    legacy_hash = _write_legacy_lines(temp_log, 2)

    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event("after_migration")

    entry = json.loads(_lines(temp_log)[-1])
    assert entry["prev_hash"] == legacy_hash, "keyed entries must chain from the legacy head"
    assert entry["seq"] == 3

    valid, messages = verify_log(temp_log)
    assert valid is True, messages


def test_verify_reads_the_keyed_chain(temp_log):
    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event("one")
    logger.log_event("two")

    lines = _lines(temp_log)
    entry = json.loads(lines[1])
    entry["data"]["details"] = {"tool": "safe"}
    Path(temp_log).write_text(
        "\n".join([lines[0], json.dumps(entry, sort_keys=True)]) + "\n", encoding="utf-8"
    )

    valid, messages = verify_log(temp_log)
    assert valid is False
    assert any("Hash mismatch" in message for message in messages)


# ---------------------------------------------------------------------------
# 3.2 no swallowed audit failures: a failed write denies the action
# ---------------------------------------------------------------------------


def test_log_event_raises_on_write_failure(temp_log, monkeypatch):
    def refuse(*args, **kwargs):
        raise PermissionError(13, "denied")

    monkeypatch.setattr("asl.core.audit.AuditChain._append_bytes", refuse)
    logger = AuditLogger(log_path=temp_log, key=KEY)
    with pytest.raises(ASLError) as caught:
        logger.log_event("tool_call", tool="rm")
    assert type(caught.value).__name__ == "AuditFailureError"


def test_failed_write_leaves_no_claim_of_success(temp_log, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(28, "no space left on device")

    monkeypatch.setattr("asl.core.audit.AuditChain._append_bytes", refuse)
    logger = AuditLogger(log_path=temp_log, key=KEY)
    with pytest.raises(ASLError):
        logger.log_event("tool_call", tool="rm")
    assert _lines(temp_log) == []
    assert logger.count == 0, "the logger must not remember an entry it never wrote"


def test_checkpoint_write_failure_is_an_audit_failure(temp_log, monkeypatch):
    def refuse(*args, **kwargs):
        raise OSError(5, "read-only filesystem")

    monkeypatch.setattr("asl.core.audit._atomic_write", refuse)
    logger = AuditLogger(log_path=temp_log, key=KEY)
    with pytest.raises(ASLError):
        logger.log_event("tool_call", tool="rm")


def test_gateway_denies_the_action_when_the_audit_write_fails(temp_log, monkeypatch):
    """The enforcement consequence: no audit record means no execution."""
    from asl.core.tokens import TokenAuthority
    from asl.gateway.core import Gateway
    from asl.models import ToolCallRequest
    from asl.policy.engine import PolicyEngine
    from asl.policy.models import ActionType

    monkeypatch.setattr(get_config(), "audit_log_path", Path(temp_log), raising=False)

    authority = TokenAuthority(key=os.urandom(32))
    engine = MagicMock(spec=PolicyEngine)
    engine.evaluate.return_value = (ActionType.REQUIRE_APPROVAL, "needs a human")
    scorer = MagicMock()
    scorer.evaluate.return_value = (0, [])
    gateway = Gateway(
        policy_engine=engine, token_authority=authority, risk_scorer=scorer
    )
    monkeypatch.setattr(gateway.config, "sandbox_enabled", False, raising=False)

    def refuse(*args, **kwargs):
        raise OSError(28, "no space left on device")

    monkeypatch.setattr("asl.audit.logger.AuditLogger.log_event", refuse)

    request = ToolCallRequest(
        tool_name="read_file",
        arguments={},
        agent_id="agent-1",
        auth_token=authority.mint(
            agent_id="agent-1", run_id="default", action="read_file", arguments={}
        ).to_wire(),
        task_description="test",
    )
    response = gateway.process_tool_call(request)
    assert response.success is False, "a call was approved with a failing audit sink"


# ---------------------------------------------------------------------------
# 3.2 integrity failures trip the halt, they never launder it
# ---------------------------------------------------------------------------


def test_corrupt_tail_does_not_reset_to_genesis(keyed_logger, temp_log):
    keyed_logger.log_event("one")
    keyed_logger.log_event("two")

    lines = _lines(temp_log)
    Path(temp_log).write_text(lines[0] + '\n{"this is": "not an entry"}\n', encoding="utf-8")

    with pytest.raises(AuditIntegrityError):
        AuditLogger(log_path=temp_log, key=KEY)
    assert len(_lines(temp_log)) == 2, "a genesis restart would keep appending after the damage"


def test_integrity_failure_trips_the_kill_switch(temp_log, tmp_path, monkeypatch):
    kill_path = tmp_path / "killswitch.db"
    monkeypatch.setattr(get_config(), "kill_switch_file", kill_path, raising=False)

    assert KillSwitch(str(kill_path)).is_active() is False

    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event("one")
    lines = _lines(temp_log)
    Path(temp_log).write_text(lines[0][:-1] + "\n", encoding="utf-8")

    with pytest.raises(AuditIntegrityError):
        AuditLogger(log_path=temp_log, key=KEY)

    assert KillSwitch(str(kill_path)).is_active() is True, "integrity failure must halt"


def test_checkpoint_mismatch_trips_the_kill_switch(temp_log, tmp_path, monkeypatch):
    kill_path = tmp_path / "killswitch.db"
    monkeypatch.setattr(get_config(), "kill_switch_file", kill_path, raising=False)

    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event("one")
    logger.log_event("two")

    other = AuditLogger(log_path=str(tmp_path / "other.jsonl"), key=KEY)
    other.log_event("decoy")
    Path(str(temp_log) + ".checkpoint").write_text(
        Path(str(tmp_path / "other.jsonl.checkpoint")).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(AuditIntegrityError):
        AuditLogger(log_path=temp_log, key=KEY)
    assert KillSwitch(str(kill_path)).is_active() is True


def test_truncated_log_fails_verification(temp_log, keyed_logger):
    keyed_logger.log_event("one")
    keyed_logger.log_event("two")
    keyed_logger.log_event("three")

    # Only the tail is removed: the chain itself still verifies, so the checkpoint
    # is the only thing that can catch it.
    lines = _lines(temp_log)
    Path(temp_log).write_text("\n".join(lines[:2]) + "\n", encoding="utf-8")

    valid, messages = verify_log(temp_log)
    assert valid is False, "a truncated log verified clean"
    assert any("truncat" in message.lower() or "checkpoint" in message.lower() for message in messages)


# ---------------------------------------------------------------------------
# 3.3 privacy defaults and nested redaction
# ---------------------------------------------------------------------------


def test_store_raw_data_defaults_to_false():
    assert ASLConfig.model_fields["store_raw_data"].default is False, (
        "raw arguments and outputs must not be kept by default"
    )


def test_redaction_reaches_nested_values(temp_log, monkeypatch):
    monkeypatch.setattr(get_config(), "store_raw_data", False, raising=False)
    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event(
        "tool_call",
        arguments={"path": "/etc/shadow"},
        result={"output": {"nested": [{"arguments": {"secret": "hunter2"}}]}},
    )

    text = Path(temp_log).read_text(encoding="utf-8")
    assert "/etc/shadow" not in text
    assert "hunter2" not in text
    assert "REDACTED" in text


def test_redaction_recognises_keys_at_depth(temp_log, monkeypatch):
    monkeypatch.setattr(get_config(), "store_raw_data", False, raising=False)
    logger = AuditLogger(log_path=temp_log, key=KEY)
    logger.log_event("tool_call", payload={"body": {"raw_output": "BEGIN PRIVATE KEY"}})
    assert "BEGIN PRIVATE KEY" not in Path(temp_log).read_text(encoding="utf-8")


def test_logger_does_not_claim_an_os_keyring(temp_log):
    source = Path("src/asl/audit/logger.py").read_text(encoding="utf-8")
    assert "OS credential store" not in source, (
        "the key comes from the dev file backend, not a keyring"
    )


# ---------------------------------------------------------------------------
# 3.4 verify: checkpoint required, non-dict lines handled
# ---------------------------------------------------------------------------


def test_verify_fails_without_a_checkpoint_for_a_non_empty_log(temp_log, keyed_logger):
    keyed_logger.log_event("one")
    checkpoint = Path(str(temp_log) + ".checkpoint")
    assert checkpoint.exists()
    checkpoint.unlink()

    valid, messages = verify_log(temp_log)
    assert valid is False, "a missing checkpoint lets a truncated log pass"
    assert any("checkpoint" in message.lower() for message in messages)

    valid, messages = verify_log(temp_log, allow_missing_checkpoint=True)
    assert valid is True, messages


def test_verify_of_an_absent_log_is_unchanged(temp_log):
    valid, messages = verify_log(temp_log)
    assert valid is False
    assert any("does not exist" in message for message in messages)


@pytest.mark.parametrize("line", ["null", "[1, 2]", "3", '"a string"', "true"])
def test_verify_handles_non_dict_json_lines(temp_log, line):
    Path(temp_log).write_text(line + "\n", encoding="utf-8")
    valid, messages = verify_log(temp_log, allow_missing_checkpoint=True)
    assert valid is False
    assert any("Line 1" in message for message in messages)


def test_get_witness_survives_junk_lines(temp_log, keyed_logger):
    from asl.audit.verify import get_witness

    keyed_logger.log_event("one")
    Path(temp_log).write_text(_lines(temp_log)[0] + "\nnull\n", encoding="utf-8")

    head, count = get_witness(str(temp_log))
    assert count == 1, "a non-dict line is not an entry"
    assert head == json.loads(_lines(temp_log)[0])["hash"]


def test_verify_cli_has_allow_missing_checkpoint_flag(temp_log, keyed_logger, monkeypatch):
    from click.testing import CliRunner

    from asl.cli import main

    monkeypatch.setattr(get_config(), "audit_log_path", Path(temp_log), raising=False)
    keyed_logger.log_event("one")
    Path(str(temp_log) + ".checkpoint").unlink()

    runner = CliRunner()
    failed = runner.invoke(main, ["verify"])
    assert failed.exit_code != 0, "verify must fail closed on a missing checkpoint"

    allowed = runner.invoke(main, ["verify", "--allow-missing-checkpoint"])
    assert allowed.exit_code == 0, allowed.output


def test_export_yields_legacy_entries_instead_of_dropping_them(temp_log):
    """The structured export reads the whole log, not only the keyed half."""
    from asl.audit.chain import open_payload_chain
    from asl.audit.export import iter_chain_entries
    from asl.core.algorithm import DEFAULT_ALGORITHM_ID

    _write_legacy_lines(temp_log, 2)
    AuditLogger(log_path=temp_log, key=KEY).log_event("keyed_one")

    entries = list(iter_chain_entries(open_payload_chain(temp_log, KEY)))

    assert [entry.event for entry in entries] == ["legacy_1", "legacy_2", "keyed_one"]
    assert [entry.seq for entry in entries] == [1, 2, 3]
    assert entries[0].algorithm_id == "legacy-sha256"
    assert entries[0].key_id == ""
    assert entries[2].algorithm_id == DEFAULT_ALGORITHM_ID


def test_export_refuses_a_log_that_does_not_verify(temp_log):
    """A partial export is a shorter trail than the real one, so refuse it."""
    from asl.audit.chain import open_payload_chain
    from asl.audit.export import iter_chain_entries

    _write_legacy_lines(temp_log, 3)
    chain = open_payload_chain(temp_log, KEY)
    Path(temp_log).write_text(_lines(temp_log)[0] + "\n", encoding="utf-8")

    with pytest.raises(ValueError):
        list(iter_chain_entries(chain))


# ---------------------------------------------------------------------------
# 3.2 the halt has to be reportable: integrity failure during module import
# ---------------------------------------------------------------------------

_CHILD = """
import sys
sys.stdout.write("import ")
try:
    import asl.audit.logger  # must not construct anything
except BaseException as exc:  # noqa: BLE001 - the child reports what it caught
    sys.stdout.write(type(exc).__name__)
    sys.exit(1)
sys.stdout.write("ok use ")
try:
    asl.audit.logger.audit_logger  # constructs the singleton from ASL_STATE_DIR
except BaseException as exc:  # noqa: BLE001 - the child reports what it caught
    sys.stdout.write(type(exc).__name__)
    sys.exit(1)
sys.stdout.write("NO-FAILURE")
"""


def test_integrity_failure_at_import_reports_the_right_error(tmp_path):
    """A corrupt chain must halt, and say so, in a fresh interpreter.

    ``kill_switch`` imported the audit singleton at module scope, so the first
    failure of a fresh process -- constructing that very singleton -- recursed
    into a half-initialised module and surfaced ``ImportError`` instead of
    ``AuditIntegrityError``. An in-process test cannot see it: the module is
    already loaded by then, which is exactly how the cycle escaped the suite.

    The singleton is built on first *use* now, so the expectation splits in two:
    importing the module is clean -- that is what lets ``asl verify`` and
    ``asl audit quarantine`` run against a broken chain -- and touching it is
    still a fail-closed ``AuditIntegrityError`` that reaches the kill switch.
    """
    import subprocess
    import sys

    state = tmp_path / "state"
    (state / "dev_secrets").mkdir(parents=True)
    data = {"timestamp": 1.0, "event": "tampered", "details": {}}
    entry = {"prev_hash": GENESIS_HASH, "data": data, "hash": "f" * 64}
    (state / "asl_audit.jsonl").write_text(
        json.dumps(entry, sort_keys=True) + "\n", encoding="utf-8"
    )

    result = subprocess.run(
        [sys.executable, "-c", _CHILD],
        env=dict(os.environ, ASL_STATE_DIR=str(state)),
        capture_output=True,
        text=True,
        timeout=120,
    )

    assert result.stdout.strip() == "import ok use AuditIntegrityError", (
        f"stdout={result.stdout!r} stderr={result.stderr[-400:]!r}"
    )
    assert KillSwitch(str(state / "killswitch.db")).is_active() is True, (
        "the halt did not reach the kill switch"
    )
