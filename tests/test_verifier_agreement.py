"""Step 0.1: ``asl audit verify`` and ``asl verify`` must agree, on one file, with one key.

Group 3 unified the *chain* but not the *verifiers*, and Group 4's smoke surfaced
the split as a host-level contradiction: over the same ``asl_audit.jsonl`` the
operator saw::

    asl verify            -> Verified 2 entries successfully.            (rc 0)
    asl audit verify --log -> checkpoint key id does not match ...        (rc 1)

Two independent causes, both in ``asl.cli``:

* the ``audit`` group defaulted to ``asl.core.audit.default_audit_log_path()``,
  i.e. ``<state>/core_audit.jsonl``, a file the gateway and the audit logger never
  write -- so the command reported "log file does not exist" on a host with a live
  chain;
* it verified with ``asl.core.tokens.load_or_create_signing_key()`` (the core
  token/report key) while every writer seals with ``asl.state.get_hmac_key()``. A
  correct chain therefore fails verification, and -- worse -- a *wrong* key is the
  one shape of failure that looks like tampering.

The rule this pins down: the authoritative key is the key the writer uses, and the
default path is the log the gateway really writes. Both commands now answer through
one verifier (``asl.audit.verify.verify_log``), so agreement is structural rather
than a coincidence of matching parameters, and a split can only come back by
breaking that shared call -- which these tests would catch.

Every scenario runs the real CLI in a child process, because the defect is a
defaulting bug in the command layer and the config singleton is process-wide.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[1] / "src"

LOG_NAME = "asl_audit.jsonl"
CHECKPOINT_NAME = LOG_NAME + ".checkpoint"

pytestmark = pytest.mark.slow


def _env(state: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(SRC)
    env["ASL_STATE_DIR"] = str(state)
    env["ASL_INSECURE_KEYRING_FALLBACK"] = "1"
    return env


def _cli(state: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603 - the project's own CLI, in a temp state dir
        [sys.executable, "-m", "asl.cli", *args],
        capture_output=True,
        text=True,
        env=_env(state),
        timeout=180,
    )


@pytest.fixture
def state(tmp_path, monkeypatch) -> Path:
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    monkeypatch.setenv("ASL_STATE_DIR", str(state_dir))
    monkeypatch.setenv("ASL_INSECURE_KEYRING_FALLBACK", "1")
    return state_dir


def _write_chain(state: Path, count: int = 3) -> None:
    """A keyed chain built the way the logger builds one, checkpoint included."""
    from asl.audit.chain import PayloadChain
    from asl.state import get_hmac_key

    chain = PayloadChain(state / LOG_NAME, get_hmac_key())
    for index in range(count):
        chain.append_payload(
            "gate_call",
            {"timestamp": 1730000000.0 + index, "event": "gate_call", "details": {"i": index}},
        )


def _tamper(state: Path) -> None:
    from asl.core.canonical import canonical_bytes

    log = state / LOG_NAME
    lines = log.read_text(encoding="utf-8").splitlines()
    entry = json.loads(lines[1])
    entry["data"]["details"]["marker"] = "tampered"
    lines[1] = canonical_bytes(entry).decode("utf-8")
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# (a) a valid chain: same verdict, same return code
# ---------------------------------------------------------------------------


def test_both_commands_pass_a_valid_chain(state):
    _write_chain(state)

    plain, audit = _cli(state, "verify"), _cli(state, "audit", "verify")
    assert plain.returncode == 0, plain.stdout + plain.stderr
    assert audit.returncode == 0, (
        f"asl audit verify disagrees with asl verify on a valid chain:\n"
        f"audit verify -> {audit.stdout!r} {audit.stderr[-300:]!r}\n"
        f"verify       -> {plain.stdout!r}"
    )
    assert "3 entries" in audit.stdout, audit.stdout
    assert "Verified 3 entries" in plain.stdout, plain.stdout


# ---------------------------------------------------------------------------
# (b) a tampered chain: both fail, both say why
# ---------------------------------------------------------------------------


def test_both_commands_fail_a_tampered_chain_the_same_way(state):
    _write_chain(state)
    _tamper(state)

    plain, audit = _cli(state, "verify"), _cli(state, "audit", "verify")
    assert plain.returncode == 1, plain.stdout
    assert audit.returncode == 1, (
        f"a tampered chain must not pass any verifier: {audit.stdout!r}"
    )
    assert "COMPROMISED" in plain.stdout, plain.stdout
    assert "FAILED VERIFICATION" in audit.stdout, audit.stdout
    # The same damage, named by both: a payload edit shows up as a hash mismatch
    # on the edited line.
    assert any("hash mismatch" in line.lower() for line in plain.stdout.splitlines()), plain.stdout
    assert any("hash mismatch" in line.lower() for line in audit.stdout.splitlines()), audit.stdout


def test_a_tamper_under_the_wrong_key_is_not_mistaken_for_the_right_answer(state):
    """The old default verified with the core token key: every entry mismatched.

    That failure mode is indistinguishable to an operator from real tampering, so
    the command must not be able to produce it against the gateway's own log.
    """
    _write_chain(state)

    audit = _cli(state, "audit", "verify")
    assert "key id does not match" not in audit.stdout, (
        "verification is using a key that is not the writer's: " + audit.stdout
    )


# ---------------------------------------------------------------------------
# (c) a missing checkpoint: both fail
# ---------------------------------------------------------------------------


def test_both_commands_fail_without_their_anchor(state):
    _write_chain(state)
    (state / CHECKPOINT_NAME).unlink()

    plain, audit = _cli(state, "verify"), _cli(state, "audit", "verify")
    assert plain.returncode == 1, plain.stdout
    assert audit.returncode == 1, (
        f"an unanchored chain must not verify for any command: {audit.stdout!r}"
    )
    assert "checkpoint" in plain.stdout.lower(), plain.stdout
    assert "checkpoint" in audit.stdout.lower(), audit.stdout


# ---------------------------------------------------------------------------
# the default: the log the gateway writes, with the writer's key
# ---------------------------------------------------------------------------


def test_the_default_log_is_the_one_the_writer_opens(state):
    """No ``--log``: the chain the logger wrote must be the chain that verifies.

    Before this fix the default was ``core_audit.jsonl``, which the logger never
    touches, so the command answered "log file does not exist" beside a live log.
    """
    from asl.audit.logger import AuditLogger
    from asl.state import get_hmac_key

    logger = AuditLogger(log_path=str(state / LOG_NAME), key=get_hmac_key())
    logger.log_event("tool_call", tool="ls")
    logger.log_event("tool_call", tool="pwd")

    assert not (state / "core_audit.jsonl").exists(), (
        "the audit group must not create or open a second chain as its default"
    )
    audit = _cli(state, "audit", "verify")
    assert audit.returncode == 0, audit.stdout + audit.stderr
    assert "does not exist" not in audit.stdout, audit.stdout


def test_an_explicit_log_override_is_still_honoured(state):
    _write_chain(state)
    other = state / "elsewhere.jsonl"
    other.write_bytes((state / LOG_NAME).read_bytes())

    audit = _cli(state, "audit", "verify", "--log", str(other))
    # The copy is a valid chain but its anchor lives beside the original name, so
    # the honest answer is a missing-anchor complaint -- not "does not exist", and
    # not a silent success over a file the operator did not point at.
    assert audit.returncode == 1, audit.stdout
    assert "does not exist" not in audit.stdout, audit.stdout
    assert "Checkpoint is missing" in audit.stdout, audit.stdout


# ---------------------------------------------------------------------------
# the checkpoint export, same file and same key
# ---------------------------------------------------------------------------


def test_audit_checkpoint_exports_the_gateway_chain(state):
    _write_chain(state, count=2)

    out = state / "published-checkpoint.json"
    export = _cli(state, "audit", "checkpoint", "--out", str(out))
    assert export.returncode == 0, export.stdout + export.stderr
    assert out.is_file(), "no checkpoint copy was written"
    document = json.loads(out.read_text(encoding="utf-8"))
    anchor = document.get("checkpoint") or {}
    assert anchor.get("count") == 2, document
    assert len(str(anchor.get("head_hash", ""))) == 64, document


# ---------------------------------------------------------------------------
# one verifier means one answer on the shapes the unified chain accepts
# ---------------------------------------------------------------------------


def test_both_commands_agree_on_a_legacy_unkeyed_log(state):
    """The pre-migration lines verify under the unified reader; both commands
    must give the same verdict, not one core-only and one unified."""
    import hashlib
    import hmac as hmac_module

    from asl.core.audit import GENESIS_HASH

    prev = GENESIS_HASH
    lines = []
    for index in range(1, 4):
        data = {"timestamp": float(index), "event": f"legacy_{index}", "details": {}}
        digest = hashlib.sha256(f"{json.dumps(data, sort_keys=True)}{prev}".encode()).hexdigest()
        lines.append(json.dumps({"prev_hash": prev, "data": data, "hash": digest}))
        prev = digest
    (state / LOG_NAME).write_text("\n".join(lines) + "\n", encoding="utf-8")
    # Anchor the legacy log with the legacy checkpoint encoding (``count:head:mac``),
    # keyed with the writer's key, so a missing-anchor failure cannot mask a reader
    # difference between the two commands.
    from asl.state import get_hmac_key

    mac = hmac_module.new(get_hmac_key(), f"3:{prev}".encode(), hashlib.sha256).hexdigest()
    (state / CHECKPOINT_NAME).write_text(f"3:{prev}:{mac}", encoding="utf-8")

    plain, audit = _cli(state, "verify"), _cli(state, "audit", "verify")
    assert plain.returncode == audit.returncode, (
        f"verdict split on a legacy log: verify rc={plain.returncode} "
        f"{plain.stdout!r} | audit verify rc={audit.returncode} {audit.stdout!r}"
    )
    assert plain.returncode == 0, plain.stdout + plain.stderr
