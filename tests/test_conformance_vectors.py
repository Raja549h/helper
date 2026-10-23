"""Conformance vectors: language-neutral fixtures in conformance/vectors/*.json.

These vectors are independent of the asl implementation (a future Rust or
verified-kernel port must reproduce the same bytes) and cover:

* canonical JSON (canonical.json)
* argument hashing (hashing.json)
* capability token mint/verify (tokens.json) -- signed under a clearly-labeled
  FAKE test key, never a production key
* audit-chain entries and checkpoints (audit.json)

The main implementation must pass every vector, and a separately written
stdlib-only verifier (conformance/verify_vectors.py, no asl imports) must also
pass them, checked by a differential test.
"""

import json
import sys
from pathlib import Path

import pytest

from asl.core.algorithm import FORMAT_VERSION
from asl.core.audit import AuditChain
from asl.core.canonical import (
    CanonicalizationError,
    canonical_hash,
    canonical_json,
    parse_json_strict,
)
from asl.core.tokens import TokenAuthority, TokenError

REPO = Path(__file__).resolve().parent.parent
VECTORS = REPO / "conformance" / "vectors"

# Clearly-labeled FAKE test key used by the token vectors. Not a production key.
FAKE_KEY_HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
FAKE_KEY = bytes.fromhex(FAKE_KEY_HEX)


def load_vector(name):
    return json.loads((VECTORS / name).read_text(encoding="utf-8"))


# ── canonical JSON ─────────────────────────────────────────────────────────


@pytest.mark.parametrize("case", load_vector("canonical.json")["cases"], ids=lambda c: c["name"])
def test_canonical_vector(case):
    name = case["name"]
    op = case.get("op", "encode")
    if op == "parse":
        with pytest.raises(CanonicalizationError) as exc:
            parse_json_strict(case["input"])
        assert case["error"] in str(exc.value), (
            f"{name}: expected '{case['error']}', got {exc.value}"
        )
    else:
        assert canonical_json(case["input"]) == case["expected"], name


# ── argument hashing ───────────────────────────────────────────────────────


@pytest.mark.parametrize("case", load_vector("hashing.json")["cases"], ids=lambda c: c["name"])
def test_hashing_vector(case):
    assert canonical_hash(case["input"]) == case["expected"], case["name"]


# ── capability tokens ─────────────────────────────────────────────────────


def _make_token_authority():
    # Single active key whose id matches the vectors' current_key_id.
    return TokenAuthority(FAKE_KEY, clock=lambda: 1_000_000.0)


@pytest.mark.parametrize("case", load_vector("tokens.json")["cases"], ids=lambda c: c["name"])
def test_token_vector(case):
    auth = _make_token_authority()
    expect = case["expect"]
    wire = case["wire"]
    # Each valid token is bound to its own action and arguments.
    bindings = {
        "read_file valid token": ("read_file", {"path": "/tmp/x"}),  # noqa: S108 - test uses a temp directory path under the caller's control
        "send_mail valid token": ("send_mail", {"to": "a", "body": "hi"}),
    }
    action, arguments = bindings.get(case["name"], ("read_file", {"path": "/tmp/x"}))  # noqa: S108 - test uses a temp directory path under the caller's control
    if expect == "ok":
        token = auth.verify(
            wire, agent_id="agent-1", run_id="run-1", action=action, arguments=arguments
        )
        assert token.version == FORMAT_VERSION
        assert token.algorithm_id == "HS256"
    else:
        with pytest.raises(TokenError):
            auth.verify(
                wire, agent_id="agent-1", run_id="run-1", action=action, arguments=arguments
            )


def test_token_vector_wrong_binding_is_denied():
    """A valid wire token for different arguments is denied (binding intent)."""
    auth = _make_token_authority()
    wire = load_vector("tokens.json")["cases"][0]["wire"]
    with pytest.raises(TokenError):
        auth.verify(
            wire,
            agent_id="agent-1",
            run_id="run-1",
            action="read_file",
            arguments={"path": "/etc/passwd"},
        )


# ── audit chain ────────────────────────────────────────────────────────────


def test_audit_vector(monkeypatch):
    doc = load_vector("audit.json")
    key = FAKE_KEY
    prev = doc["genesis_hash"]
    # Fix the clock so the entry timestamps (and therefore hashes) match the
    # vector exactly. AuditChain.append stamps time.time().
    ticks = iter([e["timestamp"] for e in doc["entries"]])
    monkeypatch.setattr("asl.core.audit.time.time", lambda: next(ticks))

    import tempfile
    from pathlib import Path as _Path

    with tempfile.TemporaryDirectory() as tmp:
        chain = AuditChain(_Path(tmp) / "audit.jsonl", key)
        for entry in doc["entries"]:
            got = chain.append(entry["event"], **entry["data"])
            assert got["hash"] == entry["hash"], entry["event"]
            assert got["prev_hash"] == prev, entry["event"]
            assert got["version"] == FORMAT_VERSION
            assert got["algorithm_id"] == "HS256"
            prev = entry["hash"]
        # The checkpoint must match the vector.
        cp = chain.checkpoint_document()
        assert cp["checkpoint"]["count"] == doc["checkpoint"]["count"]
        assert cp["checkpoint"]["head_hash"] == doc["checkpoint"]["head_hash"]
        assert cp["checkpoint"]["algorithm_id"] == "HS256"
        assert cp["checkpoint"]["key_id"] == doc["checkpoint"]["key_id"]
        assert cp["hmac"] == doc["checkpoint"]["hmac"]


# ── differential test against the standalone verifier ──────────────────────


def test_standalone_verifier_passes_all_vectors():
    """The stdlib-only verifier (no asl imports) passes every vector."""
    verifier = REPO / "conformance" / "verify_vectors.py"
    assert verifier.exists(), "conformance/verify_vectors.py must exist"
    # Run it as a subprocess so it is exercised independently of asl.
    import subprocess

    result = subprocess.run(  # noqa: S603 - legitimate subprocess call for system administration
        [sys.executable, str(verifier)],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, f"standalone verifier failed:\n{result.stdout}\n{result.stderr}"
    assert "0 failures" in result.stdout, result.stdout
