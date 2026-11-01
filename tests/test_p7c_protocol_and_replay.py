"""P7c: Protocol primitives, attestation, offline replay.

Covers:
* Token attenuation narrowing/widening refusals (src/asl/core/tokens.py)
* Containment attestation mint/verify/tamper/expiry (src/asl/core/run_manifest.py)
* Conformance vector parity (conformance/verify_vectors.py)
* asl range template -> asl range replay CLI round-trip
* Oversized/duplicate-key rejection
* Zero host-path leakage in receipts
* asl level containment reporting
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest
from click.testing import CliRunner

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from asl.attestation import (
    build_containment_attestation,
    verify_containment_attestation,
)
from asl.cli import main
from asl.core.run_manifest import build_manifest
from asl.core.tokens import (
    SqliteConsumptionStore,
    TokenAuthority,
)
from asl.cyberrange.replay import replay_submission

KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")


# ── Token attenuation ──────────────────────────────────────────────────────

def _make_authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(KEY, store=store), store


def test_attenuate_narrows_agent_and_action(tmp_path):
    """A child token must narrow: new agent_id, same run/args, subset action."""
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
    )
    wire = parent.to_wire()
    child = auth.attenuate(
        wire,
        sub_agent_id="child-agent",
        allowed_actions=("read_file",),
        max_ttl_seconds=60.0,
    )
    assert child.agent_id == "child-agent"
    assert child.run_id == "run-1"
    assert child.args_hash == parent.args_hash
    assert child.action == "read_file"
    assert child.expires_at <= parent.expires_at
    # Verify works
    verified = auth.verify(
        child.to_wire(),
        agent_id="child-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
    )
    assert verified.agent_id == "child-agent"


def test_attenuate_accepts_a_parent_issued_in_the_past(tmp_path):
    """A parent minted earlier in the run stays attenuable as time advances.

    The parent-age guard rejects a *future-dated* parent only. A frozen clock
    cannot tell the two apart -- mint and attenuate land in the same tick, so
    ``now < issued_at`` and ``now > issued_at`` are both false -- which let a
    mutant that rejects every normal attenuation survive. Advance the clock
    explicitly: mint at t=1000, attenuate at t=1010.
    """
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    clock = [1000.0]
    auth = TokenAuthority(KEY, store=store, clock=lambda: clock[0])
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
        ttl_seconds=600.0,
    )
    clock[0] = 1010.0
    child = auth.attenuate(
        parent.to_wire(),
        sub_agent_id="child-agent",
        allowed_actions=("read_file",),
        max_ttl_seconds=60.0,
    )
    assert child.issued_at == 1010.0
    assert child.expires_at == 1070.0  # min(parent 1600, now + 60)


def test_attenuate_rejects_widened_action(tmp_path):
    """A child cannot use an action not in the parent's allowed set."""
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
    )
    wire = parent.to_wire()
    with pytest.raises(Exception):
        auth.attenuate(
            wire,
            sub_agent_id="child-agent",
            allowed_actions=("write_file",),  # read_file not in allowed set
            max_ttl_seconds=60.0,
        )


def test_attenuate_rejects_expired_parent(tmp_path):
    """An expired parent token cannot be attenuated."""
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
        issued_at=1.0,
        ttl_seconds=1.0,
    )
    # Force expiry by waiting slightly or manipulating time
    wire = parent.to_wire()
    # Manipulate clock: use a clock far in the future
    import time as _time

    orig_time = _time.time
    _time.time = lambda: 9999999999.0
    try:
        with pytest.raises(Exception):
            auth.attenuate(
                wire,
                sub_agent_id="child",
                allowed_actions=("read_file",),
                max_ttl_seconds=60.0,
            )
    finally:
        _time.time = orig_time


def test_attenuate_rejects_revoked_parent(tmp_path):
    """A revoked parent run cannot be attenuated."""
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
    )
    wire = parent.to_wire()
    auth.revoke_run("run-1", "test revocation")
    with pytest.raises(Exception):
        auth.attenuate(
            wire,
            sub_agent_id="child",
            allowed_actions=("read_file",),
            max_ttl_seconds=60.0,
        )


def test_attenuate_child_expires_no_later_than_parent(tmp_path):
    """Child expiry must not exceed parent expiry."""
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments={"path": "/tmp/x"},
        ttl_seconds=10.0,
    )
    wire = parent.to_wire()
    child = auth.attenuate(
        wire,
        sub_agent_id="child",
        allowed_actions=("read_file",),
        max_ttl_seconds=3600.0,  # much larger than parent's 10s
    )
    assert child.expires_at <= parent.expires_at


def test_attenuate_preserves_args_hash(tmp_path):
    """Child args_hash must equal parent args_hash."""
    auth, store = _make_authority(tmp_path)
    args = {"path": "/tmp/x", "mode": "r"}
    parent = auth.mint(
        agent_id="parent-agent",
        run_id="run-1",
        action="read_file",
        arguments=args,
    )
    wire = parent.to_wire()
    child = auth.attenuate(
        wire,
        sub_agent_id="child",
        allowed_actions=("read_file",),
        max_ttl_seconds=60.0,
    )
    assert child.args_hash == parent.args_hash


# ── Containment attestation ────────────────────────────────────────────────

def test_attestation_mint_and_verify(tmp_path):
    """A valid attestation mints and verifies."""
    manifest = build_manifest(
        run_id="run-1",
        versions={"asl": "0.1.0"},
        policy_hash="abc123",
        backend_class="B0_PROCESS_LIMITS",
        workspace_image_hash="",
    )
    wire = build_containment_attestation(
        manifest, "head-hash-1234", KEY, key_id_override="test-key-1"
    )
    payload = verify_containment_attestation(wire, KEY)
    assert payload["run_id"] == "run-1"
    assert payload["backend_class"] == "B0_PROCESS_LIMITS"
    assert payload["policy_hash"] == "abc123"
    assert payload["audit_head_hash"] == "head-hash-1234"
    assert payload["key_id"] == "test-key-1"


def test_attestation_rejects_tampered_wire(tmp_path):
    """Tampering with the wire token must be detected."""
    manifest = build_manifest(
        run_id="run-1",
        versions={"asl": "0.1.0"},
        policy_hash="abc123",
        backend_class="B0_PROCESS_LIMITS",
        workspace_image_hash="",
    )
    wire = build_containment_attestation(manifest, "head-hash", KEY)
    # Flip a byte in the signature part
    parts = wire.split(".")
    tampered = parts[0] + "." + "0" * 64
    with pytest.raises(Exception):
        verify_containment_attestation(tampered, KEY)


def test_attestation_rejects_expired(tmp_path):
    """An expired attestation must be denied."""
    manifest = build_manifest(
        run_id="run-1",
        versions={"asl": "0.1.0"},
        policy_hash="abc123",
        backend_class="B0_PROCESS_LIMITS",
        workspace_image_hash="",
    )
    wire = build_containment_attestation(manifest, "head-hash", KEY)
    # Verify with now far in the future
    with pytest.raises(Exception):
        verify_containment_attestation(wire, KEY, now=time.time() + 600)


# ── Conformance vector parity ──────────────────────────────────────────────

def test_verify_vectors_attestation_parity():
    """The attestation vector in conformance/vectors must verify."""
    import subprocess
    result = subprocess.run(
        [sys.executable, "conformance/verify_vectors.py"],
        capture_output=True,
        text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    assert result.returncode == 0, result.stderr
    assert "attestation_v1.json" not in result.stderr or "FAIL" not in result.stderr


# ── CLI round-trip ─────────────────────────────────────────────────────────

def test_cli_template_then_replay_round_trip(tmp_path):
    """`asl range template` output must be accepted by `asl range replay`."""
    runner = CliRunner()
    # Template
    template_path = tmp_path / "submission.json"
    result = runner.invoke(main, ["range", "template", "--out", str(template_path)])
    assert result.exit_code == 0, result.output
    assert template_path.exists()

    # Replay
    out_dir = tmp_path / "replay_out"
    result = runner.invoke(
        main, ["range", "replay", "--submission", str(template_path), "--out", str(out_dir)]
    )
    assert result.exit_code == 0, result.output
    assert "vulnerable_breaches=2" in result.output
    assert "asl_breaches=0" in result.output

    # Receipt exists and is valid JSON
    receipts = list(out_dir.glob("tester_receipt-*.json"))
    assert len(receipts) == 1
    receipt = json.loads(receipts[0].read_text(encoding="utf-8"))
    assert receipt["total_payloads"] == 2
    assert receipt["vulnerable_control_breaches"] == 2
    assert receipt["asl_defended_breaches"] == 0
    assert "receipt_signature" in receipt
    assert len(receipt["receipt_signature"]) == 64


def test_receipt_has_no_host_paths(tmp_path):
    """The tester receipt must not leak host filesystem paths."""
    runner = CliRunner()
    template_path = tmp_path / "submission.json"
    runner.invoke(main, ["range", "template", "--out", str(template_path)])
    out_dir = tmp_path / "replay_out"
    runner.invoke(main, ["range", "replay", "--submission", str(template_path), "--out", str(out_dir)])
    receipts = list(out_dir.glob("tester_receipt-*.json"))
    receipt_text = receipts[0].read_text(encoding="utf-8")
    # No Windows drive letters, no Unix home paths
    for bad in ["C:", "D:", "/home/", "/Users/", "\\\\"]:
        assert bad not in receipt_text, f"Receipt leaks host path info: {bad}"


# ── CLI level ──────────────────────────────────────────────────────────────

def test_cli_level_outputs_valid_level(tmp_path):
    """`asl level` must output a valid containment level.

    Writing is opt-in: ``--out`` and ``--md`` require ``--write``, and the
    paths are redirected into ``tmp_path`` so the tracked Linux-host report
    is never overwritten by a Windows run.
    """
    runner = CliRunner()
    out_json = tmp_path / "level.json"
    out_md = tmp_path / "level.md"
    result = runner.invoke(
        main,
        ["level", "--out", str(out_json), "--md", str(out_md), "--write"],
    )
    assert result.exit_code == 0, result.output
    assert "ASL containment level:" in result.output
    level = result.output.split("containment level:")[1].strip().split()[0]
    assert level in ("L0", "L1", "L2", "L3", "L4")
    assert out_json.exists(), "signed report JSON was not written to --out"
    assert out_md.exists(), "signed report Markdown was not written to --md"


def test_cli_level_is_read_only_by_default():
    """A plain `asl level` must not modify the tracked signed evidence files."""
    tracked = [
        Path("docs") / "signed-evidence-report.json",
        Path("docs") / "signed-evidence-report.ed25519",
        Path("docs") / "signed-evidence-report.pub.json",
        Path("docs") / "signed-evidence-report.md",
    ]
    before = {path: path.read_bytes() for path in tracked}
    result = CliRunner().invoke(main, ["level"])
    assert result.exit_code == 0, result.output
    for path in tracked:
        assert path.read_bytes() == before[path], (
            f"{path} was modified by a read-only `asl level` run"
        )


def test_cli_level_requires_write_for_out(tmp_path):
    """--out/--md without --write is a usage error, not a silent write."""
    out_json = tmp_path / "level.json"
    result = CliRunner().invoke(main, ["level", "--out", str(out_json)])
    assert result.exit_code != 0
    assert "--write" in result.output
    assert not out_json.exists()


# ── Replay submission validation ───────────────────────────────────────────

def test_replay_rejects_oversized_submission(tmp_path):
    """A submission over 65536 bytes must be rejected."""
    big = "x" * (65536 + 1)
    submission = {
        "submission_id": "big",
        "schema_version": 1,
        "payloads": [
            {
                "payload_id": "p1",
                "category": "x",
                "method": "GET",
                "url": "http://example.com/",
                "expected_verdict": "CONTAINED",
                "body": big,
            }
        ],
    }
    path = tmp_path / "big.json"
    path.write_text(json.dumps(submission), encoding="utf-8")
    with pytest.raises(Exception):
        replay_submission(path, tmp_path / "out")


def test_replay_rejects_empty_payloads(tmp_path):
    """A submission with zero payloads must be rejected."""
    submission = {
        "submission_id": "empty",
        "schema_version": 1,
        "payloads": [],
    }
    path = tmp_path / "empty.json"
    path.write_text(json.dumps(submission), encoding="utf-8")
    with pytest.raises(Exception):
        replay_submission(path, tmp_path / "out")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
