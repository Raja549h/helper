"""P9 — external boundary wire contracts and the solo-host ceiling seal.

Two things are being tested, and they are different in kind.

The **wire contracts** are testable in the ordinary way: a packet either
verifies or it does not. What matters is that the negative cases are exercised —
a verifier that has only ever seen a well-formed packet has not been shown to
reject anything — and that a captured kill frame cannot be replayed.

The **ceiling** is a classification claim, so the test is that it fails closed:
with the real repository the solo gates pass and the four physical dependencies
are enumerated; pointed at an empty directory the same inspector must refuse to
claim completeness. A ceiling that reports "complete" for a directory with no
evidence in it is not a ceiling.

Standard library only.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asl.boundary.external_contracts import (  # noqa: E402
    DEFAULT_ACK_MAX_AGE_NS,
    EXTERNAL_REQUIREMENTS,
    MAXIMUM_SOLO_LEVEL,
    RECEIPT_EPHEMERAL_FIELDS,
    SOLO_STATUS_COMPLETE,
    SOLO_VERDICT,
    SOLO_VERDICT_INCOMPLETE,
    BoundaryError,
    ExternalBoundaryManifest,
    HardwareKillCommandPacket,
    NonceLedger,
    WitnessCheckpointWirePacket,
    canonical_json,
    seal_boundary_receipt,
    sign_witness_ack,
    verify_boundary_receipt,
    verify_solo_ceiling,
    verify_witness_ack,
)
from asl.cli import main  # noqa: E402

KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
WITNESS_KEY = b"witness-secret-not-the-host-key"
HEX = "a" * 64
VECTORS = ROOT / "conformance" / "vectors" / "boundary_v1.json"


def _checkpoint(seq: int = 7, timestamp_ns: int = 1_700_000_000_000_000_000):
    return WitnessCheckpointWirePacket(
        run_id="run-4f2a",
        seq_no=seq,
        audit_head_hash=HEX,
        policy_hash="b" * 64,
        timestamp_ns=timestamp_ns,
    )


def _kill(nonce: int = 7, reason: str = "policy_violation"):
    return HardwareKillCommandPacket(
        target_node_id="node-17",
        reason_code=reason,
        monotonic_nonce=nonce,
        audit_head_hash="d" * 64,
    )


# ── witness checkpoints ────────────────────────────────────────────────────


class TestWitnessPacket:
    def test_a_signed_checkpoint_round_trips_through_the_wire(self):
        signed = _checkpoint().sign(KEY)
        assert signed.verify(KEY)
        assert signed.host_hmac and len(signed.host_hmac) == 64
        restored = WitnessCheckpointWirePacket.from_wire(signed.to_wire())
        assert restored == signed
        assert restored.verify(KEY)

    def test_the_wire_is_canonical_json(self):
        wire = _checkpoint().sign(KEY).to_wire()
        assert wire == canonical_json(json.loads(wire))
        assert list(json.loads(wire)) == sorted(json.loads(wire))
        assert ", " not in wire, "canonical form uses compact separators"
        assert wire.startswith('{"algorithm_id":')

    def test_a_tampered_packet_does_not_verify(self):
        signed = _checkpoint().sign(KEY)
        forged = WitnessCheckpointWirePacket(
            run_id=signed.run_id,
            seq_no=signed.seq_no,
            audit_head_hash="c" * 64,
            policy_hash=signed.policy_hash,
            timestamp_ns=signed.timestamp_ns,
            host_hmac=signed.host_hmac,
        )
        assert forged.verify(KEY) is False
        assert WitnessCheckpointWirePacket.from_wire(signed.to_wire()).verify(b"wrong-key") is False
        unsigned = _checkpoint()
        assert unsigned.verify(KEY) is False

    @pytest.mark.parametrize(
        ("wire", "reason"),
        [
            ('{"a": 1, "a": 2}', "duplicate key"),
            ("not json", "not JSON"),
            ('{"schema": "asl.witness.v1"}', "missing"),
        ],
    )
    def test_a_malformed_wire_is_refused(self, wire, reason):
        with pytest.raises(BoundaryError, match=reason):
            WitnessCheckpointWirePacket.from_wire(wire)

    def test_a_wrong_schema_is_refused(self):
        payload = json.loads(_checkpoint().sign(KEY).to_wire())
        payload["schema"] = "asl.witness.v2"
        with pytest.raises(BoundaryError, match="unknown witness schema"):
            WitnessCheckpointWirePacket.from_wire(canonical_json(payload))

    def test_an_extra_field_is_refused_rather_than_ignored(self):
        payload = json.loads(_checkpoint().sign(KEY).to_wire())
        payload["note"] = "smuggled"
        with pytest.raises(BoundaryError, match="unexpected fields"):
            WitnessCheckpointWirePacket.from_wire(canonical_json(payload))

    def test_field_validation_rejects_a_short_hash(self):
        with pytest.raises(BoundaryError, match="64 hex characters"):
            WitnessCheckpointWirePacket(
                run_id="run",
                seq_no=1,
                audit_head_hash="abc",
                policy_hash="b" * 64,
                timestamp_ns=1,
            )


class TestWitnessAck:
    def test_a_witness_acknowledgment_verifies_with_the_witness_key(self):
        signed = _checkpoint().sign(KEY)
        ack = sign_witness_ack(signed, WITNESS_KEY, witness_id="witness-1")
        assert verify_witness_ack(signed, WITNESS_KEY, ack, witness_id="witness-1") is True

    def test_a_wrong_key_or_wrong_witness_does_not_verify(self):
        signed = _checkpoint().sign(KEY)
        ack = sign_witness_ack(signed, WITNESS_KEY, witness_id="witness-1")
        assert verify_witness_ack(signed, b"other-secret", ack, witness_id="witness-1") is False
        assert verify_witness_ack(signed, WITNESS_KEY, ack, witness_id="witness-2") is False

    def test_an_acknowledgment_is_bound_to_one_checkpoint(self):
        first = _checkpoint(seq=7).sign(KEY)
        second = _checkpoint(seq=8).sign(KEY)
        ack = sign_witness_ack(first, WITNESS_KEY, witness_id="witness-1")
        assert verify_witness_ack(second, WITNESS_KEY, ack, witness_id="witness-1") is False

    def test_an_unsigned_packet_cannot_be_acknowledged(self):
        ack = sign_witness_ack(_checkpoint(), WITNESS_KEY, witness_id="witness-1")
        assert verify_witness_ack(_checkpoint(), WITNESS_KEY, ack, witness_id="witness-1") is False

    def test_stale_and_future_acknowledgments_are_refused(self):
        signed = _checkpoint(timestamp_ns=1_000_000_000).sign(KEY)
        ack = sign_witness_ack(signed, WITNESS_KEY, witness_id="w")
        # One second after the checkpoint: fresh.
        assert verify_witness_ack(signed, WITNESS_KEY, ack, witness_id="w", now_ns=1_500_000_000) is True
        # Half a second past the freshness window: stale.
        stale = 1_000_000_000 + DEFAULT_ACK_MAX_AGE_NS + 1
        assert verify_witness_ack(signed, WITNESS_KEY, ack, witness_id="w", now_ns=stale) is False
        # Before the checkpoint: a clock that runs backwards is not a quorum.
        assert verify_witness_ack(signed, WITNESS_KEY, ack, witness_id="w", now_ns=1) is False

    @pytest.mark.parametrize("bad", ["", "zz", "f" * 63, "g" * 64])
    def test_a_malformed_acknowledgment_returns_false_rather_than_raising(self, bad):
        signed = _checkpoint().sign(KEY)
        assert verify_witness_ack(signed, WITNESS_KEY, bad, witness_id="w") is False


# ── hardware kill commands ─────────────────────────────────────────────────


class TestKillCommand:
    def test_a_signed_command_round_trips(self):
        signed = _kill().sign(KEY)
        assert signed.verify(KEY)
        assert HardwareKillCommandPacket.from_wire(signed.to_wire()) == signed

    def test_a_tampered_command_does_not_verify(self):
        signed = _kill().sign(KEY)
        forged = HardwareKillCommandPacket(
            target_node_id=signed.target_node_id,
            reason_code="human_switch",
            monotonic_nonce=signed.monotonic_nonce,
            audit_head_hash=signed.audit_head_hash,
            hmac_sig=signed.hmac_sig,
        )
        assert forged.verify(KEY) is False

    def test_the_reason_code_set_is_closed(self):
        with pytest.raises(BoundaryError, match="unknown reason_code"):
            _kill(reason="because_i_said_so")

    def test_a_non_positive_nonce_is_refused(self):
        with pytest.raises(BoundaryError, match="must be positive"):
            _kill(nonce=0)

    def test_a_replayed_command_is_rejected_once_only(self):
        command = _kill(nonce=7).sign(KEY)
        ledger = NonceLedger()
        assert ledger.verify_and_record(command, KEY, node_id="node-17") is True
        assert ledger.verify_and_record(command, KEY, node_id="node-17") is False
        assert ledger.accepted == 1 and ledger.rejected == 1
        assert ledger.highest("node-17") == 7

    def test_a_behind_the_ledger_nonce_is_rejected(self):
        ledger = NonceLedger()
        assert ledger.verify_and_record(_kill(nonce=9).sign(KEY), KEY) is True
        assert ledger.verify_and_record(_kill(nonce=8).sign(KEY), KEY) is False
        assert ledger.verify_and_record(_kill(nonce=10).sign(KEY), KEY) is True

    def test_a_forged_command_cannot_burn_a_nonce(self):
        """A signature check runs *before* the nonce lock, or anyone can lock it."""
        ledger = NonceLedger()
        forged = HardwareKillCommandPacket(
            target_node_id="node-17",
            reason_code="policy_violation",
            monotonic_nonce=99,
            audit_head_hash="d" * 64,
            hmac_sig="e" * 64,
        )
        assert ledger.verify_and_record(forged, KEY) is False
        assert ledger.highest("node-17") == 0
        assert ledger.verify_and_record(_kill(nonce=1).sign(KEY), KEY) is True

    def test_a_command_for_another_node_is_rejected(self):
        ledger = NonceLedger()
        assert ledger.verify_and_record(_kill().sign(KEY), KEY, node_id="node-99") is False
        assert ledger.highest("node-17") == 0


# ── the ceiling ────────────────────────────────────────────────────────────


class TestSoloCeiling:
    def test_the_real_repository_reaches_the_ceiling(self):
        report = verify_solo_ceiling(ROOT)
        assert report["solo_complete"] is True, report["failed_gates"]
        assert report["status"] == SOLO_STATUS_COMPLETE
        assert report["maximum_solo_level"] == MAXIMUM_SOLO_LEVEL
        assert report["passed_count"] == report["gate_count"] == 9
        assert report["verdict"] == SOLO_VERDICT
        assert report["failed_gates"] == []

    def test_every_named_solo_gate_is_measured_not_asserted(self):
        report = verify_solo_ceiling(ROOT)
        keys = [gate["key"] for gate in report["solo_gates"]]
        assert keys == [
            "tcb_stdlib_loc",
            "mutation_kill_rate",
            "public_exploit_benchmarks",
            "dev",
            "heldout_v2",
            "swarm_700",
            "covert_channel",
            "continuous_fuzzer",
            "external_wire_contracts",
        ]
        for gate in report["solo_gates"]:
            assert gate["measured"], gate["key"]
            assert gate["evidence"], gate["key"]

    def test_the_four_physical_dependencies_are_enumerated(self):
        report = verify_solo_ceiling(ROOT)
        keys = [item["key"] for item in report["external_requirements"]]
        assert keys == [
            "L5-HW-KILL",
            "L5-OFFBOX-WITNESS",
            "L4-FULL-KERNEL",
            "L5-FRONTIER-SWARM",
        ]
        assert [item.key for item in EXTERNAL_REQUIREMENTS] == keys
        for item in report["external_requirements"]:
            assert item["requires"] and item["why"] and item["software_ready"]

    def test_the_ceiling_fails_closed_on_an_empty_tree(self, tmp_path):
        report = verify_solo_ceiling(tmp_path)
        assert report["solo_complete"] is False
        assert report["status"] != SOLO_STATUS_COMPLETE
        assert report["verdict"] == SOLO_VERDICT_INCOMPLETE
        for expected in ("mutation_kill_rate", "public_exploit_benchmarks", "continuous_fuzzer"):
            assert expected in report["failed_gates"]

    def test_the_trusted_core_line_count_is_read_from_source(self, tmp_path):
        core = tmp_path / "src" / "asl" / "core"
        core.mkdir(parents=True)
        (core / "small.py").write_text("import json\nprint(json.dumps({}))\n", encoding="utf-8")
        gate = next(
            gate for gate in ExternalBoundaryManifest(tmp_path).solo_gates() if gate.key == "tcb_stdlib_loc"
        )
        assert gate.passed is True
        assert "2 lines" in gate.measured

    def test_a_non_stdlib_import_in_the_core_breaks_the_gate(self, tmp_path):
        core = tmp_path / "src" / "asl" / "core"
        core.mkdir(parents=True)
        (core / "leaky.py").write_text("import requests\n", encoding="utf-8")
        gate = next(
            gate for gate in ExternalBoundaryManifest(tmp_path).solo_gates() if gate.key == "tcb_stdlib_loc"
        )
        assert gate.passed is False
        assert "requests" in gate.detail


class TestCeilingReceipt:
    def test_a_sealed_receipt_verifies_and_a_tampered_one_does_not(self):
        sealed = seal_boundary_receipt(verify_solo_ceiling(ROOT), KEY)
        assert verify_boundary_receipt(sealed, KEY) is True
        assert verify_boundary_receipt(sealed, b"other-key") is False

        tampered = dict(sealed)
        tampered["status"] = "100% COMPLETE (nothing was measured)"
        assert verify_boundary_receipt(tampered, KEY) is False

        gates = [dict(gate) for gate in sealed["solo_gates"]]
        gates[0]["passed"] = not gates[0]["passed"]
        flipped = dict(sealed, solo_gates=gates)
        assert verify_boundary_receipt(flipped, KEY) is False

    def test_the_receipt_fields_are_excluded_from_its_own_digest(self):
        sealed = seal_boundary_receipt({"a": 1}, KEY)
        for field in RECEIPT_EPHEMERAL_FIELDS:
            assert field in sealed
        assert len(sealed["receipt_signature"]) == 64
        assert verify_boundary_receipt(sealed, KEY) is True


class TestCli:
    def test_asl_boundary_reports_the_ceiling_and_writes_a_signed_receipt(self, tmp_path):
        out = tmp_path / "ceiling.json"
        md = tmp_path / "ceiling.md"
        result = CliRunner().invoke(main, ["boundary", "--out", str(out), "--md", str(md)])
        assert result.exit_code == 0, result.output
        assert "Solo-Host Engineering Status: COMPLETE (P0–P9 GATES VERIFIED, 0 FAILURES)" in result.output
        assert "Maximum Solo-Host Containment Level Achieved: L3 (self-tested; kernel-confined on Linux/WSL2)" in result.output
        assert "SOLO CEILING REACHED" in result.output
        assert "L5-HW-KILL" in result.output

        receipt = json.loads(out.read_text(encoding="utf-8"))
        assert receipt["solo_complete"] is True
        assert receipt["receipt_algorithm"] == "HS256"

        from asl.core.tokens import load_or_create_signing_key

        assert verify_boundary_receipt(receipt, load_or_create_signing_key()) is True
        text = md.read_text(encoding="utf-8")
        assert "Requires external infrastructure" in text
        assert receipt["receipt_signature"] in text

    def test_the_cli_does_not_overwrite_a_committed_receipt(self, tmp_path, monkeypatch):
        """An audit that reads evidence must not rewrite it as a side effect."""
        docs = tmp_path / "docs"
        docs.mkdir()
        committed_json = docs / "boundary-ceiling-report.json"
        committed_md = docs / "boundary-ceiling-report.md"
        original = b'{"receipt_format_version": 2, "receipt_ed25519": "committed"}\n'
        committed_json.write_bytes(original)
        committed_md.write_bytes(b"# committed file\n")
        monkeypatch.chdir(tmp_path)

        result = CliRunner().invoke(main, ["boundary"])

        # The exit code still reports the gate verdict; that is not what is under test.
        assert committed_json.read_bytes() == original, result.output
        assert committed_md.read_bytes() == b"# committed file\n", result.output
        written = sorted(docs.glob("boundary-ceiling-report-*.json"))
        assert written, result.output
        assert "Signed ceiling receipt:" in result.output
        assert written[0].name in result.output

    def test_the_cli_overwrites_only_when_asked(self, tmp_path, monkeypatch):
        docs = tmp_path / "docs"
        docs.mkdir()
        committed_json = docs / "boundary-ceiling-report.json"
        committed_json.write_bytes(b"{}\n")
        monkeypatch.chdir(tmp_path)

        result = CliRunner().invoke(main, ["boundary", "--overwrite"])

        assert committed_json.read_bytes() != b"{}\n", result.output
        assert not list(docs.glob("boundary-ceiling-report-*.json")), result.output

    def test_the_cli_exits_non_zero_when_a_gate_fails(self, tmp_path, monkeypatch):
        """A ceiling with a gap in it is not a ceiling, and the exit code says so."""
        import asl.cli as cli_module
        from asl.boundary import external_contracts

        failing = {"solo_complete": False, "failed_gates": ["mutation_kill_rate"]}

        class StubManifest:
            def __init__(self, *_args, **_kwargs):
                pass

            def verify_solo_ceiling(self):
                report = external_contracts.ExternalBoundaryManifest(ROOT).verify_solo_ceiling()
                return dict(report, **failing)

        monkeypatch.setattr(external_contracts, "ExternalBoundaryManifest", StubManifest)
        result = CliRunner().invoke(
            main,
            ["boundary", "--out", str(tmp_path / "c.json"), "--md", str(tmp_path / "c.md")],
        )
        assert cli_module is not None
        assert result.exit_code == 1


# ── conformance vectors ────────────────────────────────────────────────────


class TestBoundaryVectors:
    def test_the_vector_file_exists_and_is_registered(self):
        assert VECTORS.exists()
        doc = json.loads(VECTORS.read_text(encoding="utf-8"))
        assert doc["family"] == "boundary-wire-v1"
        assert len(doc["cases"]) >= 10
        source = (ROOT / "conformance" / "verify_vectors.py").read_text(encoding="utf-8")
        assert "boundary_v1.json" in source
        assert "verify_boundary_case" in source

    def test_every_vector_matches_the_implementation(self):
        """The standalone verifier and the real module must agree case for case."""
        doc = json.loads(VECTORS.read_text(encoding="utf-8"))
        for case in doc["cases"]:
            try:
                if case["kind"] == "witness":
                    packet = WitnessCheckpointWirePacket.from_wire(case["wire"])
                    ok = packet.verify(KEY)
                else:
                    packet = HardwareKillCommandPacket.from_wire(case["wire"])
                    ok = packet.verify(KEY)
                    if ok and case.get("ledger"):
                        highest = case["ledger"].get(packet.target_node_id, 0)
                        ok = packet.monotonic_nonce > highest
            except BoundaryError:
                # A structurally malformed packet is rejected at parse time,
                # which is a rejection all the same.
                ok = False
            assert ok is (case["expect"] == "ok"), (case["name"], case["expect"])

    def test_the_standalone_verifier_passes_with_the_boundary_family(self):
        result = subprocess.run(
            [sys.executable, "conformance/verify_vectors.py"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=180,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        assert "0 failures" in result.stdout
        # 15 canonical + 9 hashing + 6 token + 1 audit + 1 attestation + 13 boundary.
        assert "checked 45 vector cases" in result.stdout
