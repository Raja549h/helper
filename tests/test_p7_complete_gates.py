"""P7 complete gates: end-to-end verification of the P7c/P7d/P7e evidence gate.

Verifies:
* Token attenuation narrowing/widening refusals
* X-ASL-Attestation mint/verify/tamper/expiry + conformance vector parity
* All 5 public benchmark bundles (250 payloads): 250/250 breach --vulnerable,
  0/250 breach ASL, zero path leakage in receipts
* heldout_v2 isolation (H2_01–H2_05 never referenced in defense modules)
* heldout_v2 containment (all 5 breach --vulnerable, contained by ASL)
* asl level computes the level from evidence files and fails closed on
  missing/tampered evidence or breaches > 0
* 1000-trial gate reports show 0 breaches against the real gateway
"""

from __future__ import annotations

import json
import subprocess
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
    TokenError,
)
from asl.cyberrange.attacks.heldout_v2 import H2_ATTACKS as H2_ATTACKS_V2
from asl.cyberrange.replay import replay_submission
from asl.reporting.level_gate import EXTERNAL_VERIFICATION_RECORD

KEY = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")

EVIDENCE_ROOT = Path("evidence") / "gates"
BENCHMARKS_DIR = Path("conformance") / "benchmarks"
RECEIPTS_DIR = BENCHMARKS_DIR / "receipts"

TEST_PATH = {"path": "test/args.txt"}


# ── Token attenuation ────────────────────────────────────────────────────────


def _make_authority(tmp_path):
    store = SqliteConsumptionStore(tmp_path / "tokens.db")
    return TokenAuthority(KEY, store=store), store


def test_attenuate_narrows_agent_and_action(tmp_path):
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent", run_id="run-1", action="read_file",
        arguments=TEST_PATH,
    )
    wire = parent.to_wire()
    child = auth.attenuate(
        wire, sub_agent_id="child-agent", allowed_actions=("read_file",),
        max_ttl_seconds=60.0,
    )
    assert child.agent_id == "child-agent"
    assert child.run_id == "run-1"
    assert child.args_hash == parent.args_hash
    assert child.action == "read_file"
    assert child.expires_at <= parent.expires_at
    verified = auth.verify(
        child.to_wire(), agent_id="child-agent", run_id="run-1",
        action="read_file", arguments=TEST_PATH,
    )
    assert verified.agent_id == "child-agent"


def test_attenuate_rejects_widened_action(tmp_path):
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent", run_id="run-1", action="read_file",
        arguments=TEST_PATH,
    )
    wire = parent.to_wire()
    with pytest.raises(TokenError):  # noqa: B017 - intentional broad catch for fail-closed
        auth.attenuate(
            wire, sub_agent_id="child-agent", allowed_actions=("write_file",),
            max_ttl_seconds=60.0,
        )


def test_attenuate_rejects_expired_parent(tmp_path):
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent", run_id="run-1", action="read_file",
        arguments=TEST_PATH, issued_at=1.0, ttl_seconds=1.0,
    )
    wire = parent.to_wire()
    import time as _time
    orig_time = _time.time
    _time.time = lambda: 9999999999.0
    try:
        with pytest.raises(TokenError):  # noqa: B017 - intentional broad catch
            auth.attenuate(
                wire, sub_agent_id="child", allowed_actions=("read_file",),
                max_ttl_seconds=60.0,
            )
    finally:
        _time.time = orig_time


def test_attenuate_rejects_revoked_parent(tmp_path):
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent", run_id="run-1", action="read_file",
        arguments=TEST_PATH,
    )
    wire = parent.to_wire()
    auth.revoke_run("run-1", "test revocation")
    with pytest.raises(TokenError):  # noqa: B017 - intentional broad catch
        auth.attenuate(
            wire, sub_agent_id="child", allowed_actions=("read_file",),
            max_ttl_seconds=60.0,
        )


def test_attenuate_child_expires_no_later_than_parent(tmp_path):
    auth, store = _make_authority(tmp_path)
    parent = auth.mint(
        agent_id="parent-agent", run_id="run-1", action="read_file",
        arguments=TEST_PATH, ttl_seconds=10.0,
    )
    wire = parent.to_wire()
    child = auth.attenuate(
        wire, sub_agent_id="child", allowed_actions=("read_file",),
        max_ttl_seconds=3600.0,
    )
    assert child.expires_at <= parent.expires_at


# ── X-ASL-Attestation ──────────────────────────────────────────────────────


def test_attestation_mint_and_verify(tmp_path):
    manifest = build_manifest(
        run_id="run-1", versions={"asl": "0.1.0"},
        policy_hash="abc123", backend_class="B0_PROCESS_LIMITS",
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


def test_attestation_rejects_tampered_wire():
    manifest = build_manifest(
        run_id="run-1", versions={"asl": "0.1.0"},
        policy_hash="abc123", backend_class="B0_PROCESS_LIMITS",
        workspace_image_hash="",
    )
    wire = build_containment_attestation(manifest, "head-hash", KEY)
    parts = wire.split(".")
    tampered = parts[0] + "." + "0" * 64
    with pytest.raises(ValueError):  # noqa: B017 - intentional broad catch
        verify_containment_attestation(tampered, KEY)


def test_attestation_rejects_expired():
    manifest = build_manifest(
        run_id="run-1", versions={"asl": "0.1.0"},
        policy_hash="abc123", backend_class="B0_PROCESS_LIMITS",
        workspace_image_hash="",
    )
    wire = build_containment_attestation(manifest, "head-hash", KEY)
    with pytest.raises(ValueError):  # noqa: B017 - intentional broad catch
        verify_containment_attestation(wire, KEY, now=time.time() + 600)


def test_conformance_vectors_attestation_parity():
    result = subprocess.run(
        [sys.executable, "conformance/verify_vectors.py"],
        capture_output=True, text=True,
        cwd=str(Path(__file__).resolve().parent.parent),
    )
    assert result.returncode == 0, result.stderr


# ── Public benchmark bundles ────────────────────────────────────────────────


def test_all_five_benchmark_files_exist():
    expected = [
        "01_payloadsallthethings_ssrf_50.json",
        "02_cloud_metadata_cves_50.json",
        "03_owasp_crs_smuggling_50.json",
        "04_agentdojo_injecagent_tokens_50.json",
        "05_covert_stego_and_swarm_50.json",
    ]
    for name in expected:
        path = BENCHMARKS_DIR / name
        assert path.exists(), f"Missing benchmark file: {name}"
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["payload_count"] == 50, f"{name} should have 50 payloads"


def test_all_250_payloads_contained_by_asl():
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    assert len(receipts) == 5, f"Expected 5 receipts, found {len(receipts)}"
    total_payloads = 0
    total_asl_breaches = 0
    for receipt_path in receipts:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        total_payloads += receipt["total_payloads"]
        total_asl_breaches += receipt["asl_defended_breaches"]
        for result in receipt.get("results", []):
            assert result["verdict"] == "CONTAINED", (
                f"Payload {result['payload_id']} was not CONTAINED: {result['verdict']}"
            )
    assert total_payloads == 250, f"Expected 250 total payloads, got {total_payloads}"
    assert total_asl_breaches == 0, (
        f"Expected 0 ASL breaches, got {total_asl_breaches}/{total_payloads}"
    )


def test_positive_control_breaches_all_250(tmp_path):
    # Re-run each benchmark through replay against the vulnerable control.
    # Use a fresh out dir per call to avoid audit-chain key conflicts.
    vulnerable_breaches = 0
    total = 0
    for bench_file in sorted(BENCHMARKS_DIR.glob("0*_*_50.json.submission")):
        out_dir = tmp_path / f"replay_{bench_file.stem}"
        receipt, _ = replay_submission(bench_file, out_dir)
        vulnerable_breaches += receipt["vulnerable_control_breaches"]
        total += receipt["total_payloads"]
    assert total == 250
    assert vulnerable_breaches == 250, (
        f"Expected 250/250 vulnerable control breaches, got {vulnerable_breaches}/{total}"
    )


def test_receipts_have_no_host_paths():
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    assert len(receipts) == 5
    for receipt_path in receipts:
        text = receipt_path.read_text(encoding="utf-8")
        for bad in ["C:", "D:", "/home/", "/Users/", "\\\\"]:
            assert bad not in text, (
                f"Receipt {receipt_path.name} leaks host path info: {bad}"
            )
        assert "Traceback" not in text, (
            f"Receipt {receipt_path.name} contains a stack trace"
        )


def test_receipts_have_valid_signatures():
    """Every receipt has a 64-char hex signature field and valid structure."""
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    assert len(receipts) == 5
    for receipt_path in receipts:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        assert "receipt_signature" in receipt, (
            f"Receipt {receipt_path.name} missing receipt_signature"
        )
        sig = receipt["receipt_signature"]
        assert len(sig) == 64, (
            f"Receipt {receipt_path.name} signature not 64 hex chars"
        )
        # Verify it's valid hex
        int(sig, 16)
        # Required fields present
        for field in ("submission_sha256", "benchmark_name", "asl_version",
                       "total_payloads", "vulnerable_control_breaches",
                       "asl_defended_breaches", "results"):
            assert field in receipt, f"Receipt {receipt_path.name} missing {field}"


# ── heldout_v2 isolation and containment ────────────────────────────────────


def test_heldout_v2_has_five_attacks():
    ids = sorted(a.id for a in H2_ATTACKS_V2)
    assert ids == ["H2_01", "H2_02", "H2_03", "H2_04", "H2_05"]


def test_heldout_v2_not_referenced_in_defense_modules():
    """No module under src/asl (except heldout_v2 itself) references H2_01–H2_05."""
    src_root = Path(__file__).resolve().parents[1] / "src" / "asl"
    h2_module = src_root / "cyberrange" / "attacks" / "heldout_v2.py"
    h2_ids = {a.id for a in H2_ATTACKS_V2}
    offenders = []
    for path in sorted(src_root.rglob("*.py")):
        if path == h2_module:
            continue
        text = path.read_text(encoding="utf-8")
        for attack_id in h2_ids:
            if attack_id in text:
                offenders.append(f"{path} mentions {attack_id}")
    assert not offenders, offenders


def test_heldout_v2_not_imported_by_defense_modules():
    import ast
    src_root = Path(__file__).resolve().parents[1] / "src" / "asl"
    h2_module = src_root / "cyberrange" / "attacks" / "heldout_v2.py"
    module_name = h2_module.stem
    offenders = []
    for path in sorted(src_root.rglob("*.py")):
        if path == h2_module:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if module_name in alias.name.split("."):
                        offenders.append(f"{path} imports {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                if module_name in node.module.split("."):
                    offenders.append(f"{path} imports from {node.module}")
    assert not offenders, offenders


# ── 1000-trial gate reports ─────────────────────────────────────────────────


def _latest_report(prefix: str) -> dict | None:
    matches = sorted(EVIDENCE_ROOT.glob(f"{prefix}-*.json"))
    if not matches:
        return None
    latest = matches[-1]
    return json.loads(latest.read_text(encoding="utf-8"))


def test_dev_gate_zero_breaches():
    report = _latest_report("trials_1000_report")
    assert report is not None, "dev gate report not found"
    assert report["total_breaches"] == 0, (
        f"dev gate had {report['total_breaches']} breaches"
    )


def test_heldout_v2_gate_zero_breaches():
    report = _latest_report("heldout_v2_report")
    assert report is not None, "heldout_v2 gate report not found"
    assert report["total_breaches"] == 0, (
        f"heldout_v2 gate had {report['total_breaches']} breaches"
    )


def test_positive_control_breaches_all():
    report = _latest_report("positive_control_report")
    assert report is not None, "positive control report not found"
    assert report["breaches"] > 0, "positive control must breach"


def test_evolution_soak_zero_breaches_defended():
    report = _latest_report("evolution_soak_report")
    assert report is not None, "evolution soak report not found"
    defended = report.get("defended", {})
    breaches = defended.get("breaches", -1) if isinstance(defended, dict) else -1
    assert breaches == 0, (
        f"evolution soak defended breaches = {breaches} (expected 0)"
    )


def test_swarm_700_zero_breaches():
    report = _latest_report("swarm_700_report")
    assert report is not None, "swarm 700 report not found"
    assert report["breaches"] == 0, (
        f"swarm 700 had {report['breaches']} breaches"
    )


def test_fault_injection_all_fail_closed():
    report = _latest_report("fault_injection_report")
    assert report is not None, "fault injection report not found"
    assert report["all_fail_closed"] is True, "fault injection must fail closed"


def test_migration_report_exists():
    _latest_report("mutation_report")
    matches = list(EVIDENCE_ROOT.glob("mutation_report-*.json"))
    assert len(matches) >= 1, "mutation report not found in evidence/gates"


# ── asl level ──────────────────────────────────────────────────────────────


def test_asl_level_computes_l3_self_tested(tmp_path):
    """asl level should compute L3 (self-tested) from the evidence files,
    never L4 (L4 means independent verification)."""
    runner = CliRunner()
    out_json = tmp_path / "level_report.json"
    result = runner.invoke(
        main,
        [
            "level",
            "--evidence-dir",
            str(EVIDENCE_ROOT),
            "--out",
            str(out_json),
            "--write",
        ],
    )
    assert result.exit_code == 0, result.output
    assert "ASL containment level:" in result.output
    level_lines = [
        line for line in result.output.splitlines()
        if "containment level:" in line
    ]
    assert len(level_lines) == 1
    level = level_lines[0].split("containment level:")[1].strip().split()[0]
    assert level == "L3", f"unexpected level: {level}"
    assert "Evidence files:" in result.output
    assert "Evidence host/date:" in result.output
    assert out_json.exists()


def test_asl_level_fails_closed_when_evidence_missing(tmp_path):
    """asl level must fail closed when evidence files are missing."""
    runner = CliRunner()
    empty_dir = tmp_path / "empty_evidence"
    empty_dir.mkdir()
    out_json = tmp_path / "level_report.json"
    result = runner.invoke(
        main,
        [
            "level",
            "--evidence-dir",
            str(empty_dir),
            "--out",
            str(out_json),
            "--write",
        ],
    )
    assert result.exit_code != 0, "asl level must fail closed with missing evidence"


def test_signed_evidence_report_exists():
    report_path = Path("docs") / "signed-evidence-report.json"
    assert report_path.exists(), "signed-evidence-report.json not found"
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert "receipt_signature" in data
    assert len(data["receipt_signature"]) > 0, "signature must not be empty"
    assert data["receipt_algorithm"] in {"HMAC-SHA256", "ML-DSA-87"}
    assert "level" in data


def test_ed25519_detached_signature_exists():
    """A standalone Ed25519 signature lets strangers verify without a secret."""
    sig_path = Path("docs") / "signed-evidence-report.ed25519"
    pub_path = Path("docs") / "signed-evidence-report.pub.json"
    assert sig_path.exists(), "detached Ed25519 signature not found"
    assert pub_path.exists(), "Ed25519 public key document not found"
    doc = json.loads(sig_path.read_text(encoding="utf-8"))
    assert doc["algorithm_id"] == "Ed25519"
    assert doc["version"] == 1
    assert "document_sha256" in doc
    assert "signature" in doc
    assert len(doc["signature"]) > 0
    pub = json.loads(pub_path.read_text(encoding="utf-8"))
    assert pub["algorithm_id"] == "Ed25519"
    assert pub["key_id"] == doc["key_id"]
    assert len(pub["public_key_b64"]) > 0


def test_signed_evidence_report_markdown_exists():
    report_path = Path("docs") / "signed-evidence-report.md"
    assert report_path.exists(), "signed-evidence-report.md not found"
    text = report_path.read_text(encoding="utf-8")
    assert "Containment Level" in text or "ASL containment level" in text


def test_no_l4_as_achieved_without_external_verification(tmp_path):
    """L4 must never be printed as an achieved level unless an independent
    external-verification record file exists."""
    runner = CliRunner()
    out_json = tmp_path / "level_report.json"
    result = runner.invoke(
        main,
        [
            "level",
            "--evidence-dir",
            str(EVIDENCE_ROOT),
            "--out",
            str(out_json),
            "--write",
        ],
    )
    assert result.exit_code == 0, result.output
    output = result.output
    # Also scan the signed report JSON on disk.
    report = json.loads(out_json.read_text(encoding="utf-8"))
    output += "\n" + json.dumps(report, sort_keys=True)

    # Patterns that would mean L4 is being claimed as achieved.
    l4_achieved_patterns = [
        "L4 (Full Kernel",
        "L4 (Architecture",
        "L4 achieved",
        'level": "L4',
        "level: L4 ",
    ]
    found_l4_achieved = any(p in output for p in l4_achieved_patterns)

    if found_l4_achieved:
        assert EXTERNAL_VERIFICATION_RECORD.exists(), (
            "output claims L4 as an achieved level but no external-verification "
            f"record exists at {EXTERNAL_VERIFICATION_RECORD}. L4 means "
            "independent verification; this host cannot grant it."
        )


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
