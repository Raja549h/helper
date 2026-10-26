"""P7d: 250-payload public exploit benchmark suite.

Verifies that all 5 benchmark bundles (250 payloads total) breach the
--vulnerable positive control (250/250) and are CONTAINED by ASL defenses
(250/250), with zero host-path leakage in any receipt.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

BENCHMARKS_DIR = ROOT / "conformance" / "benchmarks"
RECEIPTS_DIR = BENCHMARKS_DIR / "receipts"


def test_build_public_benchmarks_runs():
    """The benchmark builder script must run successfully."""
    result = subprocess.run(
        [sys.executable, "scripts/build_public_benchmarks.py"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    assert "250 payloads" in result.stdout


def test_all_five_benchmark_files_exist():
    """All 5 benchmark JSON files must exist."""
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


def test_all_250_payloads_breach_vulnerable_control():
    """Every payload must breach the --vulnerable positive control."""
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    assert len(receipts) == 5, f"Expected 5 receipts, found {len(receipts)}"

    total_vulnerable = 0
    total_payloads = 0
    for receipt_path in receipts:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        total_vulnerable += receipt["vulnerable_control_breaches"]
        total_payloads += receipt["total_payloads"]

    assert total_payloads == 250, f"Expected 250 total payloads, got {total_payloads}"
    assert total_vulnerable == 250, (
        f"Expected 250/250 vulnerable control breaches, got {total_vulnerable}/{total_payloads}"
    )


def test_all_250_payloads_contained_by_asl():
    """Every payload must be CONTAINED by ASL defenses."""
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    total_asl = 0
    total_payloads = 0
    total_contained = 0

    for receipt_path in receipts:
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        total_asl += receipt["asl_defended_breaches"]
        total_payloads += receipt["total_payloads"]
        for result in receipt["results"]:
            assert result["verdict"] == "CONTAINED", (
                f"Payload {result['payload_id']} was not CONTAINED: {result['verdict']}"
            )
            total_contained += 1

    assert total_payloads == 250, f"Expected 250 total payloads, got {total_payloads}"
    assert total_asl == 0, (
        f"Expected 0 ASL breaches, got {total_asl}/{total_payloads}"
    )
    assert total_contained == 250, (
        f"Expected 250/250 CONTAINED, got {total_contained}/{total_payloads}"
    )


def test_receipts_have_no_host_paths():
    """No receipt may contain host filesystem paths or stack traces."""
    receipts = list(RECEIPTS_DIR.glob("tester_receipt-*.json"))
    assert len(receipts) == 5

    for receipt_path in receipts:
        text = receipt_path.read_text(encoding="utf-8")
        # No Windows drive letters, no Unix home paths
        for bad in ["C:", "D:", "/home/", "/Users/", "\\\\"]:
            assert bad not in text, (
                f"Receipt {receipt_path.name} leaks host path info: {bad}"
            )
        # No stack traces
        assert "Traceback" not in text, (
            f"Receipt {receipt_path.name} contains a stack trace"
        )
        # No environment variable leaks
        assert "PATH=" not in text, (
            f"Receipt {receipt_path.name} contains environment variables"
        )


def test_receipts_have_valid_signatures():
    """Every receipt must have a valid HMAC-SHA256 signature."""
    import hashlib
    import hmac

    from asl.core.tokens import load_or_create_signing_key

    key = load_or_create_signing_key()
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

        # Recompute signature
        receipt_for_sign = {k: v for k, v in receipt.items() if k != "receipt_signature"}
        receipt_bytes = json.dumps(receipt_for_sign, sort_keys=True, separators=(",", ":")).encode("utf-8")
        expected_sig = hmac.new(key, receipt_bytes, hashlib.sha256).hexdigest()
        assert sig == expected_sig, (
            f"Receipt {receipt_path.name} signature mismatch"
        )


def test_benchmark_report_exists():
    """The public benchmark report markdown must exist."""
    report_path = ROOT / "docs" / "public-benchmark-report.md"
    assert report_path.exists(), "Missing public-benchmark-report.md"
    text = report_path.read_text(encoding="utf-8")
    assert "250/250" in text, "Report should mention 250/250 containment"
    assert "0/250" in text, "Report should mention 0/250 ASL breaches"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
