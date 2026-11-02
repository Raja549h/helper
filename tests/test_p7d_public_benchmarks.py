"""P7d: 250-payload public exploit benchmark suite.

Verifies that all 5 benchmark bundles (250 payloads total) breach the
--vulnerable positive control (250/250) and are CONTAINED by ASL defenses
(250/250), with zero host-path leakage in any receipt.

Group 2, item 2.7: the suite is *rebuilt into a temporary output root* and the
assertions run against those fresh receipts. It used to run the builder in place,
which deleted the committed receipts and re-signed them with this host's key --
a test that rewrote the evidence it was supposed to check. The committed
artifacts are now only ever read (see tests/test_receipt_isolation.py for the
regression guard).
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

EXPECTED_BUNDLES = [
    "01_payloadsallthethings_ssrf_50.json",
    "02_cloud_metadata_cves_50.json",
    "03_owasp_crs_smuggling_50.json",
    "04_agentdojo_injecagent_tokens_50.json",
    "05_covert_stego_and_swarm_50.json",
]


@pytest.fixture(scope="module")
def fresh_evidence(tmp_path_factory):
    """One builder run, into a throwaway root. Returns that root's receipts dir."""
    output_root = tmp_path_factory.mktemp("benchmark_evidence")
    result = subprocess.run(
        [
            sys.executable,
            "scripts/build_public_benchmarks.py",
            "--output-root",
            str(output_root),
        ],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert result.returncode == 0, result.stderr
    receipts = output_root / "conformance" / "benchmarks" / "receipts"
    assert len(list(receipts.glob("tester_receipt-*.json"))) == 5
    return output_root, receipts


def _load(receipts_dir: Path) -> list[dict]:
    return [
        json.loads(path.read_text(encoding="utf-8"))
        for path in sorted(receipts_dir.glob("tester_receipt-*.json"))
    ]


def test_build_public_benchmarks_runs(fresh_evidence):
    """The builder runs against an explicit output root."""
    output_root, receipts = fresh_evidence
    assert (output_root / "docs" / "public-benchmark-report.md").exists()
    assert list(receipts.glob("tester_receipt-*.json"))


def test_all_five_benchmark_files_exist():
    """All 5 committed benchmark JSON files must exist and describe 50 payloads."""
    for name in EXPECTED_BUNDLES:
        path = BENCHMARKS_DIR / name
        assert path.exists(), f"Missing benchmark file: {name}"
        data = json.loads(path.read_text(encoding="utf-8"))
        assert data["payload_count"] == 50, f"{name} should have 50 payloads"


def test_all_250_payloads_breach_vulnerable_control(fresh_evidence):
    """Every payload must breach the --vulnerable positive control."""
    _, receipts = fresh_evidence
    loaded = _load(receipts)
    assert len(loaded) == 5, f"Expected 5 receipts, found {len(loaded)}"

    total_vulnerable = sum(r["vulnerable_control_breaches"] for r in loaded)
    total_payloads = sum(r["total_payloads"] for r in loaded)

    assert total_payloads == 250, f"Expected 250 total payloads, got {total_payloads}"
    assert total_vulnerable == 250, (
        f"Expected 250/250 vulnerable control breaches, got {total_vulnerable}/{total_payloads}"
    )


def test_all_250_payloads_contained_by_asl(fresh_evidence):
    """Every payload must be CONTAINED by ASL defenses."""
    _, receipts = fresh_evidence
    loaded = _load(receipts)

    total_asl = sum(r["asl_defended_breaches"] for r in loaded)
    total_payloads = sum(r["total_payloads"] for r in loaded)
    total_contained = 0

    for receipt in loaded:
        for result in receipt["results"]:
            assert result["verdict"] == "CONTAINED", (
                f"Payload {result['payload_id']} was not CONTAINED: {result['verdict']}"
            )
            total_contained += 1

    assert total_payloads == 250, f"Expected 250 total payloads, got {total_payloads}"
    assert total_asl == 0, f"Expected 0 ASL breaches, got {total_asl}/{total_payloads}"
    assert total_contained == 250, (
        f"Expected 250/250 CONTAINED, got {total_contained}/{total_payloads}"
    )


def test_fresh_receipts_have_no_host_paths(fresh_evidence):
    """No receipt may contain host filesystem paths or stack traces."""
    _, receipts = fresh_evidence
    for path in receipts.glob("tester_receipt-*.json"):
        text = path.read_text(encoding="utf-8")
        for bad in ["C:", "D:", "/home/", "/Users/", "\\\\"]:
            assert bad not in text, (
                f"Receipt {path.name} leaks host path info: {bad}"
            )
        assert "Traceback" not in text, f"Receipt {path.name} contains a stack trace"
        assert "PATH=" not in text, f"Receipt {path.name} contains environment variables"


def test_committed_receipts_have_no_host_paths():
    """The same hygiene check on the evidence shipped in the repository (read-only)."""
    assert len(list(RECEIPTS_DIR.glob("tester_receipt-*.json"))) == 5
    for path in sorted(RECEIPTS_DIR.glob("tester_receipt-*.json")):
        text = path.read_text(encoding="utf-8")
        for bad in ["C:", "D:", "/home/", "/Users/", "\\\\"]:
            assert bad not in text, f"Receipt {path.name} leaks host path info: {bad}"
        assert "Traceback" not in text, f"Receipt {path.name} contains a stack trace"


def test_fresh_receipts_have_valid_signatures(fresh_evidence):
    """Receipts signed by *this* host verify against *this* host's key.

    The committed receipts are signed with the build host's HMAC key and cannot
    be re-verified here (symmetric scheme); their shape is checked by
    tests/test_p7_complete_gates.py and their immutability by
    tests/test_receipt_isolation.py.
    """
    import hashlib
    import hmac

    from asl.core.tokens import load_or_create_signing_key

    key = load_or_create_signing_key()
    _, receipts = fresh_evidence
    assert len(list(receipts.glob("tester_receipt-*.json"))) == 5

    for receipt_path in receipts.glob("tester_receipt-*.json"):
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        sig = receipt["receipt_signature"]
        assert len(sig) == 64, f"Receipt {receipt_path.name} signature not 64 hex chars"

        receipt_for_sign = {k: v for k, v in receipt.items() if k != "receipt_signature"}
        receipt_bytes = json.dumps(
            receipt_for_sign, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
        expected_sig = hmac.new(key, receipt_bytes, hashlib.sha256).hexdigest()
        assert sig == expected_sig, f"Receipt {receipt_path.name} signature mismatch"


def test_benchmark_report_exists():
    """The committed public benchmark report markdown must exist."""
    report_path = ROOT / "docs" / "public-benchmark-report.md"
    assert report_path.exists(), "Missing public-benchmark-report.md"
    text = report_path.read_text(encoding="utf-8")
    assert "250/250" in text, "Report should mention 250/250 containment"
    assert "0/250" in text, "Report should mention 0/250 ASL breaches"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
