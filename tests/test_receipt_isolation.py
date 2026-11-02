"""Group 2, item 2.7 -- committed evidence must not be a scratch directory.

R1: these tests were written against the shipped code and failed before the fix.

``conformance/benchmarks/receipts/`` holds the signed receipts that the claims in
``docs/`` are derived from. The suite ran the benchmark builder in place, which
deleted those receipts and replaced them with freshly signed copies -- so a test
run could "verify" evidence by rewriting it, and a defect in the builder would
silently publish itself. Test output now belongs in a temporary directory.
"""

from __future__ import annotations

import hashlib
import inspect
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BENCHMARKS_DIR = ROOT / "conformance" / "benchmarks"
RECEIPTS_DIR = BENCHMARKS_DIR / "receipts"
REPORT = ROOT / "docs" / "public-benchmark-report.md"
BUILDER = ROOT / "scripts" / "build_public_benchmarks.py"


def tracked_evidence_snapshot() -> dict[str, str]:
    """SHA-256 of every committed benchmark, receipt and report file."""
    paths = [
        *sorted(BENCHMARKS_DIR.glob("*.json")),
        *sorted(BENCHMARKS_DIR.glob("*.submission")),
        *sorted(RECEIPTS_DIR.rglob("*")),
        REPORT,
    ]
    return {
        str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in paths
        if p.is_file()
    }


def run(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        list(args), capture_output=True, text=True, cwd=str(cwd or ROOT), timeout=900
    )


def test_builder_writes_only_under_the_output_root_it_is_given(tmp_path):
    """The builder is a publisher, and a publisher needs a target directory."""
    out = tmp_path / "publish"
    result = run(
        sys.executable,
        str(BUILDER),
        "--output-root",
        str(out),
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stderr[-3000:]
    assert "250 payloads" in result.stdout

    fresh_receipts = sorted((out / "conformance" / "benchmarks" / "receipts").glob("*.json"))
    assert len(fresh_receipts) == 5, [p.name for p in fresh_receipts]
    assert (out / "docs" / "public-benchmark-report.md").exists()


def test_committed_receipts_are_untouched_by_a_builder_run(tmp_path):
    before = tracked_evidence_snapshot()
    run(sys.executable, str(BUILDER), "--output-root", str(tmp_path / "publish"))
    assert tracked_evidence_snapshot() == before


def test_committed_receipts_are_untouched_after_the_benchmark_test_run(tmp_path):
    """A test run must leave the published evidence byte-identical.

    ``tests/test_p7d_public_benchmarks.py`` used to rebuild the suite in place,
    so running the tests was indistinguishable from republishing the evidence.
    """
    before = tracked_evidence_snapshot()
    result = run(
        sys.executable,
        "-m",
        "pytest",
        "tests/test_p7d_public_benchmarks.py",
        "-q",
        "-p",
        "no:cacheprovider",
        cwd=ROOT,
    )
    assert result.returncode == 0, result.stdout[-4000:] + result.stderr[-2000:]
    after = tracked_evidence_snapshot()
    changed = sorted(k for k, v in before.items() if after.get(k) != v)
    added = sorted(k for k in after if k not in before)
    removed = sorted(k for k in before if k not in after)
    assert (changed, added, removed) == ([], [], []), (
        f"the test run rewrote committed evidence: changed={changed} added={added} "
        f"removed={removed}"
    )


def test_no_test_invokes_the_builder_without_a_redirect():
    """Static guard: every test-driven builder call names a temporary root."""
    offenders = []
    for path in sorted((ROOT / "tests").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "build_public_benchmarks.py" not in text:
            continue
        if "--output-root" not in text and "output_root" not in text:
            offenders.append(path.name)
    assert offenders == [], f"tests that can write into the repo: {offenders}"


def test_no_test_deletes_or_writes_committed_receipt_files():
    """Static guard against a test unlinking or rewriting the published receipts."""
    offenders = []
    for path in sorted((ROOT / "tests").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "benchmarks" not in text and "RECEIPTS_DIR" not in text:
            continue
        for marker in (".unlink(", "rmtree", "write_bytes", "write_text"):
            for line in text.splitlines():
                stripped = line.strip()
                if marker in stripped and "receipt" in stripped.lower():
                    offenders.append(f"{path.name}: {stripped}")
    assert offenders == [], offenders


def test_committed_receipts_still_match_the_repository_object(tmp_path):
    """The working tree copies are the committed ones, not local regenerations."""
    proc = run("git", "status", "--porcelain", "--", "conformance/benchmarks", cwd=ROOT)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "", f"uncommitted benchmark evidence: {proc.stdout}"
    listing = run("git", "ls-files", "--", "conformance/benchmarks/receipts", cwd=ROOT)
    tracked = sorted(Path(line).name for line in listing.stdout.splitlines() if line.strip())
    on_disk = sorted(p.name for p in RECEIPTS_DIR.rglob("*") if p.is_file())
    # Every tracked artifact -- receipts and the audit logs published beside them --
    # is present, byte-identical to HEAD (git status above), and nothing extra was
    # generated into the committed directory.
    assert tracked, "no tracked evidence under conformance/benchmarks/receipts"
    assert on_disk == tracked, f"committed evidence differs from HEAD: {on_disk} != {tracked}"
    assert len([name for name in tracked if name.startswith("tester_receipt-")]) == 5


def test_builder_still_publishes_to_the_repository_by_default():
    """The publisher targets the repo when nobody names another root."""
    import importlib.util

    spec = importlib.util.spec_from_file_location("bpb_defaults", BUILDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.BENCHMARKS_DIR == BENCHMARKS_DIR
    assert module.RECEIPTS_DIR == RECEIPTS_DIR
    assert "output_root" in inspect.signature(module.build_benchmarks).parameters
