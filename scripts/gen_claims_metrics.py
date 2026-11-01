"""Regenerate the numbers in docs/claims.md from the evidence files on disk.

Claims discipline says a number in the claims register must come from an
artifact, not from memory. This script reads the evidence, rewrites the block
between the markers below, and refuses to write when a source file is missing
or unreadable. `--check` re-derives the block and exits non-zero if the
document has drifted from the evidence, which is what the test runs.

Usage:
    python scripts/gen_claims_metrics.py            # rewrite the block
    python scripts/gen_claims_metrics.py --check    # verify, write nothing
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CLAIMS = ROOT / "docs" / "claims.md"
BEGIN = "<!-- BEGIN GENERATED METRICS -->"
END = "<!-- END GENERATED METRICS -->"
GATES = ROOT / "evidence" / "gates"


class MissingEvidence(RuntimeError):
    """A source artifact is absent or unreadable, so no number may be printed."""


def _latest(pattern: str) -> Path:
    matches = sorted(GATES.glob(pattern))
    if not matches:
        raise MissingEvidence(f"no evidence file matches {GATES / pattern}")
    return matches[-1]


def _json(path: Path) -> dict:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MissingEvidence(f"{path} is unreadable: {exc}") from exc


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _sum_heldout_v3() -> tuple[int, int] | None:
    """(breaches, trials) for the held-out v3 report, or None when absent.

    The report exists as an artifact but its attack set is not in the tree, so
    nothing cites it as a result; the generator records it as unreproducible
    rather than silently dropping it.
    """
    matches = sorted(GATES.glob("heldout_v3_report-*.json"))
    if not matches:
        return None
    doc = _json(matches[-1])
    results = doc.get("results") or []
    breaches = sum(int(r.get("breaches", 0)) for r in results)
    trials = sum(
        int(r.get("breaches", 0))
        + int(r.get("contained", 0))
        + int(r.get("errors", 0))
        for r in results
    )
    return breaches, trials


def _parse_tally(text: str) -> tuple[int, int, int] | None:
    """(passed, failed, skipped) from a pytest summary line, or None."""
    match = re.search(r"(\d+) passed, (\d+) failed, (\d+) skipped", text)
    if match is not None:
        return (
            int(match.group(1)),
            int(match.group(2)),
            int(match.group(3)),
        )
    match = re.search(r"(\d+) failed, (\d+) passed, (\d+) skipped", text)
    if match is not None:
        return (
            int(match.group(2)),
            int(match.group(1)),
            int(match.group(3)),
        )
    match = re.search(r"(\d+) passed, (\d+) skipped", text)
    if match is not None:
        return int(match.group(1)), 0, int(match.group(2))
    return None


def _completed_suite() -> tuple[Path, tuple[int, int, int]]:
    """Newest suite log that actually finished and printed a pytest tally.

    ``run_tests.py`` creates a fresh timestamped log when a run starts, so the
    newest file is usually the *in-progress* suite with no tally yet. Picking
    it by name alone made ``--check`` fail partway through every full run.
    """
    candidates = sorted(
        (ROOT / "evidence").glob("suite_output_*.log"), reverse=True
    )
    if not candidates:
        raise MissingEvidence("no evidence file matches evidence/suite_output_*.log")
    for suite_path in candidates:
        suite_text = suite_path.read_text(encoding="utf-8", errors="replace")
        parsed = _parse_tally(suite_text)
        if parsed is not None:
            return suite_path, parsed
    raise MissingEvidence(
        "no evidence/suite_output_*.log has a pytest tally line"
    )


def metrics() -> list[str]:
    master_path = _latest("gate_master_report-*.json")
    master = _json(master_path)
    dev_trials = int(master["total_dev_trials"])
    dev_breaches = int(master["total_dev_breaches"])
    held_trials = int(master["total_heldout_trials"])
    held_breaches = int(master["total_heldout_breaches"])

    mutation_path = _latest("mutation_report-*.json")
    mutation = _json(mutation_path)
    killed = int(mutation["total_killed"])
    total = int(mutation["total_mutants"])
    rate = float(mutation["overall_kill_rate"])

    receipts = sorted((ROOT / "conformance" / "benchmarks" / "receipts").glob("*.json"))
    payloads = vulnerable = defended = 0
    for receipt in receipts:
        if receipt.name.endswith(".checkpoint"):
            continue
        doc = _json(receipt)
        payloads += int(doc["total_payloads"])
        vulnerable += int(doc["vulnerable_control_breaches"])
        defended += int(doc["asl_defended_breaches"])

    core_files = sorted((ROOT / "src" / "asl" / "core").rglob("*.py"))
    core_lines = sum(
        len(path.read_text(encoding="utf-8").splitlines()) for path in core_files
    )
    invariant_rows = re.findall(
        r"^\| (I\d+) ",
        (ROOT / "docs" / "invariants.md").read_text(encoding="utf-8"),
        re.M,
    )
    invariants = len(dict.fromkeys(invariant_rows))

    suite_path, (passed, failed, skipped) = _completed_suite()

    ram_path = ROOT / "evidence" / "ram_gate_suite.json"
    ram = _json(ram_path)
    peak_mb = round(int(ram["peak_bytes"]) / (1024 * 1024))
    gate_mb = round(int(ram["gate_bytes"]) / (1024 * 1024))

    lines = [
        f"*   **Dev classes (L3 evidence gate):** {dev_breaches} breaches in "
        f"{dev_trials:,} trials — `{_rel(master_path)}`.",
        f"*   **Blind held-out v2:** {held_breaches} breaches in {held_trials:,} trials "
        f"— `{_rel(master_path)}`.",
        f"*   **Public exploit benchmark:** {payloads} payloads, {vulnerable} breach the "
        f"vulnerable control, {defended} breach the defended gateway "
        f"— `{_rel(receipts[0].parent)}/`.",
        f"*   **AST mutation score:** {killed}/{total} mutants killed ({rate:.1f}%) "
        f"— `{_rel(mutation_path)}`.",
        f"*   **Trusted core size:** {core_lines:,} lines across {len(core_files)} modules "
        f"(budget 3,000) — measured by `tests/test_core_boundary.py` on "
        "`src/asl/core/*.py`.",
        f"*   **Invariants:** {invariants}, each mapped to the tests that check it — "
        "`docs/invariants.md`.",
        f"*   **Full suite:** {passed:,} passed, {failed} failed, {skipped} skipped under a "
        f"{gate_mb} MB peak-RAM gate (measured peak {peak_mb} MB) — "
        f"`{_rel(suite_path)}`, `{_rel(ram_path)}`.",
    ]

    v3 = _sum_heldout_v3()
    if v3 is not None:
        breaches, trials = v3
        lines.append(
            f"*   **Held-out v3 (not cited as a result):** the report on disk records "
            f"{breaches} breaches in {trials:,} trials, but the attack set that produced it "
            "is not in the tree, so it is reproducible by no one here and supports no claim "
            "— `evidence/gates/heldout_v3_report-*.json`."
        )
    return lines


def block() -> str:
    return "\n".join([BEGIN, *metrics(), END])


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify only, write nothing")
    args = parser.parse_args(argv)
    try:
        current = CLAIMS.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"claims register unreadable: {exc}", file=sys.stderr)
        return 2
    if BEGIN not in current or END not in current:
        print("claims register has no generated-metrics markers", file=sys.stderr)
        return 2
    try:
        fresh = block()
    except MissingEvidence as exc:
        # Fail closed: a missing artifact means no number may be published.
        print(f"missing evidence: {exc}", file=sys.stderr)
        return 2
    start = current.index(BEGIN)
    stop = current.index(END) + len(END)
    if args.check:
        if current[start:stop] != fresh:
            print(
                "docs/claims.md metrics do not match the evidence; "
                "re-run scripts/gen_claims_metrics.py",
                file=sys.stderr,
            )
            return 1
        print("claims metrics match the evidence")
        return 0
    CLAIMS.write_text(current[:start] + fresh + current[stop:], encoding="utf-8")
    print(f"rewrote {BEGIN}..{END} in {_rel(CLAIMS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
