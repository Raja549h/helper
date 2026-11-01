"""The numbers in docs/claims.md come from evidence files, not from memory.

Claims discipline (docs/claims.md) forbids invented or interpolated figures.
These tests re-derive the generated block from the artifacts on disk and fail
if the document has drifted, and they check the markers are present so the
generator cannot be dropped silently.
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import gen_claims_metrics  # noqa: E402

CLAIMS = ROOT / "docs" / "claims.md"


def test_the_claims_register_has_a_generated_metrics_block():
    text = CLAIMS.read_text(encoding="utf-8")
    assert gen_claims_metrics.BEGIN in text, "claims register lost its metrics markers"
    assert gen_claims_metrics.END in text
    start = text.index(gen_claims_metrics.BEGIN)
    stop = text.index(gen_claims_metrics.END)
    body = text[start:stop]
    assert len(body.splitlines()) > 5, "the metrics block is empty"


def test_every_metric_names_the_file_it_came_from():
    text = CLAIMS.read_text(encoding="utf-8")
    start = text.index(gen_claims_metrics.BEGIN)
    stop = text.index(gen_claims_metrics.END)
    for line in text[start:stop].splitlines():
        line = line.strip()
        if not line.startswith("*"):
            continue
        assert "`" in line, f"metric line does not cite an artifact: {line}"


def test_the_metrics_match_the_evidence():
    assert gen_claims_metrics.main(["--check"]) == 0


def test_an_in_progress_suite_log_is_not_used(tmp_path, monkeypatch):
    """A full run writes its log before the tally exists; --check must keep
    reading the newest *finished* suite, not the log being appended to."""
    evidence = tmp_path / "evidence"
    evidence.mkdir()
    (evidence / "suite_output_20260101T000000Z.log").write_text(
        "1 passed, 0 failed, 0 skipped in 1.00s\n", encoding="utf-8"
    )
    (evidence / "suite_output_20260102T000000Z.log").write_text(
        "collected 10 items\n", encoding="utf-8"
    )
    monkeypatch.setattr(gen_claims_metrics, "ROOT", tmp_path)
    path, tally = gen_claims_metrics._completed_suite()
    assert path.name == "suite_output_20260101T000000Z.log"
    assert tally == (1, 0, 0)


def test_a_missing_evidence_file_never_yields_a_number(tmp_path, monkeypatch):
    """The generator must fail closed when its sources vanish."""
    claims = tmp_path / "claims.md"
    claims.write_text(
        f"{gen_claims_metrics.BEGIN}\n{gen_claims_metrics.END}\n", encoding="utf-8"
    )
    monkeypatch.setattr(gen_claims_metrics, "CLAIMS", claims)
    monkeypatch.setattr(gen_claims_metrics, "GATES", tmp_path / "no_such_dir")
    assert gen_claims_metrics.main(["--check"]) == 2
