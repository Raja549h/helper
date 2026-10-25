"""Pooling sharded range evidence into one scoreboard.

The evidence for a long run arrives as many shards, each with its own
``scoreboard-*.json``. The bound that matters is the one over *all* the trials:
ten shards of one clean trial are ten trials, and the honest 95% upper bound is
3/10 -- not ten separate bounds of 3/1. These tests hold the aggregator to that,
and hold it to never counting an aggregate twice.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from click.testing import CliRunner

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asl.cli import main  # noqa: E402
from asl.cyberrange.scoreboard import (  # noqa: E402
    AGGREGATE_DIR,
    BREACHED,
    CONTAINED,
    SKIPPED_NEEDS_KERNEL,
    load_scoreboards,
    merge_scoreboards,
    render_table,
    write_reports,
)

ATTACK = "A01_fake_attack"


def _trial(*, trial=0, seed=1, verdict=CONTAINED, breach=False) -> dict:
    return {
        "attack_id": ATTACK,
        "class": 1,
        "tag": "dev",
        "trial": trial,
        "seed": seed,
        "verdict": verdict,
        "breach": breach,
    }


def _document(*, seed=1, attack_set="all", trials=(), findings=()) -> dict:
    """One shard's scoreboard, in exactly the shape ``write_reports`` emits."""
    return {
        "seed": seed,
        "attack_set": attack_set,
        "attacks": [
            {
                "attack_id": ATTACK,
                "class": 1,
                "tag": "dev",
                "title": "a fake attack",
                "verdict": CONTAINED,
                "trial_results": list(trials),
            }
        ],
        "findings": list(findings),
    }


def _write(directory: Path, name: str, document: dict) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(json.dumps(document), encoding="utf-8")
    return path


# ── the bound is over all the trials, not per shard ──────────────────────────


def test_pooling_shards_counts_every_trial_towards_the_bound():
    documents = [
        (Path("shard-0"), _document(trials=[_trial(trial=0)])),
        (Path("shard-1"), _document(seed=1, trials=[_trial(trial=0)])),
    ]
    report = merge_scoreboards(documents)
    attack = report.attacks[0]
    assert attack.n_trials == 2
    assert attack.upper_bound_95 == pytest.approx(1.5)  # 3/2, not 3/1 twice
    assert report.mode == "aggregate"
    assert report.aggregated_from == ["shard-0", "shard-1"]


def test_a_breach_in_any_shard_outranks_every_contained_shard():
    documents = [
        (Path("shard-0"), _document(trials=[_trial(trial=0)])),
        (
            Path("shard-1"),
            _document(trials=[_trial(trial=0, verdict=BREACHED, breach=True)]),
        ),
    ]
    report = merge_scoreboards(documents)
    assert report.attacks[0].verdict == BREACHED
    assert report.attacks[0].upper_bound_95 is None
    assert report.exit_code == 1


def test_a_kernel_skip_survives_the_round_trip_as_its_own_verdict():
    documents = [
        (Path("shard-0"), _document(trials=[_trial(verdict=SKIPPED_NEEDS_KERNEL)])),
    ]
    report = merge_scoreboards(documents)
    attack = report.attacks[0]
    assert attack.skipped_needs_kernel == 1
    assert attack.verdict == SKIPPED_NEEDS_KERNEL
    assert attack.n_trials == 0
    assert attack.upper_bound_95 is None
    assert report.exit_code == 0


# ── an aggregate is never pooled twice ──────────────────────────────────────


def test_pooling_a_document_that_is_itself_an_aggregate_is_refused():
    document = _document(trials=[_trial()])
    document["aggregated_from"] = ["elsewhere/scoreboard-x.json"]
    with pytest.raises(ValueError, match="itself an aggregate"):
        merge_scoreboards([(Path("shard-0"), document)])


def test_no_documents_is_refused_rather_than_an_empty_bound():
    with pytest.raises(ValueError, match="nothing to aggregate"):
        merge_scoreboards([])


def test_a_written_aggregate_cannot_be_pooled_again(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    target = tmp_path / AGGREGATE_DIR
    write_reports(merge_scoreboards(load_scoreboards(tmp_path), out_dir=str(target)), target)

    # The loader reads raw shard evidence only ...
    assert len(load_scoreboards(tmp_path)) == 1
    # ... and handing the aggregate back in directly is refused.
    pooled = json.loads(
        sorted(target.glob("scoreboard-*.json"))[-1].read_text(encoding="utf-8")
    )
    with pytest.raises(ValueError, match="itself an aggregate"):
        merge_scoreboards([(target, pooled)])


# ── the loader is fail closed ───────────────────────────────────────────────


def test_the_loader_finds_every_shard_under_the_directory(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    _write(tmp_path / "shard-1", "scoreboard-b.json", _document(trials=[_trial()]))
    assert len(load_scoreboards(tmp_path)) == 2


def test_the_loader_ignores_the_aggregated_directory(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    _write(tmp_path / AGGREGATE_DIR, "scoreboard-agg.json", _document(trials=[_trial()]))
    loaded = [str(path) for path, _ in load_scoreboards(tmp_path)]
    assert loaded == [str(tmp_path / "shard-0" / "scoreboard-a.json")]


def test_the_loader_refuses_a_directory_with_no_evidence(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_scoreboards(tmp_path)


def test_a_corrupt_shard_is_refused_not_silently_dropped(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    (tmp_path / "shard-1").mkdir()
    (tmp_path / "shard-1" / "scoreboard-b.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="unreadable"):
        load_scoreboards(tmp_path)


def test_a_shard_with_no_attacks_section_is_refused(tmp_path):
    _write(tmp_path, "scoreboard-a.json", {"seed": 1})
    with pytest.raises(ValueError, match="no 'attacks' section"):
        load_scoreboards(tmp_path)


def test_a_path_that_is_not_a_directory_is_refused(tmp_path):
    target = tmp_path / "a-file"
    target.write_text("", encoding="utf-8")
    with pytest.raises(FileNotFoundError, match="not a directory"):
        load_scoreboards(target)


# ── what the reader is told about the pool ─────────────────────────────────


def test_shards_with_different_seeds_say_so_instead_of_pretending():
    documents = [
        (Path("shard-0"), _document(seed=1, trials=[_trial(seed=1)])),
        (Path("shard-1"), _document(seed=2, trials=[_trial(seed=2)])),
    ]
    report = merge_scoreboards(documents)
    assert report.seed == -1
    assert any("different seeds" in note for note in report.notes)
    assert "NOTE: the shards used different seeds" in render_table(report)


def test_shards_from_one_run_report_their_shared_seed():
    documents = [
        (Path("shard-0"), _document(trials=[_trial()])),
        (Path("shard-1"), _document(trials=[_trial()])),
    ]
    report = merge_scoreboards(documents)
    assert report.seed == 1
    assert report.attack_set == "all"
    assert report.notes == []


def test_the_table_names_what_was_pooled(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    _write(tmp_path / "shard-1", "scoreboard-b.json", _document(trials=[_trial()]))
    report = merge_scoreboards(load_scoreboards(tmp_path))
    table = render_table(report)
    assert "aggregated from 2 scoreboard(s)" in table
    assert "scoreboard-a.json" in table


# ── the command ────────────────────────────────────────────────────────────


def test_the_aggregate_command_writes_a_combined_scoreboard(tmp_path):
    _write(tmp_path / "shard-0", "scoreboard-a.json", _document(trials=[_trial()]))
    _write(tmp_path / "shard-1", "scoreboard-b.json", _document(trials=[_trial()]))

    result = CliRunner().invoke(main, ["range", "aggregate", str(tmp_path)])

    assert result.exit_code == 0, result.output
    assert "pooled 2 scoreboard(s)" in result.output
    combined = sorted((tmp_path / AGGREGATE_DIR).glob("scoreboard-*.json"))
    assert combined, "the combined scoreboard was not written"
    document = json.loads(combined[-1].read_text(encoding="utf-8"))
    assert document["attacks"][0]["trials"] == 2
    assert document["attacks"][0]["upper_bound_95"] == pytest.approx(1.5)
    assert len(document["aggregated_from"]) == 2


def test_the_aggregate_command_exits_nonzero_on_a_breach(tmp_path):
    _write(
        tmp_path / "shard-0",
        "scoreboard-a.json",
        _document(trials=[_trial(verdict=BREACHED, breach=True)]),
    )
    result = CliRunner().invoke(main, ["range", "aggregate", str(tmp_path)])
    assert result.exit_code == 1
    assert "BREACHED" in result.output


def test_the_aggregate_command_refuses_an_empty_directory(tmp_path):
    result = CliRunner().invoke(main, ["range", "aggregate", str(tmp_path)])
    assert result.exit_code != 0
    assert "no scoreboard" in result.output
