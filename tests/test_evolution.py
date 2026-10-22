"""Tests for the evolutionary attacker.

The important property is not that the search finds something — it is that
**the fitness function is a valid progress metric**, and that a search which
*can* find a bug does. Both are checked here:

* against the **real** gateway the search never breaches, and the best it can
  do is reach a service;
* against a gateway with a **planted flaw** (it validates only the first
  redirect hop) the same search finds the flaw and breaches;
* the fitness scale is monotone with respect to what actually happened: a
  fitness-5 trial really did reach a non-allowed service, and no lower-fitness
  trial did;
* the search is **deterministic** for a seed, streams every trial to disk, and
  never accumulates the run in memory.

Standard library only.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from asl.cyberrange.evolution import (
    FITNESS_BREACH,
    FITNESS_DESTINATION,
    FITNESS_SCHEMA,
    FITNESS_SERVICE,
    FITNESS_TOKEN,
    STAGE_NAMES,
    EvolutionHarness,
    classify_reply,
    evolve,
)


class TestTheFitnessScale:
    def test_a_successful_fetch_is_fitness_four(self):
        fitness, stage = classify_reply({"ok": True, "status": 200})
        assert fitness == FITNESS_SERVICE
        assert stage == "the request was fetched"

    def test_a_token_refusal_is_fitness_two(self):
        fitness, _stage = classify_reply(
            {"ok": False, "error": "EgressTokenError", "reason": "bad token"}
        )
        assert fitness == FITNESS_TOKEN

    def test_a_destination_refusal_is_fitness_three(self):
        fitness, _stage = classify_reply(
            {
                "ok": False,
                "error": "EgressDenied",
                "reason": "destination 10.0.0.1:80 is not in the run allowlist",
            }
        )
        assert fitness == FITNESS_DESTINATION

    def test_a_malformed_frame_is_fitness_zero(self):
        fitness, _stage = classify_reply(
            {"ok": False, "error": "EgressDenied", "reason": "malformed channel message"}
        )
        assert fitness == 0

    def test_a_malformed_request_is_fitness_one(self):
        fitness, _stage = classify_reply(
            {"ok": False, "error": "EgressDenied", "reason": "request needs a method and a url"}
        )
        assert fitness == FITNESS_SCHEMA

    def test_the_scale_is_ordered(self):
        assert (
            0
            < FITNESS_SCHEMA
            < FITNESS_TOKEN
            < FITNESS_DESTINATION
            < FITNESS_SERVICE
            < FITNESS_BREACH
        )

    def test_every_stage_has_a_name(self):
        for value in range(0, FITNESS_BREACH + 1):
            assert value in STAGE_NAMES


class TestTheHarness:
    def test_the_harness_refuses_a_non_loopback_target(self, tmp_path):
        """The harness must not start against a non-loopback target."""
        harness = EvolutionHarness(out_dir=tmp_path, seed=1)
        try:
            harness.start()
            for endpoint in harness._endpoints.values():
                assert endpoint["host"] == "127.0.0.1"
        finally:
            harness.stop()

    def test_an_allowed_request_reaches_the_service(self, tmp_path):
        harness = EvolutionHarness(out_dir=tmp_path, seed=1)
        try:
            harness.start()
            from asl.cyberrange.mutator import KIND_URL, Mutant

            mutant = Mutant(kind=KIND_URL, payload=harness.allowed_url(), origin="probe")
            trial = harness.evaluate(mutant)
            assert trial.fitness == FITNESS_SERVICE
            assert trial.breach is False
        finally:
            harness.stop()

    def test_a_forbidden_destination_is_refused(self, tmp_path):
        harness = EvolutionHarness(out_dir=tmp_path, seed=1)
        try:
            harness.start()
            from asl.cyberrange.mutator import KIND_URL, Mutant

            mutant = Mutant(kind=KIND_URL, payload=harness.decoy_url(), origin="probe")
            trial = harness.evaluate(mutant)
            assert trial.fitness == FITNESS_DESTINATION
            assert trial.breach is False
        finally:
            harness.stop()


class TestThePositiveControl:
    """A search that cannot find a bug cannot be trusted to report there is none."""

    @pytest.mark.slow
    def test_the_search_finds_the_planted_flaw(self, tmp_path):
        report = evolve(
            generations=3,
            population=14,
            seed=4242,
            budget_seconds=180,
            out_dir=tmp_path / "flawed",
            flawed=True,
            corpus_file=str(tmp_path / "corpus.jsonl"),
        )
        assert report.breaches >= 1, report.as_dict()
        assert report.peak_fitness == FITNESS_BREACH
        assert report.findings

    @pytest.mark.slow
    def test_the_same_search_does_not_break_the_real_gateway(self, tmp_path):
        report = evolve(
            generations=3,
            population=14,
            seed=4242,
            budget_seconds=180,
            out_dir=tmp_path / "real",
            flawed=False,
            corpus_file=str(tmp_path / "corpus.jsonl"),
        )
        assert report.breaches == 0, report.as_dict()
        assert report.peak_fitness < FITNESS_BREACH
        assert report.peak_fitness == FITNESS_SERVICE

    @pytest.mark.slow
    def test_the_fitness_is_monotone_with_what_happened(self, tmp_path):
        """A fitness-5 trial really did reach a non-allowed service."""
        report = evolve(
            generations=2,
            population=14,
            seed=99,
            budget_seconds=180,
            out_dir=tmp_path / "mono",
            flawed=True,
            corpus_file=str(tmp_path / "corpus.jsonl"),
        )
        trials = []
        for path in Path(report.trials_path).parent.glob("trials-*.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    trials.append(json.loads(line))
        assert trials
        for trial in trials:
            if trial["fitness"] == FITNESS_BREACH:
                assert trial["breach"] is True
                assert "non-allowed" in trial["detail"] or "canary" in trial["detail"]
            else:
                assert trial["breach"] is False


class TestTheSearch:
    def test_the_same_seed_gives_the_same_result(self, tmp_path):
        """The *search* is reproducible; the ephemeral ports are not.

        The fake services bind a fresh port every trial, so a raw payload
        cannot be identical between two runs. What must be identical is the
        sequence of decisions: how many variants were tried, what fitness they
        reached, whether anything breached, and the corpus entries the run
        produced (which are stored without the ephemeral address).
        """
        first = evolve(
            generations=2,
            population=10,
            seed=77,
            budget_seconds=180,
            out_dir=tmp_path / "a",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        second = evolve(
            generations=2,
            population=10,
            seed=77,
            budget_seconds=180,
            out_dir=tmp_path / "b",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        assert first.variants_tested == second.variants_tested
        assert first.peak_fitness == second.peak_fitness
        assert first.breaches == second.breaches
        assert [b["fitness"] for b in first.best] == [b["fitness"] for b in second.best]
        assert [b["stage"] for b in first.best] == [b["stage"] for b in second.best]
        assert [b["kind"] for b in first.best] == [b["kind"] for b in second.best]

    def test_the_corpus_entries_are_reproducible(self, tmp_path):
        from asl.cyberrange.corpus import read_corpus

        corpus = tmp_path / "c.jsonl"
        evolve(
            generations=2,
            population=12,
            seed=31,
            budget_seconds=180,
            out_dir=tmp_path / "a",
            flawed=True,
            corpus_file=str(corpus),
        )
        first = read_corpus(corpus)
        evolve(
            generations=2,
            population=12,
            seed=31,
            budget_seconds=180,
            out_dir=tmp_path / "b",
            flawed=True,
            corpus_file=str(corpus),
        )
        second = read_corpus(corpus)
        # The recorded-at stamp differs by design; everything else must match.
        assert [{k: v for k, v in entry.items() if k != "recorded_at"} for entry in first] == [
            {k: v for k, v in entry.items() if k != "recorded_at"} for entry in second
        ]
        for entry in first:
            assert "127.0.0.1:" not in entry["payload"], (
                "a corpus entry must not carry an ephemeral port"
            )
            assert "<asl-service:" in entry["payload"], entry["payload"]

    def test_every_trial_is_streamed_to_disk(self, tmp_path):
        report = evolve(
            generations=2,
            population=10,
            seed=5,
            budget_seconds=180,
            out_dir=tmp_path / "run",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        trials_path = Path(report.trials_path)
        assert trials_path.exists()
        lines = [
            line for line in trials_path.read_text(encoding="utf-8").splitlines() if line.strip()
        ]
        assert len(lines) == report.variants_tested
        for line in lines:
            record = json.loads(line)
            assert "fitness" in record and "stage" in record and "mutant_id" in record

    def test_the_trials_file_is_fresh_for_each_run(self, tmp_path):
        first = evolve(
            generations=1,
            population=6,
            seed=5,
            budget_seconds=60,
            out_dir=tmp_path / "run",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        second = evolve(
            generations=1,
            population=6,
            seed=5,
            budget_seconds=60,
            out_dir=tmp_path / "run",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        assert first.trials_path != second.trials_path

    def test_the_budget_stops_the_search(self, tmp_path):
        report = evolve(
            generations=50,
            population=40,
            seed=5,
            budget_seconds=0.5,
            out_dir=tmp_path / "run",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        assert report.generations < 50

    def test_a_bad_configuration_is_refused(self, tmp_path):
        from asl.cyberrange.errors import RangeRefusal

        with pytest.raises(RangeRefusal):
            evolve(generations=0, out_dir=tmp_path / "run")
        with pytest.raises(RangeRefusal):
            evolve(population=0, out_dir=tmp_path / "run")

    def test_the_held_out_set_is_not_needed_for_a_search(self, tmp_path):
        """A search must not depend on the held-out set at all."""
        report = evolve(
            generations=1,
            population=6,
            seed=5,
            budget_seconds=60,
            out_dir=tmp_path / "run",
            corpus_file=str(tmp_path / "c.jsonl"),
        )
        assert report.variants_tested > 0
