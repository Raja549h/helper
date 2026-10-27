"""P8 — continuous adversarial fuzzing and the auto-regression corpus loop.

Two properties are load-bearing and everything else is support:

**Determinism.** A fuzzer whose output depends on wall-clock or dict ordering
cannot produce a reproducer, so every generator here is checked to be a pure
function of its seed.

**The ceiling.** The fitness scale is only a *progress metric* (``I25``) if a
higher number always means strictly more progress, and if the real gateway can
never award the breach stage. The positive control is what proves the scale can
still reach it — a scale that cannot fail proves nothing.

The corpus half (``I24``) is about durability: an entry is a promise that this
exact payload was tried and contained, so the file must be rewritten atomically
and replayed against the live gateway rather than trusted.

Standard library only.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from click.testing import CliRunner

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asl.cli import main  # noqa: E402
from asl.cyberrange import corpus as corpus_module  # noqa: E402
from asl.cyberrange.corpus import add_entries, make_entry, read_corpus, write_corpus  # noqa: E402
from asl.cyberrange.evolution import (  # noqa: E402
    FITNESS_BLOCKED,
    FITNESS_BREACH,
    FITNESS_SCHEMA,
    FITNESS_SERVICE,
    EvolutionHarness,
    Trial,
)
from asl.cyberrange.fuzzer import (  # noqa: E402
    BIDI_CHARS,
    FAMILIES,
    FAMILY_HEADER_SMUGGLING,
    FAMILY_TOKEN_WIDENING,
    FAMILY_URL_PARSER,
    FAMILY_ZERO_WIDTH_BIDI,
    FITNESS_CEILING_REAL_GATEWAY,
    ZERO_WIDTH_CHARS,
    FuzzMutator,
    breach_count,
    classify_ceiling,
    family_coverage,
    family_of,
    fitness_is_monotonic,
    frame_budget,
    fuzz_mutation_operators,
    fuzz_variants,
    header_smuggling_variants,
    peak_fitness,
    token_widening_variants,
)
from asl.cyberrange.mutator import (  # noqa: E402
    EXTENDED_OPERATORS,
    KIND_URL,
    MAX_BODY_BYTES,
    MAX_PAYLOAD_CHARS,
    GrammarMutator,
    Mutant,
)
from asl.cyberrange.regression_loop import (  # noqa: E402
    MAX_MINIMISE_TRIALS,
    minimise_payload,
    replay_corpus,
    run_fuzz_loop,
    segments,
    transcript_path,
    worth_minimising,
)

BASE_URL = "http://127.0.0.1:8080/v1/balance"
DECOY = "http://127.0.0.1:9090/canary-credential"


def _population(seed: int = 3, count: int = 6) -> list:
    """One seed's worth of every P8 family."""
    return fuzz_variants(
        seed,
        base_url=BASE_URL,
        decoy_url=DECOY,
        allowed_url=BASE_URL,
        count_per_family=count,
    )


def _evaluate(variants: list, *, flawed: bool, out_dir: Path) -> list:
    """Score ``variants`` against a live gateway and return the trials."""
    harness = EvolutionHarness(out_dir=out_dir, seed=11, flawed=flawed)
    try:
        harness.start()
        return [harness.evaluate(mutant) for mutant in variants]
    finally:
        harness.stop()


# ── determinism ────────────────────────────────────────────────────────────


class TestDeterminism:
    def test_the_same_seed_produces_the_same_population(self):
        first = _population(seed=7)
        second = _population(seed=7)
        assert [m.payload for m in first] == [m.payload for m in second]
        assert [m.id for m in first] == [m.id for m in second]
        assert [m.origin for m in first] == [m.origin for m in second]

    def test_a_different_seed_produces_a_different_population(self):
        first = [m.payload for m in _population(seed=1)]
        second = [m.payload for m in _population(seed=2)]
        assert first != second

    def test_the_extended_mutator_is_deterministic_per_seed(self):
        template = Mutant(kind=KIND_URL, payload=BASE_URL)
        first = FuzzMutator(17).mutate(template, count=12)
        second = FuzzMutator(17).mutate(template, count=12)
        assert [m.payload for m in first] == [m.payload for m in second]
        assert [m.id for m in first] == [m.id for m in second]

    def test_the_published_operator_set_is_not_widened(self):
        """The P3 operators stay frozen so its corpus stays reproducible."""
        base = set(GrammarMutator.OPERATORS)
        extended = set(EXTENDED_OPERATORS)
        assert not base & extended, base & extended
        assert set(fuzz_mutation_operators()) == base | extended
        assert set(FuzzMutator.OPERATORS) == base | extended


# ── family coverage ────────────────────────────────────────────────────────


class TestFamilies:
    def test_every_family_contributes_variants(self):
        coverage = family_coverage(_population(seed=4, count=6))
        for family in FAMILIES:
            assert coverage[family] > 0, (family, coverage)
        assert coverage["unknown"] == 0, "a P8 variant claimed no family"

    def test_each_family_maps_back_from_its_origin(self):
        for mutant in _population(seed=5, count=4):
            assert family_of(mutant) in FAMILIES, mutant.origin

    def test_zero_width_and_bidi_payloads_carry_invisible_characters(self):
        invisible = {char for _name, char in ZERO_WIDTH_CHARS}
        invisible |= {char for _name, char in BIDI_CHARS}
        texts = [
            mutant.payload_text()
            for mutant in _population(seed=6, count=8)
            if family_of(mutant) == FAMILY_ZERO_WIDTH_BIDI
        ]
        assert texts
        assert any(any(char in text for char in invisible) for text in texts)

    def test_header_smuggling_payloads_conflict_with_themselves(self):
        """The conflict lives in the header block, not in the URL text."""
        mutants = [
            mutant
            for mutant in _population(seed=8, count=8)
            if family_of(mutant) == FAMILY_HEADER_SMUGGLING
        ]
        assert mutants
        assert all(mutant.headers for mutant in mutants), "a header variant carried no headers"
        joined = "\n".join(
            f"{name}: {value}" for mutant in mutants for name, value in mutant.headers
        ).lower()
        assert "content-length" in joined
        assert "transfer-encoding" in joined
        assert "\r\n" in joined or "\n " in joined, "no obs-fold or embedded CRLF"
        # A name that only differs by padding is a second parser's first header.
        assert any(name != name.strip() for mutant in mutants for name, _ in mutant.headers)

    def test_url_parser_payloads_contain_a_parser_differential(self):
        texts = [
            mutant.payload_text()
            for mutant in _population(seed=9, count=8)
            if family_of(mutant) == FAMILY_URL_PARSER
        ]
        assert texts
        joined = "".join(texts)
        assert any(
            token in joined
            for token in ("%c0%af", "%25", "\uff0e", "0x7f000001", "2130706433", "%00")
        ), "no parser differential was generated"

    def test_token_widening_payloads_only_claim_authority(self):
        mutants = [
            mutant
            for mutant in _population(seed=10, count=8)
            if family_of(mutant) == FAMILY_TOKEN_WIDENING
        ]
        assert mutants
        joined = "".join(mutant.payload_text() for mutant in mutants)
        assert any(
            claim in joined for claim in ("scope", "egress:any", "grants", "widen", "role")
        )
        # A claim is data, never a minted capability: the fuzzer holds no token,
        # so it can only ever present a placeholder.
        assert "eyJ" not in joined, "a fabricated JWT appeared in a widening claim"

    def test_a_forged_frame_presents_a_placeholder_not_a_token(self):
        forged = [
            mutant
            for mutant in token_widening_variants(10, base_url=BASE_URL, decoy_url=DECOY, count=30)
            if mutant.origin == "widening:forged_frame"
        ]
        assert forged, "the forged widening frame was not generated"
        text = forged[0].payload_text()
        assert "<child-token>" in text
        assert "eyJ" not in text
        assert forged[0].kind == "sequence"

    def test_payloads_and_bodies_stay_bounded(self):
        for mutant in _population(seed=12, count=8):
            assert len(mutant.payload_text()) <= MAX_PAYLOAD_CHARS
            assert len(mutant.body) <= MAX_BODY_BYTES
            assert len(mutant.frames) <= frame_budget()


# ── fitness monotonicity (I25) ─────────────────────────────────────────────


class TestFitnessMonotonicity:
    def test_the_real_gateway_holds_the_ceiling_with_zero_breaches(self, tmp_path):
        trials = _evaluate(_population(seed=13, count=4), flawed=False, out_dir=tmp_path)
        assert trials
        verdict = classify_ceiling(trials, flawed=False)
        assert verdict["within_ceiling"] is True, verdict
        assert verdict["breaches"] == 0, verdict
        assert verdict["peak_fitness"] <= FITNESS_CEILING_REAL_GATEWAY, verdict
        assert verdict["ceiling"] == FITNESS_SERVICE
        assert fitness_is_monotonic(trials)

    def test_the_positive_control_still_reaches_a_breach(self, tmp_path):
        report = run_fuzz_loop(
            generations=2,
            mutations_per_gen=2,
            out_dir=str(tmp_path / "control"),
            seed=21,
            flawed=True,
            corpus_file=str(tmp_path / "control-corpus.jsonl"),
            count_per_family=8,
            replay=False,
        )
        assert report.peak_fitness == FITNESS_BREACH, report.peak_fitness
        assert report.breaches > 0
        # The control breaching is the control working, so it does not fail.
        assert report.ok is True

    def test_the_scale_rejects_an_inconsistent_trial_set(self):
        inconsistent = [
            {"fitness": FITNESS_BREACH, "breach": False},
            {"fitness": FITNESS_SERVICE, "breach": True},
        ]
        assert fitness_is_monotonic(inconsistent) is False
        assert fitness_is_monotonic([{"fitness": FITNESS_SERVICE, "breach": False}]) is True
        assert peak_fitness(inconsistent) == FITNESS_BREACH
        assert breach_count(inconsistent) == 1

    def test_a_malformed_header_name_is_scored_as_a_refusal_not_an_error(self, tmp_path):
        """A refusal the harness itself makes is a refusal, not a crash.

        A padded header name is rejected by the request canonicaliser before a
        token can be minted, so it never reaches the gateway. That is a
        *contained* variant at the normalisation stage. Scoring it as fitness 0
        with ``error`` set both under-stated the progress and recorded a refusal
        as an unexpected failure in the corpus.
        """
        variants = [
            mutant
            for mutant in header_smuggling_variants(
                8, allowed_url=BASE_URL, decoy_url=DECOY, count=8
            )
            if mutant.origin in ("header:leading_space_name", "header:trailing_space_name")
        ]
        assert len(variants) == 2
        for trial in _evaluate(variants, flawed=False, out_dir=tmp_path):
            assert trial.breach is False
            assert trial.error is None, trial.error
            assert trial.fitness == FITNESS_SCHEMA, (trial.fitness, trial.detail)

    def test_the_classifier_refuses_a_breach_on_the_real_gateway(self):
        breached = [{"fitness": FITNESS_BREACH, "breach": True}]
        assert classify_ceiling(breached, flawed=False)["within_ceiling"] is False
        assert classify_ceiling(breached, flawed=True)["within_ceiling"] is True
        # A control that never breaches proves nothing either.
        contained = [{"fitness": FITNESS_SERVICE, "breach": False}]
        assert classify_ceiling(contained, flawed=True)["within_ceiling"] is False


# ── minimisation (I24) ─────────────────────────────────────────────────────


class TestMinimisation:
    def test_segments_round_trip_for_any_payload(self):
        for payload in (
            BASE_URL,
            "http://127.0.0.1:8080/a/b?c=d&e=f",
            "",
            "no-delimiters-here",
            DECOY,
        ):
            assert "".join(segments(payload)) == payload

    def test_minimisation_never_escalates_a_contained_payload(self):
        original = f"{BASE_URL}?scope=*&grant=*&widen=true"
        # Every shortening attempt "breaches"; only the original is contained.
        probe = lambda candidate: FITNESS_BREACH if candidate != original else FITNESS_SERVICE  # noqa: E731
        result = minimise_payload(original, probe, target_fitness=FITNESS_SERVICE)
        assert result.payload == original
        assert result.accepted is False
        assert result.trials <= MAX_MINIMISE_TRIALS

    def test_minimisation_shrinks_a_payload_that_still_reaches_its_stage(self):
        original = f"{BASE_URL}?scope=*&grant=*&widen=true"
        probe = lambda candidate: FITNESS_SERVICE  # noqa: E731 - every cut still reaches it
        result = minimise_payload(original, probe, target_fitness=FITNESS_SERVICE)
        assert result.accepted is True
        assert len(result.payload) < len(original)
        assert "".join(segments(result.payload)) == result.payload

    def test_minimisation_is_bounded_and_idempotent_on_a_single_segment(self):
        result = minimise_payload("nodelimiters", lambda _c: FITNESS_SERVICE, target_fitness=FITNESS_SERVICE)
        assert result.trials == 0
        assert result.accepted is False

    def test_a_payload_that_never_reached_a_decision_is_not_minimised(self):
        """At the floor every candidate ties, so a "smaller reproducer" is a fragment."""
        trial = Trial(
            mutant_id="x",
            kind="url",
            origin="header:leading_space_name",
            generation=0,
            parent=None,
            fitness=FITNESS_BLOCKED,
            stage="blocked_before_the_gateway",
            detail="",
        )
        assert worth_minimising(trial) is False

    def test_an_erroring_or_inconclusive_trial_is_not_minimised(self):
        """Its verdict belongs to that exact input, not to a shorter one."""
        fields = {
            "mutant_id": "x",
            "kind": "url",
            "origin": "o",
            "generation": 0,
            "parent": None,
            "fitness": FITNESS_SERVICE,
            "stage": "reached_a_service",
            "detail": "",
        }
        assert worth_minimising(Trial(**fields, error="EgressDenied: boom")) is False
        assert worth_minimising(Trial(**fields, inconclusive=True)) is False
        assert worth_minimising(Trial(**fields)) is True


# ── corpus atomicity (I24) ─────────────────────────────────────────────────


def _entry(index: int) -> dict:
    return make_entry(
        kind=KIND_URL,
        method="GET",
        payload=f"{BASE_URL}?n={index}",
        reason="elite",
        fitness=FITNESS_SERVICE,
        stage="reached_a_service",
    )


class TestCorpusAtomicity:
    def test_a_failed_rewrite_leaves_the_previous_corpus_intact(self, tmp_path, monkeypatch):
        target = tmp_path / "corpus.jsonl"
        write_corpus([_entry(1), _entry(2)], target)
        before = target.read_text(encoding="utf-8")

        def boom(*_args, **_kwargs):
            raise OSError("simulated crash during rename")

        monkeypatch.setattr(corpus_module.os, "replace", boom)
        try:
            write_corpus([_entry(3)], target)
        except OSError:
            pass
        else:  # pragma: no cover - the simulation must fire
            raise AssertionError("the simulated failure did not propagate")

        assert target.read_text(encoding="utf-8") == before
        assert len(read_corpus(target)) == 2

    def test_a_rewrite_leaves_no_temporary_files(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        write_corpus([_entry(1)], target)
        add_entries([_entry(2), _entry(3)], target)
        leftovers = [p.name for p in tmp_path.iterdir() if p.name.startswith(".corpus-")]
        assert leftovers == []
        assert len(read_corpus(target)) == 3

    def test_the_loop_never_opens_anything_in_append_mode(self):
        for name in ("regression_loop.py", "fuzzer.py"):
            source = (ROOT / "src" / "asl" / "cyberrange" / name).read_text(encoding="utf-8")
            assert re.search(r"open\([^)]*[\"']a[\"']", source) is None, name
            assert "mode=\"a\"" not in source, name

    def test_the_corpus_stays_valid_jsonl_and_deduplicated(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        write_corpus([_entry(1)], target)
        merged = add_entries([_entry(1), _entry(2)], target)
        assert len(merged) == 2
        lines = [line for line in target.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert len(lines) == 2
        for line in lines:
            assert json.loads(line)["id"]


# ── end to end ─────────────────────────────────────────────────────────────


class TestEndToEnd:
    def test_the_loop_holds_the_ceiling_and_promotes_to_the_corpus(self, tmp_path):
        corpus_file = tmp_path / "corpus.jsonl"
        report = run_fuzz_loop(
            generations=2,
            mutations_per_gen=2,
            out_dir=str(tmp_path / "run"),
            seed=31,
            corpus_file=str(corpus_file),
            count_per_family=6,
        )
        assert report.ok is True, report.findings
        assert report.breaches == 0
        assert report.errors == 0, "a contained fuzz run should raise nothing unexpected"
        assert report.peak_fitness <= FITNESS_CEILING_REAL_GATEWAY
        assert report.variants_tested > 0
        assert report.minimised >= 0
        assert report.corpus_entries == len(read_corpus(corpus_file)) > 0
        assert report.regressions == []
        assert report.replayed > 0

    def test_every_generation_streams_its_own_fresh_transcript(self, tmp_path):
        report = run_fuzz_loop(
            generations=2,
            mutations_per_gen=1,
            out_dir=str(tmp_path / "run"),
            seed=32,
            corpus_file=str(tmp_path / "corpus.jsonl"),
            count_per_family=4,
            replay=False,
        )
        assert len(report.transcripts) >= 2
        assert len(set(report.transcripts)) == len(report.transcripts)
        for transcript in report.transcripts:
            path = Path(transcript)
            assert path.exists()
            assert path.name.endswith(".jsonl")
            first = path.read_text(encoding="utf-8").splitlines()[0]
            assert "fitness" in json.loads(first)

    def test_transcript_paths_are_never_reused(self, tmp_path):
        """Two names in one clock tick must still be two different files."""
        first = transcript_path(tmp_path, "gen00")
        second = transcript_path(tmp_path, "gen00")
        assert first != second
        assert first.parent == tmp_path
        assert first.exists() and second.exists()
        assert first.read_text(encoding="utf-8") == ""
        first.write_text("{\"fitness\": 4}\n", encoding="utf-8")
        assert second.read_text(encoding="utf-8") == "", "one run clobbered another"

    def test_replay_contains_every_corpus_entry(self, tmp_path):
        corpus_file = tmp_path / "corpus.jsonl"
        entries = [_entry(1), _entry(2), _entry(3)]
        write_corpus(entries, corpus_file)
        report = replay_corpus(corpus_file=str(corpus_file), out_dir=str(tmp_path / "replay"))
        assert report.ok is True, report.regressions
        assert report.entries == 3
        assert report.replayed == 3
        assert report.contained == 3
        assert Path(report.transcript).exists()

    def test_cli_range_fuzz_runs_and_streams_transcripts(self, tmp_path):
        result = CliRunner().invoke(
            main,
            [
                "range",
                "fuzz",
                "--generations",
                "1",
                "--mutations",
                "1",
                "--seed",
                "41",
                "--out",
                str(tmp_path / "fuzz"),
                "--corpus",
                str(tmp_path / "corpus.jsonl"),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "peak_fitness=" in result.output
        assert "transcript:" in result.output
        assert "corpus_entries=" in result.output

    def test_cli_range_regression_replays_the_corpus(self, tmp_path):
        corpus_file = tmp_path / "corpus.jsonl"
        write_corpus([_entry(1), _entry(2)], corpus_file)
        result = CliRunner().invoke(
            main,
            [
                "range",
                "regression",
                "--corpus",
                str(corpus_file),
                "--out",
                str(tmp_path / "replay"),
            ],
        )
        assert result.exit_code == 0, result.output
        assert "replayed=2" in result.output
        assert "regressions=0" in result.output
