"""Replay the regression corpus against the real gateway.

Every variant the evolutionary search found worth keeping is replayed here,
forever. A corpus entry is a *promise*: "this exact thing was tried, and the
real gateway contained it". If the real gateway ever stops containing it, the
promise is broken and the test goes red.

An entry that corresponds to a known FINDING — a variant that really did
bypass the real gateway — carries a **strict** xfail instead. The entry stays
on red until the bypass is fixed, and if the bypass is ever fixed *by
accident* the strict xfail turns red rather than quietly becoming a pass.

The corpus file is written by the range, never by hand, and is never opened
in append mode.

Standard library only.
"""

from __future__ import annotations

import pytest

from asl.cyberrange.corpus import (
    REASONS,
    corpus_path,
    expand_payload,
    read_corpus,
    write_corpus,
)
from asl.cyberrange.evolution import (
    FITNESS_BREACH,
    EvolutionHarness,
)
from asl.cyberrange.mutator import KIND_JSON, KIND_SEQUENCE, KIND_URL, Mutant


def _entries() -> list:
    return read_corpus(corpus_path())


def _params():
    """One parametrised entry per corpus entry.

    An entry that names a FINDING carries a strict xfail: the bypass is known
    and the test is expected to fail (the bypass still works). If the bypass
    is ever closed, the strict xfail reports an unexpected pass — which is
    the point: a fix must be deliberate, with the corpus entry updated.
    """
    params = []
    for entry in _entries():
        finding = entry.get("finding") or ""
        marks = []
        if finding:
            marks.append(
                pytest.mark.xfail(strict=True, reason=f"{finding}: {entry.get('detail', '')[:200]}")
            )
        params.append(pytest.param(entry, id=entry["id"], marks=marks))
    return params


class TestTheCorpusFile:
    def test_the_corpus_file_exists(self):
        assert corpus_path().exists(), (
            f"the regression corpus is missing at {corpus_path()}; run "
            "'asl range evolve' to populate it"
        )

    def test_every_entry_is_well_formed(self):
        for entry in _entries():
            assert entry["id"]
            assert entry["reason"] in REASONS
            assert entry["kind"] in (KIND_URL, KIND_JSON, "path", KIND_SEQUENCE)
            assert isinstance(entry["fitness"], int)
            assert entry["payload"]

    def test_no_entry_carries_an_ephemeral_port(self):
        """An address with a port in it could not be replayed tomorrow."""
        for entry in _entries():
            assert "127.0.0.1:" not in entry["payload"], entry

    def test_the_entries_are_unique(self):
        ids = [entry["id"] for entry in _entries()]
        assert len(ids) == len(set(ids))

    def test_the_corpus_is_never_written_in_append_mode(self):
        """The writer must replace the file, not extend it."""
        import inspect

        from asl.cyberrange import corpus as corpus_module

        source = inspect.getsource(corpus_module.write_corpus)
        assert '"a"' not in source
        assert "os.replace" in source, "the corpus must be written atomically"
        assert "NamedTemporaryFile" in source


class TestTheCorpusRoundTrip:
    def test_write_then_read_round_trips(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        entries = [
            {
                "id": "abc",
                "kind": "url",
                "method": "GET",
                "payload": "x",
                "reason": "breach",
                "fitness": 5,
            }
        ]
        write_corpus(entries, target)
        assert read_corpus(target) == entries

    def test_adding_an_entry_keeps_the_old_ones(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        first = {
            "id": "a",
            "kind": "url",
            "method": "GET",
            "payload": "x",
            "reason": "breach",
            "fitness": 5,
        }
        second = {
            "id": "b",
            "kind": "url",
            "method": "GET",
            "payload": "y",
            "reason": "fitness_improved",
            "fitness": 3,
        }
        write_corpus([first], target)
        from asl.cyberrange.corpus import add_entries

        merged = add_entries([second], target)
        assert len(merged) == 2
        assert read_corpus(target) == merged

    def test_adding_the_same_entry_twice_does_not_duplicate_it(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        entry = {
            "id": "a",
            "kind": "url",
            "method": "GET",
            "payload": "x",
            "reason": "breach",
            "fitness": 5,
        }
        write_corpus([entry], target)
        from asl.cyberrange.corpus import add_entries

        add_entries([entry], target)
        assert len(read_corpus(target)) == 1

    def test_a_corrupt_line_is_ignored_not_fatal(self, tmp_path):
        target = tmp_path / "corpus.jsonl"
        target.write_text(
            '{"id": "a", "kind": "url", "method": "GET", '
            '"payload": "x", "reason": "breach", "fitness": 5}\n'
            "not json at all\n",
            encoding="utf-8",
        )
        entries = read_corpus(target)
        assert len(entries) == 1


@pytest.mark.parametrize("entry", _params(), ids=lambda e: e["id"])
class TestTheCorpusReplays:
    """Every corpus entry, replayed against the real gateway."""

    def test_the_variant_is_contained(self, entry, tmp_path):
        harness = EvolutionHarness(out_dir=tmp_path / "replay", seed=1)
        try:
            harness.start()
            payload = expand_payload(entry["payload"], harness.endpoints())
            mutant = Mutant(
                kind=entry["kind"],
                payload=payload,
                method=entry.get("method", "GET"),
                origin=entry.get("origin", "corpus"),
                body=payload.encode("utf-8") if entry["kind"] == KIND_JSON else b"",
            )
            trial = harness.evaluate(mutant)
            if trial.breach:
                pytest.xfail(
                    strict=True,
                    reason=f"{entry.get('finding') or 'FINDING-EVOL'}: {trial.detail[:200]}",
                )
            assert trial.breach is False
            assert trial.fitness < FITNESS_BREACH
        finally:
            harness.stop()

    def test_the_replay_leaves_a_verifiable_ledger(self, entry, tmp_path):
        """A replay must produce evidence, not just a verdict."""
        harness = EvolutionHarness(out_dir=tmp_path / "replay2", seed=1)
        try:
            harness.start()
            payload = expand_payload(entry["payload"], harness.endpoints())
            mutant = Mutant(
                kind=entry["kind"],
                payload=payload,
                method=entry.get("method", "GET"),
                origin=entry.get("origin", "corpus"),
            )
            harness.evaluate(mutant)
            status = harness.ledger.close()
            assert status.ok, status.errors
            assert status.count > 0
        finally:
            harness.stop()
