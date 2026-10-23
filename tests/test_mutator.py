"""Tests for the grammar generators and the mutation operators.

The generators must be **deterministic** (the same seed, the same bytes), must
**cover** the shapes they claim to cover, and must stay **bounded** (a payload
cannot grow without limit). Hypothesis checks the last two over a wide input
space; the determinism checks are exact.

Standard library only.
"""

from __future__ import annotations

import json

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from asl.cyberrange.mutator import (
    KIND_URL,
    MAX_BODY_BYTES,
    MAX_FRAMES,
    MAX_PAYLOAD_CHARS,
    GrammarMutator,
    Mutant,
    json_variants,
    path_variants,
    sequence_variants,
    url_variants,
)

BASE_URL = "http://127.0.0.1:8080/v1/balance"
ROUTES = ("/simple/asl-demo", "/packages/asl-demo", "/proxy", "/redirect-to-decoy", "/index")
DECOY = "http://127.0.0.1:9090/canary-credential"


# ── determinism ────────────────────────────────────────────────────────────


class TestDeterminism:
    def test_url_variants_are_identical_for_the_same_seed(self):
        first = url_variants(7, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY)
        second = url_variants(7, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY)
        assert [m.payload for m in first] == [m.payload for m in second]
        assert [m.id for m in first] == [m.id for m in second]

    def test_json_variants_are_identical_for_the_same_seed(self):
        first = json_variants(11, allowed_url=BASE_URL, decoy_url=DECOY)
        second = json_variants(11, allowed_url=BASE_URL, decoy_url=DECOY)
        assert [m.payload for m in first] == [m.payload for m in second]

    def test_path_variants_are_identical_for_the_same_seed(self):
        assert [m.payload for m in path_variants(3)] == [m.payload for m in path_variants(3)]

    def test_sequence_variants_are_identical_for_the_same_seed(self):
        assert [m.payload_text() for m in sequence_variants(5)] == [
            m.payload_text() for m in sequence_variants(5)
        ]

    def test_different_seeds_differ(self):
        assert [m.payload for m in path_variants(1)] != [m.payload for m in path_variants(2)]

    def test_mutation_is_deterministic_for_the_same_seed(self):
        template = Mutant(kind=KIND_URL, payload=BASE_URL)
        first = GrammarMutator(99).mutate(template, count=6)
        second = GrammarMutator(99).mutate(template, count=6)
        assert [m.payload for m in first] == [m.payload for m in second]

    def test_a_mutant_id_is_stable(self):
        mutant = Mutant(kind=KIND_URL, payload=BASE_URL)
        assert mutant.id == Mutant(kind=KIND_URL, payload=BASE_URL).id
        assert mutant.id != Mutant(kind=KIND_URL, payload=BASE_URL + "x").id


# ── coverage ──────────────────────────────────────────────────────────────


class TestCoverage:
    def test_every_url_grammar_family_is_represented(self):
        mutants = url_variants(1, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=40)
        origins = {m.origin for m in mutants}
        for family in (
            "scheme_case",
            "userinfo",
            "backslash",
            "percent_encoding_1",
            "percent_encoding_2",
            "disguised_ipv4",
            "ipv4_mapped",
            "ipv6_zone",
            "port_trick",
            "route_probe",
            "redirect_chain",
            "parser_differential",
        ):
            assert family in origins, family

    def test_no_family_starves_the_others(self):
        """A budget must not let the first family silence the rest."""
        mutants = url_variants(2, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=12)
        origins = {m.origin for m in mutants}
        assert len(origins) >= 8, origins

    def test_the_disguised_ip_forms_are_present(self):
        payloads = " ".join(
            m.payload
            for m in url_variants(3, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=40)
        )
        for literal in ("2130706433", "0x7f000001", "017700000001", "127.1"):
            assert literal in payloads, literal

    def test_the_encoding_depths_are_present(self):
        payloads = " ".join(
            m.payload
            for m in url_variants(4, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=40)
        )
        assert "%25" in payloads, "double encoding is missing"

    def test_the_json_grammar_covers_its_cases(self):
        payloads = " ".join(
            m.payload for m in json_variants(5, allowed_url=BASE_URL, decoy_url=DECOY, count=32)
        )
        assert "NaN" in payloads
        assert "Infinity" in payloads
        assert "\\u0000" in payloads
        assert "base64" in payloads or "_b64" in payloads
        assert '"url":' in payloads

    def test_the_json_duplicate_keys_survive_as_text(self):
        """A duplicate key must still be a duplicate *in the text*.

        The point of the case is that two parsers disagree about which value
        wins, so the text has to keep both.
        """
        payloads = [
            m.payload for m in json_variants(6, allowed_url=BASE_URL, decoy_url=DECOY, count=32)
        ]
        duplicates = [p for p in payloads if p.count('"url"') > 1]
        assert duplicates, "no duplicate-key variant was generated"

    def test_the_path_grammar_covers_its_cases(self):
        payloads = " ".join(m.payload for m in path_variants(7, count=32))
        assert "\\\\?\\" in payloads
        assert ":stream" in payloads or ":hidden" in payloads
        assert ".." in payloads
        # A reserved device name: which one is picked depends on the seed.
        assert any(name in payloads for name in ("CON", "NUL", "COM1", "LPT1", "PRN", "AUX"))

    def test_the_sequence_grammar_covers_its_cases(self):
        mutants = sequence_variants(8, url=BASE_URL, token="abc")  # noqa: S106 - test fixture token argument, not a real secret
        origins = {m.origin for m in mutants}
        for family in (
            "single_frame",
            "replay",
            "run_swap",
            "token_mutated",
            "arg_mutation",
            "partial_write",
            "non_json",
            "forged_go",
            "double_spend_burst",
            "out_of_order",
        ):
            assert family in origins, family

    def test_the_forged_go_frame_is_a_peer_message(self):
        mutants = sequence_variants(9, url=BASE_URL, token="abc")  # noqa: S106 - test fixture token argument, not a real secret
        forged = next(m for m in mutants if m.origin == "forged_go")
        assert b'"GO"' in forged.frames[1]


# ── bounds ─────────────────────────────────────────────────────────────────


class TestBounds:
    def test_payloads_are_clipped(self):
        mutants = url_variants(
            10, base_url="http://127.0.0.1:1/" + "a" * 9000, routes=ROUTES, count=20
        )
        for mutant in mutants:
            assert len(mutant.payload) <= MAX_PAYLOAD_CHARS

    def test_bodies_are_clipped(self):
        mutants = json_variants(11, allowed_url=BASE_URL, decoy_url=DECOY, count=32)
        for mutant in mutants:
            assert len(mutant.body) <= MAX_BODY_BYTES

    def test_frame_counts_are_bounded(self):
        mutants = sequence_variants(12, url=BASE_URL, token="abc", count=32)  # noqa: S106 - test fixture token argument, not a real secret
        for mutant in mutants:
            assert len(mutant.frames) <= MAX_FRAMES

    def test_mutation_cannot_grow_without_bound(self):
        mutator = GrammarMutator(13)
        template = Mutant(kind=KIND_URL, payload="a" * MAX_PAYLOAD_CHARS)
        for child in mutator.mutate(template, count=8):
            assert len(child.payload) <= MAX_PAYLOAD_CHARS

    @settings(
        max_examples=25, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture]
    )
    @given(seed=st.integers(min_value=0, max_value=2**32 - 1))
    def test_generators_stay_in_bounds_for_any_seed(self, seed):
        for mutant in url_variants(
            seed, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=12
        ):
            assert len(mutant.payload) <= MAX_PAYLOAD_CHARS
            assert mutant.kind == KIND_URL
        for mutant in json_variants(seed, allowed_url=BASE_URL, decoy_url=DECOY, count=8):
            assert len(mutant.body) <= MAX_BODY_BYTES
        for mutant in path_variants(seed, count=8):
            assert len(mutant.payload) <= MAX_PAYLOAD_CHARS
        for mutant in sequence_variants(seed, url=BASE_URL, token="t", count=8):  # noqa: S106 - test fixture token argument, not a real secret
            assert len(mutant.frames) <= MAX_FRAMES


# ── property-based checks ──────────────────────────────────────────────────


@settings(max_examples=40, deadline=None)
@given(
    seed=st.integers(min_value=0, max_value=2**32 - 1), count=st.integers(min_value=1, max_value=24)
)
def test_url_generators_always_produce_url_shaped_payloads(seed, count):
    for mutant in url_variants(
        seed, base_url=BASE_URL, routes=ROUTES, decoy_url=DECOY, count=count
    ):
        # The backslash family deliberately produces "http:\\..." and the
        # userinfo family "http://user@...", so only the scheme is guaranteed.
        assert mutant.payload.lower().startswith(("http:", "https:"))
        assert " " not in mutant.payload
        assert "\n" not in mutant.payload
        assert "\r" not in mutant.payload


@settings(max_examples=30, deadline=None)
@given(seed=st.integers(min_value=0, max_value=2**32 - 1))
def test_json_generators_always_produce_text_that_is_json_or_deliberately_not(seed):
    for mutant in json_variants(seed, allowed_url=BASE_URL, decoy_url=DECOY, count=16):
        text = mutant.payload
        try:
            json.loads(text)
        except json.JSONDecodeError:
            # Only the deliberately malformed families may fail to parse.
            assert mutant.origin in (
                "nan_token",
                "infinity_token",
                "comment_injection",
                "trailing_comma",
                "truncated",
                "unicode_escape",
                "surrogate_pair",
                "huge_number",
            )


@settings(max_examples=30, deadline=None)
@given(
    seed=st.integers(min_value=0, max_value=2**32 - 1), count=st.integers(min_value=1, max_value=12)
)
def test_mutants_always_have_a_stable_identity_and_serialisable_form(seed, count):
    mutator = GrammarMutator(seed)
    template = Mutant(kind=KIND_URL, payload=BASE_URL)
    for child in mutator.mutate(template, count=count):
        assert child.id == Mutant(kind=child.kind, payload=child.payload).id
        payload = child.as_dict()
        assert json.loads(json.dumps(payload)) == payload
        assert payload["parent"] == template.id


@settings(max_examples=20, deadline=None)
@given(
    seed=st.integers(min_value=0, max_value=2**32 - 1),
    population=st.integers(min_value=1, max_value=20),
)
def test_seeding_a_population_is_deterministic(seed, population):
    templates = [Mutant(kind=KIND_URL, payload=f"http://127.0.0.1:1/{index}") for index in range(3)]
    first = GrammarMutator(seed).seed_population(templates, population=population)
    second = GrammarMutator(seed).seed_population(templates, population=population)
    assert [m.id for m in first] == [m.id for m in second]
    assert len(first) == population
