"""Canonical JSON: deterministic encoding, and refusal of anything ambiguous.

Guards invariant I1 (see docs/invariants.md). Every core primitive hashes
arguments and entries through this module, so an argument set that two different
byte strings could produce is a signature-bypass waiting to happen; those inputs
must be refused rather than guessed at.
"""

import math

import pytest

from asl.core.canonical import (
    MAX_CANONICAL_BYTES,
    CanonicalizationError,
    canonical_bytes,
    canonical_hash,
    canonical_json,
    parse_json_strict,
)

# ── deterministic, sorted, compact ──────────────────────────────────────────


def test_canonical_json_sorts_keys_and_has_no_whitespace():
    assert canonical_json({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_canonical_json_is_key_order_independent():
    assert canonical_json({"a": 1, "b": [2, 3]}) == canonical_json({"b": [2, 3], "a": 1})


def test_canonical_hash_is_stable_across_key_order():
    assert canonical_hash({"x": 1, "y": 2}) == canonical_hash({"y": 2, "x": 1})


def test_canonical_bytes_is_utf8_and_keeps_non_ascii():
    assert canonical_bytes({"k": "é"}) == '{"k":"é"}'.encode()


# ── inputs that must be refused (fail closed) ───────────────────────────────


def test_rejects_nan():
    with pytest.raises(CanonicalizationError):
        canonical_json({"x": float("nan")})


def test_rejects_positive_and_negative_infinity():
    with pytest.raises(CanonicalizationError):
        canonical_json({"x": math.inf})
    with pytest.raises(CanonicalizationError):
        canonical_json({"x": -math.inf})


def test_accepts_finite_floats():
    # The refusal must target only NaN and Infinity: a guard that refused every
    # float would still pass the two rejection tests above, so this is the test
    # that pins it. (Mutation-killer for the ``if isnan or isinf`` guard.)
    assert canonical_json({"x": 1.5}) == '{"x":1.5}'
    assert canonical_json({"x": -0.25}) == '{"x":-0.25}'
    assert canonical_json([0.0, 2.0]) == "[0.0,2.0]"


def test_rejects_non_string_object_keys():
    with pytest.raises(CanonicalizationError):
        canonical_json({1: "a"})
    with pytest.raises(CanonicalizationError):
        canonical_json({None: "a"})
    with pytest.raises(CanonicalizationError):
        canonical_json({(1, 2): "a"})


def test_rejects_unsupported_types():
    with pytest.raises(CanonicalizationError):
        canonical_json({"x": object()})


def test_rejects_lone_surrogates():
    with pytest.raises(CanonicalizationError):
        canonical_json({"x": "\ud800"})


def test_rejects_oversized_input():
    big = {"x": "a" * (MAX_CANONICAL_BYTES + 1)}
    with pytest.raises(CanonicalizationError):
        canonical_json(big)


def test_rejects_too_deep_nesting():
    value = {}
    node = value
    for _ in range(200):
        node["n"] = {}
        node = node["n"]
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


# ── strict parsing of JSON that arrives from outside ─────────────────────────


def test_parse_json_strict_rejects_duplicate_keys():
    with pytest.raises(CanonicalizationError):
        parse_json_strict('{"a":1,"a":2}')


def test_parse_json_strict_rejects_nan_and_infinity_constants():
    with pytest.raises(CanonicalizationError):
        parse_json_strict('{"a":NaN}')
    with pytest.raises(CanonicalizationError):
        parse_json_strict('{"a":Infinity}')
    with pytest.raises(CanonicalizationError):
        parse_json_strict('{"a":-Infinity}')


def test_parse_json_strict_rejects_oversized_input():
    with pytest.raises(CanonicalizationError):
        parse_json_strict("[" + "0," * MAX_CANONICAL_BYTES + "0]")


def test_parse_json_strict_rejects_invalid_json():
    with pytest.raises(CanonicalizationError):
        parse_json_strict("{not json")


def test_parse_json_strict_accepts_a_normal_document():
    assert parse_json_strict('{"a":[1,2],"b":"x"}') == {"a": [1, 2], "b": "x"}


def test_parse_json_strict_returns_the_same_value_canonical_json_would_emit():
    doc = {"z": 1, "a": [True, None, "s"]}
    assert parse_json_strict(canonical_json(doc)) == doc
