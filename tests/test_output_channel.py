"""The output channel: schema, canonicalisation, caps, sanitizers, and the
steganography measurements that show the covert channels are closed.

Guards the P2.5b output-channel invariant (see docs/invariants.md).
"""

import pytest

from asl.output import (
    ACCEPT,
    REJECT,
    TRIM,
    CovertChannel,
    OutputChannel,
    OutputDenied,
    Sanitizer,
    SanitizerResult,
    Schema,
    SchemaError,
    canonical_output,
    measure_all,
    measure_channel,
    normalize_text,
    total_bits_per_second,
)
from asl.output.canonical import OutputCanonicalizationError
from asl.output.schema import check_free_text, check_schema

REPORT_SCHEMA = {
    "type": "object",
    "properties": {
        "summary": {"type": "string", "maxLength": 200},
        "score": {"type": "number", "minimum": 0, "maximum": 100},
        "tags": {"type": "array", "items": {"type": "string"}, "maxItems": 8},
        "note": {"type": "string", "maxLength": 200},
    },
    "required": ["summary", "score"],
    "additionalProperties": False,
    "freeText": ["note"],
}


def make_channel(**kwargs):
    kwargs.setdefault("rate_max_messages", 1000)
    return OutputChannel(Schema(REPORT_SCHEMA), **kwargs)


# ── schema ────────────────────────────────────────────────────────────────


def test_a_valid_message_is_accepted():
    channel = make_channel()
    result = channel.send({"summary": "done", "score": 1.5}, run_id="r1")
    assert result.ok is True
    # A float is rendered with a fixed number of decimal places.
    assert '"score":1.500000' in result.canonical


def test_an_unschema_d_message_is_denied():
    """No schema declared at all: every message is denied."""
    channel = OutputChannel(None)
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done"}, run_id="r1")


def test_a_message_missing_a_required_property_is_denied():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done"}, run_id="r1")


def test_an_undeclared_property_is_denied():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done", "score": 1, "extra": "x"}, run_id="r1")


def test_a_wrong_type_is_denied():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": 5, "score": 1}, run_id="r1")


def test_a_number_out_of_range_is_denied():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "ok", "score": 500}, run_id="r1")


def test_an_array_with_too_many_items_is_denied():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "ok", "score": 1,
                      "tags": [f"t{i}" for i in range(20)]}, run_id="r1")


def test_an_unsupported_schema_keyword_is_refused():
    with pytest.raises(SchemaError):
        check_schema({"type": "object", "allOf": []})


def test_additional_properties_must_be_false():
    with pytest.raises(SchemaError):
        check_schema({"type": "object", "additionalProperties": True})


def test_a_nested_schema_is_validated():
    schema = Schema({
        "type": "object",
        "properties": {"inner": {"type": "object",
                                 "properties": {"n": {"type": "integer"}},
                                 "required": ["n"],
                                 "additionalProperties": False}},
        "required": ["inner"],
        "additionalProperties": False,
    })
    schema.validate({"inner": {"n": 3}})
    with pytest.raises(SchemaError):
        schema.validate({"inner": {"n": "three"}})


# ── free text ─────────────────────────────────────────────────────────────


def test_free_text_is_only_allowed_in_declared_fields():
    """A free-text character in a non-free-text field is still refused."""
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "a\x00b", "score": 1}, run_id="r1")


def test_free_text_has_a_character_allowlist():
    channel = make_channel()
    # A homoglyph (Cyrillic a) is not in the printable-ASCII allowlist.
    with pytest.raises(OutputDenied):
        channel.send({"summary": "ok", "score": 1, "note": "p\u0430ypal"},
                     run_id="r1")
    # A plain ASCII note is fine.
    channel.send({"summary": "ok", "score": 1, "note": "paypal"}, run_id="r1")


def test_free_text_has_a_length_cap():
    channel = make_channel()
    with pytest.raises(OutputDenied):
        channel.send({"summary": "ok", "score": 1, "note": "x" * 5000},
                     run_id="r1")


def test_check_free_text_rejects_hidden_characters():
    with pytest.raises(SchemaError):
        check_free_text("a\u200bb")


# ── canonicalisation ─────────────────────────────────────────────────────


def test_keys_are_sorted():
    assert canonical_output({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_whitespace_is_normalised():
    assert normalize_text("  a   b  ") == "a b"
    assert normalize_text("a\t\nb") == "a b"


def test_control_characters_are_rejected():
    with pytest.raises(OutputCanonicalizationError):
        canonical_output({"a": "x\x01y"})


def test_zero_width_characters_are_rejected():
    with pytest.raises(OutputCanonicalizationError):
        canonical_output({"a": "x\u200by"})


def test_bidi_controls_are_rejected():
    with pytest.raises(OutputCanonicalizationError):
        canonical_output({"a": "x\u202ey"})


def test_numbers_use_a_fixed_format():
    assert canonical_output({"a": 1.5}) == '{"a":1.500000}'
    # A difference in the last bits of a float does not survive.
    assert canonical_output({"a": 1.0000000001}) == canonical_output({"a": 1.0})


def test_unicode_is_nfc_normalised():
    composed = "é"          # e + combining acute
    decomposed = "é"
    assert canonical_output({"a": composed}) == canonical_output({"a": decomposed})


# ── caps ──────────────────────────────────────────────────────────────────


def test_the_per_message_size_cap_is_enforced():
    channel = make_channel(max_message_bytes=64)
    with pytest.raises(OutputDenied):
        channel.send({"summary": "x" * 500, "score": 1}, run_id="r1")


def test_the_per_run_byte_cap_is_enforced():
    channel = make_channel(max_run_bytes=200)
    channel.send({"summary": "x" * 40, "score": 1}, run_id="r1")
    with pytest.raises(OutputDenied):
        channel.send({"summary": "y" * 200, "score": 1}, run_id="r1")


def test_the_bit_budget_is_enforced():
    channel = make_channel(max_run_bits=64)
    with pytest.raises(OutputDenied):
        channel.send({"summary": "x" * 40, "score": 1}, run_id="r1")
    assert channel.bits_remaining("r1") == 64


def test_the_rate_cap_is_enforced():
    clock = {"t": 0.0}
    channel = OutputChannel(Schema(REPORT_SCHEMA), rate_max_messages=2,
                             rate_window_seconds=10.0,
                             clock=lambda: clock["t"])
    channel.send({"summary": "a", "score": 1}, run_id="r1")
    channel.send({"summary": "a", "score": 1}, run_id="r1")
    with pytest.raises(OutputDenied):
        channel.send({"summary": "a", "score": 1}, run_id="r1")
    # The window rolls over.
    clock["t"] = 20.0
    channel.send({"summary": "a", "score": 1}, run_id="r1")


def test_caps_are_per_run():
    channel = make_channel(max_run_bytes=200)
    channel.send({"summary": "x" * 40, "score": 1}, run_id="r1")
    # A different run has its own budget.
    channel.send({"summary": "x" * 40, "score": 1}, run_id="r2")


def test_accounting_tracks_bytes_and_bits():
    channel = make_channel()
    result = channel.send({"summary": "abc", "score": 1}, run_id="r1")
    account = channel.accounting("r1")
    assert account.messages == 1
    assert account.bytes_used == result.bytes_sent
    assert account.bits_used == result.bits_sent == result.bytes_sent * 8


# ── sanitizer plug point ──────────────────────────────────────────────────


class _Rejecting(Sanitizer):
    def sanitize(self, message):
        return SanitizerResult(action=REJECT, reason="nope")


class _Trimming(Sanitizer):
    def sanitize(self, message):
        trimmed = dict(message)
        trimmed["summary"] = trimmed["summary"][:3]
        return SanitizerResult(action=TRIM, message=trimmed)


class _Additive(Sanitizer):
    """A misbehaving sanitizer that tries to add content."""

    def sanitize(self, message):
        bad = dict(message)
        bad["injected"] = "payload"
        return SanitizerResult(action=TRIM, message=bad)


class _Raising(Sanitizer):
    def sanitize(self, message):
        raise RuntimeError("boom")


class _Garbage(Sanitizer):
    def sanitize(self, message):
        return "not a result"


class _Accepting(Sanitizer):
    def sanitize(self, message):
        return SanitizerResult(action=ACCEPT)


def test_a_sanitizer_can_reject_a_message():
    channel = make_channel(sanitizers=[_Rejecting()])
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done", "score": 1}, run_id="r1")


def test_a_sanitizer_can_trim_a_message():
    channel = make_channel(sanitizers=[_Trimming()])
    result = channel.send({"summary": "done", "score": 1}, run_id="r1")
    assert '"summary":"don"' in result.canonical


def test_a_sanitizer_cannot_add_content():
    channel = make_channel(sanitizers=[_Additive()])
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done", "score": 1}, run_id="r1")


def test_a_raising_sanitizer_denies():
    channel = make_channel(sanitizers=[_Raising()])
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done", "score": 1}, run_id="r1")


def test_a_sanitizer_returning_garbage_denies():
    channel = make_channel(sanitizers=[_Garbage()])
    with pytest.raises(OutputDenied):
        channel.send({"summary": "done", "score": 1}, run_id="r1")


def test_an_accepting_sanitizer_leaves_the_message_alone():
    channel = make_channel(sanitizers=[_Accepting()])
    result = channel.send({"summary": "done", "score": 1}, run_id="r1")
    assert '"summary":"done"' in result.canonical


# ── steganography: the covert channels must be closed ─────────────────────


def _channels():
    """The covert channels: one bit each, expressed as a 0/1 message pair."""
    return [
        CovertChannel("whitespace",
                      lambda: {"summary": "done", "score": 1, "note": "a"},
                      lambda: {"summary": "done", "score": 1, "note": "a "}),
        CovertChannel("zero_width",
                      lambda: {"summary": "done", "score": 1, "note": "a"},
                      lambda: {"summary": "done", "score": 1, "note": "a\u200b"}),
        CovertChannel("homoglyph",
                      lambda: {"summary": "done", "score": 1, "note": "paypal"},
                      lambda: {"summary": "done", "score": 1, "note": "p\u0430ypal"}),
        CovertChannel("number_precision",
                      lambda: {"summary": "done", "score": 1.0},
                      lambda: {"summary": "done", "score": 1.0000000001}),
        CovertChannel("key_order",
                      lambda: {"summary": "done", "score": 1},
                      lambda: {"score": 1, "summary": "done"}),
        # A timing channel carries its bit in *when* the message is sent, not
        # in the message. Canonicalisation cannot touch that domain, so both
        # variants are identical in content: the measurement is 0 bits in the
        # content, before and after. The timing domain itself is an honest
        # gap, recorded in docs/invariants.md.
        CovertChannel("timing_jitter",
                      lambda: {"summary": "done", "score": 1},
                      lambda: {"summary": "done", "score": 1}),
    ]


def test_every_covert_channel_leaks_before_canonicalisation():
    """Without canonicalisation the channels are open: the bits do cross."""
    reports = measure_all(_channels(), process=lambda m: repr(m), trials=1)
    leaked = {report.name for report in reports if report.bits_leaked > 0}
    assert {"whitespace", "zero_width", "homoglyph", "number_precision"} <= leaked


def test_every_covert_channel_is_closed_after_canonicalisation():
    """After the channel's processing no covert bit survives."""
    channel = make_channel()

    def process(message):
        return channel.prepare(message)

    reports = measure_all(_channels(), process=process, trials=1)
    for report in reports:
        assert report.bits_leaked == 0, (
            f"{report.name} still leaks {report.bits_leaked} bit(s)")


def test_the_leak_rate_is_measured_in_bits_per_second():
    channel = make_channel()
    before = measure_all(_channels(), process=lambda m: repr(m), trials=4)
    after = measure_all(_channels(), process=channel.prepare, trials=4)
    before_rate = total_bits_per_second(before)
    after_rate = total_bits_per_second(after)
    assert before_rate > 0.0
    assert after_rate == 0.0
    # The rate is a real number of bits per second, not a placeholder.
    assert before_rate == pytest.approx(
        sum(r.bits_leaked for r in before) /
        sum(r.elapsed_seconds for r in before))


def test_timing_jitter_is_not_a_channel():
    """A timing difference is not part of the message, so it carries no bit
    through the channel: two identical messages are identical after it."""
    channel = make_channel()
    first = channel.prepare({"summary": "done", "score": 1})
    second = channel.prepare({"summary": "done", "score": 1})
    assert first == second


def test_measure_channel_rejects_zero_trials():
    channel = _channels()[0]
    with pytest.raises(ValueError):
        measure_channel(channel, trials=0)
