"""Constant-time comparison: *measured*, not merely asserted correct.

The secret comparisons in the trusted core and the gateway are already tested
for correctness elsewhere. Correctness is not the property that matters here: a
comparison that returns the right answer and returns it *fast when the first
byte is wrong* is still an oracle. This module measures the timing of the
comparison the project relies on, and pins the modules that must keep using it.

Why the shape of these tests is what it is:

* The interesting statistic is the **minimum** per-call cost over many batches.
  Scheduler noise, interrupts and frequency scaling can only ever *add* time, so
  the minimum converges on the pure compute cost and is far more stable than a
  mean. A leaking comparator is dramatically cheaper when the first byte is
  wrong, and that survives the minimum; jitter does not.
* The cases are measured **round-robin**, not one block after another. A CPU that
  ramps up in frequency between two blocks makes whichever case was measured
  first look permanently slower; measuring all cases within the same round means
  a slow round slows every case equally, and the per-case minimum discards it.
  The CPU is also given a short warm-up first, so the frequency has settled.
* ``TestTheMeasurementCanDetectALeak`` is the positive control. A flat result
  from a broken stopwatch is indistinguishable from a flat result from a
  constant-time routine, so the instrument is required to *demonstrate* that it
  can see a leak the moment one exists.
* ``TestHardenedCallSitesUseCompareDigest`` is the static half: it requires the
  security-critical modules to still route their comparisons through a
  constant-time primitive, so a refactor back to ``==`` fails here.

The timing tests carry ``slow`` and ``timing``; on a noisy shared runner they
can be deselected with ``-m "not timing"`` without losing the static guard.
"""

import ast
import hmac
import importlib
import inspect
import re
import textwrap
import time

import pytest

from asl.core.tokens import _ct_eq

#: Length of the secrets compared. Long enough that a per-byte scan dominates
#: the fixed Python call overhead, so a leak cannot hide in the noise.
SECRET_BYTES = 64

#: Calls per batch, and batches per case. The product is the sample budget.
#: 200 batches, not 60: on a loaded host a case can miss a clean batch entirely
#: inside one window. More windows can only lower every case's minimum toward
#: its true cost; the tolerance is unchanged (FLATNESS_TOLERANCE = 2.0), and a
#: real early-exit leak is ~64x on a 64-byte input, so it cannot average away.
REPS = 2000
TRIALS = 300

#: A constant-time comparison's slowest and fastest cases must land within this
#: factor of each other. Pure compute is identical, so the true ratio is ~1.0;
#: the margin only absorbs measurement noise.
FLATNESS_TOLERANCE = 2.0

#: The positive control must show *at least* this much spread. A naive
#: first-byte early exit is ~64x cheaper on a 64-byte input, so this floor is
#: generous while still being far above the constant-time band above.
LEAK_FLOOR = 3.0

#: Modules that perform a secret comparison and must keep a constant-time
#: primitive in place. This is a regression guard, not a proof: it fires when a
#: module *stops* using ``compare_digest`` at all.
#:
#: Group 3 moved the audit digest comparisons out of ``asl.audit.verify`` and
#: into ``asl.audit.chain``, which is where the chain is now walked for both
#: readers. ``asl.audit.chain`` therefore joins the list -- the guard covers the
#: comparison wherever it lives -- and ``asl.audit.verify`` moves to the
#: delegation list below.
HARDENED_MODULES = (
    "asl.core.tokens",
    "asl.core.audit",
    "asl.core.signals",
    "asl.core.heartbeat",
    "asl.audit.chain",
    "asl.audit.export",
    "asl.gateway.auth",
)

#: Modules that hold no secret comparison of their own: they authenticate by
#: delegating to a verifier that compares in constant time (gateway/core.py
#: ``_authenticate`` calls ``token_authority.verify``; audit/verify.py delegates
#: the whole chain walk to ``asl.audit.chain.verify_log_chain``). Demanding the
#: literal ``compare_digest`` inside a delegating module encoded the defect -- an
#: ad-hoc comparison in the gateway -- instead of the property being guarded: a
#: constant-time primitive on the verification path. Each entry names the call it
#: must still make, so silently dropping the delegation fails this guard, and the
#: module may not grow a local comparison behind the delegation's back.
DELEGATING_MODULES = {
    "asl.gateway.core": "token_authority.verify(",
    "asl.audit.verify": "verify_log_chain(",
}


def _warm_up(seconds: float = 0.05) -> None:
    """Spin the CPU briefly so frequency scaling has settled before measuring.

    Without this the first case measured can be timed while the core is still at
    a low frequency, which makes it look slower than the cases timed after it.
    """
    end = time.perf_counter() + seconds
    while time.perf_counter() < end:
        pass


def _best_ns_per_call(fns, *, reps: int = REPS, trials: int = TRIALS) -> list[float]:
    """The cheapest observed per-call cost of each callable, in nanoseconds.

    Timing ``reps`` calls per batch amortises the clock read, and taking the
    minimum over ``trials`` batches discards every sample that was slowed down by
    anything other than the comparison itself.

    The callables are timed **round-robin within each batch**: every case is
    measured in the same round, so a round that ran slowly (an interrupt, a
    frequency dip) slows each case equally and is discarded by every case's
    minimum. Timing each case in its own block instead would let the block that
    happened to run at a higher CPU frequency win outright, which is a
    measurement artefact, not a property of the comparator.
    """
    best: list[float | None] = [None] * len(fns)
    for _ in range(trials):
        for index, fn in enumerate(fns):
            start = time.perf_counter_ns()
            for _ in range(reps):
                fn()
            per_call = (time.perf_counter_ns() - start) / reps
            if best[index] is None or per_call < best[index]:
                best[index] = per_call
    return [value for value in best if value is not None]


def _spread(values) -> float:
    return max(values) / min(values)


def _naive_equal(left: bytes, right: bytes) -> bool:
    """A deliberately leaky comparator: it stops at the first differing byte."""
    if len(left) != len(right):
        return False
    for a, b in zip(left, right, strict=True):
        if a != b:
            return False
    return True


@pytest.mark.slow
@pytest.mark.timing
class TestConstantTimePrimitiveIsTimingFlat:
    def test_hmac_compare_digest_does_not_leak_by_position(self):
        secret = b"x" * SECRET_BYTES
        equal = b"x" * SECRET_BYTES
        differs_last = b"x" * (SECRET_BYTES - 1) + b"y"
        differs_first = b"y" + b"x" * (SECRET_BYTES - 1)

        _warm_up()
        equal_ns, last_ns, first_ns = _best_ns_per_call(
            [
                lambda: hmac.compare_digest(secret, equal),
                lambda: hmac.compare_digest(secret, differs_last),
                lambda: hmac.compare_digest(secret, differs_first),
            ]
        )

        ratio = _spread((equal_ns, last_ns, first_ns))
        assert ratio < FLATNESS_TOLERANCE, (
            "hmac.compare_digest timing depends on the position of the first "
            f"difference: equal={equal_ns:.1f}ns last={last_ns:.1f}ns "
            f"first={first_ns:.1f}ns ratio={ratio:.2f} (limit {FLATNESS_TOLERANCE})"
        )

    def test_the_asl_token_helper_does_not_leak_by_position(self):
        secret = "x" * SECRET_BYTES
        equal = "x" * SECRET_BYTES
        differs_last = "x" * (SECRET_BYTES - 1) + "y"
        differs_first = "y" + "x" * (SECRET_BYTES - 1)

        _warm_up()
        equal_ns, last_ns, first_ns = _best_ns_per_call(
            [
                lambda: _ct_eq(secret, equal),
                lambda: _ct_eq(secret, differs_last),
                lambda: _ct_eq(secret, differs_first),
            ]
        )

        ratio = _spread((equal_ns, last_ns, first_ns))
        assert ratio < FLATNESS_TOLERANCE, (
            "asl.core.tokens._ct_eq timing depends on the position of the first "
            f"difference: equal={equal_ns:.1f}ns last={last_ns:.1f}ns "
            f"first={first_ns:.1f}ns ratio={ratio:.2f} (limit {FLATNESS_TOLERANCE})"
        )


@pytest.mark.slow
@pytest.mark.timing
class TestTheMeasurementCanDetectALeak:
    """The positive control: prove the instrument above is not simply blind."""

    def test_a_first_byte_early_exit_leak_is_visible_to_this_measurement(self):
        secret = b"x" * SECRET_BYTES
        equal = b"x" * SECRET_BYTES
        differs_first = b"y" + b"x" * (SECRET_BYTES - 1)

        _warm_up()
        equal_ns, leaked_ns = _best_ns_per_call(
            [
                lambda: _naive_equal(secret, equal),
                lambda: _naive_equal(secret, differs_first),
            ]
        )

        ratio = equal_ns / leaked_ns
        assert ratio > LEAK_FLOOR, (
            "the timing measurement failed to see an obvious early-exit leak, "
            "so a flat result elsewhere would be worthless: "
            f"equal={equal_ns:.1f}ns first-byte-mismatch={leaked_ns:.1f}ns "
            f"ratio={ratio:.2f} (floor {LEAK_FLOOR})"
        )


class TestHardenedCallSitesUseCompareDigest:
    def test_security_modules_still_call_a_constant_time_primitive(self):
        missing = []
        for name in HARDENED_MODULES:
            module = importlib.import_module(name)
            source = inspect.getsource(module)
            if "compare_digest" not in source:
                missing.append(name)
        assert not missing, (
            "these modules compare secrets but no longer call a constant-time "
            f"primitive (compare_digest): {missing}"
        )

    def test_delegating_modules_rely_on_the_constant_time_verifier(self):
        """A module that outsources its secret check must outsource it for real.

        Dropping the delegated verify call would leave the module comparing
        tokens itself, or not comparing them at all -- either way this guard
        fires, so the delegation list cannot become a blind spot.
        """
        for name, delegation_call in sorted(DELEGATING_MODULES.items()):
            module = importlib.import_module(name)
            source = inspect.getsource(module)
            assert delegation_call in source, (
                f"{name} is listed as delegating its secret check but no longer "
                f"calls {delegation_call}; a constant-time comparison is "
                "no longer on this path"
            )
            assert "compare_digest" not in source, (
                f"{name} both delegates and compares locally; move the check "
                "into the verifier"
            )


class TestTheAuditChainMacsAreComparedInConstantTime:
    """Step 0.5: the chain verifier's MAC comparisons, pinned site by site.

    ``asl.audit.chain`` is in ``HARDENED_MODULES``, but that guard only proves
    the string ``compare_digest`` appears somewhere in the file. The verifier
    compares four MAC-shaped values, and a single ``entry["hash"] == wanted``
    written beside three correct calls would still satisfy it. So this pin is
    exhaustive in one direction (nothing MAC-shaped may be compared with an
    operator that short-circuits) and positive in the other (the calls the
    design makes must still be there).
    """

    MAC_SHAPED = re.compile(r"hash|digest|wanted|\bmac\b|key_id|prev", re.I)

    def _short_circuit_comparisons(self, function) -> list[str]:
        source = textwrap.dedent(inspect.getsource(function))
        found: list[str] = []
        for node in ast.walk(ast.parse(source)):
            if not isinstance(node, ast.Compare):
                continue
            if not any(isinstance(op, (ast.Eq, ast.NotEq)) for op in node.ops):
                continue
            operands = [
                ast.get_source_segment(source, child) or ""
                for child in (node.left, *node.comparators)
            ]
            if any(self.MAC_SHAPED.search(text) for text in operands):
                found.append(f"{function.__name__}: " + " vs ".join(operands))
        return found

    def test_no_mac_shaped_operand_uses_an_operator_that_leaks_by_position(self):
        from asl.audit.chain import _parse_checkpoint, verify_log_chain

        leaks = self._short_circuit_comparisons(verify_log_chain)
        leaks += self._short_circuit_comparisons(_parse_checkpoint)
        assert not leaks, (
            "a MAC-shaped value is compared with ==/!=, which returns as soon as "
            f"a byte differs and is a timing oracle: {leaks}"
        )

    def test_the_verifier_still_makes_every_constant_time_call(self):
        """The site count: prev_hash, entry MAC, key id, checkpoint head, witness.

        ``_parse_checkpoint`` adds the sixth: the legacy checkpoint MAC. The
        numbers are the *current* count, so removing any one of these calls --
        not just abandoning ``compare_digest`` wholesale -- trips this guard.
        """
        from asl.audit.chain import _parse_checkpoint, verify_log_chain

        expected = {verify_log_chain: 5, _parse_checkpoint: 1}
        for function, count in expected.items():
            source = textwrap.dedent(inspect.getsource(function))
            made = source.count("hmac.compare_digest(")
            assert made >= count, (
                f"{function.__name__} should make at least {count} constant-time "
                f"MAC comparisons and makes {made}"
            )

    def test_one_changed_hex_char_anywhere_in_a_mac_fails(self, tmp_path):
        """Behavioural half: a truncated comparison would pass one of these.

        First, middle and last byte of the entry MAC are each flipped in a
        one-entry log, so nothing else can explain the failure.
        """
        from asl.audit.chain import PayloadChain, verify_log_chain

        key = bytes(range(1, 33))
        log = tmp_path / "asl_audit.jsonl"
        chain = PayloadChain(log, key)
        entry = chain.append_payload(
            "gate_call", {"timestamp": 1.0, "event": "gate_call", "details": {}}
        )
        mac = entry["hash"]
        original = log.read_bytes()
        try:
            for position in (0, len(mac) // 2, len(mac) - 1):
                flipped = "0" if mac[position] != "0" else "1"
                tampered = mac[:position] + flipped + mac[position + 1 :]
                log.write_bytes(original.replace(mac.encode(), tampered.encode()))
                report = verify_log_chain(log, key, require_checkpoint=False)
                assert not report.ok, (
                    f"a MAC changed at position {position} verified: the "
                    "comparison is truncated or absent"
                )
                assert any(
                    "Hash mismatch" in error for error in report.errors
                ), f"position {position} failed for the wrong reason: {report.errors}"
        finally:
            log.write_bytes(original)

    def test_a_wrong_key_id_fails_the_chain(self, tmp_path):
        from asl.audit.chain import PayloadChain, verify_log_chain

        key = bytes(range(1, 33))
        log = tmp_path / "asl_audit.jsonl"
        chain = PayloadChain(log, key)
        entry = chain.append_payload(
            "gate_call", {"timestamp": 1.0, "event": "gate_call", "details": {}}
        )
        original = log.read_bytes()
        try:
            claimed = str(entry["key_id"])
            forged = "0" * len(claimed) if claimed != "0" * len(claimed) else "1" * len(claimed)
            field = b'"key_id":"' + claimed.encode() + b'"'
            log.write_bytes(original.replace(field, b'"key_id":"' + forged.encode() + b'"', 1))
            report = verify_log_chain(log, key, require_checkpoint=False)
            assert not report.ok
            assert any(
                "key id does not match" in error for error in report.errors
            ), report.errors
        finally:
            log.write_bytes(original)

