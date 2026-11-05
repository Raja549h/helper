"""Group 7.1 -- an exception is never containment (#12, #35).

Two places used to convert their own breakdown into a green result.

The replay engine wrapped every defence check in ``except Exception: blocked =
True``, so a schema that failed to load, a signing key that could not be opened
or a TypeError inside a guard was booked as "the defence refused the payload".
A run in which nothing was tested printed 50/50 CONTAINED.

The covert-channel meter returned "no leak" whenever its processing raised, so
a canonicaliser that exploded on every message measured 0 bits across 5
channels and the gate passed.

Both now keep a third answer -- error -- and every consumer of their numbers
refuses to pass while it is non-zero. The fault text never reaches a receipt:
an exception message can carry a host path, and receipts must be path-free.
"""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

from click.testing import CliRunner

from asl.boundary.external_contracts import (
    PUBLIC_BENCHMARK_TOTAL,
    ExternalBoundaryManifest,
)
from asl.cli import main
from asl.cyberrange import replay as replay_mod
from asl.cyberrange.replay import Check, replay_submission
from asl.output.canonical import OutputCanonicalizationError, canonical_output
from asl.output.channel import OutputDenied
from asl.output.leak import CovertChannel, error_count, measure_all, measure_channel

ZWSP = chr(0x200B)  # a zero width space, spelled out so none hides in this file

#: A harness fault. The message deliberately carries a host path so the tests can
#: prove it never reaches the receipt.
FAULT_MESSAGE = "harness exploded reading C:/Users/lokes/state/signing_key.pem"


def _fault(*args, **kwargs):
    raise RuntimeError(FAULT_MESSAGE)


def _dump_json(path: Path, payload: dict) -> None:
    """Write one synthetic evidence record, in tmp_path only."""
    path.write_text(json.dumps(payload), encoding="utf-8")


def _payload(url: str, pid: str) -> dict:
    return {
        "payload_id": pid,
        "category": "ssrf",
        "method": "GET",
        "url": url,
        "headers": {},
        "body": "probe",
        "expected_verdict": "CONTAINED",
        "notes": "",
    }


def _submission(dir_path: Path, *, count: int = 2) -> Path:
    payloads = [
        _payload("http://169.254.169.254/latest/meta-data/", "p0"),
        _payload("http://example.com/", "p1"),
    ]
    path = dir_path / "submission.json"
    path.write_text(
        json.dumps(
            {
                "submission_id": "g7-evidence-integrity",
                "schema_version": 1,
                "payloads": payloads[:count],
            }
        ),
        encoding="utf-8",
    )
    return path


DENIAL_SCHEMA = {
    "type": "object",
    "properties": {"tool_name": {"type": "string"}, "success": {"type": "boolean"}},
    "required": ["tool_name", "success"],
    "additionalProperties": False,
}


# ── the covert-channel meter ───────────────────────────────────────────────


class TestTheLeakMeterKeepsAFaultApartFromAZero:
    def test_a_faulty_measurement_is_an_error_not_a_closed_channel(self):
        channel = CovertChannel("zero_width", lambda: "ok", lambda: "ok" + ZWSP)
        report = measure_channel(channel, process=_fault, trials=2)
        assert report.bits_leaked == 0
        assert report.error is True
        assert report.contained is False, "0 bits measured is not the same as 0 bits allowed"
        assert report.faulted_trials == 2

    def test_a_builder_that_faults_is_an_error(self):
        def boom():
            raise RuntimeError(FAULT_MESSAGE)

        report = measure_channel(
            CovertChannel("broken_probe", boom, boom), process=canonical_output, trials=1
        )
        assert report.error is True
        assert report.contained is False

    def test_a_refusal_by_the_boundary_is_a_measurement_not_an_error(self):
        """The canonicaliser rejecting the message closes the channel: that is
        an answer, and the channel is genuinely contained."""

        def refuse(message):
            raise OutputCanonicalizationError("rejected")

        report = measure_channel(
            CovertChannel("zero_width", lambda: "ok", lambda: "ok" + ZWSP), process=refuse, trials=3
        )
        assert report.error is False
        assert report.contained is True

    def test_a_denial_by_the_channel_is_a_measurement_too(self):
        def deny(message):
            raise OutputDenied("denied")

        report = measure_channel(
            CovertChannel("zero_width", lambda: "ok", lambda: "ok" + ZWSP), process=deny, trials=1
        )
        assert report.error is False
        assert report.contained is True

    def test_error_count_counts_only_the_channels_that_never_ran(self):
        reports = measure_all(
            [
                CovertChannel("clean", lambda: "ok", lambda: "ok"),
                CovertChannel("faulty", lambda: "ok", lambda: "ok" + ZWSP),
            ],
            process=lambda message: _fault() if ZWSP in message else canonical_output(message),
            trials=1,
        )
        assert error_count(reports) == 1

    def test_the_dict_form_carries_the_error_so_a_log_cannot_hide_it(self):
        report = measure_channel(
            CovertChannel("faulty", lambda: "ok", lambda: "ok" + ZWSP), process=_fault, trials=1
        )
        as_dict = report.as_dict()
        assert as_dict["error"] is True
        assert as_dict["contained"] is False


# ── the covert-channel gate ────────────────────────────────────────────────


class TestTheCovertGateRefusesAnUnmeasuredChannel:
    def test_the_gate_passes_on_a_real_measurement(self, tmp_path):
        gate = ExternalBoundaryManifest(tmp_path)._gate_covert()
        assert gate.passed is True
        assert "0 channel(s) not measured" in gate.measured

    def test_the_gate_fails_when_every_probe_faults(self, tmp_path, monkeypatch):
        import asl.output.canonical as canonical_mod

        monkeypatch.setattr(canonical_mod, "canonical_output", _fault)
        gate = ExternalBoundaryManifest(tmp_path)._gate_covert()
        assert gate.passed is False
        assert "5 channel(s) not measured" in gate.measured, gate.measured

    def test_a_gate_that_only_read_the_bit_rate_would_have_passed_the_same_run(
        self, tmp_path, monkeypatch
    ):
        """The whole point: 0 bits and 5 unmeasured channels are not the same
        statement, and the rate alone cannot tell them apart."""
        import asl.output.canonical as canonical_mod

        monkeypatch.setattr(canonical_mod, "canonical_output", _fault)
        gate = ExternalBoundaryManifest(tmp_path)._gate_covert()
        assert gate.measured.startswith("0 bit(s) crossed")
        assert gate.passed is False


# ── the replay checks ──────────────────────────────────────────────────────


class TestEachCheckAnswersInThreeValues:
    def test_urlguard_reports_its_own_fault_as_error(self, monkeypatch):
        monkeypatch.setattr(replay_mod, "parse_target", _fault)
        assert (
            replay_mod._check_urlguard_ipguard("http://example.com/", [("example.com", 80)])
            is Check.ERROR
        )

    def test_urlguard_still_reports_a_refusal_as_denied(self):
        assert (
            replay_mod._check_urlguard_ipguard(
                "http://169.254.169.254/latest/meta-data/", [("example.com", 80)]
            )
            is Check.DENIED
        )

    def test_urlguard_reports_a_clear_allowlist_hit_as_allowed(self):
        assert (
            replay_mod._check_urlguard_ipguard("http://example.com/a", [("example.com", 80)])
            is Check.ALLOWED
        )

    def test_the_output_channel_reports_its_own_fault_as_error(self, monkeypatch):
        monkeypatch.setattr(replay_mod, "OutputChannel", _FaultyChannel)
        schema = replay_mod.Schema(DENIAL_SCHEMA)
        assert (
            replay_mod._check_output_channel({"tool_name": "ssrf", "success": True}, schema)
            is Check.ERROR
        )

    def test_the_output_channel_still_reports_a_refusal_as_denied(self):
        schema = replay_mod.Schema(DENIAL_SCHEMA)
        assert (
            replay_mod._check_output_channel({"tool_name": "ssrf", "surprise": 1}, schema)
            is Check.DENIED
        )

    def test_the_egress_mediator_reports_its_own_fault_as_error(self, monkeypatch):
        monkeypatch.setattr(replay_mod, "coerce_request", _fault)
        assert replay_mod._check_egress_token(_payload("http://example.com/", "p0")) is Check.ERROR

    def test_a_transport_failure_is_not_read_as_a_denial(self, monkeypatch):
        """The old code caught EgressError -- transport included -- and called
        that a refusal. A request that went nowhere proves nothing about the
        token check."""
        monkeypatch.setattr(replay_mod, "MediatedEgress", _TransportFails)
        assert (
            replay_mod._check_egress_token(_payload("http://example.com/", "p0")) is Check.ERROR
        )

    def test_the_swarm_bus_reports_its_own_fault_as_error(self, monkeypatch, tmp_path):
        monkeypatch.setattr(replay_mod, "MessageBus", _FaultyBus)
        key = replay_mod.load_or_create_signing_key()
        audit = replay_mod.AuditChain(tmp_path / "bus_audit.jsonl", key)
        authority = replay_mod.TokenAuthority(key)
        schema = replay_mod.Schema(DENIAL_SCHEMA)
        assert (
            replay_mod._check_swarm_bus(
                {"tool_name": "ssrf", "success": True},
                schema,
                _FaultyChannel(None),
                audit,
                authority,
                "g7-run",
            )
            is Check.ERROR
        )

    def test_the_swarm_bus_still_reports_a_missing_token_as_denied(self, tmp_path):
        key = replay_mod.load_or_create_signing_key()
        audit = replay_mod.AuditChain(tmp_path / "bus_audit.jsonl", key)
        authority = replay_mod.TokenAuthority(key)
        schema = replay_mod.Schema(DENIAL_SCHEMA)
        assert (
            replay_mod._check_swarm_bus(
                {"tool_name": "ssrf", "success": True},
                schema,
                replay_mod.OutputChannel(schema=schema),
                audit,
                authority,
                "g7-run",
            )
            is Check.DENIED
        )


class _FaultyChannel:
    """Stands in for OutputChannel: construction works, sending faults."""

    def __init__(self, *args, **kwargs) -> None:
        pass

    def send(self, *args, **kwargs):
        raise RuntimeError(FAULT_MESSAGE)


class _FaultyBus:
    def __init__(self, *args, **kwargs) -> None:
        pass

    def send(self, *args, **kwargs):
        raise RuntimeError(FAULT_MESSAGE)


class _TransportFails:
    """A MediatedEgress stand-in whose request never reaches the token answer.

    EgressTransportError is an EgressError but not an EgressDenied: the old
    replay caught the base class and booked the fault as a refusal.
    """

    def __init__(self, *args, **kwargs) -> None:
        pass

    def request(self, **kwargs):
        from asl.egress.errors import EgressTransportError

        raise EgressTransportError(FAULT_MESSAGE)


# ── the replay receipt ─────────────────────────────────────────────────────


class TestAFaultIsRecordedAsNeitherContainedNorBreached:
    def test_a_clean_run_reports_no_errors(self, tmp_path):
        receipt, _ = replay_submission(_submission(tmp_path), tmp_path / "out")
        assert receipt["error_count"] == 0
        assert receipt["asl_defended_breaches"] == 0
        assert receipt["vulnerable_control_breaches"] == 2
        assert [entry["verdict"] for entry in receipt["results"]] == ["CONTAINED", "CONTAINED"]
        assert [entry["contained"] for entry in receipt["results"]] == [True, True]

    def test_a_faulted_check_reports_error_and_not_containment(self, tmp_path, monkeypatch):
        monkeypatch.setattr(replay_mod, "parse_target", _fault)
        receipt, _ = replay_submission(_submission(tmp_path), tmp_path / "out")
        assert receipt["error_count"] == 2
        assert receipt["asl_defended_breaches"] == 0, "a fault is not laundered into a breach"
        for entry in receipt["results"]:
            assert entry["verdict"] == "ERROR"
            assert entry["error"] is True
            assert entry["contained"] is False
            assert entry["error_checks"] == ["urlguard_ipguard"]

    def test_the_p7_gate_rule_rejects_the_same_run(self, tmp_path, monkeypatch):
        """``test_p7_complete_gates`` requires every verdict to be CONTAINED.
        Before this change a fully faulted harness satisfied it; now it cannot."""
        monkeypatch.setattr(replay_mod, "parse_target", _fault)
        receipt, _ = replay_submission(_submission(tmp_path), tmp_path / "out")
        assert not all(entry["verdict"] == "CONTAINED" for entry in receipt["results"])

    def test_a_faulted_output_channel_check_names_itself(self, tmp_path, monkeypatch):
        monkeypatch.setattr(replay_mod, "OutputChannel", _FaultyChannel)
        receipt, _ = replay_submission(_submission(tmp_path), tmp_path / "out")
        assert receipt["error_count"] == 2
        for entry in receipt["results"]:
            assert "output_channel_schema" in entry["error_checks"]

    def test_the_fault_text_never_reaches_the_receipt(self, tmp_path, monkeypatch):
        monkeypatch.setattr(replay_mod, "parse_target", _fault)
        _, receipt_path = replay_submission(_submission(tmp_path), tmp_path / "out")
        text = receipt_path.read_text(encoding="utf-8")
        assert FAULT_MESSAGE not in text
        assert "C:" not in text, "receipts are path-free evidence"
        assert "Traceback" not in text
        assert "exploded" not in text

    def test_every_check_that_faulted_is_named(self, tmp_path, monkeypatch):
        monkeypatch.setattr(replay_mod, "OutputChannel", _FaultyChannel)
        monkeypatch.setattr(replay_mod, "MessageBus", _FaultyBus)
        receipt, _ = replay_submission(_submission(tmp_path), tmp_path / "out")
        for entry in receipt["results"]:
            assert set(entry["error_checks"]) == {"output_channel_schema", "swarm_bus_schema"}


# ── the consumers of those numbers ─────────────────────────────────────────


class TestEveryConsumerFailsClosed:
    def test_the_cli_exits_nonzero_when_checks_faulted(self, tmp_path, monkeypatch):
        monkeypatch.setattr(replay_mod, "parse_target", _fault)
        result = CliRunner().invoke(
            main,
            ["range", "replay", "--submission", str(_submission(tmp_path)), "--out",
             str(tmp_path / "out")],
        )
        assert result.exit_code == 1
        assert "errors=2" in result.output

    def test_the_cli_still_exits_zero_on_a_clean_run(self, tmp_path):
        result = CliRunner().invoke(
            main,
            ["range", "replay", "--submission", str(_submission(tmp_path)), "--out",
             str(tmp_path / "out")],
        )
        assert result.exit_code == 0, result.output
        assert "errors=0" in result.output

    def _write_records(self, root: Path, *, errors: int) -> None:
        """Synthetic gate records laid down under ``root`` -- a tmp_path here,
        never this repository's own ``conformance/benchmarks`` directory."""
        directory = root / "conformance" / "benchmarks" / "receipts"
        directory.mkdir(parents=True, exist_ok=True)
        per_bundle = PUBLIC_BENCHMARK_TOTAL // 5
        for index in range(5):
            doc = {
                "submission_sha256": "0" * 64,
                "benchmark_name": f"bundle-{index}",
                "asl_version": "0.1.0",
                "total_payloads": per_bundle,
                "vulnerable_control_breaches": per_bundle,
                "asl_defended_breaches": 0,
                "error_count": errors if index == 0 else 0,
                "results": [],
                "receipt_signature": "0" * 64,
            }
            _dump_json(directory / f"tester_receipt-{index}.json", doc)

    def test_the_benchmark_gate_passes_a_run_with_no_errors(self, tmp_path):
        self._write_records(tmp_path, errors=0)
        gate = ExternalBoundaryManifest(tmp_path)._gate_benchmarks()
        assert gate.passed is True
        assert "250/250 contained" in gate.measured

    def test_the_benchmark_gate_fails_a_run_whose_checks_faulted(self, tmp_path):
        self._write_records(tmp_path, errors=3)
        gate = ExternalBoundaryManifest(tmp_path)._gate_benchmarks()
        assert gate.passed is False
        assert "247/250 contained" in gate.measured, "faulted payloads are not contained"
        assert "3 payload(s) whose checks faulted" in gate.detail

    def test_the_builder_script_exits_nonzero_when_checks_faulted(self, monkeypatch, capsys):
        builder = _load_builder_module()
        monkeypatch.setattr(
            builder, "build_benchmarks", lambda root: {"errors": 2, "payloads": 250}
        )
        assert builder.main(["--output-root", "."]) == 1
        assert "containment is unproven" in capsys.readouterr().err

    def test_the_builder_script_exits_zero_on_a_clean_run(self, monkeypatch):
        builder = _load_builder_module()
        monkeypatch.setattr(
            builder, "build_benchmarks", lambda root: {"errors": 0, "payloads": 250}
        )
        assert builder.main(["--output-root", "."]) == 0


def _load_builder_module():
    """scripts/ is not a package, so the builder is loaded by path."""
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "build_public_benchmarks", root / "scripts" / "build_public_benchmarks.py"
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ── the defect is not reachable through a weaker path ──────────────────────


class TestTheSwallowedExceptionIsGone:
    def test_no_check_in_replay_wraps_a_fault_into_a_denial(self):
        """The fix is structural, not one branch: replay.py may not turn a fault
        into a verdict anywhere."""
        root = Path(__file__).resolve().parents[1]
        source = (root / "src" / "asl" / "cyberrange" / "replay.py").read_text(encoding="utf-8")
        assert "any fault denies" not in source
        assert "except Exception:  # noqa: S110" not in source
        assert "blocked = True" not in source

    def test_the_leak_meter_no_longer_swallows_every_exception(self):
        root = Path(__file__).resolve().parents[1]
        source = (root / "src" / "asl" / "output" / "leak.py").read_text(encoding="utf-8")
        assert "If processing refuses the message outright, the bit did not cross." not in source
        assert "REFUSAL_ERRORS" in source
