"""Tests for P6.3: Observability & Audit (audit export, metrics, alerting)."""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path

import pytest

from asl.audit.export import (
    ExportedEntry,
    anchor_witness_http,
    anchor_witness_local,
    anchor_witness_ssh,
    export_chain_json,
    export_chain_jsonl,
    iter_chain_entries,
    verify_against_witness,
)
from asl.core.audit import AuditChain
from asl.core.tokens import load_or_create_signing_key
from asl.risk.metrics import (
    Alert,
    AlertLogger,
    AlertSeverity,
    AlertType,
    MetricsCollector,
    MetricsReporter,
    RunMetrics,
    end_run_metrics,
    get_metrics_collector,
    mark_bit_budget_exhausted,
    mark_rate_limit_exceeded,
    record_chain_tampered,
    record_covert_bits,
    record_denial,
    record_detection,
    record_kill,
    record_output_channel_denial,
    record_replay_attempt,
    record_revocation,
    record_sanitizer_rejection,
    record_sanitizer_trim,
    reset_metrics_collector,
    start_run_metrics,
)


@pytest.fixture
def temp_key():
    """Create a temporary signing key for audit chain tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        key_path = Path(tmpdir) / "test_key"
        key = os.urandom(32)
        key_path.write_bytes(key.hex().encode())
        os.chmod(key_path, 0o600)
        # Override the key path for testing
        from asl.core.tokens import core_key_path
        original = core_key_path
        import asl.core.tokens as tokens_module
        tokens_module.core_key_path = lambda: key_path
        yield key_path
        tokens_module.core_key_path = original


@pytest.fixture
def audit_chain(temp_key):
    """Create a test audit chain with some entries."""
    with tempfile.TemporaryDirectory() as tmpdir:
        log_path = Path(tmpdir) / "test_audit.jsonl"
        key = load_or_create_signing_key()
        chain = AuditChain(log_path, key)
        # Add some entries
        chain.append("test_event_1", foo="bar", seq=1)
        chain.append("test_event_2", baz=123, seq=2)
        chain.append("test_event_3", data={"nested": "value"}, seq=3)
        yield chain


class TestAuditExport:
    """Tests for structured audit chain export."""

    def test_iter_chain_entries_yields_valid_entries(self, audit_chain):
        entries = list(iter_chain_entries(audit_chain))
        assert len(entries) == 3
        for e in entries:
            assert isinstance(e, ExportedEntry)
            assert e.seq >= 1
            assert e.event.startswith("test_event_")
            assert e.prev_hash is not None
            assert e.hash is not None

    def test_export_chain_jsonl_to_file(self, audit_chain):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "export.jsonl"
            result = export_chain_jsonl(audit_chain, out_path)

            assert result.entries_exported == 3
            assert result.first_seq == 1
            assert result.last_seq == 3
            assert result.output_path == out_path
            assert result.bytes_written > 0

            # Verify content
            lines = out_path.read_text().strip().split("\n")
            assert len(lines) == 3
            for line in lines:
                entry = json.loads(line)
                assert entry["seq"] >= 1

    def test_export_chain_jsonl_with_seq_filter(self, audit_chain):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "export.jsonl"
            result = export_chain_jsonl(audit_chain, out_path, start_seq=2, end_seq=2)

            assert result.entries_exported == 1
            assert result.first_seq == 2
            assert result.last_seq == 2

            line = out_path.read_text().strip()
            entry = json.loads(line)
            assert entry["seq"] == 2

    def test_export_chain_json(self, audit_chain):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "export.json"
            result = export_chain_json(audit_chain, out_path)

            assert result.entries_exported == 3
            content = out_path.read_text()
            data = json.loads(content)
            assert len(data) == 3
            assert all("seq" in e for e in data)


class TestOffBoxWitness:
    """Tests for off-box witness anchoring."""

    def test_anchor_witness_local(self, audit_chain):
        with tempfile.TemporaryDirectory() as tmpdir:
            dest = Path(tmpdir) / "witness.checkpoint"
            result = anchor_witness_local(audit_chain, dest)

            assert result.success
            assert result.destination_type == "local_file"
            assert result.count == audit_chain.count
            assert result.head_hash == audit_chain.head_hash
            assert dest.exists()

            # Verify the checkpoint can be read back
            from asl.core.audit import read_checkpoint
            count, head = read_checkpoint(dest, audit_chain._key)
            assert count == audit_chain.count
            assert head == audit_chain.head_hash

    def test_anchor_witness_invalid_ssh(self, audit_chain):
        result = anchor_witness_ssh(audit_chain, "invalid-format")
        assert not result.success
        assert "invalid SSH destination" in result.error

    def test_anchor_witness_invalid_http(self, audit_chain):
        result = anchor_witness_http(audit_chain, "http://invalid", timeout=0.001)
        # Will fail quickly due to timeout or connection refused
        assert not result.success

    def test_verify_against_witness_match(self, audit_chain):
        status = verify_against_witness(audit_chain, audit_chain.count, audit_chain.head_hash)
        assert status.ok
        assert status.count == audit_chain.count
        assert status.head_hash == audit_chain.head_hash

    def test_verify_against_witness_truncated(self, audit_chain):
        # Witness says there are more entries than the chain has
        status = verify_against_witness(audit_chain, audit_chain.count + 5, "deadbeef")
        assert not status.ok
        assert "shorter than the witness" in status.errors[0] or "shorter than witness" in status.errors[0]

    def test_verify_against_witness_head_mismatch(self, audit_chain):
        status = verify_against_witness(audit_chain, audit_chain.count, "deadbeef" + "f" * 58)
        assert not status.ok
        assert "head hash mismatch" in status.errors[0]


class TestMetricsCollector:
    """Tests for the metrics collector and alerting."""

    def setup_method(self):
        reset_metrics_collector()

    def test_start_end_run(self):
        collector = get_metrics_collector()
        metrics = collector.start_run("run-1", "agent-1")
        assert metrics.run_id == "run-1"
        assert metrics.agent_id == "agent-1"

        ended = collector.end_run("run-1")
        assert ended is metrics
        assert ended.end_time is not None

    def test_record_detection_and_kill(self):
        collector = get_metrics_collector()
        collector.start_run("run-2", "agent-2")

        collector.record_detection("run-2")
        metrics = collector.get_run("run-2")
        assert metrics.first_detection_at is not None
        assert metrics.time_to_detect_s is not None
        assert metrics.time_to_detect_s >= 0

        collector.record_kill("run-2")
        assert metrics.first_kill_at is not None
        assert metrics.time_to_kill_s is not None
        assert metrics.kill_cascade_triggered

    def test_record_denial(self):
        collector = get_metrics_collector()
        collector.start_run("run-3", "agent-3")

        collector.record_denial("run-3", "policy violation", "policy")
        collector.record_denial("run-3", "rate limit", "rate")
        collector.record_denial("run-3", "policy violation", "policy")

        metrics = collector.get_run("run-3")
        assert metrics.total_denials == 3
        assert metrics.denials_by_reason["policy violation"] == 2
        assert metrics.denials_by_reason["rate limit"] == 1
        assert metrics.denial_buckets["policy"] == 2
        assert metrics.denial_buckets["rate"] == 1

        global_buckets = collector.get_global_denial_buckets()
        assert global_buckets["policy"] == 2
        assert global_buckets["rate"] == 1

    def test_record_covert_bits(self):
        collector = get_metrics_collector()
        collector.start_run("run-4", "agent-4")

        collector.record_covert_bits("run-4", 5, 10, 2.0)
        collector.record_covert_bits("run-4", 3, 5, 1.0)

        metrics = collector.get_run("run-4")
        assert metrics.covert_bits == 8
        assert metrics.covert_bits_attempted == 15
        assert metrics.covert_seconds == 3.0

    def test_output_channel_metrics(self):
        collector = get_metrics_collector()
        collector.start_run("run-5", "agent-5")

        collector.record_output_channel_denial("run-5")
        collector.record_sanitizer_rejection("run-5")
        collector.record_sanitizer_trim("run-5")

        metrics = collector.get_run("run-5")
        assert metrics.output_channel_denials == 1
        assert metrics.sanitizer_rejections == 1
        assert metrics.sanitizer_trims == 1

    def test_bit_budget_and_rate_limit(self):
        collector = get_metrics_collector()
        collector.start_run("run-6", "agent-6")

        collector.mark_bit_budget_exhausted("run-6")
        collector.mark_rate_limit_exceeded("run-6")

        metrics = collector.get_run("run-6")
        assert metrics.bit_budget_exhausted
        assert metrics.rate_limit_exceeded

    def test_revocation_and_replay(self):
        collector = get_metrics_collector()
        collector.start_run("run-7", "agent-7")

        collector.record_revocation("run-7")
        collector.record_replay_attempt("run-7")

        metrics = collector.get_run("run-7")
        assert metrics.revocation_events == 1
        assert metrics.replay_attempts == 1

    def test_chain_tampered_alert(self):
        alerts_received = []

        def handler(alert: Alert):
            alerts_received.append(alert)

        collector = get_metrics_collector()
        collector.register_alert_handler(handler)

        record_chain_tampered("run-8", "hash mismatch at seq 42")

        assert len(alerts_received) == 1
        assert alerts_received[0].alert_type == AlertType.CHAIN_TAMPERED
        assert alerts_received[0].severity == AlertSeverity.CRITICAL
        assert "hash mismatch" in alerts_received[0].message


class TestAlertLogger:
    """Tests for the alert logger."""

    def test_logs_to_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "alerts.jsonl"
            logger = AlertLogger(log_path)

            alert = Alert(
                alert_type=AlertType.KILL_CASCADE,
                severity=AlertSeverity.CRITICAL,
                message="Test alert",
                run_id="run-1",
            )
            logger(alert)

            lines = log_path.read_text().strip().split("\n")
            assert len(lines) == 1
            parsed = json.loads(lines[0])
            assert parsed["alert_type"] == "kill_cascade"
            assert parsed["severity"] == "critical"
            assert parsed["message"] == "Test alert"
            assert parsed["run_id"] == "run-1"


class TestMetricsReporter:
    """Tests for the metrics reporter."""

    def test_emits_snapshot(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            out_path = Path(tmpdir) / "metrics.jsonl"
            collector = MetricsCollector()
            reporter = MetricsReporter(collector, out_path, interval_seconds=0.1)

            collector.start_run("run-1", "agent-1")
            collector.record_denial("run-1", "test", "policy")

            reporter.start()
            time.sleep(0.2)  # Wait for at least one emission
            reporter.stop()

            lines = out_path.read_text().strip().split("\n")
            assert len(lines) >= 1
            for line in lines:
                data = json.loads(line)
                assert "timestamp" in data
                assert "active_runs" in data
                assert "runs" in data


class TestConvenienceFunctions:
    """Tests for the module-level convenience functions."""

    def setup_method(self):
        reset_metrics_collector()

    def test_start_end_run_metrics(self):
        metrics = start_run_metrics("run-conv-1", "agent-conv-1")
        assert metrics.run_id == "run-conv-1"

        ended = end_run_metrics("run-conv-1")
        assert ended is metrics
        assert ended.end_time is not None

    def test_convenience_recorders(self):
        start_run_metrics("run-conv-2")

        record_detection("run-conv-2")
        record_kill("run-conv-2")
        record_denial("run-conv-2", "test reason")
        record_covert_bits("run-conv-2", 1, 2, 0.5)
        record_output_channel_denial("run-conv-2")
        record_sanitizer_rejection("run-conv-2")
        record_sanitizer_trim("run-conv-2")
        mark_bit_budget_exhausted("run-conv-2")
        mark_rate_limit_exceeded("run-conv-2")
        record_revocation("run-conv-2")
        record_replay_attempt("run-conv-2")
        record_chain_tampered("run-conv-2", "tamper details")

        metrics = get_metrics_collector().get_run("run-conv-2")
        assert metrics.first_detection_at is not None
        assert metrics.first_kill_at is not None
        assert metrics.total_denials == 1
        assert metrics.covert_bits == 1
        assert metrics.output_channel_denials == 1
        assert metrics.sanitizer_rejections == 1
        assert metrics.sanitizer_trims == 1
        assert metrics.bit_budget_exhausted
        assert metrics.rate_limit_exceeded
        assert metrics.revocation_events == 1
        assert metrics.replay_attempts == 1


class TestAlertSerialization:
    """Tests for alert serialization."""

    def test_alert_to_jsonl(self):
        alert = Alert(
            alert_type=AlertType.KILL_CASCADE,
            severity=AlertSeverity.CRITICAL,
            message="Kill triggered",
            run_id="run-1",
            metadata={"key": "value"},
        )
        jsonl = alert.to_jsonl()
        parsed = json.loads(jsonl.strip())
        assert parsed["alert_type"] == "kill_cascade"
        assert parsed["severity"] == "critical"
        assert parsed["message"] == "Kill triggered"
        assert parsed["run_id"] == "run-1"
        assert parsed["metadata"]["key"] == "value"


class TestRunMetricsSerialization:
    """Tests for run metrics serialization."""

    def test_to_jsonl(self):
        metrics = RunMetrics(run_id="run-ser", agent_id="agent-ser")
        metrics.record_detection()
        metrics.record_kill()
        metrics.record_denial("test", "policy")

        jsonl = metrics.to_jsonl()
        parsed = json.loads(jsonl.strip())
        assert parsed["run_id"] == "run-ser"
        assert parsed["agent_id"] == "agent-ser"
        assert parsed["time_to_detect_s"] is not None
        assert parsed["time_to_kill_s"] is not None
        assert parsed["total_denials"] == 1
        assert "policy" in parsed["denial_buckets"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
