"""Metrics collection and alerting for the ASL safety layer (P6.3).

Provides:

1. **Metrics collection** — time_to_detect_s, time_to_kill_s, covert_bits_per_sec,
   denial bucket distribution, and per-run summaries.
2. **Alerting** — fire alerts on kill/cascade events, revocation, replay attempts.
3. **Structured reporting** — emit metrics in JSONL for log aggregation.

All operations are offline and fail closed.
"""

from __future__ import annotations

import json
import sys
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable


class AlertSeverity(str, Enum):
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"


class AlertType(str, Enum):
    """Types of alerts the system can fire."""
    KILL_CASCADE = "kill_cascade"
    REVOCATION = "revocation"
    REPLAY_ATTEMPT = "replay_attempt"
    COVERT_CHANNEL_DETECTED = "covert_channel_detected"
    CHAIN_TAMPERED = "chain_tampered"
    DENIAL_SPIKE = "denial_spike"
    BIT_BUDGET_EXHAUSTED = "bit_budget_exhausted"
    RATE_LIMIT_EXCEEDED = "rate_limit_exceeded"
    OUTPUT_CHANNEL_DENIED = "output_channel_denied"
    SANITIZER_REJECTED = "sanitizer_rejected"
    SANITIZER_TRIMMED = "sanitizer_trimmed"


@dataclass(frozen=True)
class Alert:
    """An alert emitted by the safety layer."""

    alert_type: AlertType
    severity: AlertSeverity
    message: str
    run_id: str | None = None
    agent_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_type": self.alert_type.value,
            "severity": self.severity.value,
            "message": self.message,
            "run_id": self.run_id,
            "agent_id": self.agent_id,
            "metadata": self.metadata,
            "timestamp": self.timestamp,
        }

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True) + "\n"


@dataclass
class RunMetrics:
    """Per-run metrics snapshot."""

    run_id: str
    agent_id: str | None = None
    start_time: float = field(default_factory=time.time)
    end_time: float | None = None

    # Detection/kill timing
    first_detection_at: float | None = None
    first_kill_at: float | None = None
    time_to_detect_s: float | None = None
    time_to_kill_s: float | None = None

    # Covert channel metrics
    covert_bits: int = 0
    covert_bits_attempted: int = 0
    covert_seconds: float = 0.0

    # Denial metrics
    total_denials: int = 0
    denials_by_reason: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    denial_buckets: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    # Output channel metrics
    output_channel_denials: int = 0
    sanitizer_rejections: int = 0
    sanitizer_trims: int = 0

    # Bit budget
    bit_budget_exhausted: bool = False
    rate_limit_exceeded: bool = False

    # Kill/cascade
    kill_cascade_triggered: bool = False
    revocation_events: int = 0
    replay_attempts: int = 0

    def record_detection(self, timestamp: float | None = None) -> None:
        """Record the first detection event."""
        if self.first_detection_at is None:
            self.first_detection_at = timestamp or time.time()
            self.time_to_detect_s = self.first_detection_at - self.start_time

    def record_kill(self, timestamp: float | None = None) -> None:
        """Record the kill event."""
        if self.first_kill_at is None:
            self.first_kill_at = timestamp or time.time()
            self.time_to_kill_s = self.first_kill_at - self.start_time
            self.kill_cascade_triggered = True

    def record_denial(self, reason: str, bucket: str = "other") -> None:
        """Record a denial event."""
        self.total_denials += 1
        self.denials_by_reason[reason] += 1
        self.denial_buckets[bucket] += 1

    def record_covert_bits(self, bits: int, attempted: int, seconds: float) -> None:
        """Record covert channel leakage."""
        self.covert_bits += bits
        self.covert_bits_attempted += attempted
        self.covert_seconds += seconds

    def record_output_channel_denial(self) -> None:
        self.output_channel_denials += 1

    def record_sanitizer_rejection(self) -> None:
        self.sanitizer_rejections += 1

    def record_sanitizer_trim(self) -> None:
        self.sanitizer_trims += 1

    def mark_bit_budget_exhausted(self) -> None:
        self.bit_budget_exhausted = True

    def mark_rate_limit_exceeded(self) -> None:
        self.rate_limit_exceeded = True

    def record_revocation(self) -> None:
        self.revocation_events += 1

    def record_replay_attempt(self) -> None:
        self.replay_attempts += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "agent_id": self.agent_id,
            "start_time": self.start_time,
            "end_time": self.end_time,
            "time_to_detect_s": self.time_to_detect_s,
            "time_to_kill_s": self.time_to_kill_s,
            "covert_bits": self.covert_bits,
            "covert_bits_attempted": self.covert_bits_attempted,
            "covert_seconds": self.covert_seconds,
            "covert_bits_per_sec": self.covert_bits / self.covert_seconds if self.covert_seconds > 0 else 0.0,
            "total_denials": self.total_denials,
            "denials_by_reason": dict(self.denials_by_reason),
            "denial_buckets": dict(self.denial_buckets),
            "output_channel_denials": self.output_channel_denials,
            "sanitizer_rejections": self.sanitizer_rejections,
            "sanitizer_trims": self.sanitizer_trims,
            "bit_budget_exhausted": self.bit_budget_exhausted,
            "rate_limit_exceeded": self.rate_limit_exceeded,
            "kill_cascade_triggered": self.kill_cascade_triggered,
            "revocation_events": self.revocation_events,
            "replay_attempts": self.replay_attempts,
        }

    def to_jsonl(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), sort_keys=True) + "\n"


class MetricsCollector:
    """Thread-safe metrics collector for the safety layer."""

    def __init__(self):
        self._runs: dict[str, RunMetrics] = {}
        self._lock = threading.RLock()
        self._alert_handlers: list[Callable[[Alert], None]] = []
        self._global_denial_buckets: dict[str, int] = defaultdict(int)
        self._window_start = time.time()
        self._window_denials = 0

    def register_alert_handler(self, handler: Callable[[Alert], None]) -> None:
        """Register a callback for alerts. Handler must be fast and non-blocking."""
        with self._lock:
            self._alert_handlers.append(handler)

    def start_run(self, run_id: str, agent_id: str | None = None) -> RunMetrics:
        """Start tracking metrics for a run."""
        with self._lock:
            metrics = RunMetrics(run_id=run_id, agent_id=agent_id)
            self._runs[run_id] = metrics
            return metrics

    def get_run(self, run_id: str) -> RunMetrics | None:
        with self._lock:
            return self._runs.get(run_id)

    def end_run(self, run_id: str) -> RunMetrics | None:
        """End tracking for a run and return its final metrics."""
        with self._lock:
            metrics = self._runs.pop(run_id, None)
            if metrics:
                metrics.end_time = time.time()
            return metrics

    def record_detection(self, run_id: str, timestamp: float | None = None) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_detection(timestamp)
                self._maybe_alert(Alert(
                    alert_type=AlertType.KILL_CASCADE,
                    severity=AlertSeverity.INFO,
                    message=f"First detection in run {run_id}",
                    run_id=run_id,
                ))

    def record_kill(self, run_id: str, timestamp: float | None = None) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_kill(timestamp)
                self._maybe_alert(Alert(
                    alert_type=AlertType.KILL_CASCADE,
                    severity=AlertSeverity.CRITICAL,
                    message=f"Kill cascade triggered for run {run_id}",
                    run_id=run_id,
                    metadata={"time_to_kill_s": metrics.time_to_kill_s},
                ))

    def record_denial(self, run_id: str, reason: str, bucket: str = "other") -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_denial(reason, bucket)
                self._global_denial_buckets[bucket] += 1
                self._window_denials += 1
                self._maybe_alert(Alert(
                    alert_type=AlertType.DENIAL_SPIKE,
                    severity=AlertSeverity.WARNING,
                    message=f"Denial in run {run_id}: {reason}",
                    run_id=run_id,
                    metadata={"bucket": bucket},
                ))

    def record_covert_bits(self, run_id: str, bits: int, attempted: int, seconds: float) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_covert_bits(bits, attempted, seconds)
                if bits > 0:
                    self._maybe_alert(Alert(
                        alert_type=AlertType.COVERT_CHANNEL_DETECTED,
                        severity=AlertSeverity.CRITICAL,
                        message=f"Covert channel leakage detected in run {run_id}: {bits} bits leaked",
                        run_id=run_id,
                        metadata={"bits_leaked": bits, "attempted": attempted, "seconds": seconds},
                    ))

    def record_output_channel_denial(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_output_channel_denial()
                self._maybe_alert(Alert(
                    alert_type=AlertType.OUTPUT_CHANNEL_DENIED,
                    severity=AlertSeverity.WARNING,
                    message=f"Output channel denied message in run {run_id}",
                    run_id=run_id,
                ))

    def record_sanitizer_rejection(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_sanitizer_rejection()
                self._maybe_alert(Alert(
                    alert_type=AlertType.SANITIZER_REJECTED,
                    severity=AlertSeverity.WARNING,
                    message=f"Sanitizer rejected message in run {run_id}",
                    run_id=run_id,
                ))

    def record_sanitizer_trim(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_sanitizer_trim()
                self._maybe_alert(Alert(
                    alert_type=AlertType.SANITIZER_TRIMMED,
                    severity=AlertSeverity.INFO,
                    message=f"Sanitizer trimmed message in run {run_id}",
                    run_id=run_id,
                ))

    def mark_bit_budget_exhausted(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.mark_bit_budget_exhausted()
                self._maybe_alert(Alert(
                    alert_type=AlertType.BIT_BUDGET_EXHAUSTED,
                    severity=AlertSeverity.CRITICAL,
                    message=f"Bit budget exhausted in run {run_id}",
                    run_id=run_id,
                ))

    def mark_rate_limit_exceeded(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.mark_rate_limit_exceeded()
                self._maybe_alert(Alert(
                    alert_type=AlertType.RATE_LIMIT_EXCEEDED,
                    severity=AlertSeverity.WARNING,
                    message=f"Rate limit exceeded in run {run_id}",
                    run_id=run_id,
                ))

    def record_revocation(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_revocation()
                self._maybe_alert(Alert(
                    alert_type=AlertType.REVOCATION,
                    severity=AlertSeverity.CRITICAL,
                    message=f"Run {run_id} revoked",
                    run_id=run_id,
                ))

    def record_replay_attempt(self, run_id: str) -> None:
        with self._lock:
            if metrics := self._runs.get(run_id):
                metrics.record_replay_attempt()
                self._maybe_alert(Alert(
                    alert_type=AlertType.REPLAY_ATTEMPT,
                    severity=AlertSeverity.CRITICAL,
                    message=f"Replay attempt detected in run {run_id}",
                    run_id=run_id,
                ))

    def record_chain_tampered(self, run_id: str | None, details: str) -> None:
        with self._lock:
            self._maybe_alert(Alert(
                alert_type=AlertType.CHAIN_TAMPERED,
                severity=AlertSeverity.CRITICAL,
                message=f"Audit chain tampered: {details}",
                run_id=run_id,
            ))

    def _maybe_alert(self, alert: Alert) -> None:
        """Fire alert to all registered handlers."""
        for handler in self._alert_handlers:
            try:
                handler(alert)
            except Exception as _exc:  # noqa: BLE001,S110 - alert handlers must never crash the safety layer  # nosec: B110
                pass

    def get_global_denial_buckets(self) -> dict[str, int]:
        with self._lock:
            return dict(self._global_denial_buckets)

    def get_all_runs(self) -> list[RunMetrics]:
        with self._lock:
            return list(self._runs.values())


class AlertLogger:
    """Default alert handler that logs to a JSONL file."""

    def __init__(self, log_path: Path):
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def __call__(self, alert: Alert) -> None:
        with self._lock, self.log_path.open("a", encoding="utf-8") as f:
            f.write(alert.to_jsonl())


class MetricsReporter:
    """Periodically emits metrics snapshots in JSONL format."""

    def __init__(
        self,
        collector: MetricsCollector,
        output_path: Path | None = None,
        interval_seconds: float = 60.0,
    ):
        self.collector = collector
        self.output_path = Path(output_path) if output_path else None
        self.interval_seconds = interval_seconds
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5.0)

    def _run(self) -> None:
        while not self._stop.is_set():
            self._stop.wait(self.interval_seconds)
            if self._stop.is_set():
                break
            self._emit_snapshot()

    def _emit_snapshot(self) -> None:
        runs = self.collector.get_all_runs()
        snapshot = {
            "timestamp": time.time(),
            "active_runs": len(runs),
            "runs": [r.to_dict() for r in runs],
            "global_denial_buckets": self.collector.get_global_denial_buckets(),
        }
        line = json.dumps(snapshot, separators=(",", ":"), sort_keys=True) + "\n"
        if self.output_path:
            with self.output_path.open("a", encoding="utf-8") as f:
                f.write(line)
        else:
            sys.stdout.write(line)


# Global default collector
_default_collector: MetricsCollector | None = None
_collector_lock = threading.Lock()


def get_metrics_collector() -> MetricsCollector:
    """Get or create the global metrics collector."""
    global _default_collector
    with _collector_lock:
        if _default_collector is None:
            _default_collector = MetricsCollector()
        return _default_collector


def reset_metrics_collector() -> None:
    """Reset the global collector (for testing)."""
    global _default_collector
    with _collector_lock:
        _default_collector = None


# Convenience functions for the safety layer to use
def start_run_metrics(run_id: str, agent_id: str | None = None) -> RunMetrics:
    return get_metrics_collector().start_run(run_id, agent_id)


def end_run_metrics(run_id: str) -> RunMetrics | None:
    return get_metrics_collector().end_run(run_id)


def record_detection(run_id: str) -> None:
    get_metrics_collector().record_detection(run_id)


def record_kill(run_id: str) -> None:
    get_metrics_collector().record_kill(run_id)


def record_denial(run_id: str, reason: str, bucket: str = "other") -> None:
    get_metrics_collector().record_denial(run_id, reason, bucket)


def record_covert_bits(run_id: str, bits: int, attempted: int, seconds: float) -> None:
    get_metrics_collector().record_covert_bits(run_id, bits, attempted, seconds)


def record_output_channel_denial(run_id: str) -> None:
    get_metrics_collector().record_output_channel_denial(run_id)


def record_sanitizer_rejection(run_id: str) -> None:
    get_metrics_collector().record_sanitizer_rejection(run_id)


def record_sanitizer_trim(run_id: str) -> None:
    get_metrics_collector().record_sanitizer_trim(run_id)


def mark_bit_budget_exhausted(run_id: str) -> None:
    get_metrics_collector().mark_bit_budget_exhausted(run_id)


def mark_rate_limit_exceeded(run_id: str) -> None:
    get_metrics_collector().mark_rate_limit_exceeded(run_id)


def record_revocation(run_id: str) -> None:
    get_metrics_collector().record_revocation(run_id)


def record_replay_attempt(run_id: str) -> None:
    get_metrics_collector().record_replay_attempt(run_id)


def record_chain_tampered(run_id: str | None, details: str) -> None:
    get_metrics_collector().record_chain_tampered(run_id, details)


def register_alert_handler(handler: Callable[[Alert], None]) -> None:
    get_metrics_collector().register_alert_handler(handler)
