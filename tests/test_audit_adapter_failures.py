"""Group 3 (R1, item 3.7): an audit adapter that cannot audit says so.

Defects fixed:
* ``OTelAuditSink`` set ``enabled = False`` on a missing SDK and every later
  ``log_event`` returned ``None`` -- the deployment believed it was shipping
  evidence to the SIEM.
* ``OTelAuditSink.verify_chain`` returned ``True`` unconditionally: a sink that
  cannot verify anything reported that verification passed.
* ``FindingHandler._emit`` swallowed every audit exception, so a finding could
  be contained and routed with no record that it ever happened.
* ``HostDecoy`` let an exception from the kill switch die quietly on a
  background thread, leaving a decoy that looks running and detects nothing.
"""

import builtins
import sys

import pytest

from asl.adapters.audit.otel import OTelAuditSink


def _block_otel(monkeypatch):
    """Force the SDK import to fail, whether or not it is installed here."""
    real_import = builtins.__import__

    def block(name, *args, **kwargs):
        if name.startswith("opentelemetry"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", block)


# ---------------------------------------------------------------------------
# OTel
# ---------------------------------------------------------------------------


def test_otel_sink_raises_when_the_sdk_is_missing(monkeypatch):
    _block_otel(monkeypatch)
    with pytest.raises(RuntimeError) as caught:
        OTelAuditSink(endpoint="http://127.0.0.1:4317")
    assert "opentelemetry" in str(caught.value).lower()


def test_otel_sink_can_be_declared_optional(monkeypatch):
    _block_otel(monkeypatch)
    sink = OTelAuditSink(endpoint="http://127.0.0.1:4317", required=False)
    assert sink.enabled is False
    assert sink.tracer is None


def test_otel_verify_chain_does_not_claim_success():
    import asyncio

    sink = OTelAuditSink(endpoint="http://127.0.0.1:4317", required=False)
    with pytest.raises(NotImplementedError):
        asyncio.run(sink.verify_chain("tenant-1"))


# ---------------------------------------------------------------------------
# finding handler
# ---------------------------------------------------------------------------


def _make_handler(audit_sink):
    from unittest.mock import MagicMock

    from asl.finding.handler import FindingHandler
    from asl.finding.provider import FindingSource

    return FindingHandler(
        controller=MagicMock(is_report_only=False),
        queue=MagicMock(),
        alerts=MagicMock(),
        source=FindingSource(),
        key=b"k" * 32,
        audit=audit_sink,
    )


def test_finding_handler_propagates_audit_failures():
    class Broken:
        def __call__(self, event):
            raise RuntimeError("audit sink is down")

    handler = _make_handler(Broken())
    with pytest.raises(Exception) as caught:
        handler.note_probe("exploit shaped message")
    assert type(caught.value).__name__ in {"RuntimeError", "AuditFailureError"}
    assert handler.source.probes == 1, "the probe must still be counted"


def test_finding_handler_accepts_a_working_sink():
    events = []
    handler = _make_handler(events.append)
    handler.note_probe("x")
    assert events and events[0]["event"] == "finding_probe"


# ---------------------------------------------------------------------------
# host decoy
# ---------------------------------------------------------------------------


class ExplodingKillSwitch:
    def __init__(self):
        self.calls = 0

    def activate(self, reason="manual"):
        self.calls += 1
        raise RuntimeError("kill switch storage is unreadable")


def test_decoy_propagates_kill_switch_failure_from_note_probe():
    from asl.safety.host_decoy import HostDecoy

    decoy = HostDecoy(
        "127.0.0.1", [0], ExplodingKillSwitch(), min_probes=1, escalation_sources=1
    )
    with pytest.raises(RuntimeError):
        decoy.note_probe("10.0.0.1")


def test_decoy_accept_loop_reports_its_own_failure():
    """A dead detection thread must not keep reporting a healthy decoy."""
    import socket
    import time

    from asl.safety.host_decoy import HostDecoy

    decoy = HostDecoy(
        "127.0.0.1", [0], ExplodingKillSwitch(), min_probes=1, escalation_sources=1
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(1)
    port = sock.getsockname()[1]
    sock.close()

    decoy.decoy_ports = [port]
    decoy.start()
    try:
        client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        client.close()
        deadline = time.monotonic() + 3.0
        while decoy.is_running and time.monotonic() < deadline:
            time.sleep(0.05)
        assert decoy.fault is not None, "the decoy swallowed its listener failure"
        assert decoy.is_running is False, "a decoy whose loop died still claims to run"
    finally:
        decoy.stop()


def test_decoy_start_propagates_a_bind_error():
    import socket

    from asl.safety.host_decoy import HostDecoy

    taken = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    taken.bind(("127.0.0.1", 0))
    taken.listen(1)
    port = taken.getsockname()[1]
    try:
        decoy = HostDecoy("127.0.0.1", [port], ExplodingKillSwitch())
        with pytest.raises(OSError):
            decoy.start()
        assert decoy.is_running is False
    finally:
        taken.close()
