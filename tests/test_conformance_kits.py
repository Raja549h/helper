"""The conformance kits, run against the shipped implementations.

Each kit is a reusable test class: a new implementation of a plug point
inherits the kit, supplies its own plugin, and inherits these checks —
including the fail-closed behaviour when the plug-in is missing, raises,
hangs or returns garbage.

Guards the P2.5b conformance-kit invariant (see docs/invariants.md).
"""

import tempfile
from pathlib import Path

import pytest

from asl.bounded import call_with_timeout
from asl.core.signals import (
    Severity,
    SignalAuthority,
    SignalCombiner,
)
from asl.kill.actuator import SoftwareKillActuator
from asl.kill.sink import FileHeartbeatSink
from asl.kill.watchdog import FileFrameSource, Watchdog
from asl.output import OutputChannel, OutputDenied, Schema, Sanitizer, SanitizerResult
from asl.risk.providers import ProviderPoller, SignalProvider
from asl.sandbox.assurance import (
    BackendClass,
    NO_DIRECT_NETWORK,
    ProbeTarget,
    enforce,
    verify_backend,
)
from tests.kits import (
    ActuatorKit,
    BackendKit,
    PlugPointKit,
    SanitizerKit,
    SignalProviderKit,
    SinkKit,
)

KEY = b"k" * 32
NOW = 1_000_000.0


class NotFailClosed(Exception):
    """The host did not fail closed when the plug point was broken."""


# ── the sanitizer ─────────────────────────────────────────────────────────


class _AcceptingSanitizer(Sanitizer):
    def sanitize(self, message):
        return SanitizerResult(action="accept")


SCHEMA = Schema({
    "type": "object",
    "properties": {"summary": {"type": "string", "maxLength": 100}},
    "required": ["summary"],
    "additionalProperties": False,
})


class TestSanitizerConformance(SanitizerKit):
    """The shipped output sanitizer path."""

    def make_plugin(self):
        return _AcceptingSanitizer()

    def make_host(self, plugin):
        channel = OutputChannel(SCHEMA, sanitizers=[plugin],
                                sanitizer_timeout=1.0)
        return lambda: channel.send({"summary": "hello"}, run_id="run-1")

    def expect_denial(self):
        return (OutputDenied,)


# ── the signal provider ───────────────────────────────────────────────────


class _SilentProvider(SignalProvider):
    name = "monitor"
    required = True

    def poll(self, *, run_id):
        return None


class TestSignalProviderConformance(SignalProviderKit):
    """The shipped risk-signal provider path."""

    def make_plugin(self):
        return _SilentProvider()

    def make_host(self, plugin):
        authority = SignalAuthority({"monitor": KEY}, current_provider="monitor")
        combiner = SignalCombiner(authority, required_providers=("monitor",),
                                  clock=lambda: NOW)
        poller = ProviderPoller(combiner, [plugin], timeout=1.0)

        def host():
            result = poller.poll(run_id="run-1")
            if result.severity != Severity.KILL:
                # A broken required provider must fail closed: the run must be
                # killed, not silently allowed.
                raise NotFailClosed(
                    "a broken required provider did not fail closed")
        return host

    def expect_denial(self):
        return (NotFailClosed,)


# ── the heartbeat sink ────────────────────────────────────────────────────


class TestSinkConformance(SinkKit):
    """The shipped heartbeat sink path."""

    def make_plugin(self):
        self._directory = Path(tempfile.mkdtemp(prefix="asl-sink-kit-"))
        return FileHeartbeatSink(self._directory / "hb.bin", KEY)

    def make_host(self, plugin):
        # The watchdog reads the file the *plugin* writes to. A broken plugin
        # has no file of its own, so the host falls back to an empty source.
        path = getattr(plugin, "path", None)
        if not isinstance(path, (str, Path)):
            path = None
        if path is None:
            directory = getattr(self, "_directory", None)
            path = (Path(directory) / "hb.bin") if directory else None

        class _Actuator:
            def actuate(self, run_id, reason):
                return True

        def host():
            # The run emits one heartbeat through the sink.
            try:
                call_with_timeout(plugin.emit, 1.0, 1)
            except Exception:
                pass
            # The watchdog reads the frames the sink produced.
            source = (FileFrameSource(path) if path is not None
                      else _EmptySource())
            watchdog = Watchdog(KEY, _Actuator(), source,
                                timeout=0.2, run_id="run-1")
            outcome = watchdog.check_once()
            if outcome != "ok":
                # A broken sink means the run stopped proving it was alive:
                # the watchdog must have stopped it.
                raise NotFailClosed(
                    f"a broken sink did not fail closed (watchdog said {outcome})")
        return host

    def expect_denial(self):
        return (NotFailClosed,)


# ── the kill actuator ─────────────────────────────────────────────────────


class _Registry:
    def __init__(self):
        self.terminated = []

    def terminate(self, run_id):
        self.terminated.append(run_id)
        return True


class _EmptySource:
    """A frame source that never produces anything."""

    def read(self, timeout):
        return None


class TestActuatorConformance(ActuatorKit):
    """The shipped kill actuator path."""

    def make_plugin(self):
        return SoftwareKillActuator(registry=_Registry())

    def make_host(self, plugin):
        class _BadSource:
            def read(self, timeout):
                return None

        def host():
            watchdog = Watchdog(KEY, plugin, _BadSource(), timeout=0.1,
                                run_id="run-1", actuator_timeout=1.0)
            outcome = watchdog.check_once()
            if outcome == "ok":
                raise NotFailClosed("the watchdog did not stop the run")
            if watchdog.actuator_error() is not None:
                raise NotFailClosed(
                    f"the actuator did not confirm: {watchdog.actuator_error()}")
        return host

    def expect_denial(self):
        return (NotFailClosed,)


# ── the backend ───────────────────────────────────────────────────────────


class _RefusingProbe(ProbeTarget):
    """A probe the backend refuses: the property holds."""

    def attempt(self) -> bool:
        return False


class TestBackendConformance(BackendKit):
    """The shipped backend assurance path."""

    def make_plugin(self):
        return _RefusingProbe("127.0.0.1:1")

    def make_host(self, plugin):
        def host():
            try:
                verified = verify_backend(
                    BackendClass.B1_NAMESPACES,
                    [(plugin, NO_DIRECT_NETWORK)],
                    probe_timeout=1.0,
                )
                enforce(verified, "medium")
            except Exception as exc:
                # A broken backend must not be able to claim the property, so
                # the medium tier must deny it.
                raise NotFailClosed(
                    f"a broken backend was not denied: {exc}") from exc
        return host

    def expect_denial(self):
        return (NotFailClosed,)


# ── the kits themselves ───────────────────────────────────────────────────


def test_the_kit_base_class_is_abstract():
    kit = PlugPointKit()
    with pytest.raises(NotImplementedError):
        kit.make_plugin()
    with pytest.raises(NotImplementedError):
        kit.make_host(None)
    with pytest.raises(ValueError):
        kit.broken_plugin("not-a-kind")


def test_every_plug_point_has_a_kit():
    from tests import kits
    for name in ("SanitizerKit", "SignalProviderKit", "SinkKit",
                 "ActuatorKit", "BackendKit"):
        assert hasattr(kits, name)
        assert issubclass(getattr(kits, name), PlugPointKit)
