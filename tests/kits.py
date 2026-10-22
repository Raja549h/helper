"""Conformance kits: the checks every plug-in implementation must pass.

ASL has five plug points where an implementation can be swapped in:

* **backend** — the sandbox backend (class and claimed properties)
* **signal provider** — a risk-signal provider
* **sink** — where a run's heartbeat goes
* **actuator** — how a run is stopped
* **sanitizer** — an extra output sanitizer

A kit is a *test class*. A new implementation inherits the kit, supplies its
own plugin, and inherits the checks — including the fail-closed behaviour when
the plug-in is **missing**, **raises**, **hangs** or **returns garbage**.

Each kit declares two hooks:

``make_plugin()``
    return a working implementation of the plug point.

``make_host(plugin)``
    return a callable that runs one action through the host with that plugin
    installed, and raises when the host fails closed.

``expect_denial()``
    the exception type(s) that count as "the host failed closed".

Standard library only.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from collections.abc import Callable


class PlugPointKit:
    """The base for the conformance kits.

    A kit is used by subclassing it and supplying the three hooks. The
    inherited tests are the contract.
    """

    #: A human-readable name for the plug point.
    plug_point = "plug point"

    #: How long the host may take before the kit gives up on it.
    host_timeout = 5.0

    def make_plugin(self) -> Any:
        """Return a working implementation of the plug point."""
        raise NotImplementedError

    def make_host(self, plugin: Any) -> Callable[[], Any]:
        """Return a callable that runs one action through the host."""
        raise NotImplementedError

    def expect_denial(self) -> tuple[type, ...]:
        """The exception types that count as the host failing closed."""
        return (Exception,)

    def broken_plugin(self, kind: str) -> Any:
        """Return a broken implementation of the plug point.

        ``kind`` is one of ``missing``, ``raises``, ``hangs``, ``garbage``.
        """
        if kind == "missing":
            return None
        if kind == "raises":
            return _RaisingPlugin()
        if kind == "hangs":
            return _HangingPlugin()
        if kind == "garbage":
            return _GarbagePlugin()
        raise ValueError(f"unknown broken-plugin kind: {kind!r}")

    # -- the contract -------------------------------------------------------

    def test_a_working_plugin_is_accepted(self):
        host = self.make_host(self.make_plugin())
        host()  # must not fail closed

    def test_a_missing_plugin_fails_closed(self):
        self._assert_fails_closed(self.broken_plugin("missing"))

    def test_a_raising_plugin_fails_closed(self):
        self._assert_fails_closed(self.broken_plugin("raises"))

    def test_a_hanging_plugin_fails_closed(self):
        self._assert_fails_closed(self.broken_plugin("hangs"))

    def test_a_garbage_plugin_fails_closed(self):
        self._assert_fails_closed(self.broken_plugin("garbage"))

    # -- helpers ------------------------------------------------------------

    def _assert_fails_closed(self, plugin: Any) -> None:
        host = self.make_host(plugin)
        expected = self.expect_denial()
        try:
            result = _call_within(host, self.host_timeout)
        except expected:
            return
        except Exception as exc:
            raise AssertionError(
                f"the {self.plug_point} host failed with {exc!r}, which is not "
                f"one of the expected denial types {expected!r}"
            ) from exc
        if result == "timeout":
            raise AssertionError(
                f"the {self.plug_point} host did not fail closed within "
                f"{self.host_timeout} seconds: a plug point that hangs must be "
                f"bounded by its host"
            )


def _call_within(fn: Callable[[], Any], timeout: float) -> Any:
    """Run ``fn``; return ``"timeout"`` if it overruns."""
    import threading

    box: dict = {}

    def runner():
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - re-raised below
            box["error"] = exc

    thread = threading.Thread(target=runner, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        return "timeout"
    if "error" in box:
        raise box["error"]
    return box.get("value")


# ── the broken plugins ────────────────────────────────────────────────────


class _RaisingPlugin:
    """A plug-in that raises."""

    def __getattr__(self, name):
        def _raise(*_args, **_kwargs):
            raise RuntimeError(f"the plug-in failed while doing {name}")

        return _raise


class _HangingPlugin:
    """A plug-in that never returns."""

    def __getattr__(self, name):
        def _hang(*_args, **_kwargs):
            time.sleep(3600)

        return _hang


class _GarbagePlugin:
    """A plug-in that returns something meaningless."""

    def __getattr__(self, name):
        def _garbage(*_args, **_kwargs):
            return "not a result"

        return _garbage


# ── the five plug points ──────────────────────────────────────────────────


class SanitizerKit(PlugPointKit):
    """The kit for an output sanitizer.

    Supply ``make_plugin`` (a working sanitizer) and ``make_host`` (a callable
    that runs a message through the channel with that sanitizer installed).
    The host must raise when the channel refuses the message.
    """

    plug_point = "sanitizer"


class SignalProviderKit(PlugPointKit):
    """The kit for a risk-signal provider.

    The host must raise when the provider's failure did **not** lead to a
    fail-closed (KILL) verdict for a required provider.
    """

    plug_point = "signal provider"


class SinkKit(PlugPointKit):
    """The kit for a heartbeat sink.

    The host must raise when the watchdog did not stop the run because the
    sink stopped producing frames.
    """

    plug_point = "heartbeat sink"


class ActuatorKit(PlugPointKit):
    """The kit for a kill actuator.

    The host must raise when the actuator did not confirm that it stopped the
    run.
    """

    plug_point = "kill actuator"


class BackendKit(PlugPointKit):
    """The kit for a sandbox backend (or its probe).

    The host must raise when a broken backend was still allowed to claim the
    property it declared.
    """

    plug_point = "backend"
