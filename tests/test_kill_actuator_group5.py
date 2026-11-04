"""Regression tests for Group 5, item 5.3.

Two defects:

* :class:`~asl.kill.actuator.SoftwareKillActuator` reported ``stopped=True`` when
  only the kill *state* had been activated. A kill reports what it achieved:
  ``stopped`` follows the run's process alone, and a step that raises is recorded
  on the actuation (exception type, never its message) rather than vanishing --
  the actuation then reports False. That is the contract the committed
  ``tests/test_heartbeat_kill.py`` actuator tests pin.
* :class:`~asl.core.kill.ProcessRegistry.terminate` signalled only the registered
  process, so every descendant the run spawned survived the kill. The core is
  duck-typed on the handle it is given and is kept free of platform process-table
  code, so the fix is the handle: :class:`~asl.kill.actuator.TreeAwareProcess`,
  which stops the run's whole tree and reports what it achieved. The first
  descendant test reproduces the defect against the raw primitive (a plain
  ``Popen.terminate()``); the next asserts the fixed behaviour on the same tree.

Safety: every process here is spawned by this test and killed by its exact pid.
"""

import contextlib
import ctypes
import os
import signal
import subprocess
import sys
import time
from ctypes import wintypes
from unittest import mock

import pytest

from asl.core.kill import ProcessRegistry
from asl.kill.actuator import SoftwareKillActuator, TreeAwareProcess, TreeKillError
from asl.sandbox import process as sandbox_module
from asl.sandbox.process import TreeKillResult, kill_process_tree

_PARENT_SCRIPT = """
import subprocess, sys
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
with open(sys.argv[1], "w", encoding="ascii") as handle:
    handle.write(str(child.pid))
child.wait()
"""


def _alive(pid: int) -> bool:
    """Whether this pid is still running. Non-destructive: it never signals a process."""
    if os.name == "nt":
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        try:
            code = wintypes.DWORD()
            if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
                return True
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _kill(pid: int) -> None:
    """Kill one pid this test spawned, by that exact pid."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, timeout=10)
        return
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGKILL)


def _spawn_tree(tmp_path):
    """A parent process that spawns a child of its own; returns (parent Popen, child pid)."""
    pidfile = tmp_path / "child.pid"
    proc = subprocess.Popen(
        [sys.executable, "-c", _PARENT_SCRIPT, str(pidfile)],
        # A fresh session makes the run its own process-group leader on POSIX, so
        # the group the fix kills is the run's tree and nothing else.
        start_new_session=(os.name != "nt"),
    )
    deadline = time.monotonic() + 30
    while True:
        # The pid file is opened before the pid is written, so "it exists" is not
        # "it has a pid": read until a number appears, or give up honestly.
        text = pidfile.read_text(encoding="ascii").strip() if pidfile.exists() else ""
        if text.isdigit():
            return proc, int(text)
        if time.monotonic() > deadline or proc.poll() is not None:
            _kill(proc.pid)
            raise AssertionError("the spawned parent never reported its child pid")
        time.sleep(0.05)


def _reap(proc) -> None:
    try:
        proc.wait(timeout=10)
    except Exception:
        _kill(proc.pid)


# ── SoftwareKillActuator tests ──────────────────────────────────────────────


def test_actuator_stopped_true_only_after_terminate_succeeds():
    """stopped=True only when terminate() returns True."""
    registry = mock.Mock()
    registry.terminate.return_value = True
    kill_state = mock.Mock()

    actuator = SoftwareKillActuator(registry=registry, kill_state=kill_state)
    result = actuator.actuate("run-1", "test")

    assert result is True
    registry.terminate.assert_called_once_with("run-1")
    kill_state.activate.assert_called_once_with("test")


def test_actuator_stopped_false_when_terminate_fails():
    """stopped=False when terminate() returns False."""
    registry = mock.Mock()
    registry.terminate.return_value = False
    kill_state = mock.Mock()

    actuator = SoftwareKillActuator(registry=registry, kill_state=kill_state)
    result = actuator.actuate("run-1", "test")

    assert result is False
    # kill_state should still be activated (fallback halt)
    kill_state.activate.assert_called_once_with("test")


def test_a_failing_terminate_is_recorded_and_reports_no_success():
    """A terminate() that throws is written down, and the kill reports failure."""
    registry = mock.Mock()
    registry.terminate.side_effect = OSError("process gone")
    kill_state = mock.Mock()
    actuator = SoftwareKillActuator(registry=registry, kill_state=kill_state)
    assert actuator.actuate("run-1", "test") is False
    event = actuator.actuations()[0]
    assert event["stopped"] is False
    assert event["errors"] == ["terminate: OSError"]
    # The message -- a path, a handle, a host -- is not copied into the record.
    assert "process gone" not in repr(event)
    kill_state.activate.assert_called_once_with("test")


def test_a_failing_kill_state_is_recorded_and_does_not_invent_a_stop():
    """The process was stopped, so the kill says so, and the failed step is named."""
    registry = mock.Mock()
    registry.terminate.return_value = True
    kill_state = mock.Mock()
    kill_state.activate.side_effect = RuntimeError("state store unwritable")
    actuator = SoftwareKillActuator(registry=registry, kill_state=kill_state)
    assert actuator.actuate("run-1", "test") is True
    event = actuator.actuations()[0]
    assert event["stopped"] is True
    assert event["errors"] == ["kill_state: RuntimeError"]
    assert "state store unwritable" not in repr(event)


# ── descendant killing ──────────────────────────────────────────────────────


def test_plain_terminate_leaves_descendants_alive_reproduction(tmp_path):
    """[REPRODUCE FIRST] Signalling only the registered process does not stop a run.

    This is the defect as it was: a parent terminated with the primitive
    ``ProcessRegistry`` used to call leaves its child running -- resources held,
    boundary still open.
    """
    proc, child_pid = _spawn_tree(tmp_path)
    try:
        proc.terminate()
        _reap(proc)
        assert _alive(child_pid), (
            "the reproduction did not reproduce: the raw primitive already killed "
            "the descendant, so the test below would prove nothing"
        )
    finally:
        _kill(child_pid)
        _kill(proc.pid)


def test_registry_terminate_kills_parent_and_descendant(tmp_path):
    """A tree-aware handle takes the whole run: the process and the child it spawned."""
    proc, child_pid = _spawn_tree(tmp_path)
    handle = TreeAwareProcess(proc)
    registry = ProcessRegistry(grace_seconds=2.0)
    registry.register("run-tree", handle)
    try:
        assert registry.terminate("run-tree") is True
        _reap(proc)
        deadline = time.monotonic() + 15
        while _alive(child_pid) and time.monotonic() < deadline:
            time.sleep(0.1)
        assert not _alive(proc.pid), "the run's own process survived terminate()"
        assert not _alive(child_pid), "a descendant survived terminate(): the run is not stopped"
        # And it says so honestly: the mechanism it used reached the whole tree.
        assert handle.outcomes[-1].tree_covered is True
        assert handle.outcomes[-1].mechanism in ("taskkill", "process-group")
    finally:
        _kill(child_pid)
        _kill(proc.pid)


def test_handle_refuses_a_process_it_cannot_identify():
    """No real pid means no tree: the handle is refused at once, not used later."""
    with pytest.raises(ValueError, match="real pid"):
        TreeAwareProcess(object())
    with pytest.raises(ValueError, match="real pid"):
        TreeAwareProcess(mock.Mock(pid=None))


def test_handle_raises_when_the_tree_was_only_partly_reached(monkeypatch):
    """A stop that reached one pid and not its descendants is reported as a failure.

    ``tree_covered=False`` is what the real code returns for a run that was not
    spawned in its own process group; the kill may not launder that into a success.
    """
    monkeypatch.setattr(
        "asl.kill.actuator.kill_process_tree",
        lambda pid, **kwargs: TreeKillResult(True, False, "pid-only"),
    )
    proc = mock.Mock(pid=4242)
    proc.poll.return_value = 0
    handle = TreeAwareProcess(proc)
    with pytest.raises(TreeKillError, match="descendants may still be running"):
        handle.terminate()
    assert handle.outcomes[-1].mechanism == "pid-only"


def test_handle_raises_when_the_run_survives(monkeypatch):
    """A run that is still running is never recorded as stopped."""
    monkeypatch.setattr(
        "asl.kill.actuator.kill_process_tree",
        lambda pid, **kwargs: TreeKillResult(False, True, "taskkill"),
    )
    proc = mock.Mock(pid=4242)
    proc.poll.return_value = None
    with pytest.raises(TreeKillError, match="survived a taskkill kill"):
        TreeAwareProcess(proc).terminate()


@pytest.mark.skipif(os.name == "nt", reason="process groups do not exist on Windows")
def test_a_run_that_leads_no_group_is_stopped_alone_and_says_so(tmp_path):
    """The POSIX fallback refuses to kill a group it does not own.

    This child shares the test session's process group, so a group kill would take
    the whole session down; the honest result is a pid-only stop whose tree is not
    covered -- which the handle then reports as an incomplete kill.
    """
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    handle = TreeAwareProcess(proc)
    try:
        with pytest.raises(TreeKillError, match="descendants may still be running"):
            handle.terminate()
        assert handle.outcomes[-1].mechanism == "pid-only"
        assert _alive(proc.pid) is False
    finally:
        _reap(proc)
        _kill(proc.pid)
        assert _alive(os.getpid()), "the test session itself was signalled"


def test_kill_process_tree_never_targets_the_caller_or_its_parent():
    """A kill actuator that stops its own caller has ended containment, not a run."""
    with pytest.raises(ValueError, match="performing the kill"):
        kill_process_tree(os.getpid())
    with pytest.raises(ValueError, match="parent of the process"):
        kill_process_tree(os.getppid())
    assert _alive(os.getpid())


@pytest.mark.skipif(os.name == "nt", reason="EPERM and ESRCH are distinct only on POSIX")
def test_a_process_that_is_not_ours_to_signal_is_still_alive(monkeypatch):
    """Only "no such process" means stopped: a refused signal means a live run.

    Reading EPERM as "gone" would let a kill report a stop it never performed on a
    process owned by another user.
    """
    import asl.sandbox.process as sandbox_module

    def refused(pid, sig):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(sandbox_module.os, "kill", refused)
    assert sandbox_module.pid_is_alive(4242) is True


def test_kill_process_tree_refuses_a_pid_that_is_not_one():
    for bad in (0, -1, None, "4242", True, 1.5):
        with pytest.raises(ValueError, match="positive integer"):
            kill_process_tree(bad)


def _unopenable_pid():
    """A pid the operating system itself reports as absent, or None if there is none.

    Chosen through the raw OS call, never through the code under test, so the
    assertion below is a comparison and not a tautology.
    """
    for candidate in (2**31 - 2, 2**22 - 1, 999_999):
        if os.name == "nt":
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.OpenProcess(0x1000, False, candidate)
            if handle:
                kernel32.CloseHandle(handle)
                continue
            return candidate
        try:
            os.kill(candidate, 0)
        except ProcessLookupError:
            return candidate
        except OSError:
            continue
    return None


def test_a_pid_that_does_not_exist_is_not_alive():
    """The probe's negative case: an unopenable pid is gone, not "still running"."""
    pid = _unopenable_pid()
    if pid is None:
        pytest.skip("every reserved probe pid on this host names a live process")
    result = kill_process_tree(pid, grace_seconds=0.2)
    assert result.mechanism == "already-stopped"
    assert result.parent_stopped is True
    assert result.tree_covered is False, "an absent pid proved nothing about its descendants"


@pytest.mark.skipif(
    os.name != "nt", reason="the taskkill exit status is a Windows mechanism"
)
def test_a_taskkill_that_failed_is_not_reported_as_a_covered_tree(tmp_path):
    """taskkill's exit status decides the claim, not the request.

    The kill is never issued here: the process is this test's own child, it stays
    alive, and the result must say so on both counts.
    """
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    calls = []

    def refused(argv, **kwargs):
        calls.append(argv)
        return mock.Mock(returncode=1)

    with mock.patch("asl.sandbox.process.subprocess.run", side_effect=refused):
        result = kill_process_tree(proc.pid, grace_seconds=0.2)
    try:
        assert calls == [["taskkill", "/F", "/T", "/PID", str(proc.pid)]]
        assert result.mechanism == "taskkill"
        assert result.tree_covered is False, "a failed taskkill claimed the whole tree"
        assert result.parent_stopped is False, "a live child was reported as stopped"
        assert result.complete is False
    finally:
        _kill(proc.pid)
        _reap(proc)


def test_a_pid_that_is_already_gone_is_not_claimed_as_a_covered_tree(tmp_path):
    """Nothing was there to kill, so the run is stopped -- but the tree is unverified."""
    proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.exit(0)"])
    proc.wait(timeout=30)
    result = kill_process_tree(proc.pid)
    assert result.parent_stopped is True
    assert result.mechanism == "already-stopped"
    assert result.tree_covered is False
    assert result.complete is False


def test_registry_terminate_reports_no_run_for_an_unknown_id():
    registry = ProcessRegistry()
    assert registry.terminate("never-registered") is False
