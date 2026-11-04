"""Regression tests for Group 5, item 5.2: safety/supervisor.py.

Defects fixed:
- container_id validated against docker names/IDs (^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$,
  never leading "-")
- lease age measured with time.monotonic(), so a wall-clock jump cannot expire it
- docker kill runs with ["docker","kill","--",container_id] and timeout=10
- "HARD KILL executed" logged only when returncode == 0
- a host with no docker says so loudly instead of saying nothing and looking clean
- hard_kill() returns whether the container was actually stopped
- the module docstring no longer claims a network-disconnect step that never ran
"""

import subprocess
from unittest import mock

import pytest

from asl.safety.supervisor import LeaseSupervisor


def test_container_id_rejects_leading_dash():
    """container_id must never start with '-'."""
    with pytest.raises(ValueError, match="must not start with '-'"):
        LeaseSupervisor("-oProxyCommand=evil")


def test_container_id_rejects_invalid_chars():
    """container_id must match the docker name/id pattern."""
    with pytest.raises(ValueError, match="invalid"):
        LeaseSupervisor("bad container!")


def test_container_id_rejects_empty():
    with pytest.raises(ValueError, match="empty"):
        LeaseSupervisor("")


def test_container_id_accepts_valid():
    """Valid docker container IDs/names are accepted."""
    for cid in ("abc123", "my_container", "container-name", "a" * 127, "A1.b-c_d"):
        sup = LeaseSupervisor(cid)
        assert sup.container_id == cid


def test_container_id_max_length():
    """129 characters is too long (max 128 total: 1 + 127)."""
    with pytest.raises(ValueError, match="invalid"):
        LeaseSupervisor("a" * 129)


def test_a_wall_clock_jump_does_not_expire_the_lease(monkeypatch):
    """The lease ages on the monotonic clock only.

    A source grep for "monotonic" would not fail if the comparison used
    ``time.time``; this does: the wall clock leaps ten hours ahead while no real
    time passes, and a wall-clock supervisor would kill the container.
    """
    import asl.safety.supervisor as sup_mod

    class FakeTime:
        def __init__(self):
            self.mono = 1000.0
            self.wall = 1_700_000_000.0
            self.iterations = 0

        def monotonic(self):
            return self.mono

        def time(self):
            return self.wall

        def sleep(self, seconds):
            self.iterations += 1
            self.mono += seconds
            if self.iterations >= 3:
                self._supervisor._running = False

    clock = FakeTime()
    monkeypatch.setattr(sup_mod, "time", clock)
    monkeypatch.setattr(sup_mod, "subprocess_run_docker_available", lambda: True)
    monkey = mock.Mock()
    monkeypatch.setattr(sup_mod.subprocess, "run", monkey)

    supervisor = sup_mod.LeaseSupervisor("valid-container", max_lease_seconds=5)
    clock._supervisor = supervisor
    clock.wall += 36_000.0  # an NTP jump of an hour, no monotonic movement
    supervisor._running = True
    supervisor._monitor_loop()

    assert supervisor._running is False, "the loop never ran to completion"
    assert monkey.called is False, "a wall-clock jump expired a monotonic lease"


def test_the_lease_does_expire_when_real_time_passes(monkeypatch):
    import asl.safety.supervisor as sup_mod

    class FakeTime:
        def __init__(self):
            self.mono = 1000.0

        def monotonic(self):
            return self.mono

        def time(self):
            return 1_700_000_000.0

        def sleep(self, seconds):
            self.mono += seconds

    clock = FakeTime()
    monkeypatch.setattr(sup_mod, "time", clock)
    monkeypatch.setattr(sup_mod, "subprocess_run_docker_available", lambda: True)
    runs = mock.Mock(return_value=mock.Mock(returncode=0, stderr=b""))
    monkeypatch.setattr(sup_mod.subprocess, "run", runs)

    supervisor = sup_mod.LeaseSupervisor("valid-container", max_lease_seconds=5)
    supervisor._running = True
    supervisor._monitor_loop()

    assert runs.called is True, "a renewal-free lease must end in a hard kill"


def test_hard_kill_reports_success():
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=0)
        assert sup.hard_kill(reason="test") is True


def test_hard_kill_reports_docker_failure_as_not_killed(caplog):
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=1, stderr=b"Error: no such container")
        with caplog.at_level("INFO"):
            assert sup.hard_kill(reason="test") is False
        assert not any("HARD KILL executed" in r.message for r in caplog.records)


def test_no_docker_is_reported_as_no_containment(caplog):
    """Silence here is the defect: a host without docker killed nothing and said nothing."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=False
    ):
        with caplog.at_level("INFO"):
            assert sup.hard_kill(reason="Lease expired (Dead-man's switch)") is False
    assert mock_run.called is False
    assert caplog.records, "the supervisor had no way to stop the run and stayed quiet"
    assert any(
        r.levelname in {"ERROR", "CRITICAL"} and "not" in r.message.lower()
        for r in caplog.records
    ), [r.message for r in caplog.records]


def test_failure_logs_quote_no_command_detail(caplog):
    """The reason is operator text; the argv is not repeated into the log."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.side_effect = subprocess.TimeoutExpired(
            ["docker", "kill", "--", "valid-container", "--secret-flag"], 10
        )
        with caplog.at_level("ERROR"):
            assert sup.hard_kill(reason="test") is False
    joined = " ".join(r.message for r in caplog.records)
    assert "--secret-flag" not in joined
    assert "secret-flag" not in joined
    assert "Traceback" not in joined


def test_hard_kill_does_not_claim_a_network_disconnect():
    """The only command this supervisor runs is docker kill."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=0)
        sup.hard_kill(reason="test")
    for call in mock_run.call_args_list:
        assert call.args[0] == ["docker", "kill", "--", "valid-container"]


def test_hard_kill_uses_timeout_and_double_dash():
    """hard_kill runs ['docker', 'kill', '--', container_id] with timeout=10."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=0)
        sup.hard_kill(reason="test")
        mock_run.assert_any_call(
            ["docker", "kill", "--", "valid-container"],
            capture_output=True,
            timeout=10,
        )


def test_hard_kill_logs_only_on_success(caplog):
    """'HARD KILL executed' is logged only when returncode == 0."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=0)
        with caplog.at_level("INFO"):
            sup.hard_kill(reason="test")
        assert any("HARD KILL executed" in r.message for r in caplog.records)


def test_hard_kill_no_log_on_failure(caplog):
    """No 'HARD KILL executed' log when docker returns non-zero."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.return_value = mock.Mock(returncode=1)
        with caplog.at_level("INFO"):
            sup.hard_kill(reason="test")
        assert not any("HARD KILL executed" in r.message for r in caplog.records)


def test_hard_kill_logs_failures_loudly(caplog):
    """Failures are logged loudly, not swallowed."""
    sup = LeaseSupervisor("valid-container")
    with mock.patch.object(subprocess, "run") as mock_run, mock.patch(
        "asl.safety.supervisor.subprocess_run_docker_available", return_value=True
    ):
        mock_run.side_effect = subprocess.TimeoutExpired("docker kill", 10)
        with caplog.at_level("ERROR"):
            sup.hard_kill(reason="test")
        assert any("timed out" in r.message.lower() for r in caplog.records)
