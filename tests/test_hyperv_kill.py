import json
import os
import re
import time
from pathlib import Path

import pytest

from asl.safety.hyperv_kill import HyperVSupervisor, enforce_all, load_leases


class FakeKill:
    def __init__(self, fail_times=0):
        self.calls = []
        self.fail_times = fail_times

    def __call__(self, vm_name):
        self.calls.append(vm_name)
        if len(self.calls) <= self.fail_times:
            raise RuntimeError("Stop-VM failed")


def test_lease_not_expired_before_deadline():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=60, kill_fn=kill)
    assert sup.lease_expired() is False
    assert kill.calls == []


def test_lease_expires_and_reports_wall_clock_renewal():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=1, kill_fn=kill)
    time.sleep(1.05)
    assert sup.lease_expired() is True
    assert time.time() - sup.last_renewal > sup.max_lease


def test_renew_pushes_deadline_out():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=1, kill_fn=kill)
    for _ in range(3):
        time.sleep(0.4)
        sup.renew()
    assert sup.lease_expired() is False
    assert kill.calls == []


def test_invalid_max_lease_rejected():
    with pytest.raises(ValueError):
        HyperVSupervisor("vm_a", max_lease=0)


def test_hard_kill_runs_once():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=1, kill_fn=kill)
    assert sup.hard_kill("test") is True
    assert sup.hard_kill("again") is True
    assert kill.calls == ["vm_a"]
    assert sup.kill_reason == "test"
    assert sup.kill_completed_at is not None


def test_kill_retry_then_reports_failure():
    kill = FakeKill(fail_times=5)
    sup = HyperVSupervisor("vm_a", max_lease=1, kill_fn=kill)
    assert sup.hard_kill("test") is False
    assert sup.kill_completed_at is None
    assert len(kill.calls) == 2


def test_monitor_loop_kills_within_time_to_kill():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=1, kill_fn=kill, poll_interval=0.1)
    sup.start()
    deadline = time.monotonic() + 4
    while not kill.calls and time.monotonic() < deadline:
        time.sleep(0.05)
    sup.stop()
    assert kill.calls == ["vm_a"]
    assert time.monotonic() - sup.last_renewal < sup.max_lease + 3


def test_monitor_loop_stays_quiet_while_leased():
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=60, kill_fn=kill, poll_interval=0.1)
    sup.start()
    time.sleep(0.4)
    sup.stop()
    assert kill.calls == []


def test_corrupt_clock_counts_as_expired(monkeypatch):
    kill = FakeKill()
    sup = HyperVSupervisor("vm_a", max_lease=5, kill_fn=kill)

    def boom():
        raise RuntimeError("clock unavailable")

    monkeypatch.setattr(sup, "seconds_since_renewal", boom)
    assert sup.lease_expired() is True


def test_enforce_kills_only_stale_leases(tmp_path, monkeypatch):
    state = tmp_path / "leases.json"
    now = time.time()
    state.write_text(
        json.dumps(
            [
                {"vm_name": "vm_fresh", "max_lease": 30, "renewed_at": now},
                {"vm_name": "vm_stale", "max_lease": 1, "renewed_at": now - 30},
                {"vm_name": "vm_no_stamp", "max_lease": 30},
            ]
        )
    )
    calls = []
    monkeypatch.setattr("asl.safety.hyperv_kill.stop_vm_powershell", lambda vm: calls.append(vm))
    results = enforce_all(state)
    killed = {r["vm_name"] for r in results if r["killed"]}
    assert killed == {"vm_stale", "vm_no_stamp"}
    assert set(calls) == {"vm_stale", "vm_no_stamp"}


def test_enforce_reports_failed_kill(tmp_path, monkeypatch):
    state = tmp_path / "leases.json"
    state.write_text(json.dumps([{"vm_name": "vm_stale", "max_lease": 1}]))

    def fail(vm_name):
        raise RuntimeError("Stop-VM refused")

    monkeypatch.setattr("asl.safety.hyperv_kill.stop_vm_powershell", fail)
    results = enforce_all(state)
    assert results[0]["killed"] is False
    assert results[0]["completed_at"] is None


def test_enforce_missing_state_file_is_noop(tmp_path):
    assert enforce_all(tmp_path / "absent.json") == []


def test_load_leases_rejects_non_list_payload(tmp_path):
    state = tmp_path / "leases.json"
    state.write_text(json.dumps({"vm_name": "vm_a"}))
    assert load_leases(state) == []


def test_load_leases_ignores_entries_without_vm_name(tmp_path):
    state = tmp_path / "leases.json"
    state.write_text(json.dumps([{"max_lease": 5}, {"vm_name": ""}, {"vm_name": "vm_a"}]))
    assert [e["vm_name"] for e in load_leases(state)] == ["vm_a"]


# --- shipped host scripts ---------------------------------------------------
# These four are static checks on contrib/windows-hyperv. The Hyper-V boundary
# can only be exercised on a Windows host with the role enabled, so the scripts
# are the artifact CI can actually gate: R5 says the assertion is written where
# the guarantee lives rather than dropped because the runtime is unreachable.

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "contrib" / "windows-hyperv" / "scripts"


def _text(path):
    return path.read_text(encoding="utf-8")


def test_exactly_one_hyperv_kill_module_ships():
    """The contrib shim was a second path into the kill logic; there is one."""
    found = set()
    # Generated and vendored trees are pruned rather than post-filtered: the
    # guarantee is about what ships, and evidence/ alone holds ~70k files.
    skipped = {".git", ".venv", "venv", ".hypothesis", ".ruff_cache", "node_modules",
               "__pycache__", "evidence"}
    for root, dirs, files in os.walk(REPO):
        dirs[:] = [d for d in dirs if d not in skipped]
        if "hyperv_kill.py" in files:
            found.add(Path(root, "hyperv_kill.py").relative_to(REPO).as_posix())
    assert found == {"src/asl/safety/hyperv_kill.py"}, sorted(found)


def test_supervisor_task_locks_down_and_configures_the_task():
    text = _text(SCRIPTS / "04-supervisor-task.ps1")
    executes = re.findall(r"^\s*-Execute\s+(\S+)", text, flags=re.MULTILINE)
    assert executes == ["$PythonExe"], executes
    assert "-m asl.safety.hyperv_kill" in text
    assert "-ExecutionTimeLimit ([TimeSpan]::Zero)" in text
    assert "-RestartCount 999" in text
    assert "-RestartInterval (New-TimeSpan -Minutes 1)" in text
    assert "/inheritance:r" in text, "inherited Users write ACEs survive without it"
    assert "*S-1-5-18:" in text and "*S-1-5-32:" in text


def test_supervisor_task_rechecks_the_lease_after_boot():
    """A one-pass enforcement at startup is not a dead-man switch."""
    text = _text(SCRIPTS / "04-supervisor-task.ps1")
    assert "-RepetitionInterval (New-TimeSpan -Minutes 1)" in text


def test_firewall_script_denies_by_profile_and_not_by_blanket_rule():
    text = _text(SCRIPTS / "03-firewall-rules.ps1")
    assert "-Action Block" not in text, "a Block rule outranks the Allow rule it overlaps"
    assert text.count("New-NetFirewallRule") == 1
    assert "Remove-NetFirewallRule" in text, "hosts already carrying the blanket rule stay locked out"
    assert "-DefaultInboundAction Block" in text
    assert "-LocalPort $GatewayPort" in text and "-RemoteAddress $VMSubnet" in text
