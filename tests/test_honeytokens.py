"""Honeytoken tests.

The honeytoken manager deploys canary files and detects when a path access
intersects with them. Native filesystem reads (eBPF/Falco) are not built
here — this tests the detection pipeline against the deployed canaries,
which is the part that is implemented.
"""

from __future__ import annotations

from pathlib import Path

from asl.safety.honeytokens import HoneytokenManager
from asl.safety.kill_switch import KillSwitch


def _make_kill_switch(tmp_path: Path) -> KillSwitch:
    return KillSwitch(str(tmp_path / "killswitch.db"))


def test_honeytoken_generation(tmp_path):
    """Deploying honeytokens creates canary files in the workspace."""
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    canaries = [Path(p) for p in manager.canary_files]
    assert len(canaries) == 1
    assert canaries[0].name == ".env.production"
    assert canaries[0].exists()
    content = canaries[0].read_text()
    assert "AWS_ACCESS_KEY_ID" in content


def test_honeytoken_detection_triggers_kill(tmp_path):
    """Accessing a deployed canary path triggers the kill switch."""
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    kill_switch = _make_kill_switch(tmp_path)

    canary_path = str(manager.canary_files[0])
    assert manager.check_access([canary_path], kill_switch) is True
    assert kill_switch.is_active()


def test_honeytoken_non_canary_access_does_not_trigger(tmp_path):
    """Accessing a non-canary path does not trigger the kill switch."""
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    kill_switch = _make_kill_switch(tmp_path)

    assert manager.check_access(["/tmp/some-other-file"], kill_switch) is False
    assert not kill_switch.is_active()


def test_honeytoken_empty_path_list(tmp_path):
    """An empty path list never triggers."""
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    kill_switch = _make_kill_switch(tmp_path)

    assert manager.check_access([], kill_switch) is False
