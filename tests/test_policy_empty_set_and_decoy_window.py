"""Group 3 extras: an empty rule set is still default-deny, and the decoy window
is testable without a second loopback address.

(a) ``policies/default.yaml`` now carries ``rules: []`` because a catch-all DENY
    rule is a global block under deny-overrides. That is only safe if the engine
    itself denies when no rule matches -- these tests pin that.
(b) ``host_decoy`` counting is pure logic over an injected clock and injected
    source addresses, so it is covered on a single-IP Windows host.
"""

import os
from pathlib import Path

import pytest
import yaml

from asl.models import ToolCallRequest
from asl.policy.engine import PolicyEngine
from asl.policy.models import ActionType
from asl.safety.host_decoy import HostDecoy
from asl.safety.kill_switch import KillSwitch


def _engine(policy_dir: Path, rules: list[dict] | None = None) -> PolicyEngine:
    policy_dir.mkdir(parents=True, exist_ok=True)
    if rules is not None:
        (policy_dir / "empty.yaml").write_text(
            yaml.safe_dump({"version": "1.0", "name": "empty", "rules": rules}), encoding="utf-8"
        )
    return PolicyEngine(policy_dir=str(policy_dir))


def _request(tool="read_file", arguments=None):
    return ToolCallRequest(
        tool_name=tool, arguments=arguments or {}, agent_id="agent-1", task_description="task"
    )


@pytest.mark.parametrize(
    "tool, arguments",
    [
        ("read_file", {"path": "a.txt"}),
        ("delete_file", {"path": "a.txt"}),
        ("send_email", {"to": "someone@example.com", "body": "hi"}),
        ("execute_shell", {"cmd": "rm -rf /"}),
        ("anything_at_all", {}),
    ],
)
def test_no_policy_files_denies_every_call(tmp_path, tool, arguments):
    engine = _engine(tmp_path / "policies", rules=None)
    action, reason = engine.evaluate(_request(tool, arguments))
    assert action == ActionType.DENY
    assert reason, "a denial must say why"


def test_explicitly_empty_rule_set_denies_every_call(tmp_path):
    engine = _engine(tmp_path / "policies", rules=[])
    action, _ = engine.evaluate(_request("delete_file", {"path": "x"}))
    assert action == ActionType.DENY


def test_unmatched_rule_denies(tmp_path):
    engine = _engine(
        tmp_path / "policies",
        rules=[
            {
                "id": "only-read",
                "description": "read only",
                "match": {"tool": "read_file"},
                "action": "allow",
            }
        ],
    )
    assert engine.evaluate(_request("read_file"))[0] == ActionType.ALLOW
    assert engine.evaluate(_request("delete_file"))[0] == ActionType.DENY


def test_the_shipped_default_policy_denies(tmp_path):
    """The repository's own policy directory must not turn into allow-everything."""
    engine = PolicyEngine(policy_dir=str(Path("policies")))
    action, _ = engine.evaluate(_request("execute_shell", {"cmd": "calc.exe"}))
    assert action == ActionType.DENY


# ---------------------------------------------------------------------------
# (b) decoy window and escalation, driven by injected sources and a fake clock
# ---------------------------------------------------------------------------


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


class RecordingKillSwitch:
    def __init__(self):
        self.reasons = []

    def activate(self, reason="manual"):
        self.reasons.append(reason)


def _decoy(clock=None, **kwargs):
    clock = clock or FakeClock()
    settings = {"min_probes": 3, "window_seconds": 60.0, "escalation_sources": 3}
    settings.update(kwargs)
    decoy = HostDecoy(
        host_ip="127.0.0.1",
        decoy_ports=[0],
        kill_switch=RecordingKillSwitch(),
        clock=clock,
        **settings,
    )
    return decoy, clock


def test_one_probe_never_quarantines():
    decoy, _ = _decoy()
    decoy.note_probe("10.0.0.1")
    assert decoy.quarantined_sources == frozenset()
    assert decoy.kill_switch.reasons == []


def test_n_probes_inside_the_window_quarantine_that_source_only():
    decoy, _ = _decoy()
    for _ in range(3):
        decoy.note_probe("10.0.0.1")
    assert decoy.quarantined_sources == frozenset({"10.0.0.1"})
    assert decoy.kill_switch.reasons == [], "one source must not halt the range"


def test_probes_outside_the_window_do_not_accumulate():
    decoy, clock = _decoy(window_seconds=60.0)
    for _ in range(5):
        decoy.note_probe("10.0.0.1")
        clock.advance(61.0)
    assert decoy.quarantined_sources == frozenset()
    assert decoy.probe_count("10.0.0.1") <= 1


def test_escalation_needs_enough_distinct_sources():
    decoy, _ = _decoy(escalation_sources=3)
    for source in ("10.0.0.1", "10.0.0.2", "10.0.0.3"):
        for _ in range(3):
            decoy.note_probe(source)
    assert len(decoy.quarantined_sources) == 3
    assert len(decoy.kill_switch.reasons) == 1, "escalation must fire exactly once"


def test_two_sources_do_not_escalate():
    decoy, _ = _decoy(escalation_sources=3)
    for source in ("10.0.0.1", "10.0.0.2"):
        for _ in range(3):
            decoy.note_probe(source)
    assert decoy.kill_switch.reasons == []


def test_further_probes_from_a_quarantined_source_do_not_re_escalate():
    decoy, _ = _decoy(escalation_sources=1)
    decoy.note_probe("10.0.0.1")
    decoy.note_probe("10.0.0.1")
    decoy.note_probe("10.0.0.1")
    assert len(decoy.kill_switch.reasons) == 1
    for _ in range(5):
        decoy.note_probe("10.0.0.1")
    assert len(decoy.kill_switch.reasons) == 1


def test_source_store_is_bounded_and_fails_closed():
    decoy, _ = _decoy(max_sources=4, min_probes=5, escalation_sources=99)
    for index in range(10):
        decoy.note_probe(f"10.0.0.{index}")
    tracked = decoy.source_count()
    assert tracked <= 8, f"the decoy tracked {tracked} sources past its bound"
    # A flood of new identities must not launder the detector: the overflow is
    # quarantined rather than forgotten.
    assert decoy.quarantined_sources, "an overflowing source store failed open"


def test_stale_sources_are_evicted():
    decoy, clock = _decoy(window_seconds=10.0)
    for index in range(20):
        decoy.note_probe(f"10.0.0.{index}")
    clock.advance(11.0)
    for index in range(20):
        decoy.note_probe(f"10.1.0.{index}")
    assert decoy.source_count() <= 24, "stale sources were never pruned"


def test_decoy_never_prints(capsys):
    decoy, _ = _decoy(escalation_sources=1)
    for _ in range(3):
        decoy.note_probe("10.0.0.1")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
