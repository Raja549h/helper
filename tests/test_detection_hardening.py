"""Group 2, items 2.4-2.6 -- honeytokens, circuit breaker, host decoy.

R1: every test here was written against the shipped code and failed before the
fix. All three modules sit on the security path, so none of them may print, and
none of them may escalate a single misbehaving agent into a global halt.
"""

from __future__ import annotations

import os
import socket
import stat
import time
from pathlib import Path

import pytest

from asl.core.tokens import TokenAuthority
from asl.gateway.core import Gateway
from asl.models import ToolCallRequest
from asl.policy.models import ActionType
from asl.safety.circuit_breaker import CircuitBreaker
from asl.safety.honeytokens import HoneytokenManager
from asl.safety.host_decoy import HostDecoy
from asl.safety.kill_switch import KillSwitch


@pytest.fixture
def ks(tmp_path: Path) -> KillSwitch:
    return KillSwitch(db_path=str(tmp_path / "kill.db"))


def wait_for(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


# ── 2.4 honeytokens ──────────────────────────────────────────────────────────


def test_canary_is_not_the_documented_example_key(tmp_path):
    """AKIAIOSFODNN7EXAMPLE is in every scanner's signature list.

    A canary everyone already knows is not a tripwire: the reader that holds it
    recognises it as bait and never bites.
    """
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    text = Path(manager.canary_files[0]).read_text(encoding="utf-8")
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "wJalrXUtnFEMI" not in text


def test_canary_is_unique_per_deployment(tmp_path):
    a = HoneytokenManager(tmp_path / "a")
    b = HoneytokenManager(tmp_path / "b")
    a.deploy_honeytokens()
    b.deploy_honeytokens()
    first = Path(a.canary_files[0]).read_text(encoding="utf-8")
    second = Path(b.canary_files[0]).read_text(encoding="utf-8")
    assert first != second
    assert "AWS_ACCESS_KEY_ID" in first


@pytest.fixture
def kill(tmp_path: Path) -> KillSwitch:
    return KillSwitch(db_path=str(tmp_path / "killswitch.db"))


def test_canary_detection_follows_equivalent_paths(tmp_path, kill):
    """Compare canonical paths, not strings.

    Exact string equality meant ``workspace/./.env.production`` (or any other
    equivalent route to the canary) read as an innocent access.
    """
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    canary = Path(manager.canary_files[0])
    equivalent = os.path.join(str(tmp_path), ".", canary.name)
    # pathlib folds "." away in .parts, so assert on the raw spelling instead:
    # a different string that resolves to the same inode.
    assert f"{os.sep}.{os.sep}{canary.name}" in equivalent
    assert equivalent != str(canary)
    assert manager.check_access([equivalent], kill) is True
    assert kill.is_active()


@pytest.mark.skipif(os.name != "nt", reason="case-insensitive comparison is Windows-specific")
def test_canary_detection_is_case_insensitive_on_windows(tmp_path, kill):
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    canary = Path(manager.canary_files[0])
    assert manager.check_access([str(canary).upper()], kill) is True


def test_canary_detection_does_not_echo_the_secret(tmp_path, kill, capsys, caplog):
    """No print on the security path, and never the canary's contents."""
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    secret_line = [
        line for line in Path(manager.canary_files[0]).read_text(encoding="utf-8").splitlines()
        if "SECRET" in line
    ]
    with caplog.at_level("CRITICAL"):
        manager.check_access([str(manager.canary_files[0])], kill)
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
    assert secret_line
    for line in secret_line:
        assert line.split("=")[-1] not in caplog.text


def test_a_real_file_always_triggers_before_a_lookalike(tmp_path, kill):
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    assert manager.check_access([str(tmp_path / "unrelated.txt")], kill) is False
    assert not kill.is_active()


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes are not enforced on Windows")
def test_canary_file_is_not_world_readable(tmp_path):
    manager = HoneytokenManager(tmp_path)
    manager.deploy_honeytokens()
    mode = stat.S_IMODE(os.stat(manager.canary_files[0]).st_mode)
    assert mode & 0o077 == 0


# ── 2.5 circuit breaker ──────────────────────────────────────────────────────


def test_an_allowed_call_does_not_reset_the_failure_window(ks):
    """Denials accumulate regardless of what happened in between.

    ``record_success`` cleared the counter, so an agent that alternated one
    allowed call with denials could never be stopped -- the cheapest possible
    bypass of the breaker.
    """
    breaker = CircuitBreaker(ks, max_consecutive_failures=3)
    breaker.record_denial("a1")
    breaker.record_denial("a1")
    breaker.record_success("a1")
    breaker.record_denial("a1")
    assert breaker.is_quarantined("a1") is True


def test_a_breached_agent_is_quarantined_without_halting_everyone(ks):
    breaker = CircuitBreaker(ks, max_consecutive_failures=3)
    for _ in range(3):
        breaker.record_denial("a1")
    assert breaker.is_quarantined("a1") is True
    assert ks.is_active() is False


def test_other_agents_keep_working_while_one_is_quarantined(ks):
    breaker = CircuitBreaker(ks, max_consecutive_failures=3)
    for _ in range(3):
        breaker.record_denial("a1")
    assert breaker.is_quarantined("a2") is False


def test_global_kill_requires_an_explicit_escalation_threshold(ks):
    breaker = CircuitBreaker(
        ks, max_consecutive_failures=3, escalation_failures=9, escalation_agents=4
    )
    for _ in range(9):
        breaker.record_denial("a1")
    assert ks.is_active() is True
    assert "a1" in (breaker.escalated or ())


def test_global_kill_escalates_when_enough_agents_are_quarantined(ks):
    breaker = CircuitBreaker(
        ks, max_consecutive_failures=2, escalation_failures=100, escalation_agents=3
    )
    for agent in ("a1", "a2"):
        for _ in range(2):
            breaker.record_denial(agent)
    assert ks.is_active() is False
    for _ in range(2):
        breaker.record_denial("a3")
    assert ks.is_active() is True


def test_failures_outside_the_window_no_longer_count(ks):
    clock = {"t": 0.0}
    breaker = CircuitBreaker(
        ks, max_consecutive_failures=3, window_seconds=60.0, clock=lambda: clock["t"]
    )
    for _ in range(2):
        breaker.record_denial("a1")
    clock["t"] += 120.0
    breaker.record_denial("a1")
    assert breaker.is_quarantined("a1") is False
    for _ in range(2):
        breaker.record_denial("a1")
    assert breaker.is_quarantined("a1") is True


def test_breaker_store_is_bounded(ks):
    breaker = CircuitBreaker(ks, max_consecutive_failures=5, max_agents=8, escalation_agents=99)
    for index in range(200):
        breaker.record_denial(f"agent-{index}")
    assert breaker.agents_tracked <= 8


def test_breaker_per_agent_history_is_bounded(ks):
    clock = {"t": 0.0}
    breaker = CircuitBreaker(
        ks,
        max_consecutive_failures=1000,
        escalation_failures=1000,
        escalation_agents=99,
        window_seconds=1e9,
        clock=lambda: clock["t"],
    )
    for _ in range(5000):
        breaker.record_denial("noisy")
        clock["t"] += 0.001
    assert breaker.failure_count("noisy") <= 1000


def test_breaker_is_thread_safe(ks):
    breaker = CircuitBreaker(
        ks, max_consecutive_failures=50, escalation_failures=1000, escalation_agents=99
    )
    import threading

    def hammer():
        for _ in range(50):
            breaker.record_denial("shared")

    threads = [threading.Thread(target=hammer) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
    assert breaker.is_quarantined("shared") is True
    assert breaker.failure_count("shared") == 300


def gateway_with_breaker(tmp_path, monkeypatch, ks, breaker):
    from asl.approval.queue import ApprovalManager
    from asl.policy.engine import PolicyEngine
    from asl.risk.scorer import RiskScorer

    policy_dir = tmp_path / "policies"
    policy_dir.mkdir()
    (policy_dir / "allow.yaml").write_text(
        "version: '1.0'\nname: allow\nrules:\n"
        "- id: allow\n  match:\n    tool: '*'\n  action: allow\n  reason: open\n",
        encoding="utf-8",
    )
    authority = TokenAuthority(key=os.urandom(32))
    gateway = Gateway(
        policy_engine=PolicyEngine(policy_dir=policy_dir),
        approval_manager=ApprovalManager(db_path=str(tmp_path / "queue.db")),
        kill_switch=ks,
        circuit_breaker=breaker,
        risk_scorer=RiskScorer(str(tmp_path / "baseline.db"), False, "http://127.0.0.1:1"),
        token_authority=authority,
    )
    monkeypatch.setattr(gateway.risk_scorer, "evaluate", lambda request: (100, ["forced deny"]))
    monkeypatch.setattr(gateway.policy_engine, "evaluate", lambda request: (ActionType.DENY, "policy deny"))
    return gateway, authority


def call(gateway, authority, agent_id: str, tool: str = "tool") -> str:
    """Send one authenticated call and return the agent id the token asserts."""
    req = ToolCallRequest(
        tool_name=tool,
        arguments={},
        agent_id="spoofed-label",
        run_id="run-1",
        auth_token=authority.mint(
            agent_id=agent_id, run_id="run-1", action=tool, arguments={}
        ).to_wire(),
        task_description="task",
    )
    res = gateway.process_tool_call(req)
    assert res.authenticated_agent_id == agent_id
    return res.error or ""


def test_denials_key_on_the_verified_agent_not_the_claimed_label(tmp_path, monkeypatch, ks):
    """A forged X-ASL-Agent / agent_id label must not launder a breaker record."""
    breaker = CircuitBreaker(ks, max_consecutive_failures=2, escalation_agents=99)
    gateway, authority = gateway_with_breaker(tmp_path, monkeypatch, ks, breaker)
    for _ in range(2):
        call(gateway, authority, "evil-agent")
    assert breaker.is_quarantined("evil-agent") is True
    assert breaker.is_quarantined("spoofed-label") is False


def test_a_quarantined_agent_is_refused_without_reaching_policy(tmp_path, monkeypatch, ks):
    breaker = CircuitBreaker(ks, max_consecutive_failures=2, escalation_agents=99)
    gateway, authority = gateway_with_breaker(tmp_path, monkeypatch, ks, breaker)
    for _ in range(2):
        call(gateway, authority, "noisy")
    error = call(gateway, authority, "noisy")
    assert "quarantined" in error.lower()
    # Another agent is untouched, and nothing global was halted.
    assert call(gateway, authority, "other") != ""
    assert ks.is_active() is False


# ── 2.6 host decoy ───────────────────────────────────────────────────────────


def connect(port: int, source: str | None = None) -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(3.0)
    try:
        if source is not None:
            sock.bind((source, 0))
        sock.connect(("127.0.0.1", port))
    finally:
        sock.close()


def test_bind_failure_is_reported_not_swallowed(tmp_path, ks):
    """A decoy that never listened is the worst kind of silent failure.

    The listener caught every exception, including its own bind error, and
    reported a healthy decoy that an attacker never even had to probe.
    """
    squat = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    squat.bind(("127.0.0.1", 0))
    squat.listen(1)
    port = squat.getsockname()[1]
    decoy = HostDecoy("127.0.0.1", [port], ks)
    try:
        with pytest.raises(OSError):
            decoy.start()
    finally:
        decoy.stop()
        squat.close()


def test_a_single_probe_does_not_halt_the_range(ks):
    decoy = HostDecoy("127.0.0.1", [0], ks, min_probes=3, escalation_sources=99)
    decoy.start()
    try:
        connect(decoy.bound_ports[0])
        assert wait_for(lambda: decoy.probe_count("127.0.0.1") >= 1)
        assert ks.is_active() is False
        assert decoy.quarantined_sources == frozenset()
    finally:
        decoy.stop()


def test_repeated_probes_within_the_window_quarantine_the_source(ks):
    decoy = HostDecoy(
        "127.0.0.1", [0], ks, min_probes=3, window_seconds=30.0, escalation_sources=99
    )
    decoy.start()
    try:
        port = decoy.bound_ports[0]
        for _ in range(3):
            connect(port)
        assert wait_for(lambda: "127.0.0.1" in decoy.quarantined_sources)
        assert ks.is_active() is False
    finally:
        decoy.stop()


def test_probes_spaced_outside_the_window_never_accumulate(ks):
    decoy = HostDecoy(
        "127.0.0.1", [0], ks, min_probes=2, window_seconds=0.25, escalation_sources=99
    )
    decoy.start()
    try:
        port = decoy.bound_ports[0]
        connect(port)
        time.sleep(0.6)
        connect(port)
        time.sleep(0.2)
        assert ks.is_active() is False
        assert decoy.quarantined_sources == frozenset()
    finally:
        decoy.stop()


def test_global_kill_only_after_the_decoy_escalation_threshold(ks):
    decoy = HostDecoy(
        "127.0.0.1", [0], ks, min_probes=1, window_seconds=30.0, escalation_sources=2
    )
    decoy.start()
    try:
        port = decoy.bound_ports[0]
        connect(port)
        assert wait_for(lambda: "127.0.0.1" in decoy.quarantined_sources)
        assert ks.is_active() is False
        try:
            connect(port, source="127.0.0.2")
        except OSError as exc:
            pytest.skip(f"second loopback source unavailable on this host: {exc}")
        assert wait_for(lambda: ks.is_active(), timeout=8.0)
    finally:
        decoy.stop()


def test_quarantined_source_is_dropped_without_a_halt(ks):
    decoy = HostDecoy(
        "127.0.0.1", [0], ks, min_probes=2, window_seconds=30.0, escalation_sources=99
    )
    decoy.start()
    try:
        port = decoy.bound_ports[0]
        connect(port)
        connect(port)
        assert wait_for(lambda: "127.0.0.1" in decoy.quarantined_sources)
        before = decoy.probe_count("127.0.0.1")
        connect(port)
        time.sleep(0.3)
        assert decoy.probe_count("127.0.0.1") == before
        assert ks.is_active() is False
    finally:
        decoy.stop()


def test_accept_loop_stops_promptly(ks):
    """The listener must not sit in ``accept()`` forever after stop()."""
    decoy = HostDecoy("127.0.0.1", [0], ks, min_probes=3, escalation_sources=99)
    decoy.start()
    port = decoy.bound_ports[0]
    decoy.stop()
    assert wait_for(lambda: not decoy.is_running, timeout=3.0)
    with pytest.raises(OSError):
        connect(port)
    assert not any(t.is_alive() for t in decoy.threads)


def test_decoy_detection_path_does_not_print(ks, capsys):
    decoy = HostDecoy("127.0.0.1", [0], ks, min_probes=1, escalation_sources=99)
    decoy.start()
    try:
        connect(decoy.bound_ports[0])
        assert wait_for(lambda: "127.0.0.1" in decoy.quarantined_sources)
    finally:
        decoy.stop()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""
